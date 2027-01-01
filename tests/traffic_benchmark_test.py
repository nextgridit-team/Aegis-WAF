#!/usr/bin/env python3
"""Stdlib self-test for the traffic benchmark harness (issue #1253).

Covers the canonical normal request shapes, the inspection-heavy fixtures and
their bounds, policy variant writing, metric parsing, visitor/recovery
calculations, attack payload builders, grading and report writing. No Docker or
network access is needed.
"""

from __future__ import annotations

import ast
import base64
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
import types
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import inspection_workloads  # noqa: E402
import normal_requests  # noqa: E402
import traffic_benchmark_attacks as attacks  # noqa: E402
import traffic_benchmark_lib as lib  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("traffic_benchmark_main",
                                               TESTS / "traffic-benchmark.py")
assert _SPEC is not None and _SPEC.loader is not None
main = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = main
_SPEC.loader.exec_module(main)

_COMPARE_SPEC = importlib.util.spec_from_file_location("compare_traffic",
                                                       TESTS / "compare-traffic.py")
assert _COMPARE_SPEC is not None and _COMPARE_SPEC.loader is not None
compare_traffic = importlib.util.module_from_spec(_COMPARE_SPEC)
sys.modules[_COMPARE_SPEC.name] = compare_traffic
_COMPARE_SPEC.loader.exec_module(compare_traffic)


def _baseline_view() -> dict:
    """Return a minimal stored policy view shaped like the management API."""
    return {
        "name": "Baseline protection", "mode": "block", "flood_enabled": False,
        "requests_per_second": 20, "burst": 60,
        "site_requests_per_second": 1000, "site_burst": 2000,
        "groups": [], "community_mitigations": {
            "enabled": True, "mode": "inherit", "update_mode": "follow",
            "selection": "recommended", "rules": [{"rule_id": 101, "spec": {}}],
        },
        "managed_signatures": {
            "set_id": "owasp-crs", "mode": "block", "paranoia_level": 1,
            "inbound_threshold": 5, "body_limit_bytes": 1 << 20,
            "response_mode": "off", "detection_pack": True,
        },
    }


LOADTEST_SOURCE = TESTS.parent / "internal" / "loadtest" / "loadtest.go"
_GO_METHODS = {"http.MethodGet": "GET", "http.MethodPost": "POST"}


def _go_string_end(text: str, start: int) -> int:
    """Return the index just after the Go string or rune literal at start."""
    quote = text[start]
    if quote == "`":
        end = text.find("`", start + 1)
        if end < 0:
            raise ValueError("unterminated Go raw string literal")
        return end + 1
    pos = start + 1
    while pos < len(text):
        if text[pos] == "\\":
            pos += 2
        elif text[pos] == quote:
            return pos + 1
        else:
            pos += 1
    raise ValueError("unterminated Go string literal")


def _go_matching_brace(text: str, start: int) -> int:
    """Return the index of the brace closing the block opened at start."""
    depth = 0
    pos = start
    while pos < len(text):
        if text.startswith("//", pos):
            newline = text.find("\n", pos)
            pos = len(text) if newline < 0 else newline + 1
        elif text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end < 0:
                raise ValueError("unterminated Go block comment")
            pos = end + 2
        elif text[pos] in "\"`'":
            pos = _go_string_end(text, pos)
        elif text[pos] == "{":
            depth += 1
            pos += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                return pos
            pos += 1
        else:
            pos += 1
    raise ValueError("unbalanced Go braces")


def _go_split_top_level(text: str) -> list[str]:
    """Split Go source on top-level commas, respecting literals and nesting."""
    parts: list[str] = []
    start = 0
    depth = 0
    pos = 0
    while pos < len(text):
        ch = text[pos]
        if ch in "\"`'":
            pos = _go_string_end(text, pos)
        elif ch in "{([":
            depth += 1
            pos += 1
        elif ch in "})]":
            depth -= 1
            pos += 1
        elif ch == "," and depth == 0:
            parts.append(text[start:pos])
            start = pos + 1
            pos += 1
        else:
            pos += 1
    parts.append(text[start:])
    return parts


def _go_literal_value(token: str) -> str:
    """Decode one Go string literal token."""
    if token.startswith("`"):
        return token[1:-1].replace("\r", "")
    value = ast.literal_eval(token)
    if not isinstance(value, str):
        raise ValueError(f"not a Go string literal: {token!r}")
    return value


def _go_string_expr(expr: str) -> str:
    """Join the string literals of one Go string expression."""
    parts: list[str] = []
    pos = 0
    while pos < len(expr):
        ch = expr[pos]
        if ch in "\"`":
            end = _go_string_end(expr, pos)
            parts.append(_go_literal_value(expr[pos:end]))
            pos = end
        elif ch.isspace() or ch == "+":
            pos += 1
        else:
            raise ValueError(f"unexpected token in Go string expression: {expr!r}")
    return "".join(parts)


def _go_fields(inner: str) -> dict[str, str]:
    """Parse the key: value fields of a Go composite literal body."""
    fields: dict[str, str] = {}
    for part in _go_split_top_level(inner):
        part = part.strip()
        if not part:
            continue
        key, separator, value = part.partition(":")
        if not separator:
            raise ValueError(f"malformed Go literal field: {part!r}")
        fields[key.strip()] = value.strip()
    return fields


def _go_string_map(expr: str) -> dict[str, str]:
    """Decode a Go map[string]string literal."""
    prefix = "map[string]string{"
    if not expr.startswith(prefix) or not expr.endswith("}"):
        raise ValueError(f"not a Go map[string]string literal: {expr!r}")
    entries: dict[str, str] = {}
    for item in _go_split_top_level(expr[len(prefix):-1]):
        item = item.strip()
        if not item:
            continue
        key, separator, value = item.partition(":")
        if not separator:
            raise ValueError(f"malformed Go map entry: {item!r}")
        entries[_go_string_expr(key)] = _go_string_expr(value)
    return entries


def _go_func_body(text: str, signature: str) -> str:
    """Return the body of the Go function whose declaration holds signature."""
    start = text.find(signature)
    if start < 0:
        raise ValueError(f"Go function not found: {signature}")
    brace = text.find("{", start)
    if brace < 0:
        raise ValueError(f"Go function body not found: {signature}")
    return text[brace + 1:_go_matching_brace(text, brace)]


def _go_browser_headers(text: str) -> dict[str, str]:
    """Decode the BrowserHeaders map from the Go loadtest source."""
    body = _go_func_body(text, "func BrowserHeaders() map[string]string")
    literal = "map[string]string{"
    start = body.find("return " + literal)
    if start < 0:
        raise ValueError("BrowserHeaders return literal not found")
    literal_start = start + len("return ")
    end = _go_matching_brace(body, literal_start + len(literal) - 1)
    return _go_string_map(body[literal_start:end + 1])


def _go_loadtest_shapes() -> list[dict[str, object]]:
    """Decode the four request shapes from internal/loadtest/loadtest.go."""
    text = LOADTEST_SOURCE.read_text(encoding="utf-8")
    body = _go_func_body(text, "func Requests() []Request")
    literal = "[]Request{"
    start = body.find("return " + literal)
    if start < 0:
        raise ValueError("Requests return literal not found")
    open_brace = start + len("return ") + len(literal) - 1
    inner = body[open_brace + 1:_go_matching_brace(body, open_brace)]
    shapes: list[dict[str, object]] = []
    for item in _go_split_top_level(inner):
        item = item.strip()
        if not item:
            continue
        if not (item.startswith("{") and item.endswith("}")):
            raise ValueError(f"malformed Go request literal: {item!r}")
        fields = _go_fields(item[1:-1])
        headers_expr = fields.get("Headers", "map[string]string{}")
        headers = (_go_browser_headers(text) if headers_expr == "BrowserHeaders()"
                   else _go_string_map(headers_expr))
        shapes.append({
            "name": _go_string_expr(fields["Name"]),
            "method": _GO_METHODS[fields["Method"]],
            "target": _go_string_expr(fields["Target"]),
            "content_type": _go_string_expr(fields.get("ContentType", '""')),
            "body": _go_string_expr(fields.get("Body", '""')),
            "headers": headers,
        })
    return shapes


class NormalRequestTests(unittest.TestCase):
    """The four normal visitor shapes stay aligned with the speed test."""

    def test_shapes_and_fields(self) -> None:
        shapes = normal_requests.requests()
        self.assertEqual([shape.name for shape in shapes], list(normal_requests.WORKLOADS))
        self.assertEqual([shape.name for shape in shapes],
                         ["tiny_get", "page_get", "login_form", "json_order"])
        self.assertEqual(shapes[0].method, "GET")
        self.assertEqual(shapes[0].target, "/healthy")
        self.assertEqual(shapes[1].target, "/products?q=chair&page=2&sort=price")
        self.assertEqual(shapes[2].content_type, "application/x-www-form-urlencoded")
        self.assertIn("username=dana%40example.com", shapes[2].body)
        self.assertEqual(shapes[3].content_type, "application/json")
        self.assertEqual(json.loads(shapes[3].body)["order_id"], "A-10482")

    def test_lookup_headers_and_body(self) -> None:
        shape = normal_requests.by_name("page_get")
        headers = normal_requests.headers_for(shape, "app.example.com", "198.51.100.21")
        self.assertEqual(headers["Host"], "app.example.com")
        self.assertEqual(headers["X-Forwarded-For"], "198.51.100.21")
        self.assertIn("Mozilla/5.0", headers["User-Agent"])
        self.assertIsNone(normal_requests.body_bytes(normal_requests.by_name("tiny_get")))
        self.assertIsNone(normal_requests.body_bytes(shape))
        with self.assertRaises(ValueError):
            normal_requests.by_name("missing")
        with self.assertRaises(ValueError):
            normal_requests.headers_for(shape, "", "198.51.100.21")

    def test_shapes_match_go_loadtest(self) -> None:
        go_shapes = _go_loadtest_shapes()
        python_shapes = normal_requests.requests()
        self.assertEqual([shape["name"] for shape in go_shapes],
                         [shape.name for shape in python_shapes])
        for go_shape, shape in zip(go_shapes, python_shapes, strict=True):
            with self.subTest(shape=shape.name):
                self.assertEqual(go_shape["method"], shape.method)
                self.assertEqual(go_shape["target"], shape.target)
                self.assertEqual(go_shape["content_type"], shape.content_type)
                self.assertEqual(go_shape["body"], shape.body)
                self.assertEqual(go_shape["headers"], dict(shape.headers))


class InspectionWorkloadTests(unittest.TestCase):
    """Heavy bodies stay legitimate, near the limit and inside policy bounds."""

    def test_sizes_and_structure(self) -> None:
        workloads = {item.name: item for item in inspection_workloads.heavy_requests()}
        self.assertEqual(tuple(workloads), inspection_workloads.WORKLOAD_NAMES)
        for item in workloads.values():
            self.assertGreaterEqual(len(item.body), inspection_workloads.NEAR_LIMIT_MIN_BYTES)
            self.assertLess(len(item.body), inspection_workloads.BODY_LIMIT_BYTES - 2048)
            self.assertEqual(item.method, "POST")
            self.assertEqual(item.target, f"/benchmark/{item.name}")
        json_fields = json.loads(workloads["json_fields"].body)
        self.assertEqual(len(json_fields), 800)
        form = workloads["form_fields"].body.decode("ascii")
        self.assertEqual(form.count("&") + 1, 800)
        multipart = workloads["multipart"].body
        self.assertEqual(multipart.count(b"--aegis-benchmark-boundary\r\n"), 90)
        ET.fromstring(workloads["xml"].body)
        graph = json.loads(workloads["graphql"].body)
        self.assertEqual(graph["operationName"], "Benchmark")
        self.assertEqual(len(graph["variables"]), 100)
        self.assertLess(len(graph["query"]), 64 << 10)
        b64 = json.loads(workloads["base64"].body)
        encoded = {key: value for key, value in b64.items() if key.startswith("encoded_")}
        self.assertEqual(len(encoded), 200)
        self.assertEqual(len(b64), 800)
        decoded = b"".join(base64.b64decode(value) for value in encoded.values())
        self.assertLessEqual(len(decoded), 256 << 10)
        self.assertIn(b"ordinary delivery text", decoded)

    def test_contract_declares_every_endpoint(self) -> None:
        document = inspection_workloads.contract_document()
        self.assertEqual(document["openapi"], "3.0.3")
        self.assertEqual(set(document["paths"]),
                         {f"/benchmark/{name}" for name in inspection_workloads.WORKLOAD_NAMES})
        for path in document["paths"].values():
            self.assertIn("post", path)
        json.dumps(document)


class PolicyVariantTests(unittest.TestCase):
    """Each policy variant enables only its named inspection surface."""

    def test_variant_specifications(self) -> None:
        view = _baseline_view()
        bundled = lib.apply_policy_variant(view, "bundled", [])
        self.assertEqual(bundled["managed_signatures"]["response_mode"], "block")
        self.assertFalse(bundled["managed_signatures"]["detection_pack"])
        self.assertFalse(bundled["community_mitigations"]["enabled"])
        self.assertEqual(bundled["groups"], [])
        custom = lib.apply_policy_variant(view, "custom", [7, 8])
        self.assertFalse(custom["managed_signatures"]["detection_pack"])
        self.assertEqual(custom["groups"][0]["rule_ids"], [7, 8])
        community = lib.apply_policy_variant(view, "community", [])
        self.assertTrue(community["managed_signatures"]["detection_pack"])
        self.assertTrue(community["community_mitigations"]["enabled"])
        self.assertEqual(community["community_mitigations"]["selection"], "recommended")
        everything = lib.apply_policy_variant(view, "all", [9])
        self.assertTrue(everything["managed_signatures"]["detection_pack"])
        self.assertTrue(everything["community_mitigations"]["enabled"])
        self.assertEqual(everything["groups"][0]["rule_ids"], [9])
        with self.assertRaises(ValueError):
            lib.apply_policy_variant(view, "unknown", [])
        with self.assertRaises(ValueError):
            lib.apply_policy_variant(view, "custom", [])
        hostile = lib.hostile_policy_spec(view)
        managed = hostile["managed_signatures"]
        self.assertEqual(managed["response_mode"], "off")
        self.assertTrue(managed["detection_pack"])
        community = hostile["community_mitigations"]
        self.assertTrue(community["enabled"])
        self.assertEqual(community["update_mode"], "follow")
        self.assertEqual(community["rule_ids"], [101])


class MetricAndSummaryTests(unittest.TestCase):
    """Metric parsing and record summaries feed the report correctly."""

    def test_parse_metrics(self) -> None:
        text = "\n".join([
            "# HELP ignored",
            "go_memstats_alloc_bytes_total 12345",
            "aegis_inspection_reservations_in_use 7",
            "aegis_connections_refused_total{reason=\"total\"} 2",
            "aegis_connections_refused_total{reason=\"per_address\"} 1",
            "process_cpu_seconds_total 4.5",
            "unrelated_metric 99",
        ])
        parsed = lib.parse_metrics(text)
        self.assertEqual(parsed["go_memstats_alloc_bytes_total"], 12345.0)
        self.assertEqual(parsed["aegis_inspection_reservations_in_use"], 7.0)
        self.assertEqual(parsed["connections_refused_total"], 2.0)
        self.assertEqual(parsed["connections_refused_per_address"], 1.0)
        self.assertEqual(parsed["process_cpu_seconds_total"], 4.5)
        self.assertNotIn("unrelated_metric", parsed)

    def test_summaries_and_recovery(self) -> None:
        records = [
            {"phase": "before", "start": 1.0, "end": 1.1, "latency_ms": 5.0,
             "status": 200, "correct": True, "error": ""},
            {"phase": "before", "start": 1.2, "end": 1.5, "latency_ms": 12.0,
             "status": 200, "correct": True, "error": ""},
            {"phase": "before", "start": 1.6, "end": 1.7, "latency_ms": 20.0,
             "status": 503, "correct": False, "error": ""},
        ]
        summary = lib.summarize_records(records, "before")
        self.assertEqual(summary["requests"], 3)
        self.assertEqual(summary["correct"], 2)
        self.assertEqual(summary["correct_ratio"], 0.6667)
        self.assertEqual(summary["statuses"], {"200": 2, "503": 1})
        self.assertEqual(summary["p50_ms"], 12.0)
        self.assertEqual(lib.normal_ceiling_ms(summary), 30.0)
        after = [
            {"phase": "after:x", "start": 10.0, "end": 10.1, "latency_ms": 50.0,
             "status": 200, "correct": True, "error": ""},
            {"phase": "after:x", "start": 11.0, "end": 11.1, "latency_ms": 8.0,
             "status": 200, "correct": True, "error": ""},
            {"phase": "after:x", "start": 12.0, "end": 12.1, "latency_ms": 7.0,
             "status": 200, "correct": True, "error": ""},
            {"phase": "after:x", "start": 13.0, "end": 13.1, "latency_ms": 6.0,
             "status": 200, "correct": True, "error": ""},
        ]
        recovery = lib.recovery_summary(records + after, "after:x", 10.0, 10.0, consecutive=2)
        self.assertTrue(recovery["recovered"])
        self.assertEqual(recovery["seconds"], 2.1)
        failed = lib.recovery_summary(records, "before", 2.0, 10.0, consecutive=2)
        self.assertFalse(failed["recovered"])
        with self.assertRaises(ValueError):
            lib.recovery_summary(records, "before", 2.0, 10.0, consecutive=0)


class AttackTests(unittest.TestCase):
    """Attack phases keep the required categories and safe fixtures."""

    def test_phase_categories_and_reuse(self) -> None:
        ids = [spec.phase_id for spec in attacks.PHASE_SPECS]
        self.assertEqual(ids, ["many_connections", "malformed_requests", "slow_headers",
                               "slow_body", "expensive_rules", "mixed"])
        self.assertEqual(set(main.SHORT_PHASE_RUNNERS), set(ids))
        reused = {case_id for spec in attacks.PHASE_SPECS for case_id in spec.reuse}
        self.assertIn("conn.slow_headers", reused)
        self.assertIn("conn.slow_body", reused)
        self.assertIn("conn.idle_keepalive", reused)
        self.assertIn("detection.regex_backtracking", reused)
        self.assertIn("detection.decode_chain", reused)

    def test_payload_builders(self) -> None:
        payloads = attacks.malformed_payloads("hostile.example.com")
        self.assertGreaterEqual(len(payloads), 5)
        self.assertTrue(all(isinstance(payload, bytes) and payload for payload in payloads))
        self.assertTrue(any(b"Content-Length: nope" in payload for payload in payloads))
        self.assertTrue(any(attacks.CANARY_MARKER.encode() in payload for payload in payloads))
        request = attacks.churn_request("hostile.example.com")
        self.assertIn(b"GET /healthy HTTP/1.1\r\n", request)
        self.assertIn(b"Host: hostile.example.com", request)


class GradingAndReportTests(unittest.TestCase):
    """Pass marks and the two fixed marks grade rows and write reports."""

    def _inspection_row(self, **overrides) -> dict:
        row = {"variant": "bundled", "workload": "json_fields", "all_succeeded": True,
               "body_bytes": 950000,
               "per_core_requests_per_second": 100.0, "p50_ms": 5.0, "p99_ms": 9.0,
               "allocated_bytes_per_request": 1000.0}
        row.update(overrides)
        return row

    def test_inspection_grading(self) -> None:
        report = {"rows": [self._inspection_row()]}
        self.assertEqual(main.grade_inspection(report, {}),
                         {"hard_failures": [], "mark_failures": []})
        broken = {"rows": [self._inspection_row(all_succeeded=False, p99_ms=1.0)]}
        graded = main.grade_inspection(broken, {})
        self.assertEqual(len(graded["hard_failures"]), 2)
        marks = {"inspection": {
            "reference_rows": [self._inspection_row()],
            "min_per_core_requests_per_second_fraction": 0.5,
            "max_p99_ms_multiple": 2.0,
            "max_allocated_bytes_per_request_multiple": 1.5,
        }}
        slow = {"rows": [self._inspection_row(per_core_requests_per_second=40.0,
                                              p99_ms=30.0, allocated_bytes_per_request=2000.0)]}
        graded = main.grade_inspection(slow, marks)
        self.assertEqual(len(graded["mark_failures"]), 3)

    def _hostile_phase(self, **overrides) -> dict:
        phase = {
            "id": "mixed", "replica": {"crashed": False}, "passed_without_inspection": False,
            "attack": {"requests": 20, "bytes_sent": 500, "errors": 0,
                       "components": ["malformed"], "attack_errors": []},
            "visitors": {"before": {"p50_ms": 2.0, "p99_ms": 5.0},
                         "during": {"requests": 10, "correct_ratio": 1.0,
                                    "p50_ms": 3.0, "p99_ms": 8.0},
                         "after": {"requests": 5, "correct_ratio": 1.0,
                                   "p50_ms": 2.5, "p99_ms": 6.0}},
            "recovery": {"recovered": True, "seconds": 1.0},
            "attacker_cost": {"aegis_cpu_ms_per_attack_request": 0.5,
                              "aegis_cpu_ms_per_attack_kb": 2.0},
            "resources": {"peak_rss_mb": 200.0},
        }
        phase.update(overrides)
        return phase

    def test_hostile_fixed_marks(self) -> None:
        clean = {"phases": [self._hostile_phase()], "final_replica": {"crashed": False}}
        self.assertEqual(main.grade_hostile(clean, {}),
                         {"hard_failures": [], "mark_failures": []})
        crashed = self._hostile_phase(replica={"crashed": True})
        leaked = self._hostile_phase(passed_without_inspection=True)
        graded = main.grade_hostile({"phases": [crashed, leaked], "final_replica": {"crashed": True}}, {})
        self.assertGreaterEqual(len(graded["hard_failures"]), 3)
        no_visitors = self._hostile_phase()
        no_visitors["visitors"]["during"]["requests"] = 0
        graded = main.grade_hostile({"phases": [no_visitors], "final_replica": {}}, {})
        self.assertEqual(len(graded["hard_failures"]), 1)

    def test_fixed_correct_answers_stay_a_hard_condition(self) -> None:
        wrong = self._hostile_phase()
        wrong["visitors"]["during"]["correct_ratio"] = 0.90
        graded = main.grade_hostile({"phases": [wrong], "final_replica": {}}, {})
        self.assertEqual(len(graded["hard_failures"]), 1)
        self.assertIn("normal visitor correct share below the fixed 0.98",
                      graded["hard_failures"][0])
        relaxed = {"hostile": {"marks": {"normal_correct_ratio_min": 0.10}}}
        graded = main.grade_hostile({"phases": [wrong], "final_replica": {}}, relaxed)
        self.assertTrue(any("correct share" in item for item in graded["hard_failures"]))
        self.assertEqual(graded["mark_failures"], [])

    def test_hostile_attack_activity_marks(self) -> None:
        silent = self._hostile_phase(attack={
            "requests": 0, "bytes_sent": 0, "errors": 0,
            "components": ["malformed", "churn"], "attack_errors": []})
        graded = main.grade_hostile({"phases": [silent], "final_replica": {}}, {})
        self.assertEqual(len(graded["hard_failures"]), 1)
        self.assertIn("attack recorded no requests", graded["hard_failures"][0])
        self.assertIn("malformed, churn", graded["hard_failures"][0])
        errored = self._hostile_phase(attack={
            "requests": 20, "bytes_sent": 500, "errors": 1,
            "components": ["malformed", "churn"],
            "attack_errors": ["malformed: RuntimeError: boom"]})
        graded = main.grade_hostile({"phases": [errored], "final_replica": {}}, {})
        self.assertEqual(len(graded["hard_failures"]), 1)
        self.assertIn("attack components failed: malformed: RuntimeError: boom",
                      graded["hard_failures"][0])

    def test_hostile_metric_sampler_error_marks(self) -> None:
        report = {"phases": [self._hostile_phase()], "final_replica": {"crashed": False},
                  "metric_sampler_error": "connection refused"}
        graded = main.grade_hostile(report, {})
        self.assertEqual(graded["hard_failures"], ["metric sampler stopped: connection refused"])

    def test_hostile_pass_marks(self) -> None:
        marks = {"hostile": {
            "marks": {"normal_correct_ratio_min": 0.99, "recovery_seconds_max": 5.0,
                      "aegis_cpu_ms_per_attack_request_max": 2.0,
                      "aegis_cpu_ms_per_attack_kb_max": 5.0, "peak_rss_mb_max": 500.0},
            "phase_marks": {"mixed": {"during_p99_ms_max": 50.0,
                                      "during_p99_multiple_of_before_max": 5.0}},
        }}
        report = {"phases": [self._hostile_phase()], "final_replica": {"crashed": False}}
        self.assertEqual(main.grade_hostile(report, marks),
                         {"hard_failures": [], "mark_failures": []})
        bad = self._hostile_phase()
        bad["visitors"]["during"].update({"correct_ratio": 0.5, "p99_ms": 60.0})
        bad["recovery"] = {"recovered": False}
        bad["attacker_cost"].update({"aegis_cpu_ms_per_attack_request": 9.0,
                                     "aegis_cpu_ms_per_attack_kb": 9.0})
        bad["resources"]["peak_rss_mb"] = 900.0
        graded = main.grade_hostile({"phases": [bad], "final_replica": {"crashed": False}}, marks)
        self.assertEqual(len(graded["mark_failures"]), 7)

    def test_attack_component_failures_are_recorded(self) -> None:
        ctx = main.PhaseContext(None, None, None, 0, True, main.SHORT_ATTACK_S,
                                {}, threading.Event(), {}, [])

        def boom() -> dict:
            raise RuntimeError("broken")

        main._capture(ctx, "boom", boom)
        self.assertIn("boom: RuntimeError: broken", ctx.errors)
        self.assertEqual(ctx.results["boom"]["requests"], 0)
        release = threading.Event()

        def stuck() -> dict:
            release.wait(2.0)
            return {"requests": 1, "bytes_sent": 10, "errors": 0, "statuses": {}}

        thread = main._start_capture(ctx, "stuck", stuck)
        main._join_capture(ctx, "stuck", thread, 0.01)
        release.set()
        thread.join(timeout=2.0)
        self.assertEqual(ctx.results["stuck"]["requests"], 0)
        self.assertIn("stuck: still running after 0.01 s", ctx.errors)

    def test_report_writing_and_helpers(self) -> None:
        meta = {"mode": "short", "image": "aegis:test", "image_id": "sha256:x",
                "source_revision": "abc", "baseline": "none",
                "host": {"cpu_model": "Test CPU", "available_cpus": 4, "platform": "linux"}}
        payload = {
            "inspection": {"rows": [self._inspection_row()]},
            "hostile": {"baseline": {"p50_ms": 2.0, "p99_ms": 5.0}, "normal_ceiling_ms": 10.0,
                        "phases": [self._hostile_phase()]},
            "grading": {"hard_failures": [], "mark_failures": []},
        }
        self.assertTrue(main._heavy_response_ok(
            b"<!doctype html><html><body>benchmark response start" + b"x" * 100000 + b"</html>"))
        self.assertFalse(main._heavy_response_ok(b"<html>short</html>"))
        aggregate = main._aggregate_attacks(
            {"a": {"requests": 2, "bytes_sent": 100, "errors": 1, "statuses": {"403": 2}},
             "b": {"requests": 3, "bytes_sent": 50, "errors": 0, "rounds": 2,
                   "observation": {"statuses": {403: 3}}}},
            ["warn"])
        self.assertEqual(aggregate["requests"], 5)
        self.assertEqual(aggregate["bytes_sent"], 150)
        self.assertEqual(aggregate["statuses"], {"403": 5})
        self.assertEqual(aggregate["rounds"], 2)
        self.assertEqual(aggregate["attack_errors"], ["warn"])
        with tempfile.TemporaryDirectory() as directory:
            main.write_reports(Path(directory), meta, payload)
            markdown = (Path(directory) / "traffic-benchmark-report.md").read_text(encoding="utf-8")
            written = json.loads((Path(directory) / "traffic-benchmark-report.json").read_text(encoding="utf-8"))
        self.assertIn("Inspection-heavy legitimate requests", markdown)
        self.assertIn("Hostile traffic with normal visitors", markdown)
        self.assertIn("Hard failures: none", markdown)
        self.assertEqual(written["hostile"]["phases"][0]["id"], "mixed")

    def test_report_names_marks_processors_and_origin(self) -> None:
        marks = {
            "profile": "github-hosted",
            "runner": {"class": "github-hosted", "workflow": "ubuntu-latest",
                       "available_cpus": 4},
            "capture": "five short-mode runs on one commit",
            "date": "2027-01-02T00:00:00Z",
            "source_revision": "a" * 40,
            "runs": [{"id": 11}, {"id": 12}],
            "host": {"cpu_model": "AMD EPYC 7763 64-Core Processor",
                     "available_cpus": 4, "platform": "Linux"},
            "inspection": {
                "reference_rows": [{"variant": "bundled", "workload": "json_fields"}],
                "min_per_core_requests_per_second_fraction": 0.25,
                "max_p99_ms_multiple": 4.0,
                "max_allocated_bytes_per_request_multiple": 1.5,
            },
            "hostile": {
                "marks": {"normal_correct_ratio_min": 0.98, "peak_rss_mb_max": 512.0},
                "phase_marks": {"mixed": {"during_p99_ms_max": 120.0}},
            },
        }
        provenance = main._marks_provenance(marks)
        meta = {"mode": "short", "image": "aegis:test", "image_id": "sha256:x",
                "source_revision": "abc", "baseline": "traffic_benchmark_nightly_baseline.json",
                "host": {"cpu_model": "AMD EPYC 7763 64-Core Processor",
                         "available_cpus": 4, "platform": "Linux"},
                "marks_profile": main._marks_profile_text(provenance),
                "marks_origin": main._marks_origin_text(provenance)}
        payload = {
            "marks": marks,
            "inspection": {"rows": [self._inspection_row()]},
            "hostile": {"baseline": {"p50_ms": 2.0, "p99_ms": 5.0}, "normal_ceiling_ms": 10.0,
                        "phases": [self._hostile_phase()]},
            "grading": {"hard_failures": [], "mark_failures": []},
        }
        with tempfile.TemporaryDirectory() as directory:
            main.write_reports(Path(directory), meta, payload)
            markdown = (Path(directory) / "traffic-benchmark-report.md").read_text(encoding="utf-8")
            written = json.loads((Path(directory) / "traffic-benchmark-report.json").read_text(encoding="utf-8"))
        self.assertIn("- Processors: 4", markdown)
        self.assertIn("- Pass marks: traffic_benchmark_nightly_baseline.json", markdown)
        self.assertIn("- Marks profile: github-hosted, ubuntu-latest, 4 processors", markdown)
        self.assertIn("- Marks origin: five short-mode runs on one commit; measured on "
                      "AMD EPYC 7763 64-Core Processor, 4 processors, Linux; runs 11, 12; "
                      "commit " + "a" * 40 + "; date 2027-01-02T00:00:00Z", markdown)
        self.assertIn("## Pass marks", markdown)
        self.assertIn("Inspection marks: max_allocated_bytes_per_request_multiple=1.5, "
                      "max_p99_ms_multiple=4.0, "
                      "min_per_core_requests_per_second_fraction=0.25; reference rows=1",
                      markdown)
        self.assertIn("| mixed | during_p99_ms_max=120.0, normal_correct_ratio_min=0.98, "
                      "peak_rss_mb_max=512.0 |", markdown)
        self.assertEqual(written["marks"]["runner"]["available_cpus"], 4)

    def test_nightly_marks_profile_and_comparison_host_marks(self) -> None:
        comparison = json.loads((TESTS / "traffic_benchmark_baseline.json").read_text(encoding="utf-8"))
        nightly = json.loads((TESTS / "traffic_benchmark_nightly_baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(nightly["profile"], "github-hosted")
        self.assertEqual(nightly["runner"]["available_cpus"], 4)
        self.assertEqual(nightly["status"], "calibrated")
        self.assertGreaterEqual(len(nightly["runs"]), 5)
        self.assertEqual(len({str(run["id"]) for run in nightly["runs"]}), len(nightly["runs"]))
        self.assertTrue(nightly["source_revision"])
        self.assertTrue(nightly["host"]["cpu_model"])
        self.assertEqual(set(nightly["hostile"]["phase_marks"]),
                         set(comparison["hostile"]["phase_marks"]))
        self.assertEqual(nightly["hostile"]["marks"]["normal_correct_ratio_min"], 0.98)
        self.assertGreaterEqual(nightly["hostile"]["phase_marks"]["expensive_rules"]["during_p99_ms_max"], 50.0)
        self.assertGreaterEqual(nightly["hostile"]["phase_marks"]["mixed"]["during_p99_ms_max"], 50.0)
        self.assertEqual(comparison["host"]["available_cpus"], 32)
        self.assertEqual(comparison["hostile"]["phase_marks"]["mixed"]["during_p99_ms_max"], 50.0)

    def test_workflow_runs_short_benchmark_with_pinned_actions(self) -> None:
        workflow = (TESTS.parent / ".github" / "workflows"
                    / "nightly-traffic-benchmark.yml").read_text(encoding="utf-8")
        self.assertIn("python3 tests/traffic-benchmark.py --short", workflow)
        self.assertIn("--baseline tests/traffic_benchmark_nightly_baseline.json", workflow)
        self.assertIn("timeout-minutes: 30", workflow)
        self.assertIn("permissions:\n  contents: read\n", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertNotIn("secrets.", workflow)
        uses = re.findall(r"uses: ([^\n]+)", workflow)
        self.assertTrue(uses)
        for action in uses:
            self.assertRegex(action.split()[0], r"^[^@\s]+@[0-9a-f]{40}$")

    def test_short_windows_keep_nightly_basis_and_scope_comparison_windows(self) -> None:
        self.assertEqual(main.short_windows("standard"), main.ShortWindows(1.5, 0.2, 1.0, 0.2))
        self.assertEqual(main.short_windows("comparison"), main.ShortWindows(0.5, 0.03, 0.3, 0.03))
        with self.assertRaises(ValueError):
            main.short_windows("fast")
        parser = main.build_parser()
        self.assertEqual(parser.parse_args(["--short"]).short_windows, "standard")
        self.assertEqual(parser.parse_args(["--short", "--short-windows", "comparison"]).short_windows,
                         "comparison")
        self.assertEqual(main._command_line(parser.parse_args(["--short", "--short-windows", "comparison"])),
                         "python3 tests/traffic-benchmark.py --short --short-windows comparison")
        self.assertEqual(main._command_line(parser.parse_args(["--short"])),
                         "python3 tests/traffic-benchmark.py --short")
        with contextlib.redirect_stderr(io.StringIO()) as error:
            with self.assertRaises(SystemExit) as raised:
                main.main(["--short-windows", "comparison", "--image", "aegis:test"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--short-windows requires --short", error.getvalue())

    def test_cli_helpers(self) -> None:
        args = types.SimpleNamespace(benchmark="both", short=True)
        hosts = main._selected_hosts(args)
        self.assertIn(lib.HOSTILE_HOST, hosts)
        self.assertIn(lib.VARIANT_HOSTS["all"], hosts)
        args.benchmark = "inspection"
        self.assertNotIn(lib.HOSTILE_HOST, main._selected_hosts(args))
        parser = main.build_parser()
        self.assertEqual(parser.parse_args(["--short"]).benchmark, "both")
        with self.assertRaises(SystemExit):
            main._baseline_path(types.SimpleNamespace(baseline="/nonexistent/baseline.json"), parser)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                main._load_marks(path)
            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                main._load_marks(path)
            path.write_text(json.dumps({"hostile": {}}), encoding="utf-8")
            self.assertEqual(main._load_marks(path), {"hostile": {}})
        event = main._timed_stop(threading.Event(), 0.02)
        self.assertTrue(event.wait(2.0))


class CompareTrafficTests(unittest.TestCase):
    """The before/after comparison tool reports both benchmark tables."""

    def _report(self, image: str, rate: float, p99: float, visitors: float) -> dict:
        return {
            "meta": {"mode": "short", "image": image, "image_id": f"sha256:{image}",
                     "source_revision": f"rev-{image}",
                     "host": {"cpu_model": "Test CPU", "available_cpus": 4,
                              "platform": "linux"}},
            "inspection": {"rows": [
                {"variant": "bundled", "workload": "json_fields",
                 "per_core_requests_per_second": rate, "p50_ms": 5.0, "p99_ms": p99,
                 "allocated_bytes_per_request": 1000.0},
            ]},
            "hostile": {"phases": [
                {"id": "mixed",
                 "visitors": {"during": {"correct_ratio": visitors, "p99_ms": 10.0}},
                 "recovery": {"seconds": 1.0},
                 "attacker_cost": {"aegis_cpu_ms_per_attack_request": 0.5,
                                   "aegis_cpu_ms_per_attack_kb": 2.0},
                 "resources": {"peak_rss_mb": 100.0},
                 "passed_without_inspection": False, "replica": {"crashed": False}},
            ]},
            "grading": {"hard_failures": [], "mark_failures": []},
        }

    def test_comparison_changes_and_report(self) -> None:
        before = self._report("before", 10.0, 20.0, 1.0)
        after = self._report("after", 12.0, 10.0, 0.9)
        comparison = compare_traffic.build_comparison(before, after)
        row = comparison["inspection"][0]
        self.assertEqual(row["per_core_requests_per_second"]["change_pct"], 20.0)
        self.assertEqual(row["p99_ms"]["change_pct"], -50.0)
        hostile = comparison["hostile"][0]
        self.assertEqual(hostile["correct_ratio_during"]["change_pct"], -10.0)
        self.assertFalse(hostile["uninspected"]["after"])
        missing = compare_traffic.build_comparison(before, self._report("after", 10.0, 20.0, 1.0))
        self.assertEqual(missing["hostile"][0]["id"], "mixed")
        with tempfile.TemporaryDirectory() as directory:
            compare_traffic.write_reports(Path(directory), comparison)
            text = (Path(directory) / "traffic-compare-report.md").read_text(encoding="utf-8")
            written = json.loads(
                (Path(directory) / "traffic-compare-report.json").read_text(encoding="utf-8"))
        self.assertIn("Traffic benchmark comparison", text)
        self.assertIn("| bundled | json_fields |", text)
        self.assertEqual(written["mode"], "short")

    def test_left_out_parts_are_listed_in_the_report(self):
        entry = {"part": "inspection variant all", "reason": "exceeds the rule limit"}
        before = self._report("before", 10.0, 20.0, 1.0)
        after = self._report("after", 12.0, 10.0, 0.9)
        before["left_out"] = [entry]
        after["left_out"] = [entry]
        comparison = compare_traffic.build_comparison(before, after)
        self.assertEqual(comparison["left_out"][0]["part"], "inspection variant all")
        self.assertTrue(comparison["left_out"][0]["before"])
        self.assertTrue(comparison["left_out"][0]["after"])
        with tempfile.TemporaryDirectory() as directory:
            compare_traffic.write_reports(Path(directory), comparison)
            text = (Path(directory) / "traffic-compare-report.md").read_text(encoding="utf-8")
        self.assertIn("Left out (not counted as passed)", text)
        self.assertIn("inspection variant all", text)

    def test_parser_prints_help_and_errors(self):
        parser = compare_traffic.build_parser()
        self.assertEqual(parser.parse_args(["--before", "a", "--after", "b"]).out,
                         "/tmp/aegis-traffic-compare")
        with self.assertRaises(SystemExit):
            parser.parse_args([])

    def test_run_benchmark_passes_comparison_windows_only_in_short_mode(self):
        commands = []

        def fake_run(command, **kwargs):
            commands.append(command)
            out = Path(command[command.index("--out") + 1])
            (out / "traffic-benchmark-report.json").write_text("{\"meta\": {}}", encoding="utf-8")
            return types.SimpleNamespace(returncode=0)

        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            with mock.patch.object(compare_traffic.subprocess, "run", side_effect=fake_run):
                compare_traffic.run_benchmark("aegis:old", out / "short",
                                              compare_traffic.BenchmarkRun(False, "", "", None))
                compare_traffic.run_benchmark("aegis:old", out / "long",
                                              compare_traffic.BenchmarkRun(True, "", "", None))
        short_command, long_command = commands
        self.assertIn("--short", short_command)
        self.assertEqual(short_command[short_command.index("--short-windows") + 1], "comparison")
        self.assertNotIn("--short-windows", long_command)
        self.assertNotIn("--short", long_command)

    def test_series_compares_medians_and_shows_ranges(self):
        before = [self._report("before", rate, 20.0, 1.0) for rate in (10.0, 11.0, 12.0)]
        after = [self._report("after", rate, 10.0, 0.9) for rate in (15.0, 16.0, 17.0)]
        comparison = compare_traffic.build_comparison(before, after)
        self.assertEqual(comparison["result"], "pass")
        self.assertEqual(comparison["rounds_per_side"], 3)
        row = comparison["inspection"][0]
        rate = row["per_core_requests_per_second"]
        self.assertEqual(rate["before"], 11.0)
        self.assertEqual(rate["after"], 16.0)
        self.assertEqual(rate["before_range"], [10.0, 12.0])
        self.assertEqual(rate["after_range"], [15.0, 17.0])
        self.assertEqual(rate["change_pct"], 45.45)
        with tempfile.TemporaryDirectory() as directory:
            compare_traffic.write_reports(Path(directory), comparison)
            text = (Path(directory) / "traffic-compare-report.md").read_text(encoding="utf-8")
        self.assertIn("11.0 (10.0-12.0) -> 16.0 (15.0-17.0) (+45.5%)", text)

    def test_disturbed_comparison_reports_load_and_is_not_pass_or_fail(self):
        load = {"available": True, "load_1m_median": 2.5, "load_1m_max": 3.1,
                "cpu_busy_percent": 42.0}
        pacing = {
            "disturbed": True,
            "reason": "round 1 stayed disturbed after 3 attempts: control moved 25.0%",
            "control_tolerance": 0.1, "control": None, "rounds": [],
            "attempts": [{"pair": 1, "attempt": 1, "order": ["before", "after"],
                          "accepted": False, "control": 112.5,
                          "controls": {"before": 100.0, "after": 125.0},
                          "load": {"before": load, "after": load}}],
        }
        comparison = compare_traffic.build_comparison([], [], pacing=pacing)
        self.assertEqual(comparison["result"], "disturbed")
        self.assertTrue(comparison["disturbed"])
        with tempfile.TemporaryDirectory() as directory:
            compare_traffic.write_reports(Path(directory), comparison)
            text = (Path(directory) / "traffic-compare-report.md").read_text(encoding="utf-8")
        self.assertIn("Result: DISTURBED", text)
        self.assertIn("Disturbed: round 1 stayed disturbed", text)
        self.assertIn("## Measurement rounds", text)
        self.assertIn("before 2.5/3.1 (42.0% busy)", text)
        self.assertEqual(compare_traffic.exit_code_for_result("disturbed"), 3)

    def test_main_measures_three_alternating_pairs(self):
        calls = []

        class FakeLoadSampler:
            def start(self):
                pass

            def stop(self):
                return {"available": True, "load_1m_median": 1.0, "load_1m_max": 1.2,
                        "cpu_busy_percent": 10.0}

        class FakeControlSampler:
            def start(self):
                pass

            def stop(self):
                return {"median": 100.0, "min": 99.0, "max": 101.0, "samples": 2}

        def fake_run(image, out_dir, run):
            calls.append(image)
            out_dir.mkdir(parents=True, exist_ok=True)
            return self._report(image, 10.0, 20.0, 1.0)

        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "out"
            with mock.patch.object(compare_traffic, "shared_capabilities", return_value=None), \
                    mock.patch.object(compare_traffic, "run_benchmark", side_effect=fake_run), \
                    mock.patch.object(compare_traffic.speed_rounds, "LoadSampler", FakeLoadSampler), \
                    mock.patch.object(compare_traffic.speed_rounds, "ControlSampler", FakeControlSampler), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = compare_traffic.main(["--before", "before-image", "--after", "after-image",
                                             "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertEqual(calls, ["before-image", "after-image", "after-image",
                                     "before-image", "before-image", "after-image"])
            saved = json.loads((out / "traffic-compare-report.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["result"], "pass")
            self.assertEqual(len(saved["rounds"]), 3)
            self.assertEqual(saved["rounds_per_side"], 3)

    def test_main_ends_disturbed_when_control_keeps_moving(self):
        controls = iter([100.0, 130.0] * 10)

        class FakeLoadSampler:
            def start(self):
                pass

            def stop(self):
                return {"available": True}

        class FakeControlSampler:
            def start(self):
                pass

            def stop(self):
                return {"median": next(controls), "min": 1.0, "max": 1.0, "samples": 1}

        def fake_run(image, out_dir, run):
            return self._report(image, 10.0, 20.0, 1.0)

        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "out"
            with mock.patch.object(compare_traffic, "shared_capabilities", return_value=None), \
                    mock.patch.object(compare_traffic, "run_benchmark", side_effect=fake_run), \
                    mock.patch.object(compare_traffic.speed_rounds, "LoadSampler", FakeLoadSampler), \
                    mock.patch.object(compare_traffic.speed_rounds, "ControlSampler", FakeControlSampler), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = compare_traffic.main(["--before", "before-image", "--after", "after-image",
                                             "--out", str(out)])
            self.assertEqual(code, 3)
            saved = json.loads((out / "traffic-compare-report.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["result"], "disturbed")

    def test_shared_capabilities_probes_both_images_and_merges_them(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            args = types.SimpleNamespace(capabilities="", before="before-image", after="after-image")
            documents = []

            def fake_write(path, data):
                documents.append((path, data))

            with mock.patch.object(compare_traffic.image_capabilities, "probe_image",
                                   side_effect=lambda image: {"image": image}), \
                    mock.patch.object(compare_traffic.image_capabilities, "merge_capabilities",
                                      side_effect=lambda items: {"merged": sorted(item["image"] for item in items)}), \
                    mock.patch.object(compare_traffic.image_capabilities, "write_capabilities",
                                      side_effect=fake_write), \
                    contextlib.redirect_stdout(io.StringIO()):
                path = compare_traffic.shared_capabilities(args, out)
            self.assertEqual(path, out / "capabilities.json")
            self.assertEqual(documents[0][0], out / "capabilities.json")
            self.assertEqual(documents[0][1], {"merged": ["after-image", "before-image"]})

    def test_short_workload_is_refused_with_long_and_unknown_names(self) -> None:
        parser = compare_traffic.build_parser()
        valid = parser.parse_args(["--before", "a", "--after", "b",
                                   "--short-workload", "xml,json_fields"])
        compare_traffic._validate_short_mode(parser, valid)
        cases = (
            (["--before", "a", "--after", "b", "--long", "--short-workload", "xml"],
             "--short-workload requires short mode"),
            (["--before", "a", "--after", "b", "--short-workload", "not_a_workload"],
             "unknown short workload 'not_a_workload'"),
            (["--before", "a", "--after", "b", "--short-workload", "xml,bogus"],
             "unknown short workload 'bogus'"),
        )
        for argv, message in cases:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()) as error:
                with self.assertRaises(SystemExit) as raised:
                    compare_traffic.main(argv)
            self.assertEqual(raised.exception.code, 2)
            self.assertIn(message, error.getvalue())


class ShortStreamTests(unittest.TestCase):
    """Short-mode raw attack streams count their requests and wire bytes."""

    @contextlib.contextmanager
    def _capture_server(self):
        stop = threading.Event()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen(128)
            server.settimeout(0.1)
            port = server.getsockname()[1]

            def accept_loop() -> None:
                while not stop.is_set():
                    try:
                        conn, _ = server.accept()
                    except OSError:
                        continue
                    with conn:
                        try:
                            conn.settimeout(0.1)
                            conn.recv(4096)
                        except OSError:
                            continue

            thread = threading.Thread(target=accept_loop, daemon=True)
            thread.start()
            try:
                yield port
            finally:
                stop.set()
                thread.join(timeout=2)

    def test_short_streams_count_requests_and_bytes(self) -> None:
        cases = (
            (attacks.run_short_idle_connections, 60),
            (attacks.run_short_slow_headers, 60),
            (attacks.run_short_slow_body, 8),
        )
        for function, expected in cases:
            with self.subTest(function=function.__name__):
                with self._capture_server() as port:
                    result = function(port, "benchmark.example.com", 0.05)
                self.assertEqual(result["requests"], expected)
                self.assertGreater(result["bytes_sent"], 0)


if __name__ == "__main__":
    unittest.main()
