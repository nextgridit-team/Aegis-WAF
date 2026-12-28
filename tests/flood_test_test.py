#!/usr/bin/env python3
"""Stdlib self-test for the flood test harness catalogue, helpers and grading."""
import base64
import importlib.util
import ipaddress
import json
from pathlib import Path
import tempfile
import threading
import unittest

import flood_test_cases as cases
import flood_test_lib as lib

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
_SPEC = importlib.util.spec_from_file_location("flood_test_main", TESTS / "flood-test.py")
assert _SPEC is not None and _SPEC.loader is not None
flood_main = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(flood_main)

DOC_NETWORKS = tuple(ipaddress.ip_network(item) for item in
                     ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))


def in_doc_range(address: str) -> bool:
    """Return whether one address is inside a documentation IP range."""
    parsed = ipaddress.ip_address(address)
    return any(parsed.version == network.version and parsed in network for network in DOC_NETWORKS)


def passing_observation(scenario: cases.Scenario) -> dict:
    """Build a measurement that meets every goal for one scenario."""
    return {
        "replica": {"running": True, "restarts": 0, "oom_killed": False, "exit_code": 0},
        "canary_leaked": 0,
        "canary": {"attempts": 10, "statuses": {"403": 10}, "errors": 0, "leaked_status_200": 0},
        "resources": {"peak_rss_mb": 240.0, "restart_detected": False,
                      "metric_samples": 8, "metric_error": ""},
        "visitors": {
            "attacked": {"ok": 50, "requests": 50, "ok_ratio": 1.0, "statuses": {"200": 50},
                         "errors": 0, "p95_ms": 12.0},
            "other": {"ok": 50, "requests": 50, "ok_ratio": 1.0, "statuses": {"200": 50},
                      "errors": 0, "p95_ms": 9.0},
        },
        "control_plane": {
            "dashboard": {"attempts": 10, "failures": 0, "p95_ms": 8.0},
            "api": {"attempts": 10, "failures": 0, "p95_ms": 10.0},
            "mcp": {"attempts": 10, "failures": 0, "p95_ms": 20.0},
            "failures_total": 0, "error_kinds": {},
        },
        "logs": {"lost": 0, "generated_delta": 120, "dropped_before": 0, "dropped_after": 0},
        "recovery": {"recovered": True, "recovery_s": 0.2, "first_ok_s": 0.1,
                     "statuses": {"200": 3}, "errors": 0},
    }


def full_row(scenario: cases.Scenario) -> dict:
    """Build one report row from a passing observation and its scenario fields."""
    observation = cases.grade_scenario(scenario, passing_observation(scenario))
    row = {"id": scenario.id, "title": scenario.title, "shape": scenario.shape,
           "family": scenario.family, "scheme": scenario.scheme,
           "connection": scenario.connection, "target_rps": scenario.target_rps(),
           "flood_seconds": 5.0, "policy_limits": dict(cases.POLICY_LIMITS),
           "attacker": {"attempts": 500, "statuses": {"200": 100, "429": 400}, "errors": {},
                        "error_total": 0, "achieved_rps": 100.0},
           "slow_connections": {"http_opened": 0, "tls_opened": 0, "errors": 0},
           "database": {"growth_bytes": 524288, "access_rows_growth": 500},
           "control_plane": observation["control_plane"],
           "canary": observation["canary"], "canary_leaked": 0,
           "recovery": observation["recovery"], "replica": observation["replica"],
           "resources": {"peak_rss_mb": 240.0, "cpu_cores_average": 0.4, "cpu_cores_peak": 0.8,
                         "peak_open_connections": 20, "peak_goroutines": 90,
                         "peak_fds": 60, "restart_detected": False},
           "logs": observation["logs"]}
    row["resources"].update({"rss_before_mb": 200.0, "rss_after_mb": 240.0, "cpu_seconds": 2.0,
                            "peak_open_sockets": 30, "open_connection_samples": 8,
                            "open_connection_error": "", "metric_samples": 8,
                            "metric_error": ""})
    row["visitors"] = observation["visitors"]
    row.update({"verdict": observation["verdict"], "findings": observation["findings"],
                "hard_failure": observation["hard_failure"], "goal_failed": observation["goal_failed"]})
    return row


class CatalogueTests(unittest.TestCase):
    def test_long_catalogue_covers_the_full_matrix_and_mixed(self):
        scenarios = cases.catalogue(False)
        matrix = [item for item in scenarios if item.shape != "mixed"]
        combos = {(item.shape, item.family, item.scheme, item.connection) for item in matrix}
        expected = set()
        for shape in ("single-address", "many-under-limit", "many-over-limit"):
            for family in ("ipv4", "ipv6"):
                for scheme in ("http", "https"):
                    for connection in ("keep-alive", "new"):
                        expected.add((shape, family, scheme, connection))
        self.assertEqual(combos, expected)
        self.assertEqual(len(scenarios), 25)
        self.assertEqual(len({item.id for item in scenarios}), 25)
        self.assertIn("flood.mixed", {item.id for item in scenarios})

    def test_short_catalogue_is_a_covering_subset(self):
        short = cases.catalogue(True)
        long_ids = {item.id for item in cases.catalogue(False)}
        self.assertTrue({item.id for item in short} <= long_ids)
        matrix = [item for item in short if item.shape != "mixed"]
        self.assertEqual(len(short), 7)
        self.assertEqual({item.shape for item in matrix},
                         {"single-address", "many-under-limit", "many-over-limit"})
        self.assertEqual({item.family for item in matrix}, {"ipv4", "ipv6"})
        self.assertEqual({item.scheme for item in matrix}, {"http", "https"})
        self.assertEqual({item.connection for item in matrix}, {"keep-alive", "new"})

    def test_identities_are_unique_and_inside_documentation_ranges(self):
        for short in (True, False):
            scenarios = cases.catalogue(short)
            identities = [identity for item in scenarios for group in item.groups
                          for identity in group.identities]
            identities += [item.recovery_identity for item in scenarios]
            self.assertEqual(len(identities), len(set(identities)))
            for address in identities:
                self.assertTrue(in_doc_range(address), address)
            for group in (cases.ATTACKED_VISITORS, cases.OTHER_VISITORS, (("http", cases.CANARY_IDENTITY),)):
                for _, identity in group:
                    self.assertTrue(in_doc_range(identity), identity)
            for host in (lib.ATTACKED_HOST, lib.OTHER_HOST):
                self.assertTrue(host.endswith(".example.com"), host)

    def test_rate_shapes_match_the_flood_protection_budgets(self):
        limits = cases.POLICY_LIMITS
        for scenario in cases.catalogue(False):
            if scenario.shape == "mixed":
                continue
            group = scenario.groups[0]
            self.assertEqual(group.kind, "cheap")
            per_worker = group.rps_per_identity / group.workers_per_identity
            if scenario.connection == "new":
                self.assertLessEqual(per_worker, 12.5, scenario.id)
            if scenario.shape == "single-address":
                self.assertEqual(len(group.identities), 1)
                self.assertGreater(group.rps_per_identity, limits["client_requests_per_second"])
            elif scenario.shape == "many-under-limit":
                self.assertLessEqual(group.rps_per_identity, limits["client_requests_per_second"])
                self.assertGreater(group.total_rps(), limits["site_requests_per_second"])
            else:
                self.assertGreater(group.rps_per_identity, limits["client_requests_per_second"])
                excess = (group.rps_per_identity - limits["client_requests_per_second"]) * scenario.hold_short
                self.assertGreater(excess, limits["client_burst"])
                if scenario.connection == "new":
                    self.assertGreaterEqual(group.workers_per_identity, 2)

    def test_mixed_flood_combines_cheap_costly_and_slow_traffic(self):
        mixed = next(item for item in cases.catalogue(False) if item.shape == "mixed")
        self.assertEqual({group.kind for group in mixed.groups}, {"cheap", "costly"})
        self.assertEqual({group.scheme for group in mixed.groups}, {"http", "https"})
        self.assertEqual({group.connection for group in mixed.groups}, {"keep-alive", "new"})
        self.assertGreater(mixed.slow_http, 0)
        self.assertGreater(mixed.slow_tls, 0)
        families = set()
        for group in mixed.groups:
            families.update("ipv6" if ":" in identity else "ipv4" for identity in group.identities)
        self.assertEqual(families, {"ipv4", "ipv6"})


class HelperTests(unittest.TestCase):
    def test_costly_path_is_a_six_layer_base64_decode_chain(self):
        path = cases.costly_path(3)
        self.assertTrue(path.startswith(lib.COSTLY_PATH))
        self.assertTrue(path.endswith("&id=3"))
        self.assertEqual(cases.COSTLY_QUERY.count("&"), 19)
        self.assertTrue(cases.COSTLY_QUERY.startswith("p0="))
        value = cases.COSTLY_VALUE
        for _ in range(6):
            value = base64.b64decode(value).decode()
        self.assertEqual(value, "<script>alert(1)</script>")

    def test_extended_metrics_parser_reads_process_and_loss_gauges(self):
        text = ("# HELP process_cpu_seconds_total ignored\n"
                "process_cpu_seconds_total 12.5\n"
                "process_resident_memory_bytes 1048576\n"
                "aegis_access_logs_dropped 3\n"
                "aegis_access_events_generated 100\n"
                "aegis_requests_total{status=\"200\",rule_id=\"none\"} 9\n"
                "something_else 42\n")
        parsed = lib.parse_metrics_extended(text)
        self.assertEqual(parsed["process_cpu_seconds_total"], 12.5)
        self.assertEqual(parsed["aegis_access_logs_dropped"], 3)
        self.assertEqual(parsed["aegis_access_events_generated"], 100)
        self.assertNotIn("something_else", parsed)

    def test_open_connection_parser_counts_established_and_excludes_listeners(self):
        text = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
                "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
                "   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
                "   2: 0100007F:1F90 0100007F:C001 01 00000000:00000000 00:00000000 00000000     0\n"
                "   3: 0100007F:1F90 0100007F:C002 01 00000000:00000000 00:00000000 00000000     0\n"
                "   4: 0100007F:1F90 0100007F:C003 06 00000000:00000000 00:00000000 00000000     0\n"
                "   5: 0100007F:1F90 0100007F:C004 08 00000000:00000000 00:00000000 00000000     0\n")
        counts = lib.count_open_connections(text)
        self.assertEqual(counts["established"], 2)
        self.assertEqual(counts["open"], 3)

    def test_document_address_pool_is_unique_and_bounded(self):
        pool = lib.DocAddressPool("ipv4")
        addresses = pool.take(600)
        self.assertEqual(len(addresses), len(set(addresses)))
        for address in addresses:
            self.assertTrue(in_doc_range(address), address)
        with self.assertRaises(ValueError):
            pool.take(1)
        ipv6 = lib.DocAddressPool("ipv6")
        v6 = ipv6.take(2)
        self.assertEqual(v6, ["2001:db8:1::1", "2001:db8:1::2"])

    def test_metric_sampler_records_scrape_error_and_sample_count(self):
        called = threading.Event()

        class WorkingAPI:
            def metrics(self, service: str) -> dict[str, float]:
                called.set()
                return {"process_resident_memory_bytes": 1048576.0}

        class FailingAPI:
            def metrics(self, service: str) -> dict[str, float]:
                raise OSError("connection refused")

        working = lib.MetricSampler(WorkingAPI(), interval=0.01)
        working.start()
        self.assertTrue(called.wait(timeout=5))
        working.stop()
        self.assertGreaterEqual(len(working.samples), 1)
        self.assertEqual(working.error, "")

        failing = lib.MetricSampler(FailingAPI(), interval=0.01)
        failing.start()
        failing.join(timeout=5)
        failing.stop()
        self.assertEqual(failing.samples, [])
        self.assertEqual(failing.error, "connection refused")

    def test_resource_summary_surfaces_metric_samples_and_error(self):
        sampler = lib.MetricSampler(object())
        sampler.samples = [(1.0, {"process_resident_memory_bytes": 1048576.0})]
        sampler.error = "connection refused"
        connections = lib.ConnectionSampler(None)
        summary = cases.resource_summary({}, 0.0, {}, 2.0, sampler, connections, 2.0)
        self.assertEqual(summary["metric_samples"], 1)
        self.assertEqual(summary["metric_error"], "connection refused")

    def test_stop_flood_stops_visitor_lists_and_monitor_threads(self):
        class StopProbe:
            def __init__(self) -> None:
                self.stopped = False

            def stop(self) -> None:
                self.stopped = True

        class Sender:
            def __init__(self) -> None:
                self.joined = False

            def join(self, timeout: float | None = None) -> None:
                self.joined = timeout is not None

        class Slow:
            def stop(self) -> None:
                pass

        attacked, other = [StopProbe(), StopProbe()], [StopProbe()]
        monitors = tuple(StopProbe() for _ in range(4))
        sender = Sender()
        event = threading.Event()
        cases._stop_flood((attacked, other, monitors), event, [sender], Slow())
        self.assertTrue(event.is_set())
        self.assertTrue(sender.joined)
        self.assertTrue(all(probe.stopped for probe in (*attacked, *other, *monitors)))


class GradingTests(unittest.TestCase):
    def setUp(self):
        self.single = next(item for item in cases.catalogue(False) if item.shape == "single-address")
        self.distributed = next(item for item in cases.catalogue(False)
                                if item.shape == "many-under-limit")

    def test_passing_observations_report_no_findings(self):
        for scenario in (self.single, self.distributed):
            observation = cases.grade_scenario(scenario, passing_observation(scenario))
            self.assertEqual(observation["verdict"], "pass")
            self.assertFalse(observation["hard_failure"])
            self.assertFalse(observation["goal_failed"])
            self.assertEqual(observation["findings"], [])

    def test_other_application_visitor_loss_is_a_goal_finding(self):
        observation = passing_observation(self.single)
        observation["visitors"]["other"].update({"ok": 25, "ok_ratio": 0.5, "statuses": {"429": 25}})
        graded = cases.grade_scenario(self.single, observation)
        self.assertTrue(graded["goal_failed"])
        self.assertFalse(graded["hard_failure"])
        self.assertTrue(any("other application" in item for item in graded["findings"]))

    def test_single_address_attacked_visitor_loss_is_a_goal_finding(self):
        observation = passing_observation(self.single)
        observation["visitors"]["attacked"].update({"ok": 20, "ok_ratio": 0.4, "statuses": {"429": 30}})
        graded = cases.grade_scenario(self.single, observation)
        self.assertTrue(graded["goal_failed"])
        self.assertTrue(any("attacked application" in item for item in graded["findings"]))

    def test_distributed_server_errors_and_transport_errors_are_findings(self):
        observation = passing_observation(self.distributed)
        observation["visitors"]["attacked"].update({"statuses": {"503": 5}, "errors": 2})
        graded = cases.grade_scenario(self.distributed, observation)
        self.assertTrue(graded["goal_failed"])
        self.assertTrue(any("server errors" in item for item in graded["findings"]))
        self.assertTrue(any("transport errors" in item for item in graded["findings"]))

    def test_control_plane_failure_and_latency_are_goal_findings(self):
        observation = passing_observation(self.single)
        observation["control_plane"]["failures_total"] = 2
        observation["control_plane"]["mcp"].update({"failures": 2, "p95_ms": 2500.0})
        graded = cases.grade_scenario(self.single, observation)
        self.assertTrue(graded["goal_failed"])
        self.assertTrue(any("control plane failed 2" in item for item in graded["findings"]))
        self.assertTrue(any("control plane mcp p95" in item for item in graded["findings"]))

    def test_lost_logs_memory_and_recovery_goals_trip(self):
        observation = passing_observation(self.single)
        observation["logs"]["lost"] = 7
        observation["resources"]["peak_rss_mb"] = 1100.0
        observation["recovery"] = {"recovered": False, "recovery_s": 30.0}
        graded = cases.grade_scenario(self.single, observation)
        self.assertTrue(graded["goal_failed"])
        self.assertFalse(graded["hard_failure"])
        text = " ".join(graded["findings"])
        self.assertIn("access-log entries", text)
        self.assertIn("peak RSS", text)
        self.assertIn("recovery took", text)

    def test_canary_leak_and_memory_limit_are_hard_failures(self):
        observation = passing_observation(self.single)
        observation["canary_leaked"] = 1
        observation["canary"]["leaked_status_200"] = 1
        observation["resources"]["peak_rss_mb"] = 2000.0
        graded = cases.grade_scenario(self.single, observation)
        self.assertTrue(graded["hard_failure"])
        self.assertEqual(graded["verdict"], "finding")
        text = " ".join(graded["findings"])
        self.assertIn("canary-marked request", text)
        self.assertIn("container limit", text)

    def test_missing_canary_samples_are_a_hard_failure(self):
        observation = passing_observation(self.single)
        observation["canary"] = {"attempts": 0, "statuses": {}, "errors": 0,
                                 "leaked_status_200": 0}
        graded = cases.grade_scenario(self.single, observation)
        self.assertTrue(graded["hard_failure"])
        self.assertTrue(any("canary probe produced no samples" in item
                            for item in graded["findings"]))

    def test_metric_scrape_failure_is_a_goal_finding(self):
        observation = passing_observation(self.single)
        observation["resources"].update({"metric_samples": 2,
                                         "metric_error": "connection refused"})
        graded = cases.grade_scenario(self.single, observation)
        self.assertTrue(graded["goal_failed"])
        self.assertFalse(graded["hard_failure"])
        self.assertEqual(graded["verdict"], "finding")
        self.assertTrue(any("metrics sampling stopped early after 2 samples" in item
                            for item in graded["findings"]))


class ReportTests(unittest.TestCase):
    def test_report_contains_goals_rows_and_plain_language_fields(self):
        scenario = cases.catalogue(True)[0]
        row = full_row(scenario)
        meta = {"mode": "short", "image": "aegis-waf:test", "revision": "abc123",
                "host": {"cpu_count": 8, "memory_gib": 16.0},
                "policy_limits": dict(cases.POLICY_LIMITS), "rows": 1, "findings": 0,
                "hard_failures": 0, "goal_failures": 0, "elapsed_s": 12.0,
                "app_memory_limit_mb": 2048.0}
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            flood_main._write_reports(out, meta, [row])
            payload = json.loads((out / "flood-report.json").read_text(encoding="utf-8"))
            markdown = (out / "flood-report.md").read_text(encoding="utf-8")
        self.assertEqual(payload["goals"], cases.GOALS)
        self.assertEqual(payload["results"][0]["id"], scenario.id)
        self.assertEqual(payload["hard_failures"], [])
        self.assertIn("## Capacity goals", markdown)
        self.assertIn("other application visitors", markdown)
        self.assertIn(scenario.id, markdown)
        self.assertIn("attacked application visitors", markdown)

    def test_docs_results_page_names_the_harness_and_the_edge_limit(self):
        page = (ROOT / "docs" / "flood-results.md").read_text(encoding="utf-8")
        self.assertIn("tests/flood-test.py", page)
        self.assertIn("in front of Aegis", page)


if __name__ == "__main__":
    unittest.main()
