#!/usr/bin/env python3
"""Self-test for the generated-request plan and its comparison (#1339).

Runs without Docker or network: the generator's determinism, stable names and
coverage are checked, the committed small plan and its stored decisions are
checked against the generator, and synthetic generated snapshots exercise the
comparison pass/fail rules and the CLI file mode. The real image run is done
by tests/compare-generated.py and is not exercised here.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import detection_comparison
import generated_comparison_stack
import generated_requests

CLI_SPEC = importlib.util.spec_from_file_location("compare_generated", TESTS / "compare-generated.py")
assert CLI_SPEC is not None and CLI_SPEC.loader is not None
cli = importlib.util.module_from_spec(CLI_SPEC)
sys.modules[CLI_SPEC.name] = cli
CLI_SPEC.loader.exec_module(cli)

PLAN_FILE = TESTS / "generated_requests_small.json"
DECISIONS_FILE = TESTS / "generated_requests_small_decisions.json"


def _scheme_hosts(text: str) -> list[str]:
    """Return the hosts named after http:// or https:// in text."""
    hosts: list[str] = []
    for scheme in ("http://", "https://"):
        for rest in text.split(scheme)[1:]:
            hosts.append(rest.split("/", 1)[0].split('"', 1)[0])
    return hosts


def _snapshot(decision: str, tag: str = "aegis-waf:test") -> dict:
    """Build one minimal generated snapshot for comparison tests."""
    context = generated_comparison_stack.SnapshotContext(
        tag, "sha256:abc", "local build", {"seed": 1339, "profile": "small", "plan_sha256": "x"})
    sent = [{"name": "generated/sql/sql-union/query/alone/plain", "request_id": "r1", "status": 200}]
    events = {"r1": {"action": "blocked" if decision == "blocked" else "allowed",
                     "event": "waf_block" if decision == "blocked" else "request",
                     "rule_triggered": ["942100"] if decision == "blocked" else []}}
    rows = {"r1": {"request_id": "r1", "managed_signatures": {"anomaly_score": 5 if decision == "blocked" else 0,
                                                               "inspection": "complete",
                                                               "rule_ids": ["942100"] if decision == "blocked" else []}}}
    return generated_comparison_stack.build_snapshot(context, sent, events, rows)


class TestGeneratedPlan(unittest.TestCase):
    """Determinism, coverage and the committed plan."""

    def test_same_seed_and_profile_produce_same_plan(self):
        first = generated_requests.generate(1339, "small")
        second = generated_requests.generate(1339, "small")
        self.assertEqual(first, second)
        self.assertEqual(len(first), generated_requests.SMALL_TARGET)

    def test_names_are_stable_and_unique(self):
        for profile in generated_requests.PROFILES:
            plan = generated_requests.generate(1339, profile)
            names = [entry["name"] for entry in plan]
            self.assertEqual(len(names), len(set(names)))
            for name in names:
                self.assertTrue(name.startswith("generated/"), name)
        self.assertEqual([entry["name"] for entry in generated_requests.generate(7, "full")],
                         [entry["name"] for entry in generated_requests.generate(1339, "full")])

    def test_small_plan_covers_every_part(self):
        plan = generated_requests.generate(1339, "small")
        self.assertEqual({entry["carrier"] for entry in plan}, set(generated_requests.CARRIERS))
        self.assertEqual({entry["surrounding"] for entry in plan}, set(generated_requests.SURROUNDINGS))
        self.assertEqual({entry["encoding"] for entry in plan}, set(generated_requests.ENCODINGS))
        self.assertEqual({entry["family"] for entry in plan}, set(generated_requests.FAMILIES))
        self.assertTrue(any("<!DOCTYPE" in str(entry["body"]) for entry in plan))
        derived = [entry for entry in plan if entry["encoding"] == "base64"]
        self.assertGreaterEqual(len(derived), 4)

    def test_full_plan_contains_every_combination(self):
        plan = generated_requests.generate(1339, "full")
        expected = (len(generated_requests.PAYLOADS) * len(generated_requests.CARRIERS)
                    * len(generated_requests.SURROUNDINGS) * len(generated_requests.ENCODINGS))
        self.assertEqual(len(plan), expected)

    def test_requests_are_synthetic_and_well_formed(self):
        payload_hosts = 0
        for _, payload_id, payload in generated_requests.PAYLOADS:
            for host in _scheme_hosts(payload.lower()):
                self.assertEqual(host, "example.com", payload_id)
                payload_hosts += 1
        self.assertGreater(payload_hosts, 0)
        rendered_hosts = 0
        for entry in generated_requests.generate(1339, "small"):
            self.assertIn(entry["method"], ("GET", "POST"))
            self.assertTrue(str(entry["path"]).startswith("/"))
            self.assertNotIn(" ", str(entry["path"]))
            self.assertIsInstance(entry["body"], str)
            for name, value in entry["headers"].items():
                self.assertNotIn("\r", value, name)
                self.assertNotIn("\n", value, name)
            text = json.dumps(entry)
            for _ in range(2):
                text = urllib.parse.unquote(text)
            for host in _scheme_hosts(text.lower()):
                self.assertEqual(host, "example.com", entry["name"])
                rendered_hosts += 1
        self.assertGreater(rendered_hosts, 0)

    def test_bad_profile_is_refused(self):
        with self.assertRaises(ValueError):
            generated_requests.generate(1339, "huge")

    def test_committed_small_plan_matches_generator(self):
        committed = json.loads(PLAN_FILE.read_text(encoding="utf-8"))
        self.assertEqual(committed, generated_requests.generate(1339, "small"))

    def test_committed_decisions_cover_the_plan(self):
        committed = json.loads(PLAN_FILE.read_text(encoding="utf-8"))
        stored = json.loads(DECISIONS_FILE.read_text(encoding="utf-8"))
        self.assertEqual(stored["schema_version"], 1)
        self.assertEqual(stored["seed"], 1339)
        self.assertEqual(stored["profile"], "small")
        self.assertEqual(set(stored["decisions"]), {entry["name"] for entry in committed})
        for decision in stored["decisions"].values():
            self.assertIn("blocked", decision)
            self.assertIn("status", decision)
            self.assertIsInstance(decision["rules"], list)
        self.assertTrue(any(decision.get("decoded") for decision in stored["decisions"].values()))


class TestGeneratedComparison(unittest.TestCase):
    """The snapshot builder and the comparison pass/fail rules."""

    def test_build_snapshot_records_decision_rules_score_and_inspection(self):
        snapshot = _snapshot("blocked")
        record = snapshot["requests"]["generated/sql/sql-union/query/alone/plain"]
        self.assertEqual(record["decision"], "blocked")
        self.assertEqual(record["matched_rules"], ["942100"])
        self.assertEqual(record["score"], 5)
        self.assertEqual(record["inspection"], "complete")
        self.assertEqual(record["set"], "generated")

    def test_identical_snapshots_pass(self):
        result = detection_comparison.compare_snapshots(_snapshot("blocked"), _snapshot("blocked"))
        self.assertEqual(result["result"], "pass")
        self.assertEqual(result["counts"]["differences"], 0)

    def test_a_request_refused_before_and_passed_after_fails(self):
        result = detection_comparison.compare_snapshots(_snapshot("blocked"), _snapshot("allowed"))
        self.assertEqual(result["result"], "fail")
        self.assertEqual(result["counts"]["unintended"], 1)
        entry = result["differences"][0]
        self.assertIn("decision", entry["kinds"])
        report = detection_comparison.render_markdown(result)
        self.assertIn("generated/sql/sql-union/query/alone/plain", report)
        self.assertIn("FAIL", report)

    def test_intended_difference_passes(self):
        name = "generated/sql/sql-union/query/alone/plain"
        result = detection_comparison.compare_snapshots(_snapshot("blocked"), _snapshot("allowed"), {name})
        self.assertEqual(result["result"], "pass")
        self.assertEqual(result["counts"]["intended"], 1)

    def test_cli_file_mode_reports_a_regression(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            before = directory / "before.json"
            after = directory / "after.json"
            before.write_text(json.dumps(_snapshot("blocked")) + "\n", encoding="utf-8")
            after.write_text(json.dumps(_snapshot("allowed")) + "\n", encoding="utf-8")
            out = directory / "out"
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["--before-file", str(before), "--after-file", str(after),
                                 "--out", str(out)])
            self.assertEqual(code, 1)
            self.assertIn("FAIL", stdout.getvalue())
            self.assertTrue((out / "generated-comparison.json").is_file())
            self.assertTrue((out / "generated-comparison.md").is_file())

    def test_cli_file_mode_passes_identical_snapshots(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            before = directory / "before.json"
            after = directory / "after.json"
            payload = json.dumps(_snapshot("allowed")) + "\n"
            before.write_text(payload, encoding="utf-8")
            after.write_text(payload, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(["--before-file", str(before), "--after-file", str(after),
                                 "--out", str(directory / "out")])
            self.assertEqual(code, 0)

    def test_policy_write_spec_translates_groups_and_community(self):
        spec = {"name": "baseline", "groups": [{"name": "g", "path_prefix": "/",
                                                "methods": ["GET"], "rules": [{"rule_id": 1}]}],
                "community_mitigations": {"enabled": True, "mode": "block",
                                          "update_mode": "manual", "rules": [{"rule_id": 2}]},
                "mode": "block"}
        writable = generated_comparison_stack.policy_write_spec(spec)
        self.assertEqual(writable["groups"][0]["rule_ids"], [1])
        self.assertEqual(writable["community_mitigations"]["rule_ids"], [2])
        self.assertEqual(writable["mode"], "block")

    def test_plan_metadata_tracks_plan_contents(self):
        first = generated_requests.generate(1339, "small")
        changed = list(first)
        changed[0] = dict(changed[0], path="/changed")
        self.assertNotEqual(
            generated_comparison_stack.plan_metadata(1339, "small", first)["plan_sha256"],
            generated_comparison_stack.plan_metadata(1339, "small", changed)["plan_sha256"])


if __name__ == "__main__":
    unittest.main()
