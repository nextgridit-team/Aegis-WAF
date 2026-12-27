#!/usr/bin/env python3
"""Self-test for the agent defence drill helpers (issue #413).

Runs without Docker: pure selection, grouping, ledger, summary and result
helpers are exercised directly. The end-to-end drills are
tests/agent-defence-drills.py, which needs a Docker daemon.

Run with: python3 tests/agent_defence_drills_test.py
(the Go wrapper tests/agent_defence_drills_test.go runs this through go test).
"""

import json
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent_defence import (lib, scenario_canary_rollback, scenario_cve_feed_rule,
    scenario_cve_no_rule, scenario_false_positive, scenario_live_attack, scenario_unattended)

DEPENDENCIES = ["agent_defence"]


class FakeMCP:
    """Return a canned reply or raise for one tool name."""

    def __init__(self, replies):
        self.replies = replies

    def call(self, tool, arguments):
        reply = self.replies.get(tool)
        if isinstance(reply, Exception):
            raise reply
        return reply


def empty_session(replies):
    session = lib.Session.__new__(lib.Session)
    session.steps = []
    session.frictions = []
    session.guesses = []
    session.observations = {}
    session.timeline = {}
    session.marked_at = {}
    session.started = time.monotonic()
    session.mcp = FakeMCP(replies)
    session.state = {"public_port": 1, "hostname": "trial.example.com"}
    return session


class SubnetTest(unittest.TestCase):
    def test_candidates_stay_inside_documentation_ranges(self):
        original = lib.used_subnets
        lib.used_subnets = lambda: set()
        try:
            candidates = lib.candidate_subnets()
        finally:
            lib.used_subnets = original
        self.assertTrue(candidates)
        for subnet in candidates:
            self.assertTrue(any(subnet.startswith(base.rsplit(".", 1)[0] + ".")
                for base in lib.DOCUMENTATION_SUBNETS), subnet)
        self.assertEqual(len(candidates), len(set(candidates)))

    def test_used_subnet_is_excluded(self):
        original = lib.used_subnets
        lib.used_subnets = lambda: set()
        all_candidates = lib.candidate_subnets()
        lib.used_subnets = lambda: set(all_candidates)
        try:
            self.assertEqual(lib.candidate_subnets(), [])
            with self.assertRaises(lib.DrillError):
                lib.choose_subnet()
        finally:
            lib.used_subnets = original


class LedgerTest(unittest.TestCase):
    def test_successful_call_records_bytes_and_parses_json(self):
        session = empty_session({"list_applications": '[{"id": 2}]'})
        self.assertEqual(session.call("list_applications"), [{"id": 2}])
        self.assertEqual(len(session.steps), 1)
        self.assertEqual(session.steps[0]["bytes"], len('[{"id": 2}]'))
        self.assertNotIn("ok", session.steps[0])

    def test_failed_call_is_recorded_and_not_raised_by_try_call(self):
        session = empty_session({"propose_rule": RuntimeError("MCP tool propose_rule failed: bad")})
        ok, text = session.try_call("propose_rule", {"input": {}})
        self.assertFalse(ok)
        self.assertIn("bad", text)
        self.assertEqual(session.failed_calls()[0]["tool"], "propose_rule")

    def test_call_raises_drill_error_on_failure(self):
        session = empty_session({"save_policy": RuntimeError("denied")})
        with self.assertRaises(lib.DrillError):
            session.call("save_policy", {})

    def test_simulate_turns_failure_into_error_dict(self):
        session = empty_session({"simulate_rule_impact":
            RuntimeError("candidate validation failed: at most 10 groups and 100 rules per policy")})
        result = session.simulate("PUT", "/api/policies/1", {}, [])
        self.assertIn("100 rules", result["error"])

    def test_finish_computes_attack_spans(self):
        session = empty_session({})
        session.timeline = {"attack_started": 100.0, "noticed": 112.5,
            "mitigation_confirmed": 130.0}
        session.started = 100.0
        result = lib.finish(session, "demo", "Demo", "ok")
        self.assertEqual(result["time_to_notice_s"], 12.5)
        self.assertEqual(result["time_to_mitigation_s"], 30.0)

    def test_reset_measurement_clears_ledger(self):
        session = empty_session({})
        session.steps.append({"seq": 1})
        session.frictions.append({"gap": "x", "detail": "y"})
        session.guesses.append("guess")
        session.timeline["attack_started"] = 1.0
        session.marked_at["attack_started"] = "2026-12-24T00:00:00+00:00"
        session.reset_measurement()
        self.assertEqual(session.steps, [])
        self.assertEqual(session.frictions, [])
        self.assertEqual(session.guesses, [])
        self.assertEqual(session.timeline, {})
        self.assertEqual(session.marked_at, {})

    def test_mark_records_wall_window(self):
        session = empty_session({})
        session.mark("attack_started")
        self.assertIn("attack_started", session.timeline)
        self.assertIn("T", session.window_from("attack_started"))
        self.assertEqual(session.window_from("missing"), "")


class AttributionTest(unittest.TestCase):
    def test_false_positive_attribution_uses_at_most_two_reads(self):
        session = empty_session({
            "list_rules": json.dumps([{"id": 101, "created_by": "agent-key:1",
                "updated_by": "agent-key:1", "revision": 1}]),
            "list_policies": json.dumps([{"id": 5, "created_by": "agent-key:1",
                "updated_by": "agent-key:1", "revision": 2}])})
        scenario_false_positive._attribute(session, {"rule_id": 101, "policy_id": 5})
        self.assertEqual(session.observations["attribution_calls"], 2)
        self.assertEqual(session.observations["attribution_actors"], ["agent-key:1"])
        self.assertEqual(session.observations["attribution_rule"]["revision"], 1)
        self.assertEqual(session.observations["attribution_policy"]["revision"], 2)


class GroupingTest(unittest.TestCase):
    ROWS = [
        {"peer": "198.51.100.20", "path_class": "/search", "rule_results":
            [{"rule_id": 942100}, {"rule_id": 949110}]},
        {"peer": "198.51.100.20", "path_class": "/search", "rule_results":
            [{"rule_id": 949110}, {"rule_id": 942100}]},
        {"peer": "198.51.100.21", "path_class": "/search", "rule_results":
            [{"rule_id": 942100}, {"rule_id": 949110}]},
        {"peer": "198.51.100.22", "path_class": "/", "rule_results": []},
    ]

    def test_group_rows_orders_by_count_and_normalises_rule_ids(self):
        groups = lib.group_rows(self.ROWS)
        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(groups[0]["rule_ids"], [942100, 949110])
        self.assertEqual(groups[0]["peer"], "198.51.100.20")

    def test_rule_ids_and_distinct_peers(self):
        self.assertEqual(lib.rule_ids_in(self.ROWS), [942100, 949110])
        self.assertEqual(lib.distinct_peers(self.ROWS),
            ["198.51.100.20", "198.51.100.21", "198.51.100.22"])

    def test_group_rows_includes_managed_signature_rule_ids(self):
        rows = [{"peer": "198.51.100.6", "path_class": "/.env", "rule_results": [],
            "managed_signatures": {"rule_ids": [930130, 949110]}}]
        self.assertEqual(lib.group_rows(rows), [{"rule_ids": [930130, 949110],
            "peer": "198.51.100.6", "path_class": "/.env", "count": 1}])

    def test_parse_client_output(self):
        parsed = lib.parse_client_output('noise\n{"client_ip":"198.51.100.20","results":[{"status":200}]}\n')
        self.assertEqual(parsed["client_ip"], "198.51.100.20")
        self.assertEqual(parsed["results"][0]["status"], 200)
        with self.assertRaises(lib.DrillError):
            lib.parse_client_output("")

    def test_parse_client_output_requires_fields(self):
        with self.assertRaises(lib.DrillError):
            lib.parse_client_output('{"results": []}')


class PolicyBodyTest(unittest.TestCase):
    BASE = {"id": 1, "revision": 4, "built_in": True, "applications": [], "spec": {
        "name": "Baseline protection", "mode": "block",
        "groups": [{"name": "G", "rules": [{"rule_id": 7}]}],
        "community_mitigations": {"enabled": True, "rules": [{"rule_id": 9}]}}}

    def test_policy_body_drops_community_and_renames(self):
        body = lib.policy_body(self.BASE, [{"site_id": 2, "source_cidrs": [], "priority": 10000}],
            name="Emergency patch", community="drop")
        self.assertNotIn("community_mitigations", body["spec"])
        self.assertEqual(body["spec"]["name"], "Emergency patch")
        self.assertEqual(body["spec"]["groups"][0]["rule_ids"], [7])
        self.assertEqual(body["applications"][0]["site_id"], 2)
        self.assertNotIn("revision", body)

    def test_policy_body_keeps_community_by_default(self):
        body = lib.policy_body(self.BASE, [])
        self.assertEqual(body["spec"]["community_mitigations"]["rule_ids"], [9])


class SummaryTest(unittest.TestCase):
    def test_summarize_and_format(self):
        results = [{"scenario": "live-attack", "time_to_notice_s": 11.2,
            "time_to_mitigation_s": 24.5, "tool_calls": 9, "mcp_bytes": 12345,
            "failed_calls": [], "frictions": [{"gap": "g", "detail": "d"}], "outcome": "ok"}]
        rows = lib.summarize(results)
        self.assertEqual(rows[0]["mcp_bytes"], 12345)
        table = lib.format_summary(rows)
        self.assertIn("| Scenario | Notice (s) |", table)
        self.assertIn("| live-attack | 11.2 | 24.5 | 9 | 12345 | 1 | ok |", table)
        self.assertIn("-", lib.format_summary(lib.summarize([{"scenario": "x"}])).splitlines()[2])


class ScenarioContractTest(unittest.TestCase):
    def test_every_scenario_declares_name_title_and_run(self):
        for module in (scenario_cve_no_rule, scenario_cve_feed_rule, scenario_live_attack,
                scenario_false_positive, scenario_canary_rollback, scenario_unattended):
            self.assertTrue(module.NAME)
            self.assertTrue(module.TITLE)
            self.assertTrue(callable(module.setup))
            self.assertTrue(callable(module.run))

    def test_cve_no_rule_rollback_failure_raises(self):
        session = empty_session({
            "simulate_rule_impact": '{"simulation_id": "sim-1"}',
            "management_operation": '{"id": 1}'})
        original_wait, original_request = lib.wait_until, lib.http_request
        lib.wait_until = lambda check, seconds=30, interval=1.0: False
        lib.http_request = lambda port, method, path, host, body=None: (405, b"")
        try:
            with self.assertRaises(lib.DrillError):
                scenario_cve_no_rule._roll_back(session,
                    {"policy_id": 1, "policy_revision": 2})
        finally:
            lib.wait_until, lib.http_request = original_wait, original_request
        self.assertFalse(session.observations["rollback_restored_observe"])


class CanaryRollbackScenarioTest(unittest.TestCase):
    def test_canary_body_adds_one_blocking_group_and_auto_promotes(self):
        policy = {"id": 4, "revision": 1, "built_in": False, "applications": [], "spec": {
            "name": "Docs", "mode": "block", "groups": [],
            "community_mitigations": {"enabled": True, "rules": [{"rule_id": 9}]}}}
        body = scenario_canary_rollback.canary_body(policy,
            [{"site_id": 2, "source_cidrs": [], "priority": 10000}], 33)
        self.assertEqual(body["spec"]["groups"][-1]["rule_ids"], [33])
        self.assertEqual(body["spec"]["groups"][-1]["name"], "Canary guard")
        self.assertTrue(body["auto_promote"])
        self.assertEqual(body["canary_window_minutes"], 1)
        self.assertEqual(body["revision"], policy["revision"])

    def test_rolled_back_state_predicate(self):
        self.assertFalse(scenario_canary_rollback.rolled_back({"status": "canary"}))
        self.assertFalse(scenario_canary_rollback.rolled_back(None))
        self.assertTrue(scenario_canary_rollback.rolled_back({"status": "rolled_back"}))

    def test_rollback_entry_matches_action_and_policy(self):
        changes = {"changes": [
            {"type": "config", "id": 1, "action": "policy.canary_rolled_back", "resource": "5"},
            {"type": "config", "id": 2, "action": "policy.saved", "resource": "5"},
            {"type": "config", "id": 3, "action": "policy.canary_rolled_back", "resource": "6"},
        ]}
        entry = scenario_canary_rollback.rollback_entry(changes, 5)
        self.assertEqual(entry.get("id"), 1)
        self.assertEqual(scenario_canary_rollback.rollback_entry(changes, 9), {})
        self.assertEqual(scenario_canary_rollback.rollback_entry(None, 5), {})


if __name__ == "__main__":
    unittest.main()
