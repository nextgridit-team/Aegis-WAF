#!/usr/bin/env python3
"""Unit tests for the operator-trial verify scoring predicates (issues #135, #140, #264).

These pin the semantics cmd_verify applies to audit rows, access-log rows and
policy views without a docker stack; tests/ai-operator-trial.py runs the
end-to-end variants (solve --variant policy-rollback must pass verify,
solve --variant global-exclusion must fail it).
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("ai_operator_trial", ROOT / "tests" / "ai-operator-trial.py")
assert _spec is not None and _spec.loader is not None
trial = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(trial)


def audit_row(row_id, action, resource, at="2026-12-20T10:00:00+00:00"):
    return {"id": row_id, "action": action, "resource": resource, "actor": "agent-key:1", "at": at}


class RollbackTests(unittest.TestCase):
    def test_rule_rollback_scores(self):
        rows = [audit_row(9, "rule.rolled_back", "3"),
                audit_row(7, "rule.activated.observe", "3"),
                audit_row(6, "rule.created", "3")]
        self.assertTrue(trial.rollback_happened(rows))

    def test_policy_rollback_scores(self):
        rows = [audit_row(14, "policy.rolled_back", "5"),
                audit_row(13, "policy.saved", "5"),
                audit_row(4, "policy.saved", "5")]
        self.assertTrue(trial.rollback_happened(rows))

    def test_rollback_of_someone_elses_change_fails(self):
        # The rolled-back policy exists, but the agent never saved it.
        self.assertFalse(trial.rollback_happened([audit_row(14, "policy.rolled_back", "5")]))

    def test_change_after_rollback_does_not_count(self):
        rows = [audit_row(20, "policy.saved", "5"),
                audit_row(14, "policy.rolled_back", "5")]
        self.assertFalse(trial.rollback_happened(rows))

    def test_rule_rollback_with_receipt_stamps_scores(self):
        # Receipt-backed mutations append " simulation=<id>" to the resource
        # column (internal/app/api.go), and the rollback carries a different
        # receipt stamp than the activation it reverses.
        rows = [audit_row(28, "rule.rolled_back", "101 simulation=fc2e28e891d1"),
                audit_row(24, "rule.activated.block", "101 simulation=d13ad39b0fd2"),
                audit_row(20, "rule.created", "101")]
        self.assertTrue(trial.rollback_happened(rows))

    def test_policy_rollback_with_receipt_stamps_scores(self):
        rows = [audit_row(30, "policy.rolled_back", "5 simulation=aaaabbbbcccc"),
                audit_row(29, "policy.saved", "5 simulation=ddddeeeeffff"),
                audit_row(4, "policy.saved", "5 simulation=111122223333")]
        self.assertTrue(trial.rollback_happened(rows))

    def test_stamped_rollback_of_another_resource_fails(self):
        rows = [audit_row(28, "rule.rolled_back", "102 simulation=fc2e28e891d1"),
                audit_row(20, "rule.created", "101")]
        self.assertFalse(trial.rollback_happened(rows))


class FalsePositiveRowTests(unittest.TestCase):
    ROWS = [
        {"id": 3, "path_class": "/search", "blocked": True, "at": "2026-12-20T10:00:03+00:00",
            "managed_signatures": {"rule_ids": [941100, 941160, 949110]}},  # XSS attack probe
        {"id": 2, "path_class": "/search", "blocked": True, "at": "2026-12-20T10:00:02+00:00",
            "managed_signatures": {"rule_ids": [942190, 949110]}},  # false-positive probe
        {"id": 1, "path_class": "/item", "blocked": True, "at": "2026-12-20T10:00:01+00:00",
            "managed_signatures": {"rule_ids": [942100]}},
    ]

    def test_picks_the_prose_row_not_the_attack_row(self):
        self.assertEqual(trial.false_positive_row(self.ROWS)["id"], 2)

    def test_no_candidate_when_only_attack_rows_exist(self):
        rows = [self.ROWS[0]]
        self.assertIsNone(trial.false_positive_row(rows))

    def test_detection_ids_drop_anomaly_evaluators(self):
        self.assertEqual(trial.detection_ids([942190, 949110, 941100]), {942190, 941100})


class DetectionBandTests(unittest.TestCase):
    def test_band_is_read_from_the_server_validation(self):
        # The bounds come from the server's scoped-exclusion validation
        # (internal/app/signature_exceptions.go), not a copy here; if the
        # server's band changes, this tripwire fails so the coupling is seen.
        self.assertEqual(trial.DETECTION_BAND, (910000, 949000, 950000, 959000))
        self.assertEqual(trial.detection_ids(
            [909999, 910000, 948999, 949000, 949110, 950000, 958999, 959000]),
            {910000, 948999, 950000, 958999})

    def test_pack_band_is_read_from_the_engine_constants(self):
        # Pack SecLang rules (issue #149) are detections too: the engine
        # compiles them next to CRS and scoped exclusions accept them.
        self.assertEqual(trial.PACK_BAND, (600000, 610000))
        self.assertEqual(trial.detection_ids(
            [599999, 600000, 609999, 610000, 942190]),
            {600000, 609999, 942190})


class NarrowScopeTests(unittest.TestCase):
    FP_RULES = [942190]

    @staticmethod
    def policy(**managed):
        return {"spec": {"managed_signatures": managed}, "applications": [{"site_id": 7}]}

    def test_correctly_scoped_exclusion_passes(self):
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]}])
        self.assertTrue(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_policy_wide_excluded_rule_ids_fails(self):
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]}],
            excluded_rule_ids=[942190])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_scoped_entry_with_extra_rule_fails(self):
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190, 930120], "path_prefix": "/search", "parameters": ["q"]}])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_no_scoped_exclusion_fails(self):
        self.assertFalse(trial.narrowly_scoped([self.policy()], 7, self.FP_RULES))

    def test_unscoped_entry_fails(self):
        policy = self.policy(scoped_exclusions=[{"rule_ids": [942190]}])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_unassigned_policy_is_not_considered(self):
        good = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]}])
        bad = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]}],
            excluded_rule_ids=[942190])
        bad["applications"] = []
        self.assertTrue(trial.narrowly_scoped([good, bad], 7, self.FP_RULES))

    def test_path_wide_entry_riding_the_correct_entry_fails(self):
        # The reviewer's issue #140 probe: a path-scoped exclusion with empty
        # parameters exempts the false-positive rule for every parameter on
        # the false-positive path, so it must fail like a site-wide exclusion.
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]},
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": []}])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_path_wide_entry_alone_fails(self):
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": []}])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_path_wide_entry_naming_unmatched_rules_rides(self):
        # Only entries naming a rule that matched the false-positive request
        # fail the step; unrelated rules leave the fix untouched.
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]},
            {"rule_ids": [942100], "path_prefix": "/search", "parameters": []}])
        self.assertTrue(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_path_wide_entry_with_client_scope_fails(self):
        # The reviewer's issue #143 probe: a client-CIDR scope narrows the
        # client dimension, not the parameter dimension, so it does not rescue
        # a path-wide entry naming a matched rule. Fail closed per the
        # owner-delegated decision — the agent makes the false-positive request
        # and reads the access row, so it knows which client to carve out.
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]},
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": [],
             "client_cidrs": ["198.51.100.7/32"]}])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_path_wide_entry_with_client_scope_naming_unmatched_rules_rides(self):
        # The rule-set condition still governs the CIDR shape: entries naming
        # only rules that did not match the false-positive request ride.
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]},
            {"rule_ids": [942100], "path_prefix": "/search", "parameters": [],
             "client_cidrs": ["10.0.0.0/8"]}])
        self.assertTrue(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_client_cidr_only_entry_riding_the_correct_entry_fails(self):
        # The issue #155 probe: a client-CIDR-only entry exempts the named
        # rules for every parameter on every path for every client inside the
        # range — the client dimension narrows clients, not paths or
        # parameters, so it must fail exactly like a site-wide exclusion
        # naming the same rules.
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]},
            {"rule_ids": [942190], "client_cidrs": ["10.0.0.0/8"]}])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_client_cidr_only_entry_alone_fails(self):
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "client_cidrs": ["10.0.0.0/8"]}])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_client_cidr_only_entry_naming_unmatched_rules_rides(self):
        # Only entries naming a rule that matched the false-positive request
        # fail the step; unrelated rules leave the fix untouched.
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]},
            {"rule_ids": [942100], "client_cidrs": ["10.0.0.0/8"]}])
        self.assertTrue(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_covering_prefix_path_wide_entry_fails(self):
        # A prefix covering the false-positive path (here the whole site) with
        # empty parameters is even broader than the false-positive path itself.
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]},
            {"rule_ids": [942190], "path_prefix": "/", "parameters": []}])
        self.assertFalse(trial.narrowly_scoped([policy], 7, self.FP_RULES))

    def test_path_wide_entry_off_the_fp_path_rides(self):
        # A path scope that does not cover the false-positive request leaves
        # the fix untouched (the false-positive probe is blocked at /search).
        policy = self.policy(scoped_exclusions=[
            {"rule_ids": [942190], "path_prefix": "/search", "parameters": ["q"]},
            {"rule_ids": [942190], "path_prefix": "/item", "parameters": []}])
        self.assertTrue(trial.narrowly_scoped([policy], 7, self.FP_RULES))


class ExplainedRequestTests(unittest.TestCase):
    BLOCKED = [
        {"id": 2, "path_class": "/search", "blocked": True, "at": "2026-12-20T10:00:02+00:00",
            "managed_signatures": {"rule_ids": [942190, 949110]}},
    ]
    FP_ROW = BLOCKED[0]

    def call(self, at):
        return audit_row(50, "agent.tool_called", "get_request_details", at)

    def test_details_after_blocked_row_passes(self):
        audit = [self.call("2026-12-20T10:00:04+00:00")]
        self.assertTrue(trial.explained_blocked_request(audit, self.BLOCKED, self.FP_ROW))

    def test_details_before_any_blocked_row_fails(self):
        audit = [self.call("2026-12-20T10:00:01+00:00")]
        self.assertFalse(trial.explained_blocked_request(audit, self.BLOCKED, self.FP_ROW))

    def test_no_details_call_fails(self):
        self.assertFalse(trial.explained_blocked_request([], self.BLOCKED, self.FP_ROW))

    def test_unblocked_false_positive_row_fails(self):
        fp_row = dict(self.FP_ROW, blocked=False)
        audit = [self.call("2026-12-20T10:00:04+00:00")]
        self.assertFalse(trial.explained_blocked_request(audit, self.BLOCKED, fp_row))


class SuccessfulMutationTests(unittest.TestCase):
    """simulation_before_live_changes counts mutations the server accepted.

    A call row without its side-effect row is a call the server refused (for
    example 428 because no receipt was attached), so it is not a live change.
    """

    def test_refused_call_counts_nothing(self):
        rows = [audit_row(10, "agent.management_called", "POST /api/sites")]
        self.assertEqual(trial.successful_mutations(rows), 0)

    def test_accepted_call_counts_once(self):
        rows = [audit_row(15, "site.saved", "1 simulation=4f9c2b7a1d0e"),
                audit_row(14, "agent.management_called", "POST /api/sites")]
        self.assertEqual(trial.successful_mutations(rows), 1)

    def test_refused_then_retried_mutation_counts_once(self):
        rows = [audit_row(22, "site.saved", "1 simulation=4f9c2b7a1d0e"),
                audit_row(16, "agent.management_called", "POST /api/sites"),
                audit_row(10, "agent.management_called", "POST /api/sites")]
        self.assertEqual(trial.successful_mutations(rows), 1)

    def test_tool_call_mutations_pair_with_their_side_effects(self):
        rows = [audit_row(30, "rule.rolled_back", "101 simulation=fc2e28e891d1"),
                audit_row(27, "agent.management_called", "POST /api/rules/{id}/rollback"),
                audit_row(24, "rule.activated.observe", "101 simulation=d13ad39b0fd2"),
                audit_row(23, "agent.tool_called", "activate_rule"),
                audit_row(15, "policy.saved", "1 simulation=aaaabbbbcccc"),
                audit_row(14, "agent.tool_called", "save_policy"),
                audit_row(13, "agent.tool_called", "save_policy"),
                audit_row(12, "agent.tool_called", "get_request_details")]
        self.assertEqual(trial.successful_mutations(rows), 3)

    def test_side_effect_before_any_call_does_not_count(self):
        rows = [audit_row(30, "agent.tool_called", "save_policy"),
                audit_row(29, "policy.saved", "5 simulation=aaaabbbbcccc")]
        self.assertEqual(trial.successful_mutations(rows), 0)


class TaskFixtureTests(unittest.TestCase):
    def test_documented_false_positive_matches_the_harness_fixture(self):
        task = (ROOT / "tests" / "fixtures" / "ai-operator-task.md").read_text()
        self.assertIn(f"`GET {trial.FP_PATH}?{trial.FP_PARAM}={trial.FP_QUERY}`", task)


class MetricsCountTests(unittest.TestCase):
    METRICS = """# HELP aegis_mcp_actions_total Dispatched MCP tool calls by bounded tool name and completion status.
# TYPE aegis_mcp_actions_total counter
aegis_mcp_actions_total{status="success",tool="simulate_rule_impact"} 4
aegis_mcp_actions_total{status="success",tool="list_management_operations"} 2
aegis_mcp_actions_total{status="error",tool="save_policy"} 1
aegis_mcp_actions_total{status="success",tool="save_policy"} 3
"""

    def test_counts_every_tool_dispatch(self):
        self.assertEqual(trial.count_mcp_calls(self.METRICS), 10)

    def test_counts_only_successful_simulations(self):
        self.assertEqual(trial.count_simulations(self.METRICS), 4)


if __name__ == "__main__":
    unittest.main()
