#!/usr/bin/env python3
"""Self-test for the real-data upgrade rehearsal helpers without Docker.

Run with: python3 tests/upgrade_rehearsal_test.py
"""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import update_protection as update
import upgrade_rehearsal as upgrade


def _decisions() -> dict[str, dict[str, object]]:
    """Return one recorded decision for every battery request."""
    result: dict[str, dict[str, object]] = {}
    for request in upgrade.BATTERY:
        blocked = request.kind == "control"
        status = 403 if blocked else 200
        result[request.name] = {"status": status, "blocked": blocked,
                                "signals": [], "rule_ids": [], "response_status": status}
    return result


class TotpTests(unittest.TestCase):
    def test_matches_rfc_6238_sha1_vector(self):
        key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        with mock.patch.object(upgrade.time, "time", return_value=59):
            self.assertEqual(upgrade._totp_code(key), "287082")


class SnapshotTests(unittest.TestCase):
    def test_normalized_diff_marks_documented_read_view_additions(self):
        before = {
            "/api/sites": [{"id": 1, "name": "one"}],
            "/api/policies": [{"id": 1, "built_in": True, "revision": 1,
                               "spec": {"name": "Baseline", "mode": "block"}}],
        }
        after = {
            "/api/sites": [{"id": 1, "name": "one", "technologies": [],
                            "protection_status": {"websocket": {"messages_checked": 0}}}],
            "/api/policies": [{"id": 1, "built_in": True, "revision": 2,
                               "created_by": "migration",
                               "spec": {"name": "Baseline", "mode": "block",
                                        "community_mitigations": {"selection": "all"}}}],
        }
        context = upgrade._diff_context(before)
        entries = [upgrade._classify_diff(item, context) for item in upgrade._snapshot_diff(
            upgrade._normalized_snapshot(before), upgrade._normalized_snapshot(after))]
        categories = {item.path: item.category for item in entries}
        self.assertEqual(categories["/api/sites/1/technologies"], "documented")
        self.assertEqual(categories[
            "/api/sites/1/protection_status/websocket/messages_checked"], "documented")
        self.assertEqual(categories["/api/policies/1/revision"], "documented")
        self.assertEqual(categories[
            "/api/policies/1/spec/community_mitigations/selection"], "documented")
        self.assertEqual(categories["/api/policies/1/created_by"], "documented")
        self.assertFalse([item for item in entries if item.category == "unexpected"])

    def test_custom_policy_change_is_unexpected(self):
        before = {"/api/policies": [{"id": 3, "spec": {"name": "Mine", "mode": "block"}}]}
        after = {"/api/policies": [{"id": 3, "spec": {"name": "Mine", "mode": "observe"}}]}
        context = upgrade._diff_context(before)
        entries = [upgrade._classify_diff(item, context) for item in upgrade._snapshot_diff(
            upgrade._normalized_snapshot(before), upgrade._normalized_snapshot(after))]
        self.assertEqual([(item.path, item.category) for item in entries],
                         [("/api/policies/3/spec/mode", "unexpected")])

    def test_config_export_keys_sections_by_identity(self):
        before = {"/api/config-export": {
            "address_objects": [{"id": 1, "name": "one"}, {"id": 2, "name": "two"}],
            "address_groups": [{"id": 1, "name": "g"}],
            "rules": [{"id": 1, "site": "one"}],
            "alert_rules": [{"name": "a"}, {"name": "b"}],
        }}
        after = {"/api/config-export": {
            "address_objects": [{"id": 2, "name": "two"}, {"id": 1, "name": "one"}],
            "address_groups": [{"id": 1, "name": "g"}],
            "rules": [{"id": 1, "site": "one"}],
            "alert_rules": [{"name": "b"}, {"name": "a"}],
        }}
        self.assertEqual(upgrade._snapshot_diff(upgrade._normalized_snapshot(before),
                                                upgrade._normalized_snapshot(after)), [])

    def test_config_export_reports_changed_item(self):
        before = {"/api/config-export": {"address_objects": [{"id": 1, "name": "one"}]}}
        after = {"/api/config-export": {"address_objects": [{"id": 1, "name": "changed"}]}}
        context = upgrade._diff_context(before)
        entries = [upgrade._classify_diff(item, context) for item in upgrade._snapshot_diff(
            upgrade._normalized_snapshot(before), upgrade._normalized_snapshot(after))]
        self.assertEqual([(item.path, item.category) for item in entries],
                         [("/api/config-export/address_objects/1/name", "unexpected")])

    def test_feed_sync_time_is_runtime(self):
        entry = upgrade.DiffEntry("/api/rule-feeds/1/next_sync", "old", "new", True, True)
        classified = upgrade._classify_diff(entry, upgrade.DiffContext(frozenset(),
                                                                       frozenset()))
        self.assertEqual(classified.category, "runtime")


class BatteryTests(unittest.TestCase):
    def test_false_positive_and_lost_block_fail(self):
        before = _decisions()
        after = _decisions()
        self.assertIn("app1-root", after)
        after["app1-root"] = {"status": 403, "blocked": True, "signals": [], "rule_ids": [],
                              "response_status": 403}
        after["attack-sqli"] = {"status": 200, "blocked": False, "signals": [], "rule_ids": [],
                                "response_status": 200}
        before["attack-sqli"] = {"status": 403, "blocked": True, "signals": ["sqli"],
                                 "rule_ids": ["942100"], "response_status": 403}
        changes, failures = upgrade._compare_requests(before, after)
        reasons = {item["name"]: item["category"] for item in changes}
        self.assertEqual(reasons["app1-root"], "failure")
        self.assertEqual(reasons["attack-sqli"], "failure")
        self.assertEqual(len(failures), 2)

    def test_newly_blocked_attack_is_listed_not_failed(self):
        before = _decisions()
        after = _decisions()
        after["attack-xss"] = {"status": 403, "blocked": True, "signals": ["xss"],
                               "rule_ids": ["941110"], "response_status": 403}
        changes, failures = upgrade._compare_requests(before, after)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["category"], "documented")
        self.assertEqual(failures, [])

    def test_battery_covers_ordinary_control_and_attacks(self):
        kinds = {request.kind for request in upgrade.BATTERY}
        self.assertEqual(kinds, {"ordinary", "control", "attack"})
        names = [request.name for request in upgrade.BATTERY]
        self.assertEqual(len(names), len(set(names)))


class PolicyTests(unittest.TestCase):
    def test_full_policy_spec_has_every_v10_option_block(self):
        step = upgrade.UpgradeDataStep(object(), upgrade.UpgradeOptions(
            "a@sha256:" + "1" * 64, "b@sha256:" + "2" * 64))
        step.dataset.set_id = "managed-set"
        step.dataset.objects = {"office": 1, "partner": 2, "blocked": 3}
        step.dataset.groups = {"allowed": 1}
        step.dataset.rules = {"header": 101, "query": 102}
        spec = step._full_policy_spec()
        expected = {"connection_limits", "community_mitigations", "client_risk",
                    "field_learning", "deception", "deception_actions", "bot_challenge",
                    "network_access", "managed_signatures", "endpoint_rates", "groups"}
        self.assertTrue(expected.issubset(spec))
        self.assertEqual(spec["network_access"]["geo_mode"], "off")
        self.assertEqual(spec["managed_signatures"]["set_id"], "managed-set")
        self.assertEqual(spec["managed_signatures"]["paranoia_level"], 2)


class OptionsTests(unittest.TestCase):
    def test_requires_digest_pinned_images_and_positive_records(self):
        harness = type("Harness", (), {})()
        tag_step = upgrade.UpgradeDataStep(harness, upgrade.UpgradeOptions(
            "ghcr.io/x/y:latest", "ghcr.io/x/y@sha256:" + "3" * 64))
        with self.assertRaises(RuntimeError):
            tag_step.run()
        previous_tag = upgrade.UpgradeDataStep(harness, upgrade.UpgradeOptions(
            "ghcr.io/x/y@sha256:" + "3" * 64, "ghcr.io/x/y:v1.0.1"))
        with self.assertRaises(RuntimeError):
            previous_tag.run()
        no_records = upgrade.UpgradeDataStep(harness, upgrade.UpgradeOptions(
            "ghcr.io/x/y@sha256:" + "3" * 64, "ghcr.io/x/y@sha256:" + "4" * 64, 0))
        with self.assertRaises(RuntimeError):
            no_records.run()


class HelperTests(unittest.TestCase):
    def test_split_chunks_covers_total_without_overlap(self):
        chunks = upgrade._split_chunks(100000, 32)
        self.assertEqual(sum(size for _, size in chunks), 100000)
        self.assertEqual(chunks[0][0], 0)
        self.assertEqual(chunks[-1][0] + chunks[-1][1], 100000)

    def test_evidence_equal_detects_changed_evidence(self):
        before = [{"id": 1, "event_id": "e1", "evidence": {"method": "GET"}}]
        after = [{"id": 1, "event_id": "e1", "evidence": {"method": "POST"}}]
        self.assertFalse(upgrade._evidence_equal(before, after))
        self.assertTrue(upgrade._evidence_equal(before, before))

    def test_clear_log_line_prefers_clear_error(self):
        logs = "starting\nfatal: database schema is newer than this build\n"
        self.assertIn("schema is newer", upgrade._clear_log_line(logs))

    def test_clear_log_line_ignores_unrelated_tail(self):
        logs = "starting\ndatabase connection failed\n"
        self.assertEqual(upgrade._clear_log_line(logs), "")


class UpdateProtectionStepTests(unittest.TestCase):
    @staticmethod
    def _result(lost_kind: str = "") -> dict[str, object]:
        policies = {}
        for key in update.POLICY_KEYS:
            lost = ([{"kind": lost_kind, "name": "heldout/a/b"}]
                    if lost_kind and key == "basic" else [])
            count = 5 if key == "own" else 100
            update_mode = "follow" if key in ("basic", "follow") else "pinned"
            rule_ids = list(range(1, count + 1))
            policies[key] = {
                "before": {"rule_count": count, "selection": None,
                           "update_mode": update_mode, "rule_ids": rule_ids},
                "after": {"rule_count": count,
                          "selection": "all" if key in ("basic", "follow") else None,
                          "update_mode": update_mode, "rule_ids": rule_ids},
                "comparison": {"missing_names": [], "added_names": [],
                               "refused_before": 10, "refused_after": 9,
                               "lost_count": len(lost), "lost_refusals": lost,
                               "community_samples": {
                                   "total": 100,
                                   "matched_before": 5 if key == "own" else 100,
                                   "matched_after": 5 if key == "own" else 100,
                                   "lost": []},
                               "ordinary": {"total": 1, "refused_before": 1,
                                            "refused_after": 0}},
            }
        return {"policies": policies}

    def test_execute_records_all_checks(self):
        harness = type("Harness", (), {"temp": Path("/tmp"), "records": {},
                                       "calls": []})()
        harness.require = lambda name, ok, failure: harness.calls.append((name, ok, failure))
        with mock.patch.object(update, "run_comparison",
                               return_value=self._result()) as run:
            upgrade.UpdateProtectionStep(harness, "before", "after").execute()
        run.assert_called_once()
        options = run.call_args.args[0]
        self.assertEqual((options.feed_mode, options.profile, options.use_gotestwaf),
                         ("blocked", "small", False))
        self.assertTrue(all(ok for _, ok, _ in harness.calls))
        self.assertEqual(len(harness.calls), 5)
        self.assertIn("update_protection", harness.records)

    def test_execute_fails_when_a_refused_attack_passes(self):
        harness = type("Harness", (), {"temp": Path("/tmp"), "records": {},
                                       "calls": []})()
        harness.require = lambda name, ok, failure: harness.calls.append((name, ok, failure))
        with mock.patch.object(update, "run_comparison",
                               return_value=self._result("attack")):
            upgrade.UpdateProtectionStep(harness, "before", "after").execute()
        failed = [name for name, ok, _ in harness.calls if not ok]
        self.assertEqual(failed, ["update protection: refused attacks stay refused"])

    def test_execute_flags_pinned_rule_set_and_count_changes(self):
        cases = (
            ("rule_ids", [9, 8, 7, 6, 5], "pinned policy rule set changed"),
            ("rule_count", 4, "pinned policy rule count changed"),
        )
        for field, value, expected in cases:
            with self.subTest(field=field):
                result = self._result()
                result["policies"]["own"]["after"][field] = value
                harness = type("Harness", (), {"temp": Path("/tmp"), "records": {},
                                               "calls": []})()
                harness.require = (lambda name, ok, failure, calls=harness.calls:
                                   calls.append((name, ok, failure)))
                with mock.patch.object(update, "run_comparison", return_value=result):
                    upgrade.UpdateProtectionStep(harness, "before", "after").execute()
                failed = [(name, failure) for name, ok, failure in harness.calls if not ok]
                self.assertEqual(failed, [
                    ("update protection: pinned policies keep their rule set", expected)])


if __name__ == "__main__":
    unittest.main()
