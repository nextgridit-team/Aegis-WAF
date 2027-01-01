#!/usr/bin/env python3
"""Self-test for the update-protection comparison helpers without Docker.

Run with: python3 tests/update_protection_test.py
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import update_protection as update


def _record(decision: str, matched: list[str], *, kind: str = "attack",
            set_name: str = "heldout") -> dict[str, object]:
    """Return one decision record in the snapshot shape."""
    return {"decision": decision, "matched_rules": sorted(matched), "set": set_name,
            "kind": kind, "status": 403 if decision == "blocked" else 200}


class PlanTests(unittest.TestCase):
    def test_small_plan_carries_every_corpus_request_and_both_profiles(self):
        capabilities = {}
        blocks, _ = update.build_plan(capabilities, "small", update.DEFAULT_SEED)
        entries = update.entry_index(blocks)
        legit = [entry for entry in entries.values() if entry.set_name == "legit"]
        self.assertEqual(len(legit), 1247)
        profiles = {entry.profile for entry in legit}
        self.assertEqual(profiles, {"web", "api"})
        self.assertTrue(any(entry.family for entry in entries.values()
                            if entry.set_name == "generated"))
        self.assertTrue(any(entry.set_name == "heldout" for entry in entries.values()))
        self.assertEqual(len(entries), len(blocks[0].entries)
                         + sum(len(block.entries) for block in blocks[1:]))

    def test_generated_benign_family_is_marked_benign(self):
        entries = update.generated_entries(update.DEFAULT_SEED, "small")
        benign = [entry for entry in entries if entry.family.startswith("benign")]
        self.assertTrue(benign)
        self.assertTrue(all(entry.kind == "benign" for entry in benign))


class PolicySpecTests(unittest.TestCase):
    def test_write_spec_turns_view_rules_back_into_rule_ids(self):
        view = {
            "name": "Basic", "mode": "block", "selection": "recommended",
            "groups": [{"name": "g", "path_prefix": "/x", "methods": ["GET"],
                        "rules": [{"rule_id": 101}]}],
            "community_mitigations": {"enabled": True, "mode": "inherit",
                                      "update_mode": "follow", "selection": "recommended",
                                      "rules": [{"rule_id": 5001}, {"rule_id": 5002}]},
        }
        writable = update.policy_write_spec(view)
        self.assertNotIn("selection", writable)
        self.assertEqual(writable["groups"][0]["rule_ids"], [101])
        self.assertEqual(writable["community_mitigations"]["rule_ids"], [5001, 5002])
        self.assertNotIn("rules", writable["community_mitigations"])

    def test_rule_labels_map_custom_trigger_to_entry_id(self):
        policy = {"spec": {"community_mitigations": {"rules": [
            {"rule_id": 7001, "feed": {"entry_id": "kev-sample"}, "spec": {"name": "Sample"}}]}}}
        self.assertEqual(update.policy_rule_labels(policy), {"custom:7001": "kev-sample"})


class ComparisonTests(unittest.TestCase):
    def test_lost_refusal_reports_missing_rule_and_ordinary_counts(self):
        before = {"requests": {
            "attack/one": _record("blocked", ["crs:1", "custom:7001"]),
            "ordinary/one": _record("blocked", ["crs:1"], kind="ordinary", set_name="legit"),
            "stable/one": _record("blocked", ["crs:2"]),
            "new/one": _record("allowed", []),
        }}
        after = {"requests": {
            "attack/one": _record("observed", ["crs:1"]),
            "ordinary/one": _record("allowed", [], kind="ordinary", set_name="legit"),
            "stable/one": _record("blocked", ["crs:2", "crs:3"]),
            "new/one": _record("blocked", ["crs:9"]),
            "unexpected/extra": _record("allowed", []),
        }}
        comparison = update.compare_requests(before, after, {"custom:7001": "kev-sample"})
        self.assertEqual(comparison["lost_count"], 2)
        lost = {item["name"]: item for item in comparison["lost_refusals"]}
        self.assertEqual(lost["attack/one"]["missing_rules"], ["custom:7001"])
        self.assertEqual(lost["attack/one"]["missing_rule_names"], ["kev-sample"])
        self.assertEqual(lost["ordinary/one"]["kind"], "ordinary")
        self.assertEqual(comparison["ordinary"], {"total": 1, "refused_before": 1,
                                                  "refused_after": 0})
        self.assertEqual(comparison["refused_before"], 3)
        self.assertEqual(comparison["refused_after"], 2)
        self.assertEqual(comparison["gained_refusals"], 1)
        self.assertEqual(comparison["missing_names"], [])
        self.assertEqual(comparison["added_names"], ["unexpected/extra"])

    def test_lost_by_kind_and_markdown_table(self):
        lost = [{"kind": "attack"}, {"kind": "benign"}, {"kind": "benign"},
                {"kind": "ordinary"}, {"kind": "other"}]
        self.assertEqual(update.lost_by_kind(lost),
                         {"attack": 2, "benign": 2, "ordinary": 1})
        result = {
            "previous_image": "before", "candidate_image": "after", "feed_mode": "blocked",
            "profile": "small", "seed": 1, "gotestwaf": False, "left_out": [],
            "policies": {key: {
                "before": {"rule_count": 100, "selection": None},
                "after": {"rule_count": 42 if key in ("basic", "follow") else 100,
                          "selection": "recommended" if key in ("basic", "follow") else None},
                "comparison": {"refused_before": 10, "refused_after": 9, "lost_count": 1,
                               "lost_refusals": [{"kind": "attack"}],
                               "ordinary": {"total": 1247, "refused_before": 3,
                                            "refused_after": 2}},
            } for key in update.POLICY_KEYS},
        }
        report = update.render_markdown(result)
        self.assertIn("| Basic protection | 100 -> 42 |", report)
        self.assertIn("1 (1 / 0 / 0)", report)
        self.assertIn("3 -> 2", report)


class SummaryTests(unittest.TestCase):
    def _result(self) -> dict[str, object]:
        policies = {}
        for key in update.POLICY_KEYS:
            selection_after = "recommended" if key in ("basic", "follow") else None
            count_before = 5 if key == "own" else 100
            count_after = 42 if key in ("basic", "follow") else count_before
            update_mode = "follow" if key in ("basic", "follow") else "pinned"
            policies[key] = {
                "before": {"rule_count": count_before, "selection": None,
                           "update_mode": update_mode,
                           "rule_ids": list(range(1, count_before + 1))},
                "after": {"rule_count": count_after, "selection": selection_after,
                          "update_mode": update_mode,
                          "rule_ids": list(range(1, count_after + 1))},
                "comparison": {
                    "missing_names": [], "added_names": [],
                    "refused_before": 10, "refused_after": 9, "lost_count": 1,
                    "lost_refusals": [{"kind": "benign"}],
                    "ordinary": {"total": 1247, "refused_before": 3, "refused_after": 2},
                },
            }
        return {"policies": policies}

    def test_summary_reports_checks_and_keeps_attack_detail_out(self):
        result = self._result()
        result["policies"]["basic"]["comparison"]["lost_refusals"] = [
            {"kind": "attack", "name": "heldout/a/b", "set": "heldout",
             "before": "blocked", "after": "allowed",
             "missing_rules": ["crs:private-rule"],
             "missing_rule_names": ["private-rule-name"]}]
        summary = update.protection_summary(result)
        self.assertTrue(summary["complete"])
        self.assertTrue(summary["pinned_unchanged"])
        self.assertTrue(summary["follow_selection_recommended"])
        self.assertEqual(summary["lost_attack_names"], ["heldout/a/b"])
        self.assertEqual(summary["policies"]["basic"]["lost_attacks"], 1)
        rendered = json.dumps(summary)
        self.assertNotIn("crs:private-rule", rendered)
        self.assertNotIn("private-rule-name", rendered)

    def test_summary_flags_lost_attack_and_changed_pinned_rules(self):
        result = self._result()
        result["policies"]["basic"]["comparison"]["lost_refusals"] = [
            {"kind": "attack", "name": "heldout/a/b"}]
        result["policies"]["all"]["after"]["rule_count"] = 42
        summary = update.protection_summary(result)
        self.assertFalse(summary["pinned_count_unchanged"])
        self.assertFalse(summary["pinned_unchanged"])
        self.assertEqual(summary["lost_attack_names"], ["heldout/a/b"])

    def test_summary_flags_pinned_rule_set_change_with_same_count(self):
        result = self._result()
        result["policies"]["own"]["before"]["rule_ids"] = [1, 2, 3, 4, 5]
        result["policies"]["own"]["after"]["rule_ids"] = [9, 8, 7, 6, 5]
        summary = update.protection_summary(result)
        self.assertTrue(summary["pinned_count_unchanged"])
        self.assertFalse(summary["pinned_unchanged"])

    def test_summary_flags_pinned_update_mode_change(self):
        result = self._result()
        result["policies"]["all"]["after"]["update_mode"] = "follow"
        summary = update.protection_summary(result)
        self.assertTrue(summary["pinned_count_unchanged"])
        self.assertFalse(summary["pinned_unchanged"])


if __name__ == "__main__":
    unittest.main()
