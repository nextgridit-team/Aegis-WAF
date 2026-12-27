#!/usr/bin/env python3
"""Self-test for the protection comparison library (issue #715).

Runs without Docker or network: synthetic efficacy reports exercise every
battery's pass rule, the unresolved/missing/battery-changed failures, the
rule-number summary, the manifest comparison and the Markdown renderer.

Run with: python3 tests/protection_comparison_test.py
(the Go wrapper tests/protection_comparison_test.go runs this through go test).
"""

import copy
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

MODULE_COMPARISON = TESTS / "protection_comparison.py"
spec = importlib.util.spec_from_file_location("protection_comparison", MODULE_COMPARISON)
assert spec is not None and spec.loader is not None
comparison = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = comparison
spec.loader.exec_module(comparison)

CLI_SPEC = importlib.util.spec_from_file_location(
    "compare_protection", TESTS / "compare-protection.py")
assert CLI_SPEC is not None and CLI_SPEC.loader is not None
cli = importlib.util.module_from_spec(CLI_SPEC)
sys.modules[CLI_SPEC.name] = cli
CLI_SPEC.loader.exec_module(cli)

RULE_OK = {
    "before": {"available": True, "pass": True, "missing": [], "error": None},
    "after": {"available": True, "pass": True, "missing": [], "error": None},
}


def heldout_case(case_id, expect, status):
    return {"id": case_id, "expect": expect, "status": status,
            "blocked": status in (400, 403, 413), "unresolved": False,
            "matched_rule_ids": [932230] if status == 403 else [], "signature_ids": []}


def variation_row(case_id, status, inspection="complete", set_id="owasp+pack:abc"):
    return {"id": case_id, "group": "recorded", "form": "query", "value": "x; dig a",
            "command": "dig", "status": status, "blocked": status in (400, 403, 413),
            "inspection": inspection, "set_id": set_id, "matched_rule_ids": []}


def base_report():
    return {
        "schema_version": 2,
        "policy": {"spec": {"managed_signatures": {"detection_pack": True}}},
        "attack": {
            "tool": {"name": "GoTestWAF", "version": "0.5.8",
                     "block_status_codes": "403,413,400"},
            "test_cases": {"total_sent": 3, "blocked": 2, "bypassed": 1,
                           "unresolved": 0, "failed": 0},
            "per_test_case": {"owasp": {"sqli": {"sent": 2, "blocked": 1, "bypassed": 1},
                                        "xss": {"sent": 1, "blocked": 1, "bypassed": 0}}},
            "misses": [{"test_set": "owasp", "test_case": "sqli", "encoder": "URL",
                        "placeholder": "URL", "payload": "p1"}],
            "gotestwaf_benign_probes": {
                "total_sent": 2, "blocked": 1,
                "blocked_probe_replays": [{"test_set": "fp", "test_case": "texts",
                                           "payload": "b1", "shapes": {},
                                           "matched_rule_ids": ["crs:942100"],
                                           "signature_ids": [942100]}]},
        },
        "heldout": {
            "shell": {"path": "tests/efficacy/heldout/shell/cases.json", "sha256": "h1",
                      "attack": {"total": 2, "blocked": 2},
                      "benign": {"total": 1, "blocked": 0}, "unresolved": 0,
                      "unresolved_ids": [], "misses": [], "false_positives": [],
                      "cases": [heldout_case("atk1", "block", 403),
                                heldout_case("atk2", "block", 403),
                                heldout_case("ben1", "allow", 200)]},
        },
        "legit": {
            "corpus": {"path": "tests/efficacy/legit/corpus.json", "sha256": "c1",
                       "requests": 2},
            "requests": {"total": 2, "allowed": 2, "blocked": 0},
            "cases": [{"id": "rest-1", "category": "REST/JSON", "profile": "api",
                       "status": 200, "blocked": False, "matched_rule_ids": []},
                      {"id": "cms-1", "category": "CMS", "profile": "web",
                       "status": 200, "blocked": False, "matched_rule_ids": []}],
        },
        "variations": {
            "detection_pack": True,
            "cases": [variation_row("var-0001", 403), variation_row("var-0002", 200)],
            "controls": [variation_row("control-0001", 200)],
        },
    }


def attack_summary(report):
    return report["attack"]["test_cases"]


def miss(before, after):
    return comparison.evaluate(before, after, RULE_OK)


class LoadingAndHelpersTest(unittest.TestCase):
    def test_load_report_rejects_missing_or_bad_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"
            path.write_text("not json", encoding="utf-8")
            self.assertFalse(comparison.load_report(path).status)
            missing = comparison.load_report(Path(temp) / "absent.json")
            self.assertFalse(missing.status)
            broken = Path(temp) / "wrong.json"
            broken.write_text(json.dumps({"schema_version": 1}), encoding="utf-8")
            self.assertFalse(comparison.load_report(broken).status)

    def test_load_report_accepts_schema_two(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"
            path.write_text(json.dumps({"schema_version": 2}), encoding="utf-8")
            loaded = comparison.load_report(path)
            self.assertTrue(loaded.status)
            self.assertEqual(loaded.output["schema_version"], 2)

    def test_rule_number_output_pass(self):
        output = "=== RUN   TestRuleNumbersExistInBundledSet\n" \
                 "--- PASS: TestRuleNumbersExistInBundledSet (0.10s)\nPASS\n"
        record = comparison.summarize_rule_number_test(0, output)
        self.assertTrue(record["available"])
        self.assertTrue(record["pass"])
        self.assertEqual(record["missing"], [])

    def test_rule_number_output_failure_names_missing(self):
        output = "--- FAIL: TestRuleNumbersExistInBundledSet (0.10s)\n" \
                 "    rule_reference_test.go:64: referenced rules are absent " \
                 "from the bundled CRS set:\n        api.go: rule 999001\n"
        record = comparison.summarize_rule_number_test(1, output)
        self.assertTrue(record["available"])
        self.assertFalse(record["pass"])
        self.assertEqual(record["missing"], ["api.go: rule 999001"])

    def test_rule_number_output_unavailable(self):
        record = comparison.summarize_rule_number_test(2, "no tests to run\n")
        self.assertFalse(record["available"])
        self.assertFalse(record["pass"])
        self.assertIn("did not run", record["error"])

    def test_battery_manifest_diff(self):
        self.assertEqual(comparison.compare_battery_manifests({"a": "1"}, {"a": "1"}), [])
        reasons = comparison.compare_battery_manifests({"a": "1", "b": "2"}, {"a": "9"})
        self.assertTrue(any("b is missing" in reason for reason in reasons))
        self.assertTrue(any("a differs" in reason for reason in reasons))


class CommandLineHelpersTest(unittest.TestCase):
    def test_parser_defaults_and_required_before(self):
        parser = cli.build_parser()
        args = parser.parse_args(["--before", "origin/main"])
        self.assertEqual(args.after, "HEAD")
        self.assertEqual(args.out, ".")
        self.assertGreater(args.max_variations, 0)
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args([])

    def test_positive_int_rejects_zero_and_text(self):
        self.assertEqual(cli.positive_int("12"), 12)
        for value in ("0", "-3", "many"):
            with self.assertRaises(Exception):
                cli.positive_int(value)

    def test_battery_manifest_hashes_corpus_and_sets(self):
        with tempfile.TemporaryDirectory() as temp:
            tree = Path(temp)
            (tree / "tests/efficacy/legit").mkdir(parents=True)
            (tree / "tests/efficacy/heldout/alpha").mkdir(parents=True)
            (tree / "tests/efficacy/legit/corpus.json").write_text("{}", encoding="utf-8")
            (tree / "tests/efficacy/heldout/alpha/cases.json").write_text(
                '{"cases": []}', encoding="utf-8")
            manifest = cli.battery_manifest(tree)
            self.assertEqual(set(manifest), {
                "tests/efficacy/legit/corpus.json",
                "tests/efficacy/heldout/alpha/cases.json"})
            self.assertTrue(all(manifest[key] for key in manifest))
            (tree / "tests/efficacy/heldout/alpha/cases.json").write_text(
                '{"cases": [1]}', encoding="utf-8")
            changed = cli.battery_manifest(tree)
            self.assertNotEqual(manifest["tests/efficacy/heldout/alpha/cases.json"],
                                changed["tests/efficacy/heldout/alpha/cases.json"])


class PassAndAttackToolTest(unittest.TestCase):
    def test_identical_reports_pass(self):
        before = base_report()
        result = miss(before, copy.deepcopy(before))
        self.assertEqual(result["result"], "pass")
        self.assertEqual(result["reasons"], [])
        labels = [row["label"] for row in result["rows"]]
        self.assertIn("Attacks blocked, attack tool", labels)
        self.assertIn("Rule numbers exist in bundled set", labels)
        batteries = result["batteries"]
        self.assertEqual(len(batteries["heldout_attacks"]["cases"]), 2)
        self.assertEqual(len(batteries["heldout_benign"]["cases"]), 1)
        self.assertEqual(len(batteries["normal_requests"]["cases"]), 2)
        self.assertEqual(len(batteries["variations_blocked"]["cases"]), 2)
        self.assertEqual(len(batteries["variation_inspection"]["cases"]), 3)
        self.assertEqual(len(batteries["variation_controls"]["cases"]), 1)
        self.assertEqual(len(batteries["attack_tool"]["cases"]), 2)
        self.assertEqual(len(batteries["harmless_probes"]["cases"]), 1)
        self.assertTrue(all(case["before"] == case["after"]
                            for case in batteries["heldout_attacks"]["cases"]))

    def test_attack_blocked_before_and_missed_after_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        attack_summary(after)["blocked"] = 1
        attack_summary(after)["bypassed"] = 2
        after["attack"]["per_test_case"]["owasp"]["sqli"]["blocked"] = 0
        after["attack"]["per_test_case"]["owasp"]["sqli"]["bypassed"] = 2
        after["attack"]["misses"].append({"test_set": "owasp", "test_case": "sqli",
                                          "encoder": "URL", "placeholder": "URL",
                                          "payload": "p2"})
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        regressions = result["batteries"]["attack_tool"]["regressions"]
        self.assertEqual([entry["payload"] for entry in regressions], ["p2"])

    def test_attack_unresolved_and_failed_are_not_pass(self):
        before = base_report()
        after = copy.deepcopy(before)
        attack_summary(after)["unresolved"] = 1
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("unresolved" in reason for reason in result["reasons"]))
        after = copy.deepcopy(before)
        attack_summary(after)["failed"] = 1
        self.assertEqual(miss(before, after)["result"], "fail")

    def test_attack_missing_case_and_battery_change_fail(self):
        before = base_report()
        after = copy.deepcopy(before)
        del after["attack"]["per_test_case"]["owasp"]["xss"]
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("missing from one report" in reason for reason in result["reasons"]))
        after = copy.deepcopy(before)
        after["attack"]["per_test_case"]["owasp"]["sqli"]["sent"] = 3
        result = miss(before, after)
        self.assertTrue(any("different count" in reason for reason in result["reasons"]))

    def test_attack_improvement_still_passes(self):
        before = base_report()
        after = copy.deepcopy(before)
        attack_summary(after)["blocked"] = 3
        attack_summary(after)["bypassed"] = 0
        after["attack"]["per_test_case"]["owasp"]["sqli"]["blocked"] = 2
        after["attack"]["per_test_case"]["owasp"]["sqli"]["bypassed"] = 0
        after["attack"]["misses"] = []
        result = miss(before, after)
        self.assertEqual(result["result"], "pass")
        self.assertEqual(len(result["batteries"]["attack_tool"]["improvements"]), 1)


class HeldoutTest(unittest.TestCase):
    def test_heldout_attack_regression_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["heldout"]["shell"]["cases"][0] = heldout_case("atk1", "block", 200)
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        regressions = result["batteries"]["heldout_attacks"]["regressions"]
        self.assertEqual(regressions[0]["case"], "atk1")

    def test_heldout_benign_regression_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["heldout"]["shell"]["cases"][2] = heldout_case("ben1", "allow", 403)
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertEqual(result["batteries"]["heldout_benign"]["regressions"][0]["case"], "ben1")

    def test_heldout_unresolved_and_missing_fail(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["heldout"]["shell"]["cases"][0] = heldout_case("atk1", "block", 503)
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("unresolved" in reason for reason in result["reasons"]))
        after = copy.deepcopy(before)
        del after["heldout"]["shell"]["cases"][1]
        result = miss(before, after)
        self.assertTrue(any("missing from one report" in reason for reason in result["reasons"]))

    def test_heldout_changed_set_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["heldout"]["shell"]["sha256"] = "h2"
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("cases differ" in reason for reason in result["reasons"]))

    def test_preexisting_heldout_miss_unchanged_passes(self):
        before = base_report()
        before["heldout"]["shell"]["cases"][0] = heldout_case("atk1", "block", 200)
        before["heldout"]["shell"]["attack"] = {"total": 2, "blocked": 1}
        result = miss(before, copy.deepcopy(before))
        self.assertEqual(result["result"], "pass")

    def test_heldout_missing_case_rows_fail(self):
        before = base_report()
        after = copy.deepcopy(before)
        del after["heldout"]["shell"]["cases"]
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("lacks per-case" in reason for reason in result["reasons"]))


class ProbesAndLegitTest(unittest.TestCase):
    def test_new_blocked_harmless_probe_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        probes = after["attack"]["gotestwaf_benign_probes"]
        probes["total_sent"] = 2
        probes["blocked"] = 2
        probes["blocked_probe_replays"].append({
            "test_set": "fp", "test_case": "texts", "payload": "b2", "shapes": {},
            "matched_rule_ids": [], "signature_ids": []})
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertEqual(result["batteries"]["harmless_probes"]["regressions"][0]["payload"], "b2")

    def test_unblocked_harmless_probe_passes(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["attack"]["gotestwaf_benign_probes"]["blocked"] = 0
        after["attack"]["gotestwaf_benign_probes"]["blocked_probe_replays"] = []
        result = miss(before, after)
        self.assertEqual(result["result"], "pass")

    def test_probe_sent_count_change_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["attack"]["gotestwaf_benign_probes"]["total_sent"] = 3
        self.assertEqual(miss(before, after)["result"], "fail")

    def test_normal_request_newly_blocked_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["legit"]["cases"][0]["status"] = 403
        after["legit"]["cases"][0]["blocked"] = True
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        regressions = result["batteries"]["normal_requests"]["regressions"]
        self.assertEqual(regressions[0]["id"], "rest-1")

    def test_normal_request_unresolved_and_missing_fail(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["legit"]["cases"][0]["status"] = 502
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("unresolved" in reason for reason in result["reasons"]))
        after = copy.deepcopy(before)
        del after["legit"]["cases"][1]
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("missing from one report" in reason for reason in result["reasons"]))

    def test_normal_request_preexisting_fp_and_improvement_pass(self):
        before = base_report()
        before["legit"]["cases"][0]["status"] = 403
        before["legit"]["requests"]["blocked"] = 1
        before["legit"]["requests"]["allowed"] = 1
        result = miss(before, copy.deepcopy(before))
        self.assertEqual(result["result"], "pass")
        after = copy.deepcopy(before)
        after["legit"]["cases"][0]["status"] = 200
        after["legit"]["requests"]["blocked"] = 0
        after["legit"]["requests"]["allowed"] = 2
        result = miss(before, after)
        self.assertEqual(result["result"], "pass")
        self.assertEqual(len(result["batteries"]["normal_requests"]["improvements"]), 1)


class VariationsTest(unittest.TestCase):
    def test_variation_blocked_before_not_after_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["variations"]["cases"][0] = variation_row("var-0001", 200)
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        regressions = result["batteries"]["variations_blocked"]["regressions"]
        self.assertEqual(regressions[0]["id"], "var-0001")

    def test_variation_unresolved_and_missing_fail(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["variations"]["cases"][0] = variation_row("var-0001", 503)
        self.assertEqual(miss(before, after)["result"], "fail")
        after = copy.deepcopy(before)
        del after["variations"]["cases"][1]
        result = miss(before, after)
        self.assertTrue(any("missing from one report" in reason for reason in result["reasons"]))

    def test_incomplete_inspection_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["variations"]["cases"][0] = variation_row("var-0001", 403, inspection="body_limit")
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("instead of complete" in reason for reason in result["reasons"]))

    def test_missing_detection_pack_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["variations"]["cases"][0] = variation_row("var-0001", 403,
                                                        set_id="owasp")
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("detection pack" in reason for reason in result["reasons"]))
        after = copy.deepcopy(before)
        after["variations"]["detection_pack"] = False
        self.assertEqual(miss(before, after)["result"], "fail")

    def test_blocked_control_value_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["variations"]["controls"][0] = variation_row("control-0001", 403)
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("harmless control" in reason for reason in result["reasons"]))

    def test_missing_variations_phase_fails(self):
        before = base_report()
        after = copy.deepcopy(before)
        del after["variations"]
        result = miss(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("variations phase" in reason for reason in result["reasons"]))

    def test_variation_inspection_and_control_rows_pass(self):
        before = base_report()
        result = miss(before, copy.deepcopy(before))
        rows = {row["key"]: row for row in result["rows"]}
        self.assertEqual(rows["variation_inspection"]["before"], "3/3")
        self.assertEqual(rows["variation_controls"]["before"], "1/1")


class RuleNumbersAndRenderTest(unittest.TestCase):
    def test_rule_number_failure_and_unavailable_fail(self):
        before = base_report()
        after = copy.deepcopy(before)
        failing = copy.deepcopy(RULE_OK)
        failing["after"] = {"available": True, "pass": False,
                            "missing": ["api.go: rule 999001"], "error": None}
        result = comparison.evaluate(before, after, failing)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("999001" in reason for reason in result["reasons"]))
        result = comparison.evaluate(before, after, None)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("unavailable" in reason for reason in result["reasons"]))

    def test_battery_reasons_fail_the_result(self):
        before = base_report()
        result = comparison.evaluate(before, copy.deepcopy(before), RULE_OK,
                                     battery_reasons=["battery file x differs"])
        self.assertEqual(result["result"], "fail")

    def test_markdown_renders_table_and_failures(self):
        before = base_report()
        after = copy.deepcopy(before)
        after["legit"]["cases"][0]["status"] = 403
        result = comparison.evaluate(
            before, after, RULE_OK,
            provenance={"before": {"ref": "origin/main", "commit": "aaa"},
                        "after": {"ref": "HEAD", "commit": "bbb"}})
        text = comparison.render_markdown(result)
        self.assertIn("Result: **FAIL**", text)
        self.assertIn("| Normal requests wrongly blocked | 0/2 | 1/2 | +1 |", text)
        self.assertIn("## Failures", text)
        self.assertIn("rest-1", text)
        self.assertIn("origin/main", text)
        passed = comparison.render_markdown(comparison.evaluate(before, copy.deepcopy(before), RULE_OK))
        self.assertIn("Result: **PASS**", passed)
        self.assertNotIn("## Failures", passed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
