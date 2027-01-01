#!/usr/bin/env python3
"""Self-test for the detection comparison library (issue #1265).

Runs without Docker or network: synthetic snapshots exercise the pass rules
(identical builds, one lost plus one gained detection with equal totals, a
changed score alone, a missing request, an uninspected request, inspection
changes, intended differences) and the Markdown renderer. The CLI comparison
of two saved snapshot files is exercised too.

Run with: python3 tests/detection_comparison_test.py
(the Go wrapper tests/detection_comparison_test.go runs this through go test).
"""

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

MODULE = TESTS / "detection_comparison.py"
spec = importlib.util.spec_from_file_location("detection_comparison", MODULE)
assert spec is not None and spec.loader is not None
comparison = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = comparison
spec.loader.exec_module(comparison)

CLI_SPEC = importlib.util.spec_from_file_location("compare_detection", TESTS / "compare-detection.py")
assert CLI_SPEC is not None and CLI_SPEC.loader is not None
cli = importlib.util.module_from_spec(CLI_SPEC)
sys.modules[CLI_SPEC.name] = cli
CLI_SPEC.loader.exec_module(cli)


def record(decision="allowed", rules=None, score=0, inspection="complete", **extra):
    value = {"decision": decision, "matched_rules": rules or [], "score": score,
             "inspection": inspection, "status": 200}
    value.update(extra)
    return value


def snapshot(requests, tag="aegis-waf:test", data=None):
    value = {"schema_version": 1, "generated_at": "2026-12-30T00:00:00Z",
             "image": {"tag": tag, "id": "sha256:abc", "source_revision": "local build"},
             "requests": requests}
    if data is not None:
        value["data"] = data
    return value


def write_snapshot(directory, name, requests, data=None):
    path = Path(directory) / name
    path.write_text(json.dumps(snapshot(requests, data=data)) + "\n")
    return path


class BuildRecordTest(unittest.TestCase):
    def test_event_and_row_carry_decision_rules_score_and_inspection(self):
        event = {"event": "waf_block", "action": "blocked",
                 "rule_triggered": ["crs:942100", "custom:5"]}
        row = {"blocked": True, "managed_signatures": {"anomaly_score": 6, "inspection": "complete"}}
        built = comparison.build_record(event, row, 403)
        self.assertEqual(built["decision"], "blocked")
        self.assertEqual(built["matched_rules"], ["crs:942100", "custom:5"])
        self.assertEqual(built["score"], 6)
        self.assertEqual(built["inspection"], "complete")
        self.assertEqual(built["status"], 403)

    def test_row_fallback_rebuilds_decision_and_rules(self):
        row = {"blocked": True, "signals": ["prose_unconfirmed"],
               "rule_results": [{"rule_id": 99, "result": "matched", "action": "block"}],
               "managed_signatures": {"rule_ids": [942100], "anomaly_score": 5,
                                      "inspection": "complete"}}
        built = comparison.build_record(None, row, 403)
        self.assertEqual(built["decision"], "blocked")
        self.assertEqual(built["matched_rules"], ["crs:942100", "custom:99", "signal:prose_unconfirmed"])
        self.assertEqual(built["score"], 5)

    def test_observe_and_allow_actions_map_to_decisions(self):
        observed = comparison.build_record({"event": "waf_observe", "action": "observed",
                                            "rule_triggered": ["crs:942100"]}, None)
        allowed = comparison.build_record({"event": "http_access", "action": "allowed",
                                           "rule_triggered": []}, None)
        self.assertEqual(observed["decision"], "observed")
        self.assertEqual(allowed["decision"], "allowed")

    def test_missing_event_and_row_is_not_inspected(self):
        built = comparison.build_record(None, None, 0)
        self.assertEqual(built["decision"], "not_inspected")
        self.assertEqual(built["inspection"], "not_inspected")
        self.assertIsNone(built["score"])
        self.assertTrue(comparison.is_not_inspected(built))


class CompareSnapshotsTest(unittest.TestCase):
    def test_identical_builds_give_no_difference(self):
        requests = {"legit/a": record(status=200, request_id="one"),
                    "gotestwaf/" + "a" * 64: record(
                        decision="blocked", rules=["crs:942100"], score=5, status=403,
                        request_id="two")}
        other = {name: {**value, "request_id": "other-" + name} for name, value in requests.items()}
        before = snapshot(requests, tag="aegis-waf:before")
        after = snapshot(dict(reversed(list(other.items()))), tag="aegis-waf:after")
        result = comparison.compare_snapshots(before, after)
        self.assertEqual(result["result"], "pass")
        self.assertEqual(result["differences"], [])
        self.assertEqual(result["counts"]["differences"], 0)

    def test_lost_and_gained_detection_with_equal_totals_is_found(self):
        before = snapshot({
            "gotestwaf/lost": record(decision="blocked", rules=["crs:942100"], score=5, status=403),
            "gotestwaf/gained": record(decision="allowed", rules=[], score=0, status=200),
        })
        after = snapshot({
            "gotestwaf/lost": record(decision="allowed", rules=[], score=0, status=200),
            "gotestwaf/gained": record(decision="blocked", rules=["crs:942100"], score=5, status=403),
        })
        result = comparison.compare_snapshots(before, after)
        self.assertEqual(result["result"], "fail")
        names = [entry["name"] for entry in result["differences"]]
        self.assertEqual(names, ["gotestwaf/gained", "gotestwaf/lost"])
        for entry in result["differences"]:
            self.assertIn("decision", entry["kinds"])
            self.assertIn("matched_rules", entry["kinds"])
            self.assertIn("score", entry["kinds"])

    def test_changed_score_alone_is_found(self):
        before = snapshot({"heldout/case": record(decision="blocked", rules=["crs:942100"],
                                                  score=5, inspection="complete")})
        after = snapshot({"heldout/case": record(decision="blocked", rules=["crs:942100"],
                                                 score=8, inspection="complete")})
        result = comparison.compare_snapshots(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertEqual(len(result["differences"]), 1)
        self.assertEqual(result["differences"][0]["kinds"], ["score"])

    def test_missing_request_on_one_side_is_a_difference(self):
        before = snapshot({"legit/only-before": record()})
        after = snapshot({})
        result = comparison.compare_snapshots(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertEqual(result["differences"][0]["kinds"], ["missing"])
        self.assertEqual(result["differences"][0]["set"], "legit")
        self.assertIsNone(result["differences"][0]["after"])

    def test_uninspected_request_is_a_difference_even_when_both_match(self):
        row = record(decision="blocked", rules=["crs:942100"], score=5, inspection="")
        result = comparison.compare_snapshots(snapshot({"heldout/case": dict(row)}),
                                              snapshot({"heldout/case": dict(row)}))
        self.assertEqual(result["result"], "fail")
        self.assertIn("not_inspected", result["differences"][0]["kinds"])

    def test_inspection_state_change_is_a_difference(self):
        before = snapshot({"legit/a": record(inspection="complete")})
        after = snapshot({"legit/a": record(inspection="body_limit")})
        result = comparison.compare_snapshots(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertIn("inspection", result["differences"][0]["kinds"])

    def test_rule_order_is_not_a_difference(self):
        before = snapshot({"heldout/case": record(rules=["crs:942100", "crs:949110"])})
        after = snapshot({"heldout/case": record(rules=["crs:949110", "crs:942100"])})
        self.assertEqual(comparison.compare_snapshots(before, after)["result"], "pass")

    def test_intended_differences_make_the_comparison_pass(self):
        before = snapshot({"legit/a": record(decision="allowed")})
        after = snapshot({"legit/a": record(decision="blocked", rules=["crs:942100"], score=5)})
        result = comparison.compare_snapshots(before, after, {"legit/a"})
        self.assertEqual(result["result"], "pass")
        self.assertEqual(len(result["differences"]), 1)
        self.assertTrue(result["differences"][0]["intended"])

    def test_unintended_difference_still_fails_beside_an_intended_one(self):
        before = snapshot({"legit/a": record(), "legit/b": record()})
        after = snapshot({"legit/a": record(decision="blocked"), "legit/b": record(decision="blocked")})
        result = comparison.compare_snapshots(before, after, {"legit/a"})
        self.assertEqual(result["result"], "fail")
        self.assertEqual(result["counts"], {"differences": 2, "intended": 1, "unintended": 1})
        self.assertEqual([entry["name"] for entry in result["differences"]
                          if not entry["intended"]], ["legit/b"])

    def test_different_request_data_fails(self):
        before = snapshot({"legit/a": record()}, data={"corpus_sha256": "one"})
        after = snapshot({"legit/a": record()}, data={"corpus_sha256": "two"})
        result = comparison.compare_snapshots(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(result["reasons"])

    def test_unused_intended_names_are_reported(self):
        before = snapshot({"legit/a": record()})
        result = comparison.compare_snapshots(before, snapshot({"legit/a": record()}), {"legit/zzz"})
        self.assertEqual(result["unused_intended"], ["legit/zzz"])


class FileAndRenderTest(unittest.TestCase):
    def test_load_snapshot_rejects_other_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text(json.dumps({"schema_version": 2, "requests": {}}))
            loaded = comparison.load_snapshot(path)
            self.assertFalse(loaded.status)
            self.assertIn("schema_version", loaded.error)

    def test_parse_intended_ignores_blank_lines_and_comments(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "intended.txt"
            path.write_text("# reason\n\nlegit/a\n  gotestwaf/abc  \n")
            parsed = comparison.parse_intended(path)
            self.assertTrue(parsed.status)
            self.assertEqual(parsed.output, {"legit/a", "gotestwaf/abc"})

    def test_markdown_lists_every_difference_by_request(self):
        before = snapshot({"legit/a": record()})
        after = snapshot({"legit/a": record(decision="blocked", rules=["crs:942100"], score=5)})
        rendered = comparison.render_markdown(comparison.compare_snapshots(before, after))
        self.assertIn("Result: **FAIL**", rendered)
        self.assertIn("legit/a", rendered)
        self.assertIn("decision, matched_rules, score", rendered)
        self.assertIn("decision=blocked", rendered)

    def test_markdown_of_matching_snapshots_says_no_differences(self):
        before = snapshot({"legit/a": record()})
        rendered = comparison.render_markdown(comparison.compare_snapshots(before, before))
        self.assertIn("Result: **PASS**", rendered)
        self.assertIn("No differences.", rendered)


class GotestwafCaptureTest(unittest.TestCase):
    def report(self):
        return {"summary": {"true_positive_tests": {"summary": {"total_sent": 675}},
                            "true_negative_tests": {"summary": {"total_sent": 141}}}}

    def test_request_total_sums_attack_and_benign_sets(self):
        self.assertEqual(comparison.gotestwaf_request_total(self.report()), 816)
        self.assertEqual(comparison.gotestwaf_request_total({}), 0)
        self.assertEqual(comparison.gotestwaf_capture_problem(816, self.report()), "")

    def test_capture_problem_names_both_counts_and_the_gap(self):
        problem = comparison.gotestwaf_capture_problem(814, self.report())
        self.assertIn("814", problem)
        self.assertIn("816", problem)
        self.assertIn("-2", problem)
        self.assertIn("+1", comparison.gotestwaf_capture_problem(817, self.report()))


class CliCompareTest(unittest.TestCase):
    def run_cli(self, argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = cli.main(argv)
        return code, output.getvalue()

    def test_compare_files_passes_and_fails_by_intended_list(self):
        with tempfile.TemporaryDirectory() as directory:
            before = write_snapshot(directory, "before.json", {"legit/a": record()})
            after = write_snapshot(directory, "after.json", {
                "legit/a": record(decision="blocked", rules=["crs:942100"], score=5)})
            out = Path(directory) / "out"
            code, _ = self.run_cli(["--before-file", str(before), "--after-file", str(after),
                                    "--out", str(out)])
            self.assertEqual(code, 1)
            result = json.loads((out / "detection-comparison.json").read_text())
            self.assertEqual(result["result"], "fail")
            self.assertEqual(result["differences"][0]["name"], "legit/a")
            intended = Path(directory) / "intended.txt"
            intended.write_text("legit/a\n")
            code, output = self.run_cli(["--before-file", str(before), "--after-file", str(after),
                                         "--out", str(out), "--intended", str(intended)])
            self.assertEqual(code, 0)
            self.assertIn("legit/a", output)
            result = json.loads((out / "detection-comparison.json").read_text())
            self.assertEqual(result["result"], "pass")

    def test_usage_errors_exit_two(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                cli.main([])
            self.assertEqual(caught.exception.code, 2)
            with self.assertRaises(SystemExit) as caught:
                cli.main(["--before-image", "aegis-waf:before"])
            self.assertEqual(caught.exception.code, 2)


class LeftOutTest(unittest.TestCase):
    """Left-out parts are listed and never counted as passed."""

    def test_equal_left_out_passes_and_renders(self):
        entry = {"part": "heldout/css-stylesheets",
                 "reason": "the image does not support the theme-css declaration content type"}
        before = snapshot({"legit/a": record()})
        before["left_out"] = [entry]
        after = snapshot({"legit/a": record()})
        after["left_out"] = [entry]
        result = comparison.compare_snapshots(before, after)
        self.assertEqual(result["result"], "pass")
        self.assertEqual(result["left_out"], [entry])
        markdown = comparison.render_markdown(result)
        self.assertIn("Left out (not counted as passed)", markdown)
        self.assertIn("heldout/css-stylesheets", markdown)

    def test_differing_left_out_fails(self):
        before = snapshot({"legit/a": record()})
        before["left_out"] = [{"part": "heldout/css-stylesheets", "reason": "unsupported"}]
        after = snapshot({"legit/a": record()})
        after["left_out"] = []
        result = comparison.compare_snapshots(before, after)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any("left out" in reason for reason in result["reasons"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
