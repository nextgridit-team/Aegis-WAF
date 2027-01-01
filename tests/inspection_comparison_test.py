#!/usr/bin/env python3
"""Self-test for the inspection-change comparison library and CLI (issue #1266).

Runs without Docker or network: synthetic normal-speed, traffic and detection
results exercise the two paste-ready sections (exact headings, per-benchmark
figures, stored-baseline grading, counts per set and field, no case names in
the public text or JSON), the private per-case listing, the pass rules and the
CLI output writing and exit codes.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import detection_comparison  # noqa: E402


def _load_module(name: str, path: Path):
    """Load one script module by path."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


comparison = _load_module("inspection_comparison", TESTS / "inspection_comparison.py")
cli = _load_module("compare_inspection_change", TESTS / "compare-inspection-change.py")


def _record(decision="allowed", rules=None, score=0, set_name="legit", **extra):
    """Build one synthetic request record."""
    return {"decision": decision, "matched_rules": list(rules or []), "score": score,
            "inspection": extra.get("inspection", "complete"),
            "status": extra.get("status", 200), "set": set_name}


def _snapshot(requests, tag="aegis-waf:test", revision="a" * 40):
    """Build one valid detection snapshot."""
    return {"schema_version": detection_comparison.SCHEMA_VERSION,
            "generated_at": "2026-12-31T00:00:00Z",
            "image": {"tag": tag, "id": f"sha256:{tag}", "source_revision": revision},
            "data": {"corpus_sha256": "same", "heldout_sha256": {}},
            "requests": requests}


def _normal_result(result="pass"):
    """Build one normal-traffic image comparison result."""
    metrics = {}
    for metric, base, after in (("requests_per_second", 2000.0, 1900.0),
                                ("mean_ms", 1.2, 1.3), ("p50_ms", 1.0, 1.1),
                                ("p95_ms", 2.0, 2.2), ("p99_ms", 2.5, 2.8)):
        metrics[metric] = {"base": base, "after": after, "allowed": base * 1.5,
                           "change_percent": round((after - base) / base * 100.0, 2),
                           "regression": False}
    return {
        "result": result, "thresholds": {"slowdown": 0.5},
        "rows": [{"phase": "gateway_crs_baseline", "repeat": 0,
                  "workload": "tiny_get", "metrics": metrics}],
        "regressions": [] if result == "pass" else [{"phase": "gateway_crs_baseline",
                                                    "repeat": 0, "workload": "tiny_get",
                                                    "metric": "requests_per_second"}],
        "base": {"image": "aegis-waf:before", "image_id": "sha256:before",
                 "source_revision": "a" * 40},
        "after": {"image": "aegis-waf:after", "image_id": "sha256:after",
                  "source_revision": "b" * 40},
    }


def _traffic_result(hard_after=None, mark_after=None):
    """Build one traffic comparison document."""
    change = {"before": 0.2, "after": 0.21, "change_pct": 5.0}
    return {
        "mode": "short",
        "before": {"image": "aegis-waf:before", "image_id": "sha256:before",
                   "source_revision": "a" * 40, "baseline": "traffic_benchmark_baseline.json",
                   "host": {"cpu_model": "Test CPU", "available_cpus": 8, "platform": "Linux"}},
        "after": {"image": "aegis-waf:after", "image_id": "sha256:after",
                  "source_revision": "b" * 40, "baseline": "traffic_benchmark_baseline.json",
                  "host": {"cpu_model": "Test CPU", "available_cpus": 8, "platform": "Linux"}},
        "inspection": [{
            "variant": "bundled", "workload": "json_fields",
            "per_core_requests_per_second": dict(change),
            "p50_ms": {"before": 4783.085, "after": 4800.0, "change_pct": 0.35},
            "p99_ms": {"before": 5322.999, "after": 5300.0, "change_pct": -0.43},
            "allocated_bytes_per_request": {"before": 106992890.0, "after": 107000000.0,
                                            "change_pct": 0.01},
        }],
        "hostile": [{
            "id": "many_connections",
            "correct_ratio_during": {"before": 1.0, "after": 1.0, "change_pct": 0.0},
            "p99_ms_during": {"before": 14.958, "after": 15.1, "change_pct": 0.95},
            "recovery_seconds": {"before": 0.485, "after": 0.5, "change_pct": 3.09},
            "aegis_cpu_ms_per_attack_request": {"before": 2.131, "after": 2.2,
                                                "change_pct": 3.24},
            "aegis_cpu_ms_per_attack_kb": {"before": 17.7, "after": 18.0, "change_pct": 1.69},
            "peak_rss_mb": {"before": 239.9, "after": 241.0, "change_pct": 0.46},
            "uninspected": {"before": False, "after": False},
            "replica_crashed": {"before": False, "after": False},
        }],
        "grading": {
            "before": {"hard_failures": [], "mark_failures": []},
            "after": {"hard_failures": list(hard_after or []),
                      "mark_failures": list(mark_after or [])},
        },
    }


def _baseline():
    """Build the stored baseline subset the renderer reads."""
    return {
        "file": "traffic_benchmark_baseline.json",
        "date": "2026-12-30T23:55:29Z",
        "source_revision": "dba61e726a4531568b8c7b4a6b97867309c7f133",
        "inspection": {"reference_rows": [{
            "variant": "bundled", "workload": "json_fields",
            "per_core_requests_per_second": 0.2, "p50_ms": 4783.085,
            "p99_ms": 5322.999, "allocated_bytes_per_request": 106992890.0,
        }]},
        "hostile": {"baseline": {"p50_ms": 2.0, "p99_ms": 5.0}, "normal_ceiling_ms": 10.0},
    }


def _detection_pair():
    """Build two snapshots whose requests show a lost, a gained and a new detection."""
    before = _snapshot({
        "gotestwaf/secret-hash-one": _record("blocked", ["crs:942100"], 5, status=403,
                                             set_name="gotestwaf"),
        "gotestwaf/secret-hash-two": _record(set_name="gotestwaf"),
        "legit/legit-case-alpha": _record(),
        "heldout/heldout-case-beta": _record("blocked", ["crs:942100"], 5, status=403,
                                             set_name="heldout"),
    }, tag="aegis-waf:before")
    after = _snapshot({
        "gotestwaf/secret-hash-one": _record(set_name="gotestwaf"),
        "gotestwaf/secret-hash-two": _record("blocked", ["crs:942100"], 5, status=403,
                                             set_name="gotestwaf"),
        "legit/legit-case-alpha": _record("blocked", ["crs:941100"], 5, status=403),
        "heldout/heldout-case-beta": _record("blocked", ["crs:942100"], 5, status=403,
                                             set_name="heldout"),
    }, tag="aegis-waf:after", revision="b" * 40)
    return before, after


def _detection_result():
    """Return the comparison result and snapshots for the synthetic detection pair."""
    before, after = _detection_pair()
    result = detection_comparison.compare_snapshots(before, after)
    return result, before, after


def _collected(normal=None, traffic=None, detection=None, before=None, after=None):
    """Build one collected result the way the CLI assembles it."""
    if detection is None:
        detection, before, after = _detection_result()
    public = comparison.build_public_result(normal or _normal_result(),
                                            traffic or _traffic_result(),
                                            detection, _baseline())
    return {"public": public, "detection": detection,
            "before_snapshot": before, "after_snapshot": after}


def _passing_collected():
    """Build one collected result where both speed and detection pass."""
    before = _snapshot({"legit/a": _record()}, tag="aegis-waf:before")
    after = _snapshot({"legit/a": _record()}, tag="aegis-waf:after", revision="b" * 40)
    detection = detection_comparison.compare_snapshots(before, after)
    return _collected(detection=detection, before=before, after=after)


class PublicSectionsTest(unittest.TestCase):
    def test_sections_use_the_required_headings(self):
        rendered = comparison.render_sections(_collected()["public"])
        self.assertIn("## Speed, before and after", rendered)
        self.assertIn("## Detection for each request, before and after", rendered)
        self.assertEqual(rendered.count("## Speed, before and after"), 1)
        self.assertEqual(rendered.count("## Detection for each request, before and after"), 1)

    def test_speed_section_shows_each_family_with_baseline_and_both_builds(self):
        rendered = comparison.render_sections(_collected()["public"])
        self.assertIn("### Normal traffic", rendered)
        self.assertIn("tiny_get", rendered)
        self.assertIn("| 2000 | 1900 |", rendered)
        self.assertIn("### Inspection-heavy traffic", rendered)
        self.assertIn("0.2; 0.2 -> 0.21 (+5.0%)", rendered)
        self.assertIn("### Hostile traffic with normal visitors at the same time", rendered)
        self.assertIn("many_connections", rendered)
        self.assertIn("### Stored baseline comparison", rendered)
        self.assertIn("traffic_benchmark_baseline.json", rendered)
        self.assertIn("Before: 0 hard failures, 0 pass-mark failures", rendered)
        self.assertIn("After: 0 hard failures, 0 pass-mark failures", rendered)
        self.assertIn("Result: **PASS**", rendered)

    def test_speed_result_names_a_disturbed_measurement(self):
        normal = _normal_result()
        normal["result"] = "disturbed"
        normal["reason"] = "round 1 stayed disturbed after 3 attempts"
        normal["rows"] = []
        traffic = _traffic_result()
        public = comparison.build_public_result(normal, traffic, _detection_result()[0], _baseline())
        self.assertEqual(public["speed"]["result"], "fail")
        self.assertIn("normal traffic: measurement disturbed", public["speed"]["reasons"][0])
        rendered = comparison.render_sections(public)
        self.assertIn("Result: **DISTURBED**", rendered)

    def test_change_text_shows_median_ranges_when_present(self):
        entry = {"before": 2000.0, "after": 1900.0, "change_pct": -5.0,
                 "before_range": [1980.0, 2020.0], "after_range": [1880.0, 1920.0]}
        self.assertIn("2000 (1980.0-2020.0) -> 1900 (1880.0-1920.0) (-5.0%)",
                      comparison._change_text(entry))

    def test_sections_list_left_out_parts(self):
        normal = _normal_result()
        normal["left_out"] = [{"part": "dashboard_hashed_layout_check", "reason": "flat layout"}]
        traffic = _traffic_result()
        traffic["left_out"] = [{"part": "inspection variant all", "reason": "rule limit"}]
        before = _snapshot({"legit/a": _record()}, tag="aegis-waf:before")
        after = _snapshot({"legit/a": _record()}, tag="aegis-waf:after", revision="b" * 40)
        entry = [{"part": "heldout/css-stylesheets", "reason": "theme-css unsupported"}]
        before["left_out"] = entry
        after["left_out"] = entry
        detection = detection_comparison.compare_snapshots(before, after)
        public = comparison.build_public_result(normal, traffic, detection, _baseline())
        rendered = comparison.render_sections(public)
        self.assertEqual(rendered.count("### Left out (not counted as passed)"), 2)
        for part in ("dashboard_hashed_layout_check", "inspection variant all",
                     "heldout/css-stylesheets"):
            self.assertIn(part, rendered)
        public_json = json.dumps(public)
        self.assertIn("inspection variant all", public_json)

    def test_detection_section_names_no_case_and_lists_differences_anonymously(self):
        started = _collected()
        rendered = comparison.render_sections(started["public"])
        for name in ("secret-hash-one", "secret-hash-two", "legit-case-alpha",
                     "heldout-case-beta"):
            self.assertNotIn(name, rendered)
        self.assertIn("Requests compared: **4**", rendered)
        self.assertIn("differences: **3**", rendered)
        self.assertIn("Result: **FAIL**", rendered)
        self.assertIn("Attack (GoTestWAF)", rendered)
        self.assertIn("decision", rendered)
        self.assertIn("| 1 | Attack (GoTestWAF)", rendered)
        public_json = json.dumps(started["public"])
        for name in ("secret-hash-one", "secret-hash-two", "legit-case-alpha",
                     "heldout-case-beta"):
            self.assertNotIn(name, public_json)

    def test_private_listing_names_each_difference_in_the_same_order(self):
        detection, _, _ = _detection_result()
        rendered = comparison.render_private_differences(detection)
        self.assertIn("| 1 | gotestwaf/secret-hash-one |", rendered)
        self.assertIn("| 2 | gotestwaf/secret-hash-two |", rendered)
        self.assertIn("| 3 | legit/legit-case-alpha |", rendered)
        self.assertNotIn("heldout-case-beta", rendered)

    def test_full_case_listing_has_every_request_and_both_sides(self):
        detection, before, after = _detection_result()
        rendered = comparison.render_case_listing(before, after, detection)
        for name in ("gotestwaf/secret-hash-one", "gotestwaf/secret-hash-two",
                     "legit/legit-case-alpha", "heldout/heldout-case-beta"):
            self.assertIn(name, rendered)
        self.assertIn("decision=blocked", rendered)
        self.assertIn("decision=allowed", rendered)
        self.assertIn("decision, matched_rules, score", rendered)

    def test_result_fails_on_detection_difference_slowdown_or_baseline_failure(self):
        passing = _passing_collected()["public"]
        self.assertEqual(passing["result"], "pass")
        fast_detection = _detection_result()[0]
        slow = comparison.build_public_result(_normal_result("fail"), _traffic_result(),
                                              fast_detection, _baseline())
        self.assertEqual(slow["speed"]["result"], "fail")
        self.assertEqual(slow["result"], "fail")
        dirty = comparison.build_public_result(
            _normal_result(), _traffic_result(["a hard failure"], ["a pass-mark failure"]),
            fast_detection, _baseline())
        self.assertEqual(dirty["speed"]["result"], "fail")
        self.assertIn("After: 1 hard failures, 1 pass-mark failures",
                      comparison.render_sections(dirty))
        matching = _snapshot({"legit/a": _record()})
        clean_detection = detection_comparison.compare_snapshots(matching, matching)
        clean = comparison.build_public_result(_normal_result(), _traffic_result(),
                                               clean_detection, _baseline())
        self.assertEqual(clean["detection"]["result"], "pass")
        self.assertEqual(clean["result"], "pass")


class CliTest(unittest.TestCase):
    def test_components_pass_images_and_options_to_existing_scripts(self):
        parser = cli.build_parser()
        args = parser.parse_args(["--before-image", "aegis-waf:before",
                                  "--after-image", "aegis-waf:after",
                                  "--intended", "intended.txt", "--long",
                                  "--baseline", "marks.json"])
        out = Path("/tmp/inspection-out")
        normal = cli.normal_speed_component(args, out)
        traffic = cli.traffic_component(args, out)
        detection = cli.detection_component(args, out)
        self.assertIn("compare-speed-images.py", normal.argv[1])
        self.assertIn("--base-image", normal.argv)
        self.assertIn("--after", traffic.argv)
        self.assertIn("--long", traffic.argv)
        self.assertEqual(traffic.argv[traffic.argv.index("--baseline") + 1], "marks.json")
        self.assertIn("--before-image", detection.argv)
        self.assertEqual(detection.argv[detection.argv.index("--intended") + 1],
                         "intended.txt")

    def test_collect_results_assembles_all_three_tools(self):
        parser = cli.build_parser()
        args = parser.parse_args(["--before-image", "aegis-waf:before",
                                  "--after-image", "aegis-waf:after",
                                  "--out", "/tmp/inspection-out"])
        before, after = _detection_pair()
        detection = detection_comparison.compare_snapshots(before, after)
        reports = {"normal traffic comparison": _normal_result(),
                   "traffic comparison": _traffic_result(),
                   "detection comparison": detection}
        with mock.patch.object(cli, "shared_capabilities",
                               return_value=cli.Result(True, "/tmp/capabilities.json")), \
                mock.patch.object(cli, "run_component",
                               side_effect=lambda component, codes: cli.Result(
                                   True, reports[component.name])), \
                mock.patch.object(cli, "load_baseline",
                                  return_value=cli.Result(True, _baseline())), \
                mock.patch.object(cli, "load_snapshots",
                                  return_value=cli.Result(True, {"before": before,
                                                                 "after": after})):
            collected = cli.collect_results(args, Path("/tmp/inspection-out"))
        self.assertTrue(collected.status, collected.error)
        rendered = comparison.render_sections(collected.output["public"])
        self.assertIn("## Detection for each request, before and after", rendered)
        self.assertNotIn("secret-hash-one", rendered)

    def test_main_writes_sections_and_private_listing_with_exit_codes(self):
        started = _collected()
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "out"
            argv = ["--before-image", "aegis-waf:before",
                    "--after-image", "aegis-waf:after", "--out", str(out)]
            with mock.patch.object(cli, "collect_results",
                                   return_value=cli.Result(True, started)), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv), 1)
            sections = (out / "inspection-comparison.md").read_text(encoding="utf-8")
            self.assertIn("## Speed, before and after", sections)
            self.assertIn("## Detection for each request, before and after", sections)
            self.assertNotIn("secret-hash-one", sections)
            self.assertNotIn("secret-hash-one",
                             (out / "inspection-comparison.json").read_text(encoding="utf-8"))
            differences = (out / "inspection-differences.md").read_text(encoding="utf-8")
            self.assertIn("gotestwaf/secret-hash-one", differences)
            cases = (out / "inspection-cases.md").read_text(encoding="utf-8")
            self.assertIn("heldout/heldout-case-beta", cases)
            passing = _passing_collected()
            with mock.patch.object(cli, "collect_results",
                                   return_value=cli.Result(True, passing)), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv), 0)
            with mock.patch.object(cli, "collect_results",
                                   return_value=cli.Result(False, None, "setup failed")), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(argv), 2)

    def test_bare_invocation_and_missing_image_print_help_and_fail(self):
        script = str(TESTS / "compare-inspection-change.py")
        completed = subprocess.run([sys.executable, script], capture_output=True,
                                   text=True, check=False, timeout=30)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("Compare an inspection change", completed.stdout)
        missing = subprocess.run([sys.executable, script, "--before-image", "a"],
                                 capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("--after-image", missing.stderr)

    def test_missing_intended_file_is_a_usage_error(self):
        script = str(TESTS / "compare-inspection-change.py")
        completed = subprocess.run(
            [sys.executable, script, "--before-image", "a", "--after-image", "b",
             "--intended", "/nonexistent/intended.txt"],
            capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("intended", completed.stderr)

    def test_run_component_loads_report_and_handles_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report.json"
            writer = f"import json,sys; open(sys.argv[1], 'w').write(json.dumps({{'ok': True}}))"
            ok = cli.Component("test", [sys.executable, "-c", writer, str(report)],
                               root / "ok.log", report, 30)
            loaded = cli.run_component(ok, (0, 1))
            self.assertTrue(loaded.status, loaded.error)
            self.assertEqual(loaded.output["ok"], True)

            failing = cli.Component("failing", [sys.executable, "-c", "import sys; sys.exit(1)"],
                                    root / "fail.log", root / "missing.json", 30)
            refused = cli.run_component(failing, (0,))
            self.assertFalse(refused.status)
            self.assertIn("exited 1", refused.error)
            allowed = cli.run_component(failing, (0, 1))
            self.assertFalse(allowed.status)
            self.assertIn("cannot read", allowed.error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
