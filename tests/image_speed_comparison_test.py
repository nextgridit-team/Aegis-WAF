#!/usr/bin/env python3
"""Self-test for the image speed comparison library and CLI (issue #1240).

Runs without Docker, Go or network: synthetic container speed reports exercise
report validation, phase and workload comparison, the pass/fail margins and
the Markdown renderer, and the CLI usage and orchestration paths.
"""
import importlib.util
import contextlib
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

MODULE = TESTS / "image_speed_comparison.py"
spec = importlib.util.spec_from_file_location("image_speed_comparison", MODULE)
assert spec is not None and spec.loader is not None
comparison = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = comparison
spec.loader.exec_module(comparison)

CLI_SPEC = importlib.util.spec_from_file_location("compare_speed_images", TESTS / "compare-speed-images.py")
assert CLI_SPEC is not None and CLI_SPEC.loader is not None
cli = importlib.util.module_from_spec(CLI_SPEC)
sys.modules[CLI_SPEC.name] = cli
CLI_SPEC.loader.exec_module(cli)


def measurement(workload="tiny_get", rate=2000.0, **overrides):
    """Build one valid container speed measurement with optional field overrides."""
    values = {
        "workload": workload, "requests": 16000, "concurrency": 16, "seconds": 8.0,
        "requests_per_second": rate, "mean_ms": 1.2, "p50_ms": 1.0, "p95_ms": 2.0, "p99_ms": 2.5,
    }
    values.update(overrides)
    return values


def report(phases=None):
    """Build one valid container speed report."""
    if phases is None:
        phases = [{"name": "gateway_crs_baseline", "repeat": 0,
                   "workloads": {"tiny_get": measurement()}}]
    return {"image": "aegis-waf:test", "image_id": "sha256:test", "phases": phases}


class ValidationTest(unittest.TestCase):
    def test_valid_report_passes(self):
        checked = comparison.validate_report(report())
        self.assertTrue(checked.status, checked.error)

    def test_invalid_reports_are_refused(self):
        self.assertFalse(comparison.validate_report([]).status)
        self.assertFalse(comparison.validate_report({"phases": []}).status)
        self.assertFalse(comparison.validate_report({"phases": [{"name": "", "workloads": {}}]}).status)
        bad_metric = report()
        bad_metric["phases"][0]["workloads"]["tiny_get"]["p50_ms"] = 0
        self.assertFalse(comparison.validate_report(bad_metric).status)
        missing = report()
        del missing["phases"][0]["workloads"]["tiny_get"]["p99_ms"]
        self.assertFalse(comparison.validate_report(missing).status)
        duplicate = report(phases=[
            {"name": "gateway_crs_baseline", "repeat": 0, "workloads": {"tiny_get": measurement()}},
            {"name": "gateway_crs_baseline", "repeat": 0, "workloads": {"tiny_get": measurement()}},
        ])
        self.assertFalse(comparison.validate_report(duplicate).status)


class ComparisonTest(unittest.TestCase):
    def test_matching_reports_pass(self):
        compared = comparison.compare_reports(report(), report(), comparison.Thresholds())
        self.assertTrue(compared.status, compared.error)
        self.assertEqual(compared.output["result"], "pass")
        self.assertEqual(compared.output["regressions"], [])
        self.assertEqual(len(compared.output["rows"]), 1)
        self.assertEqual(sorted(compared.output["rows"][0]["metrics"]), sorted(comparison.METRICS))

    def test_throughput_drop_fails_at_the_boundary(self):
        base = report()
        at_limit = report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                                   "workloads": {"tiny_get": measurement(rate=1500.0)}}])
        thresholds = comparison.Thresholds(slowdown=0.25)
        self.assertEqual(comparison.compare_reports(base, at_limit, thresholds).output["result"], "pass")
        beyond = report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                                 "workloads": {"tiny_get": measurement(rate=1499.9)}}])
        compared = comparison.compare_reports(base, beyond, thresholds)
        self.assertEqual(compared.output["result"], "fail")
        metrics = {row["metric"] for row in compared.output["regressions"]}
        self.assertEqual(metrics, {"requests_per_second"})

    def test_latency_growth_fails_at_the_boundary(self):
        base = report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                               "workloads": {"tiny_get": measurement(p50_ms=2.0)}}])
        at_limit = report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                                   "workloads": {"tiny_get": measurement(p50_ms=3.0)}}])
        thresholds = comparison.Thresholds(slowdown=0.50)
        self.assertEqual(comparison.compare_reports(base, at_limit, thresholds).output["result"], "pass")
        beyond = report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                                 "workloads": {"tiny_get": measurement(p50_ms=3.01)}}])
        compared = comparison.compare_reports(base, beyond, thresholds)
        self.assertEqual(compared.output["result"], "fail")
        metrics = {row["metric"] for row in compared.output["regressions"]}
        self.assertEqual(metrics, {"p50_ms"})

    def test_left_out_parts_must_match_and_are_rendered(self):
        entry = {"part": "gateway_contract_observe",
                 "reason": "the image does not support the API contract enforcement switch"}
        base, after = report(), report()
        base["left_out"] = [entry]
        after["left_out"] = [entry]
        compared = comparison.compare_reports(base, after, comparison.Thresholds())
        self.assertTrue(compared.status, compared.error)
        self.assertEqual(compared.output["left_out"], [entry])
        result = compared.output
        result["base"] = {"image": "aegis-waf:base", "image_id": "sha256:base", "source_revision": "a" * 40}
        result["after"] = {"image": "aegis-waf:after", "image_id": "sha256:after", "source_revision": "b" * 40}
        markdown = comparison.render_markdown(result)
        self.assertIn("Left out (not counted as passed)", markdown)
        self.assertIn("gateway_contract_observe", markdown)
        mismatched = report()
        failed = comparison.compare_reports(base, mismatched, comparison.Thresholds())
        self.assertFalse(failed.status)
        self.assertIn("left out parts differ", failed.error)

    def test_phase_sets_must_match(self):
        after = report(phases=[{"name": "gateway_crs_baseline", "repeat": 1,
                                "workloads": {"tiny_get": measurement()}}])
        compared = comparison.compare_reports(report(), after, comparison.Thresholds())
        self.assertFalse(compared.status)
        self.assertIn("phase sets differ", compared.error)
        self.assertIn("gateway_crs_baseline", compared.error)

    def test_negative_slowdown_is_refused(self):
        with self.assertRaises(ValueError):
            comparison.compare_metric(comparison.THROUGHPUT_METRIC, 2000.0, 2000.0, -0.1)

    def test_markdown_lists_result_and_regressions(self):
        base = report()
        after = report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                                "workloads": {"tiny_get": measurement(rate=500.0)}}])
        result = comparison.compare_reports(base, after, comparison.Thresholds()).output
        result["base"] = {"image": "aegis-waf:base", "image_id": "sha256:base", "source_revision": "a" * 40}
        result["after"] = {"image": "aegis-waf:after", "image_id": "sha256:after", "source_revision": "b" * 40}
        markdown = comparison.render_markdown(result)
        self.assertIn("FAIL", markdown)
        self.assertIn("aegis-waf:base", markdown)
        self.assertIn("requests_per_second", markdown)
        self.assertIn("Clear slowdowns", markdown)


class CliTest(unittest.TestCase):
    def test_load_report_refuses_missing_and_invalid_files(self):
        with tempfile.TemporaryDirectory() as temp:
            missing = cli.load_report(Path(temp) / "missing.json")
            self.assertFalse(missing.status)
            invalid = Path(temp) / "invalid.json"
            invalid.write_text("{not json", encoding="utf-8")
            self.assertFalse(cli.load_report(invalid).status)
            wrong = Path(temp) / "wrong.json"
            wrong.write_text(json.dumps({"phases": []}), encoding="utf-8")
            self.assertFalse(cli.load_report(wrong).status)

    def test_main_writes_outputs_and_exit_codes(self):
        base_report = report()
        slow_report = report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                                      "workloads": {"tiny_get": measurement(rate=100.0)}}])
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "out"
            argv = ["--base-image", "aegis-waf:base", "--after-image", "aegis-waf:after", "--out", str(out)]
            patches = [
                mock.patch.object(cli, "require_clean_tree", return_value=cli.Result(True)),
                mock.patch.object(cli, "image_present", return_value=cli.Result(True)),
                mock.patch.object(cli, "shared_capabilities", return_value=cli.Result(True, None)),
                mock.patch.object(cli, "measure_image", side_effect=lambda image, work, side, caps=None: cli.Result(
                    True, base_report if side == "base" else slow_report)),
            ]
            with patches[0], patches[1], patches[2], patches[3], contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv), 1)
            saved = json.loads((out / "image-speed-comparison.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["result"], "fail")
            self.assertEqual(saved["base"]["image"], "aegis-waf:base")
            self.assertTrue((out / "image-speed-comparison.md").is_file())
            with patches[0], patches[1], patches[2], mock.patch.object(
                    cli, "measure_image", return_value=cli.Result(True, base_report)), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv), 0)

    def test_bare_invocation_prints_help_and_fails(self):
        completed = subprocess.run([sys.executable, str(TESTS / "compare-speed-images.py")],
                                   capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("Compare normal-request speed between two Aegis images", completed.stdout)

    def test_bad_slowdown_is_a_usage_error(self):
        completed = subprocess.run([sys.executable, str(TESTS / "compare-speed-images.py"),
                                    "--base-image", "a", "--after-image", "b", "--slowdown-percent", "0"],
                                   capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("positive number", completed.stderr)


if __name__ == "__main__":
    unittest.main()