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

import speed_rounds  # noqa: E402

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


def direct_upstream_report(rate=30000.0, phase_rate=2000.0):
    """Build one valid report with a direct-upstream control phase."""
    return report(phases=[
        {"name": "direct_upstream", "repeat": 0,
         "workloads": {"tiny_get": measurement(rate=rate)}},
        {"name": "gateway_crs_baseline", "repeat": 0,
         "workloads": {"tiny_get": measurement(rate=phase_rate)}},
    ])


def load_summary(load=1.0):
    """Build one host load summary like LoadSampler records."""
    return {"available": True, "samples": 4, "load_1m_median": load,
            "load_1m_max": load + 0.2, "load_1m_start": load, "load_1m_end": load,
            "load_5m_median": load, "load_15m_median": load,
            "running_processes_max": 3.0, "cpu_busy_percent": 25.0}


def paced_measurement(report_obj, control=30000.0, load=1.0):
    """Build one Measurement for a paced comparison round."""
    return speed_rounds.Measurement(control, load_summary(load), report_obj)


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

    def test_report_series_compares_medians_and_shows_ranges(self):
        base_reports = [
            report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                            "workloads": {"tiny_get": measurement(rate=rate)}}])
            for rate in (1990.0, 2000.0, 2010.0)]
        after_reports = [
            report(phases=[{"name": "gateway_crs_baseline", "repeat": 0,
                            "workloads": {"tiny_get": measurement(rate=rate)}}])
            for rate in (1690.0, 1700.0, 1710.0)]
        compared = comparison.compare_report_series(
            base_reports, after_reports, comparison.Thresholds(slowdown=0.10))
        self.assertTrue(compared.status, compared.error)
        self.assertEqual(compared.output["result"], "fail")
        record = compared.output["rows"][0]["metrics"]["requests_per_second"]
        self.assertEqual(record["base"], 2000.0)
        self.assertEqual(record["after"], 1700.0)
        self.assertEqual(record["base_range"], [1990.0, 2010.0])
        self.assertEqual(record["after_range"], [1690.0, 1710.0])
        self.assertAlmostEqual(record["change_percent"], -15.0)
        result = compared.output
        result["base"] = {"image": "aegis-waf:base", "image_id": "sha256:base", "source_revision": "a" * 40}
        result["after"] = {"image": "aegis-waf:after", "image_id": "sha256:after", "source_revision": "b" * 40}
        markdown = comparison.render_markdown(result)
        self.assertIn("2000.0 (1990.0-2010.0)", markdown)
        self.assertIn("1700.0 (1690.0-1710.0)", markdown)

    def test_series_refuses_mismatched_sets_within_a_side(self):
        other = report(phases=[{"name": "gateway_crs_baseline", "repeat": 1,
                                "workloads": {"tiny_get": measurement()}}])
        compared = comparison.compare_report_series(
            [report(), other], [report(), report()], comparison.Thresholds())
        self.assertFalse(compared.status)
        self.assertIn("phase sets differ between base rounds", compared.error)


class PacedComparisonTest(unittest.TestCase):
    def test_quiet_series_passes_and_reports_rounds_and_load(self):
        reports = [direct_upstream_report(phase_rate=rate) for rate in (2000.0, 2010.0, 1990.0)]
        calls = []

        def measure(side, pair_index, attempt):
            calls.append(side)
            index = calls.count(side) - 1
            return speed_rounds.Result(True, paced_measurement(reports[index], load=1.5), None)

        paced = speed_rounds.run_paced_rounds(measure)
        self.assertTrue(paced.status, paced.error)
        self.assertFalse(paced.output["disturbed"])
        self.assertEqual(calls, ["before", "after", "after", "before", "before", "after"])
        base_reports = [entry["before"].report for entry in paced.output["rounds"]]
        after_reports = [entry["after"].report for entry in paced.output["rounds"]]
        compared = comparison.compare_report_series(
            base_reports, after_reports, comparison.Thresholds())
        self.assertEqual(compared.output["result"], "pass")
        result = {**compared.output, **speed_rounds.round_summaries(paced.output)}
        markdown = comparison.render_markdown(result)
        self.assertIn("Rounds (control and host load", markdown)
        self.assertIn("1.5/1.7 (25.0% busy)", markdown)

    def test_disturbed_round_is_repeated_then_accepted(self):
        controls = iter([100.0, 125.0, 100.0, 101.0, 100.0, 100.0, 100.0, 100.0])

        def measure(side, pair_index, attempt):
            return speed_rounds.Result(
                True, paced_measurement(report(), control=next(controls)), None)

        paced = speed_rounds.run_paced_rounds(measure)
        self.assertTrue(paced.status, paced.error)
        self.assertFalse(paced.output["disturbed"])
        self.assertEqual(len(paced.output["rounds"]), 3)
        self.assertEqual(len(paced.output["attempts"]), 4)
        rejected = paced.output["attempts"][0]
        self.assertFalse(rejected["accepted"])
        self.assertIn("between the two halves", rejected["reason"])
        self.assertEqual(paced.output["attempts"][1]["pair"], 1)
        self.assertEqual(paced.output["attempts"][1]["attempt"], 2)

    def test_run_that_stays_disturbed_ends_disturbed(self):
        def measure(side, pair_index, attempt):
            control = 100.0 if side == "before" else 140.0
            return speed_rounds.Result(True, paced_measurement(report(), control=control), None)

        paced = speed_rounds.run_paced_rounds(measure)
        self.assertTrue(paced.status, paced.error)
        self.assertTrue(paced.output["disturbed"])
        self.assertIn("stayed disturbed after 3 attempts", paced.output["reason"])
        self.assertEqual(paced.output["rounds"], [])
        self.assertEqual(len(paced.output["attempts"]), 3)
        result = {
            **speed_rounds.round_summaries(paced.output),
            "result": "disturbed",
            "thresholds": {"slowdown": 0.5},
            "rows": [], "regressions": [], "left_out": [],
        }
        markdown = comparison.render_markdown(result)
        self.assertIn("DISTURBED", markdown)
        self.assertIn("stayed disturbed", markdown)
        self.assertEqual(cli.exit_code_for_result(result), 3)

    def test_control_boundary_is_ten_percent(self):
        self.assertFalse(speed_rounds.control_moved(100.0, 110.0))
        self.assertTrue(speed_rounds.control_moved(100.0, 110.01))
        self.assertIsNone(speed_rounds.round_disturbance([100.0, 110.0], None))
        self.assertIn("control moved", speed_rounds.round_disturbance([100.0, 111.0], None))
        self.assertIn("earlier rounds", speed_rounds.round_disturbance([100.0, 100.0], 120.0))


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
        base_report = direct_upstream_report(phase_rate=2000.0)
        slow_report = direct_upstream_report(phase_rate=100.0)
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "out"
            argv = ["--base-image", "aegis-waf:base", "--after-image", "aegis-waf:after", "--out", str(out)]
            calls = []

            def measure(image, work, side, caps=None):
                calls.append(side)
                report_obj = base_report if side == "before" else slow_report
                return cli.Result(True, paced_measurement(report_obj), None)

            patches = [
                mock.patch.object(cli, "require_clean_tree", return_value=cli.Result(True)),
                mock.patch.object(cli, "image_present", return_value=cli.Result(True)),
                mock.patch.object(cli, "shared_capabilities", return_value=cli.Result(True, None)),
                mock.patch.object(cli, "measure_image", side_effect=measure),
            ]
            with patches[0], patches[1], patches[2], patches[3], contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv), 1)
            self.assertEqual(calls, ["before", "after", "after", "before", "before", "after"])
            saved = json.loads((out / "image-speed-comparison.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["result"], "fail")
            self.assertEqual(saved["base"]["image"], "aegis-waf:base")
            self.assertEqual(len(saved["rounds"]), 3)
            self.assertTrue((out / "image-speed-comparison.md").is_file())
            with patches[0], patches[1], patches[2], mock.patch.object(
                    cli, "measure_image", return_value=cli.Result(True, paced_measurement(base_report))), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv), 0)
            disturbed = mock.patch.object(
                cli, "measure_image",
                side_effect=lambda image, work, side, caps=None: cli.Result(
                    True, paced_measurement(base_report, control=100.0 if side == "before" else 130.0), None))
            disturbed_out = Path(temp) / "disturbed"
            disturbed_argv = ["--base-image", "aegis-waf:base", "--after-image", "aegis-waf:after",
                              "--out", str(disturbed_out)]
            with patches[0], patches[1], patches[2], disturbed, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(disturbed_argv), 3)
            saved = json.loads((disturbed_out / "image-speed-comparison.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["result"], "disturbed")
            self.assertTrue(saved["reason"])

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