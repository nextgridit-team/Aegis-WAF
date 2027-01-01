#!/usr/bin/env python3
"""Self-test for paced speed measurement rounds and disturbance detection (#1340).

Runs without Docker, Go or network: synthetic measurements exercise the
calculation for a quiet run, a disturbed round that is repeated, a run that
stays disturbed, and a true 15 percent slowdown, plus the median/range helpers,
control parsing and host-load recording.
"""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import time
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import speed_rounds  # noqa: E402


def _load_module(name: str, path: Path):
    """Load one module from an explicit path."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


comparison = _load_module("image_speed_comparison", TESTS / "image_speed_comparison.py")


def _measurement(control: float, rate: float = 2000.0, load: float = 1.0):
    """Build one synthetic measurement with a valid speed report."""
    report = {
        "image": "aegis-waf:test", "image_id": "sha256:test",
        "phases": [{
            "name": "direct_upstream", "repeat": 0,
            "workloads": {"tiny_get": {
                "workload": "tiny_get", "requests": 100, "concurrency": 1, "seconds": 1.0,
                "requests_per_second": rate, "mean_ms": 1.0, "p50_ms": 1.0,
                "p95_ms": 2.0, "p99_ms": 2.5}},
        }],
    }
    return speed_rounds.Measurement(
        control,
        {"available": True, "load_1m_median": load, "load_1m_max": load,
         "cpu_busy_percent": 20.0},
        report)


class CalculationTest(unittest.TestCase):
    """The four calculation cases the issue names."""

    def test_quiet_run_passes_with_three_pairs_and_alternating_order(self):
        calls = []

        def measure(side, pair_index, attempt):
            calls.append(side)
            return speed_rounds.Result(True, _measurement(30000.0), None)

        paced = speed_rounds.run_paced_rounds(measure)
        self.assertTrue(paced.status, paced.error)
        self.assertFalse(paced.output["disturbed"])
        self.assertEqual(calls, ["before", "after", "after", "before", "before", "after"])
        self.assertEqual(len(paced.output["rounds"]), 3)
        self.assertEqual(len(paced.output["attempts"]), 3)
        base_reports = [entry["before"].report for entry in paced.output["rounds"]]
        after_reports = [entry["after"].report for entry in paced.output["rounds"]]
        compared = comparison.compare_report_series(
            base_reports, after_reports, comparison.Thresholds())
        self.assertEqual(compared.output["result"], "pass")
        self.assertEqual(compared.output["rows"][0]["metrics"]["requests_per_second"]["base_range"],
                         [2000.0, 2000.0])

    def test_disturbed_round_is_repeated(self):
        controls = iter([100.0, 125.0, 100.0, 102.0, 100.0, 100.0, 100.0, 100.0])

        def measure(side, pair_index, attempt):
            return speed_rounds.Result(True, _measurement(next(controls)), None)

        paced = speed_rounds.run_paced_rounds(measure)
        self.assertTrue(paced.status, paced.error)
        self.assertFalse(paced.output["disturbed"])
        self.assertEqual(paced.output["attempts"][0]["accepted"], False)
        self.assertIn("between the two halves", paced.output["attempts"][0]["reason"])
        self.assertEqual(paced.output["attempts"][1]["accepted"], True)
        self.assertEqual(paced.output["attempts"][1]["attempt"], 2)
        self.assertEqual(len(paced.output["rounds"]), 3)

    def test_run_that_stays_disturbed_ends_disturbed(self):
        def measure(side, pair_index, attempt):
            control = 100.0 if side == "before" else 140.0
            return speed_rounds.Result(True, _measurement(control), None)

        paced = speed_rounds.run_paced_rounds(measure)
        self.assertTrue(paced.status, paced.error)
        self.assertTrue(paced.output["disturbed"])
        self.assertIn("stayed disturbed after 3 attempts", paced.output["reason"])
        self.assertEqual(paced.output["rounds"], [])
        self.assertEqual(len(paced.output["attempts"]), 3)

    def test_true_slowdown_of_15_percent_fails(self):
        base = [_measurement(30000.0, rate=rate).report for rate in (1990.0, 2000.0, 2010.0)]
        after = [_measurement(30000.0, rate=rate).report for rate in (1690.0, 1700.0, 1710.0)]
        compared = comparison.compare_report_series(
            base, after, comparison.Thresholds(slowdown=0.10))
        self.assertTrue(compared.status, compared.error)
        self.assertEqual(compared.output["result"], "fail")
        record = compared.output["rows"][0]["metrics"]["requests_per_second"]
        self.assertEqual(record["base"], 2000.0)
        self.assertEqual(record["after"], 1700.0)
        self.assertEqual(record["base_range"], [1990.0, 2010.0])
        self.assertEqual(record["after_range"], [1690.0, 1710.0])
        self.assertAlmostEqual(record["change_percent"], -15.0)
        self.assertTrue(record["regression"])


class StatisticsTest(unittest.TestCase):
    def test_median_range_and_summary(self):
        self.assertEqual(speed_rounds.median([3.0, 1.0, 2.0]), 2.0)
        self.assertEqual(speed_rounds.median([1.0, 2.0, 3.0, 4.0]), 2.5)
        self.assertEqual(speed_rounds.value_range([3.0, 1.0, 2.0]), (1.0, 3.0))
        self.assertEqual(speed_rounds.summarize([3.0, 1.0, 2.0]),
                         {"median": 2.0, "min": 1.0, "max": 3.0})
        with self.assertRaises(ValueError):
            speed_rounds.median([])
        with self.assertRaises(ValueError):
            speed_rounds.summarize([1.0, -2.0])

    def test_measurement_order_alternates_and_needs_three_pairs(self):
        self.assertEqual(speed_rounds.measurement_order(3),
                         ["before", "after", "after", "before", "before", "after"])
        self.assertEqual(speed_rounds.measurement_order(4)[-2:], ["after", "before"])
        with self.assertRaises(ValueError):
            speed_rounds.measurement_order(2)

    def test_control_movement_and_disturbance(self):
        self.assertFalse(speed_rounds.control_moved(100.0, 110.0))
        self.assertTrue(speed_rounds.control_moved(100.0, 110.01))
        self.assertIsNone(speed_rounds.round_disturbance([100.0, 110.0], None))
        self.assertIn("between the two halves",
                      speed_rounds.round_disturbance([100.0, 111.0], None))
        self.assertIn("earlier rounds",
                      speed_rounds.round_disturbance([100.0, 100.0], 120.0))
        with self.assertRaises(ValueError):
            speed_rounds.round_disturbance([100.0], None)


class ControlAndLoadTest(unittest.TestCase):
    def test_direct_upstream_control_sums_rates(self):
        report = {"phases": [{"name": "direct_upstream", "workloads": {
            "tiny_get": {"requests_per_second": 100.0},
            "page_get": {"requests_per_second": 50.0}}}]}
        control = speed_rounds.direct_upstream_control(report)
        self.assertTrue(control.status, control.error)
        self.assertEqual(control.output, 150.0)
        self.assertFalse(speed_rounds.direct_upstream_control({"phases": []}).status)

    def test_parse_load_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "loadavg").write_text("1.50 0.75 0.25 2/100 12345\n", encoding="utf-8")
            (root / "stat").write_text("cpu  100 0 100 800 0 0 0\ncpu0 1 2 3 4\n", encoding="utf-8")
            snapshot = speed_rounds.read_load_snapshot(root)
        self.assertTrue(snapshot.status, snapshot.error)
        data = snapshot.output
        self.assertEqual(data["load_1m"], 1.5)
        self.assertEqual(data["load_5m"], 0.75)
        self.assertEqual(data["load_15m"], 0.25)
        self.assertEqual(data["running"], 2.0)
        self.assertEqual(data["total_processes"], 100.0)
        self.assertEqual(data["total"], 1000.0)
        self.assertEqual(data["idle"], 800.0)

    def test_summarize_load_reports_busy_percent(self):
        samples = [
            {"load_1m": 1.0, "load_5m": 0.5, "load_15m": 0.2, "running": 1.0,
             "total": 1000.0, "idle": 800.0},
            {"load_1m": 2.0, "load_5m": 0.7, "load_15m": 0.3, "running": 3.0,
             "total": 1100.0, "idle": 850.0},
            {"load_1m": 1.5, "load_5m": 0.6, "load_15m": 0.25, "running": 2.0,
             "total": 1200.0, "idle": 900.0},
        ]
        summary = speed_rounds.summarize_load(samples)
        self.assertTrue(summary["available"])
        self.assertEqual(summary["samples"], 3)
        self.assertEqual(summary["load_1m_median"], 1.5)
        self.assertEqual(summary["load_1m_max"], 2.0)
        self.assertEqual(summary["load_1m_start"], 1.0)
        self.assertEqual(summary["load_1m_end"], 1.5)
        self.assertEqual(summary["cpu_busy_percent"], 50.0)
        self.assertEqual(speed_rounds.summarize_load([]),
                         {"available": False, "samples": 0})

    def test_load_sampler_collects_from_proc_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "loadavg").write_text("1.00 0.50 0.25 1/50 100\n", encoding="utf-8")
            (root / "stat").write_text("cpu  10 0 10 80 0 0 0\n", encoding="utf-8")
            sampler = speed_rounds.LoadSampler(interval=0.01, root=root)
            sampler.start()
            time.sleep(0.05)
            summary = sampler.stop()
        self.assertTrue(summary["available"])
        self.assertGreaterEqual(summary["samples"], 1)

    def test_fixed_computation_and_control_summary(self):
        rate = speed_rounds.fixed_computation(rounds=100)
        self.assertGreater(rate, 0)
        summary = speed_rounds.summarize_control([100.0, 101.0, 102.0])
        self.assertEqual(summary["median"], 101.0)
        self.assertEqual(summary["min"], 100.0)
        self.assertEqual(summary["max"], 102.0)
        self.assertEqual(summary["samples"], 3)
        with self.assertRaises(ValueError):
            speed_rounds.summarize_control([])

    def test_markdown_rows_show_acceptance_control_and_load(self):
        rows = speed_rounds.round_markdown_rows([
            {"pair": 1, "attempt": 1, "order": ["before", "after"], "accepted": False,
             "control": 112.5,
             "load": {"before": {"available": True, "load_1m_median": 1.0,
                                 "load_1m_max": 1.5, "cpu_busy_percent": 30.0},
                      "after": {"available": False}}},
        ])
        self.assertIn("| 1 | 1 | before/after | no | 112.5 |", rows[0])
        self.assertIn("before 1.0/1.5 (30.0% busy)", rows[0])


if __name__ == "__main__":
    unittest.main()
