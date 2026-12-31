#!/usr/bin/env python3
"""Self-test for the speed comparison library and CLI (issue #1240).

Runs without Docker, Go or network: synthetic Go benchmark output exercises the
parser, the metric medians, the pass/fail margins and the Markdown renderer.
"""
import importlib.util
import subprocess
import sys
import time
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

MODULE_COMPARISON = TESTS / "speed_comparison.py"
spec = importlib.util.spec_from_file_location("speed_comparison", MODULE_COMPARISON)
assert spec is not None and spec.loader is not None
comparison = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = comparison
spec.loader.exec_module(comparison)

CLI_SPEC = importlib.util.spec_from_file_location("compare_speed", TESTS / "compare-speed.py")
assert CLI_SPEC is not None and CLI_SPEC.loader is not None
cli = importlib.util.module_from_spec(CLI_SPEC)
sys.modules[CLI_SPEC.name] = cli
CLI_SPEC.loader.exec_module(cli)


def bench_output(ns_values, byte_values, alloc_values):
    """Build Go benchmark output lines for one workload across repetitions."""
    lines = ["goos: linux", "goarch: amd64"]
    for index, (ns, size, allocs) in enumerate(zip(ns_values, byte_values, alloc_values)):
        lines.append(
            f"BenchmarkNormalRequests/tiny_get-32\t     812\t   {ns} ns/op\t"
            f"   {allocs} allocs/op\t   {size} B/op\t   {round(1e9 / ns, 1)} req/s"
        )
    lines.append("PASS")
    return "\n".join(lines) + "\n"


def parse_runs(ns_values, byte_values, alloc_values):
    parsed = comparison.parse_benchmark_output(bench_output(ns_values, byte_values, alloc_values))
    assert parsed.status, parsed.error
    return parsed.output


class ParserTest(unittest.TestCase):
    def test_parses_go_benchmark_lines(self):
        runs = parse_runs([400000, 402000], [110000, 110000], [1810, 1810])
        name = "BenchmarkNormalRequests/tiny_get"
        self.assertIn(name, runs)
        self.assertEqual(runs[name]["ns/op"], [400000.0, 402000.0])
        self.assertEqual(runs[name]["B/op"], [110000.0, 110000.0])
        self.assertEqual(runs[name]["allocs/op"], [1810.0, 1810.0])

    def test_rejects_output_without_benchmarks(self):
        parsed = comparison.parse_benchmark_output("PASS\nok package 1.2s\n")
        self.assertFalse(parsed.status)

    def test_rejects_missing_required_metric(self):
        parsed = comparison.parse_benchmark_output(
            "BenchmarkNormalRequests/tiny_get-32 10 400000 ns/op\nPASS\n")
        self.assertFalse(parsed.status)
        self.assertIn("B/op", parsed.error)

    def test_median_handles_odd_and_even_lists(self):
        self.assertEqual(comparison.median([3.0, 1.0, 2.0]), 2.0)
        self.assertEqual(comparison.median([4.0, 1.0, 3.0, 2.0]), 2.5)

    def test_merge_benchmark_runs_extends_lists_without_mutating(self):
        first = parse_runs([400000], [110000], [1810])
        second = parse_runs([410000], [115000], [1820])
        merged = comparison.merge_benchmark_runs(first, second)
        name = "BenchmarkNormalRequests/tiny_get"
        self.assertEqual(merged[name]["ns/op"], [400000.0, 410000.0])
        self.assertEqual(len(first[name]["ns/op"]), 1)


class ComparisonTest(unittest.TestCase):
    def test_matching_runs_pass(self):
        base = parse_runs([400000, 400000], [110000, 110000], [1810, 1810])
        head = parse_runs([405000, 405000], [112000, 112000], [1830, 1830])
        compared = comparison.compare_runs(base, head, comparison.Thresholds())
        self.assertTrue(compared.status, compared.error)
        self.assertEqual(compared.output["result"], "pass")
        self.assertEqual(compared.output["regressions"], [])

    def test_allocation_bytes_regression_fails(self):
        base = parse_runs([400000], [110000], [1810])
        head = parse_runs([400000], [120000], [1810])
        compared = comparison.compare_runs(base, head, comparison.Thresholds())
        self.assertEqual(compared.output["result"], "fail")
        metrics = {row["metric"] for row in compared.output["regressions"]}
        self.assertEqual(metrics, {"B/op"})

    def test_allocation_count_regression_fails(self):
        base = parse_runs([400000], [110000], [1800])
        head = parse_runs([400000], [110000], [1950])
        compared = comparison.compare_runs(base, head, comparison.Thresholds())
        self.assertEqual(compared.output["result"], "fail")
        metrics = {row["metric"] for row in compared.output["regressions"]}
        self.assertEqual(metrics, {"allocs/op"})

    def test_time_margin_is_wide(self):
        base = parse_runs([400000], [110000], [1810])
        head = parse_runs([520000], [110000], [1810])
        compared = comparison.compare_runs(base, head, comparison.Thresholds())
        self.assertEqual(compared.output["result"], "pass")

    def test_clear_time_regression_fails(self):
        base = parse_runs([400000], [110000], [1810])
        head = parse_runs([700000], [110000], [1810])
        compared = comparison.compare_runs(base, head, comparison.Thresholds())
        self.assertEqual(compared.output["result"], "fail")
        metrics = {row["metric"] for row in compared.output["regressions"]}
        self.assertEqual(metrics, {"ns/op"})

    def test_different_benchmark_sets_are_setup_error(self):
        base = parse_runs([400000], [110000], [1810])
        head = {
            "BenchmarkNormalRequests/other": base["BenchmarkNormalRequests/tiny_get"],
        }
        compared = comparison.compare_runs(base, head, comparison.Thresholds())
        self.assertFalse(compared.status)
        self.assertIn("differ", compared.error)

    def test_markdown_lists_results_and_regressions(self):
        base = parse_runs([400000], [110000], [1810])
        head = parse_runs([400000], [130000], [1810])
        compared = comparison.compare_runs(base, head, comparison.Thresholds())
        markdown = comparison.render_markdown(compared.output)
        self.assertIn("FAIL", markdown)
        self.assertIn("B/op", markdown)
        self.assertIn("Clear slowdowns", markdown)


class WorkflowTest(unittest.TestCase):
    def test_workflow_compares_against_the_fetched_base_branch_head(self):
        workflow = (TESTS.parent / ".github/workflows/speed-check.yml").read_text(encoding="utf-8")
        self.assertNotIn("base.sha", workflow)
        self.assertNotIn("base_sha", workflow)
        self.assertIn("github.event.pull_request.base.ref || github.event.merge_group.base_ref", workflow)
        self.assertIn('--base "origin/${BASE_REF#refs/heads/}"', workflow)


class CommandLineTest(unittest.TestCase):
    def test_bare_invocation_prints_help_and_fails(self):
        completed = subprocess.run([sys.executable, str(TESTS / "compare-speed.py")],
                                   capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("Compare the normal-request Go benchmarks", completed.stdout)

    def test_bad_benchtime_is_a_usage_error(self):
        completed = subprocess.run([sys.executable, str(TESTS / "compare-speed.py"),
                                    "--benchtime", "0s"], capture_output=True, text=True,
                                   check=False, timeout=30)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("positive Go duration", completed.stderr)


if __name__ == "__main__":
    unittest.main()
