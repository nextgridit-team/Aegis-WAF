#!/usr/bin/env python3
"""Compare Go normal-request benchmarks between a base and a changed tree.

``tests/compare-speed.py`` runs ``BenchmarkNormalRequests`` in two git trees on
the same runner and hands the outputs here. The pure functions in this module
parse the Go benchmark text, compare the medians of each workload's metrics and
decide whether the change is a clear slowdown:

- allocation bytes and allocation counts use a narrow margin, because those
  figures barely vary between runs;
- wall-clock time uses a wide margin, because a shared runner is noisy;
- a missing benchmark, metric or run is a setup error, never a pass.
"""
from __future__ import annotations

import re
from typing import Any, NamedTuple

DEPENDENCIES: list[str] = []

REQUIRED_METRICS: tuple[str, ...] = ("ns/op", "B/op", "allocs/op")
BENCHMARK_NAME = re.compile(r"^(\S+)\s+(.+)$")
TRAILING_PROCS = re.compile(r"-\d+$")
TIME_METRIC = "ns/op"


class Result(NamedTuple):
    """Return matrix for fallible helpers."""

    status: bool
    output: Any = None
    error: str | None = None


class Thresholds(NamedTuple):
    """Maximum accepted growth fractions for allocations and time."""

    allocation_growth: float = 0.05
    time_growth: float = 0.50


def parse_benchmark_fields(line: str) -> Result:
    """Parse one Go benchmark line into a name and its metric values."""
    match = BENCHMARK_NAME.match(line)
    if match is None:
        return Result(False, None, "benchmark line has no name")
    name = TRAILING_PROCS.sub("", match.group(1))
    tokens = match.group(2).split()
    if len(tokens) < 3:
        return Result(False, None, f"{name} has no metric pairs")
    if (len(tokens) - 1) % 2 != 0:
        return Result(False, None, f"{name} has an incomplete metric pair")
    metrics: dict[str, float] = {}
    for index in range(1, len(tokens), 2):
        try:
            value = float(tokens[index])
        except ValueError as error:
            return Result(False, None, f"{name} metric {tokens[index]} is not numeric: {error}")
        metrics.setdefault(tokens[index + 1], value)
    return Result(True, (name, metrics), None)


def parse_benchmark_output(text: str) -> Result:
    """Parse all Go benchmark lines into metric runs keyed by benchmark name."""
    runs: dict[str, dict[str, list[float]]] = {}
    for line in text.splitlines():
        if not line.startswith("Benchmark"):
            continue
        parsed = parse_benchmark_fields(line)
        if not parsed.status:
            return parsed
        name, metrics = parsed.output
        for unit, value in metrics.items():
            runs.setdefault(name, {}).setdefault(unit, []).append(value)
    if not runs:
        return Result(False, None, "no benchmark lines were found in the output")
    for name, metrics in runs.items():
        for unit in REQUIRED_METRICS:
            if unit not in metrics or not metrics[unit]:
                return Result(False, None, f"{name} has no {unit} values")
    return Result(True, runs, None)


def merge_benchmark_runs(existing: dict[str, dict[str, list[float]]],
                         incoming: dict[str, dict[str, list[float]]]) -> dict[str, dict[str, list[float]]]:
    """Return a new run map with incoming metric values appended to existing ones."""
    merged: dict[str, dict[str, list[float]]] = {
        name: {metric: list(values) for metric, values in metrics.items()}
        for name, metrics in existing.items()
    }
    for name, metrics in incoming.items():
        target = merged.setdefault(name, {})
        for metric, values in metrics.items():
            target.setdefault(metric, []).extend(values)
    return merged


def median(values: list[float]) -> float:
    """Return the median of a non-empty list of values."""
    if not values:
        raise ValueError("median needs at least one value")
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def compare_metric(base_values: list[float], head_values: list[float],
                   growth: float) -> dict[str, Any]:
    """Compare one metric's medians against its allowed growth fraction."""
    base_value = median(base_values)
    head_value = median(head_values)
    allowed = base_value * (1.0 + growth)
    return {
        "base": round(base_value, 3),
        "head": round(head_value, 3),
        "allowed": round(allowed, 3),
        "change_percent": round((head_value - base_value) / base_value * 100.0, 2)
        if base_value > 0 else None,
        "regression": head_value > allowed,
    }


def metric_growth(metric: str, thresholds: Thresholds) -> float:
    """Return the allowed growth fraction for one metric name."""
    if metric == TIME_METRIC:
        return thresholds.time_growth
    return thresholds.allocation_growth


def compare_runs(base: dict[str, dict[str, list[float]]], head: dict[str, dict[str, list[float]]],
                 thresholds: Thresholds) -> Result:
    """Compare two parsed benchmark runs and report every metric and regression."""
    if set(base) != set(head):
        missing = sorted(set(base) ^ set(head))
        return Result(False, None, f"benchmark sets differ between base and head: {', '.join(missing)}")
    benchmarks: dict[str, dict[str, Any]] = {}
    regressions: list[dict[str, Any]] = []
    for name in sorted(base):
        benchmarks[name] = {}
        for metric in REQUIRED_METRICS:
            base_values = base[name].get(metric)
            head_values = head[name].get(metric)
            if not base_values or not head_values:
                return Result(False, None, f"{name} is missing {metric} values on one side")
            record = compare_metric(base_values, head_values, metric_growth(metric, thresholds))
            record["growth_allowed"] = metric_growth(metric, thresholds)
            benchmarks[name][metric] = record
            if record["regression"]:
                regressions.append({"benchmark": name, "metric": metric, **record})
    return Result(True, {
        "result": "fail" if regressions else "pass",
        "thresholds": {"allocation_growth": thresholds.allocation_growth,
                       "time_growth": thresholds.time_growth},
        "benchmarks": benchmarks,
        "regressions": regressions,
    }, None)


def render_markdown(result: dict[str, Any]) -> str:
    """Render the comparison result as a Markdown summary for a pull request."""
    lines = [f"Performance comparison: **{result['result'].upper()}**", ""]
    if result.get("base_commit") or result.get("after_commit"):
        base_commit = str(result.get("base_commit", ""))[:12] or "unknown"
        head_commit = str(result.get("after_commit", ""))[:12] or "unknown"
        lines.extend([f"Base commit `{base_commit}`, head commit `{head_commit}`.", ""])
    lines.extend([
        f"Margins: allocations {result['thresholds']['allocation_growth'] * 100:.0f}%, "
        f"time {result['thresholds']['time_growth'] * 100:.0f}%.",
        "",
        "| Benchmark | Metric | Base | Head | Change | Allowed |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ])
    for name, metrics in result["benchmarks"].items():
        for metric, record in metrics.items():
            change = "n/a" if record["change_percent"] is None else f"{record['change_percent']:+.2f}%"
            lines.append(
                f"| {name} | {metric} | {record['base']} | {record['head']} | {change} | {record['allowed']} |"
            )
    if result["regressions"]:
        lines.extend(["", "Clear slowdowns:", ""])
        for row in result["regressions"]:
            lines.append(
                f"- {row['benchmark']} {row['metric']}: {row['base']} -> {row['head']} "
                f"(allowed {row['allowed']}, {row['growth_allowed'] * 100:.0f}% margin)"
            )
    return "\n".join(lines) + "\n"
