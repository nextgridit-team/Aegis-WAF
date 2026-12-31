#!/usr/bin/env python3
"""Compare the container speed reports of two Aegis images.

``tests/compare-speed-images.py`` runs ``tests/container-smoke.py`` with
``AEGIS_BENCHMARK_REPORT`` once per image and hands the reports here. The pure
functions in this module validate the phase structure, compare every phase,
repeat and workload's throughput and latency percentiles and decide whether the
after image is clearly slower:

- ``requests_per_second`` must not fall below the base value by more than the
  allowed slowdown;
- ``mean_ms``, ``p50_ms``, ``p95_ms`` and ``p99_ms`` must not rise above the
  base value by more than the allowed slowdown;
- a missing phase, repeat, workload or metric is a setup error, never a pass.
"""
from __future__ import annotations

import math
from typing import Any, NamedTuple

DEPENDENCIES: list[str] = []

THROUGHPUT_METRIC = "requests_per_second"
LATENCY_METRICS: tuple[str, ...] = ("mean_ms", "p50_ms", "p95_ms", "p99_ms")
METRICS: tuple[str, ...] = (THROUGHPUT_METRIC,) + LATENCY_METRICS
DEFAULT_SLOWDOWN = 0.50


class Result(NamedTuple):
    """Return matrix for fallible helpers."""

    status: bool
    output: Any = None
    error: str | None = None


class Thresholds(NamedTuple):
    """Maximum accepted slowdown fraction for throughput and latency."""

    slowdown: float = DEFAULT_SLOWDOWN


def _positive_number(value: object) -> bool:
    """Return whether value is a finite positive number (not a boolean)."""
    return (not isinstance(value, bool) and isinstance(value, (int, float))
            and math.isfinite(value) and value > 0)


def _validate_measurement(measurement: Any, workload: str) -> Result:
    """Check one workload measurement has finite positive speed metrics."""
    if not isinstance(measurement, dict):
        return Result(False, None, f"{workload} measurement is not a JSON object")
    for metric in METRICS:
        if not _positive_number(measurement.get(metric)):
            return Result(False, None, f"{workload} metric {metric} is not a finite positive number")
    return Result(True, measurement, None)


def _phase_header(phase: Any) -> Result:
    """Validate one phase entry's name, repeat index and workload map."""
    if not isinstance(phase, dict):
        return Result(False, None, "speed report phase is not a JSON object")
    name = phase.get("name")
    if not isinstance(name, str) or not name:
        return Result(False, None, "speed report phase has no name")
    repeat = phase.get("repeat", 0)
    if isinstance(repeat, bool) or not isinstance(repeat, int) or repeat < 0:
        return Result(False, None, f"phase {name} has an invalid repeat index")
    workloads = phase.get("workloads")
    if not isinstance(workloads, dict) or not workloads:
        return Result(False, None, f"phase {name} has no workloads")
    return Result(True, (name, repeat, workloads), None)


def _validate_phase(phase: Any, seen: set[tuple[str, int, str]]) -> Result:
    """Check one phase entry and record its (name, repeat, workload) keys."""
    header = _phase_header(phase)
    if not header.status:
        return header
    name, repeat, workloads = header.output
    for workload, measurement in workloads.items():
        if not isinstance(workload, str) or not workload:
            return Result(False, None, f"phase {name} has an invalid workload name")
        key = (name, repeat, workload)
        if key in seen:
            return Result(False, None, f"speed report repeats phase {name} repeat {repeat} workload {workload}")
        checked = _validate_measurement(measurement, f"{name}/{workload}")
        if not checked.status:
            return checked
        seen.add(key)
    return Result(True, None, None)


def validate_report(report: Any) -> Result:
    """Check one container speed report has the expected phases and metrics."""
    if not isinstance(report, dict):
        return Result(False, None, "speed report is not a JSON object")
    phases = report.get("phases")
    if not isinstance(phases, list) or not phases:
        return Result(False, None, "speed report has no phases")
    seen: set[tuple[str, int, str]] = set()
    for phase in phases:
        checked = _validate_phase(phase, seen)
        if not checked.status:
            return checked
    return Result(True, report, None)


def _phase_measurements(report: dict) -> dict[tuple[str, int, str], dict]:
    """Index a validated report's workload measurements by phase, repeat and workload."""
    measurements: dict[tuple[str, int, str], dict] = {}
    for phase in report["phases"]:
        repeat = phase.get("repeat", 0)
        for workload, measurement in phase["workloads"].items():
            measurements[(phase["name"], repeat, workload)] = measurement
    return measurements


def compare_metric(metric: str, base: float, after: float, slowdown: float) -> dict[str, Any]:
    """Compare one speed metric against the allowed slowdown fraction."""
    if slowdown < 0:
        raise ValueError("slowdown must not be negative")
    if metric == THROUGHPUT_METRIC:
        allowed = base * (1.0 - slowdown)
        regression = after < allowed
    else:
        allowed = base * (1.0 + slowdown)
        regression = after > allowed
    return {
        "base": round(base, 3),
        "after": round(after, 3),
        "allowed": round(allowed, 3),
        "change_percent": round((after - base) / base * 100.0, 2),
        "regression": regression,
    }


def _key_label(key: tuple[str, int, str]) -> str:
    """Render one phase, repeat and workload key for error and table text."""
    return f"{key[0]} repeat {key[1]} workload {key[2]}"


def _left_out(report: dict) -> list:
    """Return the parts a report left out because an image does not support them."""
    value = report.get("left_out")
    return value if isinstance(value, list) else []


def compare_reports(base: dict, after: dict, thresholds: Thresholds) -> Result:
    """Compare two validated container speed reports and report every slowdown."""
    for side, report in (("base", base), ("after", after)):
        checked = validate_report(report)
        if not checked.status:
            return Result(False, None, f"{side} report: {checked.error}")
    base_left, after_left = _left_out(base), _left_out(after)
    if base_left != after_left:
        return Result(False, None, "left out parts differ between base and after")
    base_rows = _phase_measurements(base)
    after_rows = _phase_measurements(after)
    if set(base_rows) != set(after_rows):
        missing = sorted(set(base_rows) ^ set(after_rows))
        labels = ", ".join(_key_label(key) for key in missing)
        return Result(False, None, f"phase sets differ between base and after: {labels}")
    rows: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []
    for key in sorted(base_rows):
        base_measurement = base_rows[key]
        after_measurement = after_rows[key]
        metrics: dict[str, Any] = {}
        for metric in METRICS:
            record = compare_metric(metric, float(base_measurement[metric]),
                                    float(after_measurement[metric]), thresholds.slowdown)
            metrics[metric] = record
            if record["regression"]:
                regressions.append({"phase": key[0], "repeat": key[1],
                                    "workload": key[2], "metric": metric, **record})
        rows.append({"phase": key[0], "repeat": key[1], "workload": key[2], "metrics": metrics})
    return Result(True, {
        "result": "fail" if regressions else "pass",
        "thresholds": {"slowdown": thresholds.slowdown},
        "rows": rows,
        "regressions": regressions,
        "left_out": base_left,
    }, None)


def _side_sentence(side: str, record: dict[str, Any] | None) -> str:
    """Render one side's image, id and source revision."""
    if not record:
        return f"{side} image unknown."
    parts = [f"{side} image `{record.get('image', 'unknown')}`"]
    if record.get("image_id"):
        parts.append(f"image id `{record['image_id']}`")
    if record.get("source_revision"):
        parts.append(f"revision `{record['source_revision']}`")
    return ", ".join(parts) + "."


def render_markdown(result: dict[str, Any]) -> str:
    """Render the image speed comparison as a Markdown summary."""
    lines = [f"Image speed comparison: **{result['result'].upper()}**", ""]
    lines.append(_side_sentence("Base", result.get("base")) + " " + _side_sentence("After", result.get("after")))
    lines.extend([
        "",
        f"Margin: throughput drop and latency growth up to {result['thresholds']['slowdown'] * 100:.0f}%.",
        "",
        "| Phase | Repeat | Workload | Metric | Base | After | Change | Allowed |",
        "| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |",
    ])
    for row in result["rows"]:
        for metric, record in row["metrics"].items():
            lines.append(
                f"| {row['phase']} | {row['repeat']} | {row['workload']} | {metric} | "
                f"{record['base']} | {record['after']} | {record['change_percent']:+.2f}% | {record['allowed']} |"
            )
    if result.get("left_out"):
        lines.extend(["", "Left out (not counted as passed):", ""])
        for item in result["left_out"]:
            lines.append(f"- `{item.get('part')}`: {item.get('reason')}")
    if result["regressions"]:
        lines.extend(["", "Clear slowdowns:", ""])
        for row in result["regressions"]:
            lines.append(
                f"- {row['phase']} repeat {row['repeat']} {row['workload']} {row['metric']}: "
                f"{row['base']} -> {row['after']} (allowed {row['allowed']})"
            )
    return "\n".join(lines) + "\n"
