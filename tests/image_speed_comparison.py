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


def _median(values: list[float]) -> float:
    """Return the median of a non-empty list of numbers."""
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def compare_metric_samples(metric: str, base_values: list[float], after_values: list[float],
                           slowdown: float) -> dict[str, Any]:
    """Compare one metric's medians and keep each side's sample range."""
    if not base_values or not after_values:
        raise ValueError("median comparison needs at least one value on each side")
    base_median, after_median = _median(base_values), _median(after_values)
    record = compare_metric(metric, base_median, after_median, slowdown)
    record["base_range"] = [round(min(base_values), 3), round(max(base_values), 3)]
    record["after_range"] = [round(min(after_values), 3), round(max(after_values), 3)]
    return record


def _key_label(key: tuple[str, int, str]) -> str:
    """Render one phase, repeat and workload key for error and table text."""
    return f"{key[0]} repeat {key[1]} workload {key[2]}"


def _left_out(report: dict) -> list:
    """Return the parts a report left out because an image does not support them."""
    value = report.get("left_out")
    return value if isinstance(value, list) else []


def _validate_series(reports: Any, side: str) -> Result:
    """Validate a non-empty report series and return its reports."""
    if not isinstance(reports, list) or not reports:
        return Result(False, None, f"{side} report series is empty")
    for index, report in enumerate(reports, start=1):
        checked = validate_report(report)
        if not checked.status:
            return Result(False, None, f"{side} report {index}: {checked.error}")
    return Result(True, reports, None)


def _series_left_out(reports: list[dict], side: str) -> Result:
    """Require every report in a series to record the same left-out parts."""
    first = _left_out(reports[0])
    for index, report in enumerate(reports[1:], start=2):
        if _left_out(report) != first:
            return Result(False, None, f"{side} report {index}: left out parts differ within the series")
    return Result(True, first, None)


def _series_indexes(reports: list[dict], side: str) -> Result:
    """Index every report's measurements and require identical phase sets."""
    indexes = [_phase_measurements(report) for report in reports]
    expected = set(indexes[0])
    for index, measurements in enumerate(indexes[1:], start=2):
        if set(measurements) != expected:
            missing = sorted(expected ^ set(measurements))
            labels = ", ".join(_key_label(key) for key in missing)
            return Result(False, None, f"phase sets differ between {side} rounds: {labels}")
    return Result(True, indexes, None)


def _series_side(reports: list[dict], side: str) -> Result:
    """Validate one side's report series and return its left-out list and indexes."""
    validated = _validate_series(reports, side)
    if not validated.status:
        return validated
    left = _series_left_out(reports, side)
    if not left.status:
        return left
    indexes = _series_indexes(reports, side)
    if not indexes.status:
        return indexes
    return Result(True, (left.output, indexes.output), None)


def _compare_series_rows(keys: list[tuple[str, int, str]], base_indexes: list[dict],
                         after_indexes: list[dict], slowdown: float) -> tuple[list[dict], list[dict]]:
    """Build metric comparison rows and regressions for every report key."""
    rows: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []
    for key in keys:
        metrics: dict[str, Any] = {}
        for metric in METRICS:
            base_values = [float(index[key][metric]) for index in base_indexes]
            after_values = [float(index[key][metric]) for index in after_indexes]
            record = compare_metric_samples(metric, base_values, after_values, slowdown)
            metrics[metric] = record
            if record["regression"]:
                regressions.append({"phase": key[0], "repeat": key[1],
                                    "workload": key[2], "metric": metric, **record})
        rows.append({"phase": key[0], "repeat": key[1], "workload": key[2], "metrics": metrics})
    return rows, regressions


def compare_report_series(base_reports: list[dict], after_reports: list[dict],
                          thresholds: Thresholds) -> Result:
    """Compare the medians of several reports per side and keep their ranges."""
    base = _series_side(base_reports, "base")
    if not base.status:
        return base
    after = _series_side(after_reports, "after")
    if not after.status:
        return after
    base_left, base_indexes = base.output
    after_left, after_indexes = after.output
    if base_left != after_left:
        return Result(False, None, "left out parts differ between base and after")
    if set(base_indexes[0]) != set(after_indexes[0]):
        missing = sorted(set(base_indexes[0]) ^ set(after_indexes[0]))
        labels = ", ".join(_key_label(key) for key in missing)
        return Result(False, None, f"phase sets differ between base and after: {labels}")
    rows, regressions = _compare_series_rows(
        sorted(base_indexes[0]), base_indexes, after_indexes, thresholds.slowdown)
    return Result(True, {
        "result": "fail" if regressions else "pass",
        "thresholds": {"slowdown": thresholds.slowdown},
        "rounds_per_side": len(base_reports),
        "rows": rows,
        "regressions": regressions,
        "left_out": base_left,
    }, None)


def compare_reports(base: dict, after: dict, thresholds: Thresholds) -> Result:
    """Compare two validated container speed reports and report every slowdown."""
    return compare_report_series([base], [after], thresholds)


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


def _median_cell(record: dict[str, Any], side: str) -> str:
    """Render one side's median with its range beside it."""
    span = record.get(f"{side}_range")
    if isinstance(span, (list, tuple)) and len(span) == 2:
        return f"{record.get(side)} ({span[0]}-{span[1]})"
    return str(record.get(side))


def _round_markdown_lines(entries: list[dict[str, Any]]) -> list[str]:
    """Render the measured round attempts with control value and host load."""
    lines = [
        "", "Rounds (control and host load while each measurement ran; "
        "load is median/max of the 1-minute load average and CPU busy percent):", "",
        "| Pair | Attempt | Order | Accepted | Control | Host load |",
        "| ---: | ---: | --- | --- | ---: | --- |",
    ]
    for entry in entries:
        order = "/".join(str(side) for side in entry.get("order") or [])
        loads = entry.get("load") or {}
        parts = []
        for side in ("before", "after"):
            item = loads.get(side) or {}
            if item.get("available"):
                parts.append(f"{side} {item.get('load_1m_median')}/{item.get('load_1m_max')} "
                             f"({item.get('cpu_busy_percent')}% busy)")
        accepted = "yes" if entry.get("accepted", True) else "no"
        lines.append(f"| {entry.get('pair')} | {entry.get('attempt')} | {order} | {accepted} | "
                     f"{entry.get('control')} | {'; '.join(parts) or 'unavailable'} |")
    return lines


def _comparison_rows_markdown(result: dict[str, Any]) -> list[str]:
    """Render the phase, repeat and workload speed table rows."""
    lines = [
        "", "Each median is followed by its minimum-to-maximum range across the accepted rounds.",
        "", "| Phase | Repeat | Workload | Metric | Base | After | Change | Allowed |",
        "| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for row in result["rows"]:
        for metric, record in row["metrics"].items():
            lines.append(
                f"| {row['phase']} | {row['repeat']} | {row['workload']} | {metric} | "
                f"{_median_cell(record, 'base')} | {_median_cell(record, 'after')} | "
                f"{record['change_percent']:+.2f}% | {record['allowed']} |")
    return lines


def _comparison_notes_markdown(result: dict[str, Any]) -> list[str]:
    """Render the optional left-out parts and clear slowdown lists."""
    lines: list[str] = []
    if result.get("left_out"):
        lines.extend(["", "Left out (not counted as passed):", ""])
        for item in result["left_out"]:
            lines.append(f"- `{item.get('part')}`: {item.get('reason')}")
    if result["regressions"]:
        lines.extend(["", "Clear slowdowns:", ""])
        for row in result["regressions"]:
            lines.append(
                f"- {row['phase']} repeat {row['repeat']} {row['workload']} {row['metric']}: "
                f"{row['base']} -> {row['after']} (allowed {row['allowed']})")
    return lines


def render_markdown(result: dict[str, Any]) -> str:
    """Render the image speed comparison as a Markdown summary."""
    lines = [f"Image speed comparison: **{result['result'].upper()}**", ""]
    if result.get("reason"):
        lines.extend([f"Reason: {result['reason']}", ""])
    lines.append(_side_sentence("Base", result.get("base")) + " " + _side_sentence("After", result.get("after")))
    lines.extend([
        "",
        f"Margin: throughput drop and latency growth up to {result['thresholds']['slowdown'] * 100:.0f}%.",
    ])
    if result.get("attempts") or result.get("rounds"):
        lines.extend(_round_markdown_lines(result.get("attempts") or result["rounds"]))
    lines.extend(_comparison_rows_markdown(result))
    lines.extend(_comparison_notes_markdown(result))
    return "\n".join(lines) + "\n"
