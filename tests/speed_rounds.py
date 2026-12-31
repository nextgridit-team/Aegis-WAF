#!/usr/bin/env python3
"""Paced measurement rounds with a disturbance control for speed comparisons.

``tests/compare-speed-images.py`` and ``tests/compare-traffic.py`` measure two
builds on the same computer. Measuring one build completely and then the
other lets any other load on the machine show up as a speed change that does
not exist. This module runs the measurements in alternating order
(before, after, after, before, ...), at least three pairs, and compares the
medians of each side.

Each measurement carries a control value: the direct path to the upstream for
the image comparison, or a fixed computation for the traffic comparison. When
the control moves by more than 10 percent between the halves of a round or
from earlier rounds, the round is repeated, up to three attempts. A round
that stays disturbed ends the comparison as ``disturbed`` rather than pass or
fail.

The module also samples the host load while a measurement runs so every
report shows what else used the computer, and it computes medians with their
minimum-to-maximum range so a reader sees what is noise.
"""
from __future__ import annotations

import hashlib
import math
import threading
import time
from pathlib import Path
from typing import Any, Callable, NamedTuple

DEPENDENCIES: list[str] = []

MIN_PAIRS = 3
DEFAULT_PAIRS = MIN_PAIRS
MAX_ATTEMPTS = 3
CONTROL_TOLERANCE = 0.10
CONTROL_VALUE_LABEL = "control"
DIRECT_UPSTREAM_CONTROL_LABEL = "direct_upstream_requests_per_second"
FIXED_COMPUTATION_ROUNDS = 200000
LOAD_SAMPLE_INTERVAL_SECONDS = 0.5
CONTROL_SAMPLE_INTERVAL_SECONDS = 1.0
MAX_SAMPLES = 100000
THREAD_JOIN_MARGIN_SECONDS = 2.0


class Result(NamedTuple):
    """Return matrix for fallible helpers."""

    status: bool
    output: Any = None
    error: str | None = None


class Measurement(NamedTuple):
    """One measured side of a round: control value, host load and report."""

    control: float
    load: dict[str, Any]
    report: Any


def _positive_number(value: object) -> bool:
    """Return whether value is a finite positive number (not a boolean)."""
    return (not isinstance(value, bool) and isinstance(value, (int, float))
            and math.isfinite(float(value)) and float(value) > 0)


def _checked_values(values: list[float], label: str) -> list[float]:
    """Validate a non-empty list of finite positive numbers and return floats."""
    if not isinstance(values, list) or not values:
        raise ValueError(f"{label} needs at least one value")
    checked: list[float] = []
    for value in values:
        if not _positive_number(value):
            raise ValueError(f"{label} contains a value that is not a finite positive number")
        checked.append(float(value))
    return checked


def median(values: list[float]) -> float:
    """Return the median of a non-empty list of numbers."""
    checked = sorted(_checked_values(values, "median"))
    middle = len(checked) // 2
    if len(checked) % 2 == 1:
        return checked[middle]
    return (checked[middle - 1] + checked[middle]) / 2.0


def value_range(values: list[float]) -> tuple[float, float]:
    """Return the minimum and maximum of a non-empty list of numbers."""
    checked = _checked_values(values, "range")
    return min(checked), max(checked)


def summarize(values: list[float]) -> dict[str, float]:
    """Return the median, minimum and maximum of a list of numbers."""
    low, high = value_range(values)
    return {"median": round(median(values), 3), "min": round(low, 3), "max": round(high, 3)}


def measurement_order(pairs: int) -> list[str]:
    """Return alternating sides so consecutive rounds cancel drift.

    The first pair runs before then after; the next pair runs after then
    before, and so on. Three pairs therefore run before, after, after, before,
    before, after.
    """
    if isinstance(pairs, bool) or not isinstance(pairs, int) or pairs < MIN_PAIRS:
        raise ValueError(f"at least {MIN_PAIRS} measurement pairs are required")
    order: list[str] = []
    for index in range(pairs):
        order.extend(["before", "after"] if index % 2 == 0 else ["after", "before"])
    return order


def control_moved(reference: float, value: float, tolerance: float = CONTROL_TOLERANCE) -> bool:
    """Return whether a control value moved by more than the allowed fraction."""
    if not _positive_number(reference) or not _positive_number(value):
        raise ValueError("control values must be finite positive numbers")
    if isinstance(tolerance, bool) or not isinstance(tolerance, (int, float)) or tolerance < 0:
        raise ValueError("control tolerance must be a non-negative number")
    return abs(float(value) - float(reference)) / float(reference) > float(tolerance)


def round_disturbance(controls: list[float], reference: float | None,
                      tolerance: float = CONTROL_TOLERANCE) -> str | None:
    """Return why a round is disturbed, or None when its controls are steady."""
    if len(controls) != 2:
        raise ValueError("a round needs one control value per side")
    first, second = _checked_values(controls, "round controls")
    low, high = min(first, second), max(first, second)
    if (high - low) / low > float(tolerance):
        percent = (high - low) / low * 100.0
        return (f"control moved {percent:.1f}% between the two halves of the round "
                f"(tolerance {float(tolerance) * 100:.0f}%)")
    if reference is not None and control_moved(reference, median(controls), tolerance):
        percent = abs(median(controls) - float(reference)) / float(reference) * 100.0
        return (f"control moved {percent:.1f}% from earlier rounds "
                f"(tolerance {float(tolerance) * 100:.0f}%)")
    return None


def _attempt_summary(pair_index: int, attempt: int, order: list[str],
                     sides: dict[str, Measurement], reason: str | None) -> dict[str, Any]:
    """Build one recorded attempt without its large report payloads."""
    control = median([sides["before"].control, sides["after"].control])
    return {
        "pair": pair_index + 1,
        "attempt": attempt,
        "order": list(order),
        "accepted": reason is None,
        "reason": reason,
        "control": round(control, 3),
        "controls": {side: round(sides[side].control, 3) for side in order},
        "load": {side: sides[side].load for side in order},
    }


def _round_summary(pair_index: int, attempt: int, order: list[str],
                   sides: dict[str, Measurement], control: float) -> dict[str, Any]:
    """Build one accepted round summary with controls and host load."""
    return {
        "pair": pair_index + 1,
        "attempt": attempt,
        "order": list(order),
        "control": round(control, 3),
        "controls": {side: round(sides[side].control, 3) for side in order},
        "load": {side: sides[side].load for side in order},
        "before": sides["before"],
        "after": sides["after"],
    }


def _measure_round(measure: Callable[[str, int, int], Result], pair_index: int,
                   attempt: int, order: list[str]) -> Result:
    """Measure both sides of one round in the given order."""
    sides: dict[str, Measurement] = {}
    for side in order:
        measured = measure(side, pair_index, attempt)
        if not measured.status:
            return Result(False, None, f"{side} measurement for pair {pair_index + 1} "
                                       f"attempt {attempt} failed: {measured.error}")
        if not isinstance(measured.output, Measurement):
            return Result(False, None, f"{side} measurement for pair {pair_index + 1} "
                                       f"attempt {attempt} returned no measurement")
        sides[side] = measured.output
    return Result(True, sides, None)


def _accepted_round(paced: dict[str, Any], entry: dict[str, Any]) -> None:
    """Record one accepted round and keep the control reference steady."""
    paced["rounds"].append(entry)
    if paced["control"] is None:
        paced["control"] = round(entry["control"], 3)


def _attempt_pair(pair_index: int, order: list[str], measure: Callable, paced: dict) -> str | None:
    """Run one pair with retries; return None when accepted or the final reason."""
    last_reason: str | None = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        measured = _measure_round(measure, pair_index, attempt, order)
        if not measured.status:
            return str(measured.error)
        sides = measured.output
        controls = [sides["before"].control, sides["after"].control]
        pair_control = median(controls)
        reason = round_disturbance(controls, paced["control"])
        paced["attempts"].append(_attempt_summary(pair_index, attempt, order, sides, reason))
        if reason is None:
            entry = _round_summary(pair_index, attempt, order, sides, pair_control)
            _accepted_round(paced, entry)
            return None
        last_reason = reason
        paced["progress"](f"round {pair_index + 1} attempt {attempt} disturbed: "
                          f"{reason}; repeating the round")
    paced["disturbed"] = True
    paced["reason"] = (f"round {pair_index + 1} stayed disturbed after {MAX_ATTEMPTS} "
                       f"attempts: {last_reason}")
    return paced["reason"]


def run_paced_rounds(measure: Callable[[str, int, int], Result],
                     progress: Callable[[str], None] | None = None) -> Result:
    """Run at least three alternating pairs, repeating disturbed rounds.

    ``measure(side, pair_index, attempt)`` returns a ``Result`` whose output is
    a ``Measurement``. When a round's control moves more than 10 percent
    between its two halves or from earlier rounds, the round is repeated up to
    three attempts; a round that stays disturbed ends the result as disturbed.
    """
    paced: dict[str, Any] = {
        "disturbed": False,
        "reason": None,
        "pairs": DEFAULT_PAIRS,
        "control_tolerance": CONTROL_TOLERANCE,
        "control": None,
        "rounds": [],
        "attempts": [],
        "progress": progress or (lambda message: None),
    }
    for pair_index in range(DEFAULT_PAIRS):
        order = measurement_order(DEFAULT_PAIRS)[pair_index * 2:pair_index * 2 + 2]
        failure = _attempt_pair(pair_index, order, measure, paced)
        if failure is not None:
            if not paced["disturbed"]:
                return Result(False, None, failure)
            break
    paced.pop("progress", None)
    return Result(True, paced, None)


def round_summaries(rounds_result: dict[str, Any]) -> dict[str, Any]:
    """Return the JSON-safe pacing summary of ``run_paced_rounds`` output."""
    return {
        "disturbed": bool(rounds_result.get("disturbed")),
        "reason": rounds_result.get("reason"),
        "pairs": rounds_result.get("pairs"),
        "control_tolerance": rounds_result.get("control_tolerance"),
        "control": rounds_result.get("control"),
        "rounds": [
            {key: value for key, value in round_entry.items() if key not in ("before", "after")}
            for round_entry in rounds_result.get("rounds") or []
        ],
        "attempts": list(rounds_result.get("attempts") or []),
    }


def _phase_rates(phase: object) -> list[float]:
    """Return the positive throughput rates of one speed report phase."""
    if not isinstance(phase, dict):
        return []
    workloads = phase.get("workloads")
    if not isinstance(workloads, dict):
        return []
    rates: list[float] = []
    for measurement in workloads.values():
        if not isinstance(measurement, dict):
            continue
        rate = measurement.get("requests_per_second")
        if _positive_number(rate):
            rates.append(float(rate))
    return rates


def direct_upstream_control(report: dict) -> Result:
    """Return the summed direct-upstream throughput from a container speed report."""
    phases = report.get("phases") if isinstance(report, dict) else None
    if not isinstance(phases, list):
        return Result(False, None, "speed report has no phase list")
    rates: list[float] = []
    for phase in phases:
        if isinstance(phase, dict) and phase.get("name") == "direct_upstream":
            rates.extend(_phase_rates(phase))
    if not rates:
        return Result(False, None, "the direct_upstream phase is missing or has no throughput")
    return Result(True, round(sum(rates), 3), None)


def parse_loadavg(text: str) -> dict[str, float]:
    """Parse ``/proc/loadavg`` text into load averages and process counts."""
    parts = text.split()
    if len(parts) < 4 or "/" not in parts[3]:
        raise ValueError("load average text has an unexpected shape")
    running_text, total_text = parts[3].split("/", 1)
    try:
        load_1m, load_5m, load_15m = (float(parts[0]), float(parts[1]), float(parts[2]))
        running, total = int(running_text), int(total_text)
    except ValueError as error:
        raise ValueError(f"load average text is not numeric: {error}") from error
    if load_1m < 0 or load_5m < 0 or load_15m < 0 or running < 0 or total < 0:
        raise ValueError("load average text holds a negative value")
    return {"load_1m": load_1m, "load_5m": load_5m, "load_15m": load_15m,
            "running": float(running), "total_processes": float(total)}


def parse_cpu_times(text: str) -> dict[str, float]:
    """Parse the aggregate ``cpu`` line of ``/proc/stat`` into totals."""
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] != "cpu":
            continue
        try:
            numbers = [float(item) for item in fields[1:]]
        except ValueError as error:
            raise ValueError(f"cpu times are not numeric: {error}") from error
        if len(numbers) < 4:
            raise ValueError("cpu times line has fewer than four values")
        return {"total": sum(numbers), "idle": numbers[3] + (numbers[4] if len(numbers) > 4 else 0.0)}
    raise ValueError("cpu times text has no aggregate cpu line")


def read_load_snapshot(root: Path = Path("/proc")) -> Result:
    """Read one host load and CPU-time snapshot under ``root``."""
    try:
        load_text = (root / "loadavg").read_text(encoding="utf-8")
        cpu_text = (root / "stat").read_text(encoding="utf-8")
    except OSError as error:
        return Result(False, None, f"cannot read host load: {error}")
    try:
        snapshot = parse_loadavg(load_text)
        snapshot.update(parse_cpu_times(cpu_text))
    except ValueError as error:
        return Result(False, None, str(error))
    return Result(True, snapshot, None)


def summarize_load(samples: list[dict[str, float]]) -> dict[str, Any]:
    """Summarize host load samples taken while a measurement ran."""
    if not samples:
        return {"available": False, "samples": 0}
    loads = [float(sample["load_1m"]) for sample in samples]
    load_5m = [float(sample["load_5m"]) for sample in samples]
    load_15m = [float(sample["load_15m"]) for sample in samples]
    running = [float(sample.get("running", 0.0)) for sample in samples]
    first, last = samples[0], samples[-1]
    total_delta = float(last.get("total", 0.0)) - float(first.get("total", 0.0))
    idle_delta = float(last.get("idle", 0.0)) - float(first.get("idle", 0.0))
    busy = 0.0
    if total_delta > 0:
        busy = max(0.0, min(100.0, (1.0 - idle_delta / total_delta) * 100.0))
    return {
        "available": True,
        "samples": len(samples),
        "load_1m_median": round(median(loads), 3),
        "load_1m_max": round(max(loads), 3),
        "load_1m_start": round(float(first["load_1m"]), 3),
        "load_1m_end": round(float(last["load_1m"]), 3),
        "load_5m_median": round(median(load_5m), 3),
        "load_15m_median": round(median(load_15m), 3),
        "running_processes_max": round(max(running), 1),
        "cpu_busy_percent": round(busy, 1),
    }


class LoadSampler(threading.Thread):
    """Sample host load in the background while one measurement runs."""

    def __init__(self, interval: float = LOAD_SAMPLE_INTERVAL_SECONDS,
                 root: Path = Path("/proc")) -> None:
        super().__init__(daemon=True)
        if not _positive_number(interval):
            raise ValueError("load sample interval must be a positive number")
        self._interval = float(interval)
        self._root = root
        self._stopping = threading.Event()
        self._samples: list[dict[str, float]] = []
        self._errors: list[str] = []

    def sample(self) -> None:
        """Take one load snapshot and keep it or record why it failed."""
        snapshot = read_load_snapshot(self._root)
        if snapshot.status:
            self._samples.append(snapshot.output)
        elif len(self._errors) < 5:
            self._errors.append(str(snapshot.error))

    def run(self) -> None:
        """Sample until stop() is called or the sample bound is reached."""
        self.sample()
        for _ in range(MAX_SAMPLES):
            if self._stopping.wait(self._interval):
                return
            self.sample()

    def stop(self) -> dict[str, Any]:
        """Stop sampling, join the thread and return the load summary."""
        self._stopping.set()
        self.join(timeout=self._interval + THREAD_JOIN_MARGIN_SECONDS)
        self.sample()
        summary = summarize_load(self._samples)
        if self._errors:
            summary["error"] = self._errors[0]
        return summary


def fixed_computation(rounds: int = FIXED_COMPUTATION_ROUNDS) -> float:
    """Return the rate of a fixed hash computation on this CPU, in rounds/s."""
    if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds < 1:
        raise ValueError("fixed computation needs at least one round")
    started = time.perf_counter()
    digest = hashlib.sha256(b"aegis-speed-control").digest()
    for _ in range(rounds):
        digest = hashlib.sha256(digest).digest()
    elapsed = time.perf_counter() - started
    if elapsed <= 0:
        raise ValueError("fixed computation took no measurable time")
    return round(rounds / elapsed, 3)


def summarize_control(rates: list[float]) -> dict[str, Any]:
    """Summarize fixed-computation samples taken while a measurement ran."""
    if not rates:
        raise ValueError("control sampling recorded no rate")
    low, high = value_range(rates)
    return {"median": round(median(rates), 3), "min": round(low, 3),
            "max": round(high, 3), "samples": len(rates)}


class ControlSampler(threading.Thread):
    """Sample a fixed computation in the background while a measurement runs."""

    def __init__(self, interval: float = CONTROL_SAMPLE_INTERVAL_SECONDS,
                 rounds: int = FIXED_COMPUTATION_ROUNDS) -> None:
        super().__init__(daemon=True)
        if not _positive_number(interval):
            raise ValueError("control sample interval must be a positive number")
        self._interval = float(interval)
        self._rounds = rounds
        self._stopping = threading.Event()
        self._rates: list[float] = []

    def sample(self) -> None:
        """Record one fixed-computation rate."""
        self._rates.append(fixed_computation(self._rounds))

    def run(self) -> None:
        """Sample until stop() is called or the sample bound is reached."""
        self.sample()
        for _ in range(MAX_SAMPLES):
            if self._stopping.wait(self._interval):
                return
            self.sample()

    def stop(self) -> dict[str, Any]:
        """Stop sampling, join the thread and return the control summary."""
        self._stopping.set()
        self.join(timeout=self._interval + THREAD_JOIN_MARGIN_SECONDS)
        if not self._rates:
            self.sample()
        return summarize_control(self._rates)


def format_median_with_range(entry: dict[str, Any], side: str) -> str:
    """Format one side's median with its min-to-max range beside it."""
    value = entry.get(side)
    if value is None:
        return "missing"
    low_key, high_key = f"{side}_range"
    span = entry.get(low_key)
    if isinstance(span, (list, tuple)) and len(span) == 2:
        span = [span[0], span[1]]
    else:
        low_value, high_value = entry.get(f"{side}_min"), entry.get(f"{side}_max")
        span = [low_value, high_value] if low_value is not None and high_value is not None else None
    if span is None:
        return str(value)
    return f"{value} ({span[0]}-{span[1]})"


def round_markdown_rows(entries: list[dict[str, Any]]) -> list[str]:
    """Render recorded round attempts as Markdown table rows."""
    rows: list[str] = []
    for entry in entries:
        order = "/".join(str(side) for side in entry.get("order") or [])
        loads = entry.get("load") or {}
        load_parts = []
        for side in ("before", "after"):
            item = loads.get(side) or {}
            if item.get("available"):
                load_parts.append(
                    f"{side} {item.get('load_1m_median')}/{item.get('load_1m_max')} "
                    f"({item.get('cpu_busy_percent')}% busy)")
        load_text = "; ".join(load_parts) if load_parts else "unavailable"
        accepted = "yes" if entry.get("accepted", True) else "no"
        rows.append(f"| {entry.get('pair')} | {entry.get('attempt')} | {order} | "
                    f"{accepted} | {entry.get('control')} | {load_text} |")
    return rows
