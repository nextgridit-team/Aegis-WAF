#!/usr/bin/env python3
"""Compare two Aegis images on the inspection-heavy and hostile benchmarks.

Runs ``tests/traffic-benchmark.py`` for both images in alternating rounds
(before, after, after, before, at least three pairs) on the same computer with
the same mode, then compares the medians of every inspection row and
hostile-traffic phase: requests per second per CPU core, p50, p99, allocated
bytes per request, normal-visitor correct share and latency, recovery time,
Aegis CPU cost per request and per KB, memory, reservations and uninspected
passes. Each median is shown with its range. A fixed computation in each
measurement is the control; when it moves more than 10 percent between the
two halves of a round or from earlier rounds, the round is repeated up to
three attempts, and a round that stays disturbed ends as ``disturbed`` rather
than pass or fail. Host load while each measurement ran is recorded for every
round and shown in the report (the host-wide figures include this benchmark's
own processes; the control value flags other load). Use ``--long`` for the
full release matrix; the default is the short mode, and its comparison rounds
pass ``--short-windows comparison`` so the shortened attack windows apply only
to this comparison, not to the nightly short benchmark.

Exit status: 0 pass, 1 failure, 2 usage or setup error, 3 disturbed.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
import image_capabilities
import inspection_workloads
import speed_rounds

HARNESS = ROOT / "tests" / "traffic-benchmark.py"
DEFAULT_BASELINE = ROOT / "tests" / "traffic_benchmark_baseline.json"
DISTURBED_EXIT_CODE = 3


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Any usage error prints the full help, not terse usage."""

    def error(self, message: str) -> None:
        """Print the error and the full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser with examples."""
    parser = FullHelpArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python3 tests/compare-traffic.py --before aegis:old --after aegis:new\n"
               "  python3 tests/compare-traffic.py --before aegis:old --after aegis:new --long --out /tmp/compare")
    parser.add_argument("--before", required=True, help="image tag for the baseline build")
    parser.add_argument("--after", required=True, help="image tag for the candidate build")
    parser.add_argument("--out", default="/tmp/aegis-traffic-compare", help="directory for both reports and the comparison")
    parser.add_argument("--long", action="store_true", help="use the full release matrix instead of short mode")
    parser.add_argument("--baseline", default="", help="pass-mark file (defaults to the committed baseline when present)")
    parser.add_argument("--capabilities", default="",
                        help="capability JSON shared with another comparison (probed from both images when omitted)")
    parser.add_argument("--short-workload", action="append", default=None, metavar="NAME",
                        help="inspection workload for short mode (repeatable or comma-separated; "
                             "default: json_fields)")
    return parser


def _validate_short_mode(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Refuse --short-workload with --long and validate workload names before probing."""
    if args.long and args.short_workload:
        parser.error("--short-workload requires short mode; do not combine it with --long")
    for value in args.short_workload or []:
        for part in str(value).split(","):
            name = part.strip()
            if name and name not in inspection_workloads.WORKLOAD_NAMES:
                parser.error(f"unknown short workload {name!r}; choose from "
                             + ", ".join(inspection_workloads.WORKLOAD_NAMES))


def _probe_images(images: list[tuple[str, str]]) -> list[dict]:
    """Probe both images' capabilities at the same time and return their documents."""
    documents: list[dict] = []
    with ThreadPoolExecutor(max_workers=len(images)) as pool:
        futures: list[tuple[str, str, object]] = []
        for side, image in images:
            print(f"probing capabilities of the {side} image {image}", flush=True)
            futures.append((side, image, pool.submit(image_capabilities.probe_image, image)))
        for side, image, future in futures:
            try:
                documents.append(future.result(timeout=300))
            except (RuntimeError, OSError, AssertionError) as error:
                raise RuntimeError(f"{side} image {image}: capability probe failed: {error}") from error
    return documents


def shared_capabilities(args: argparse.Namespace, out_dir: Path) -> Path | None:
    """Return one capability file both builds share, probing each image once."""
    if args.capabilities:
        image_capabilities.load_capabilities(Path(args.capabilities))
        return Path(args.capabilities)
    documents = _probe_images([("before", args.before), ("after", args.after)])
    path = out_dir / "capabilities.json"
    image_capabilities.write_capabilities(path, image_capabilities.merge_capabilities(documents))
    return path


@dataclass(frozen=True)
class BenchmarkRun:
    """Options shared by both benchmark runs."""

    long_mode: bool
    baseline: str
    capabilities_path: str
    short_workloads: list[str] | None


def run_benchmark(image: str, out_dir: Path, run: BenchmarkRun) -> dict:
    """Run the traffic benchmark for one image and return its JSON report."""
    out_dir.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, str(HARNESS), "--no-build", "--image", image, "--out", str(out_dir)]
    if not run.long_mode:
        command += ["--short", "--short-windows", "comparison"]
        for workload in run.short_workloads or []:
            command += ["--short-workload", workload]
    if run.baseline:
        command += ["--baseline", run.baseline]
    if run.capabilities_path:
        command += ["--capabilities", str(run.capabilities_path)]
    result = subprocess.run(command, cwd=ROOT, check=False, timeout=10800)
    report_path = out_dir / "traffic-benchmark-report.json"
    if not report_path.is_file():
        raise RuntimeError(f"benchmark produced no report for {image} (exit {result.returncode})")
    return json.loads(report_path.read_text(encoding="utf-8"))


def _numbers(value: object) -> list[float]:
    """Return the finite numeric values carried by one metric or list."""
    if isinstance(value, bool):
        return []
    if isinstance(value, (int, float)):
        return [float(value)]
    if isinstance(value, list):
        values: list[float] = []
        for item in value:
            if not isinstance(item, bool) and isinstance(item, (int, float)):
                values.append(float(item))
        return values
    return []


def _median_of(values: list[float]) -> float | None:
    """Return the median of the given numbers, or None when there are none."""
    if not values:
        return None
    ordered = sorted(values)
    middle = len(ordered) // 2
    value = ordered[middle] if len(ordered) % 2 == 1 \
        else (ordered[middle - 1] + ordered[middle]) / 2.0
    return round(value, 4)


def _range_of(values: list[float]) -> list[float] | None:
    """Return the minimum and maximum of the given numbers, or None."""
    if not values:
        return None
    return [round(min(values), 4), round(max(values), 4)]


def _change(before: object, after: object) -> dict:
    """Return the median before and after values, their ranges and change percent."""
    left_values, right_values = _numbers(before), _numbers(after)
    left, right = _median_of(left_values), _median_of(right_values)
    change = None
    if left is not None and right is not None and left != 0:
        change = round((right - left) / abs(left) * 100.0, 2)
    return {"before": left, "after": right, "change_pct": change,
            "before_range": _range_of(left_values), "after_range": _range_of(right_values)}


def _report_list(reports: object) -> list[dict]:
    """Normalize one report or a list of reports into a list of mappings."""
    if isinstance(reports, dict):
        return [reports]
    if isinstance(reports, list) and all(isinstance(item, dict) for item in reports):
        return reports
    raise ValueError("comparison needs a report object or a list of report objects")


def _inspection_index(report: dict) -> dict:
    """Index inspection rows by variant and workload."""
    rows = (report.get("inspection") or {}).get("rows", []) if isinstance(report, dict) else []
    return {(row["variant"], row["workload"]): row for row in rows if isinstance(row, dict)}


def _index_keys(indexes: list[dict]) -> set:
    """Return every row key seen across a series of index maps."""
    keys: set = set()
    for index in indexes:
        keys |= set(index)
    return keys


def _index_values(indexes: list[dict], key: tuple, field: str) -> list[float]:
    """Collect one field's numeric values for a row key across report indexes."""
    values: list[float] = []
    for index in indexes:
        row = index.get(key)
        if isinstance(row, dict):
            values.extend(_numbers(row.get(field)))
    return values


INSPECTION_FIELDS = (
    "per_core_requests_per_second", "p50_ms", "p99_ms", "allocated_bytes_per_request")


def _compare_inspection(before: object, after: object) -> list[dict]:
    """Compare median inspection rows across the series of reports."""
    old = [_inspection_index(report) for report in _report_list(before)]
    new = [_inspection_index(report) for report in _report_list(after)]
    rows = []
    for key in sorted(_index_keys(old) | _index_keys(new)):
        row: dict = {"variant": key[0], "workload": key[1]}
        for field in INSPECTION_FIELDS:
            row[field] = _change(_index_values(old, key, field), _index_values(new, key, field))
        rows.append(row)
    return rows


def _object(record: dict, key: str) -> dict:
    """Return a nested record value, treating missing or null as empty."""
    value = record.get(key)
    return value if isinstance(value, dict) else {}


def _hostile_index(report: dict) -> dict:
    """Index hostile phases by phase id."""
    phases = (report.get("hostile") or {}).get("phases", []) if isinstance(report, dict) else []
    return {phase["id"]: phase for phase in phases if isinstance(phase, dict) and "id" in phase}


def _nested_values(record: dict, path: tuple[str, ...]) -> list[float]:
    """Return the numeric value found at a nested path of one record."""
    current: object = record
    for key in path:
        if not isinstance(current, dict):
            return []
        current = current.get(key)
    return _numbers(current)


def _phase_values(indexes: list[dict], phase_id: str, path: tuple[str, ...]) -> list[float]:
    """Collect one nested metric's values for a phase across report indexes."""
    values: list[float] = []
    for index in indexes:
        phase = index.get(phase_id)
        if isinstance(phase, dict):
            values.extend(_nested_values(phase, path))
    return values


def _phase_flag(indexes: list[dict], phase_id: str, path: tuple[str, ...]) -> bool:
    """Return whether any report sets a nested boolean flag for a phase."""
    for index in indexes:
        phase = index.get(phase_id)
        current: object = phase
        for key in path:
            if not isinstance(current, dict):
                current = None
                break
            current = current.get(key)
        if bool(current):
            return True
    return False


def _hostile_row(phase_id: str, left: list[dict], right: list[dict]) -> dict:
    """Build one hostile-phase comparison row from both report series."""
    during = ("visitors", "during")
    return {
        "id": phase_id,
        "correct_ratio_during": _change(
            _phase_values(left, phase_id, during + ("correct_ratio",)),
            _phase_values(right, phase_id, during + ("correct_ratio",))),
        "p99_ms_during": _change(
            _phase_values(left, phase_id, during + ("p99_ms",)),
            _phase_values(right, phase_id, during + ("p99_ms",))),
        "recovery_seconds": _change(
            _phase_values(left, phase_id, ("recovery", "seconds")),
            _phase_values(right, phase_id, ("recovery", "seconds"))),
        "aegis_cpu_ms_per_attack_request": _change(
            _phase_values(left, phase_id, ("attacker_cost", "aegis_cpu_ms_per_attack_request")),
            _phase_values(right, phase_id, ("attacker_cost", "aegis_cpu_ms_per_attack_request"))),
        "aegis_cpu_ms_per_attack_kb": _change(
            _phase_values(left, phase_id, ("attacker_cost", "aegis_cpu_ms_per_attack_kb")),
            _phase_values(right, phase_id, ("attacker_cost", "aegis_cpu_ms_per_attack_kb"))),
        "peak_rss_mb": _change(
            _phase_values(left, phase_id, ("resources", "peak_rss_mb")),
            _phase_values(right, phase_id, ("resources", "peak_rss_mb"))),
        "uninspected": {
            "before": _phase_flag(left, phase_id, ("passed_without_inspection",)),
            "after": _phase_flag(right, phase_id, ("passed_without_inspection",))},
        "replica_crashed": {
            "before": _phase_flag(left, phase_id, ("replica", "crashed")),
            "after": _phase_flag(right, phase_id, ("replica", "crashed"))},
    }


def _compare_hostile(before: object, after: object) -> list[dict]:
    """Compare median hostile phases across the series of reports."""
    old = [_hostile_index(report) for report in _report_list(before)]
    new = [_hostile_index(report) for report in _report_list(after)]
    return [_hostile_row(phase_id, old, new)
            for phase_id in sorted(_index_keys(old) | _index_keys(new))]


def _left_out_map(report: dict) -> dict[str, str]:
    """Return one report's left-out parts keyed by part name."""
    return {str(item.get("part")): str(item.get("reason"))
            for item in report.get("left_out") or [] if isinstance(item, dict)}


def _compare_left_out(before: object, after: object) -> list[dict]:
    """Merge the left-out lists of both sides, marking which side left each part out."""
    before_reports, after_reports = _report_list(before), _report_list(after)
    old = _left_out_map(before_reports[0]) if before_reports else {}
    new = _left_out_map(after_reports[0]) if after_reports else {}
    entries: list[dict] = []
    for part in sorted(set(old) | set(new)):
        entries.append({"part": part, "reason": old.get(part) or new.get(part) or "",
                        "before": part in old, "after": part in new})
    return entries


def _merge_grading(reports: list[dict]) -> dict:
    """Merge the hard and pass-mark failures recorded across one side's reports."""
    hard: list[str] = []
    marks: list[str] = []
    for report in reports:
        grading = _object(report, "grading")
        for failure in grading.get("hard_failures") or []:
            if str(failure) not in hard:
                hard.append(str(failure))
        for failure in grading.get("mark_failures") or []:
            if str(failure) not in marks:
                marks.append(str(failure))
    return {"hard_failures": hard, "mark_failures": marks}


def _first_meta(reports: list[dict]) -> dict:
    """Return the first report's metadata, or an empty mapping."""
    if not reports:
        return {}
    meta = reports[0].get("meta")
    return meta if isinstance(meta, dict) else {}


def _overall_result(pacing: dict, grading: dict) -> str:
    """Decide pass, fail or disturbed from pacing and the merged grading."""
    if pacing.get("disturbed"):
        return "disturbed"
    failed = any((grading[side].get("hard_failures") or grading[side].get("mark_failures"))
                 for side in ("before", "after"))
    return "fail" if failed else "pass"


def build_comparison(before: object, after: object, pacing: dict | None = None) -> dict:
    """Build the comparison document from either side's report series."""
    before_reports, after_reports = _report_list(before), _report_list(after)
    pacing = pacing or {}
    before_meta, after_meta = _first_meta(before_reports), _first_meta(after_reports)
    grading = {"before": _merge_grading(before_reports), "after": _merge_grading(after_reports)}
    return {
        "result": _overall_result(pacing, grading),
        "disturbed": bool(pacing.get("disturbed", False)),
        "reason": pacing.get("reason"),
        "rounds_per_side": len(before_reports),
        "mode": after_meta.get("mode", before_meta.get("mode", "")),
        "before": before_meta,
        "after": after_meta,
        "rounds": list(pacing.get("rounds") or []),
        "attempts": list(pacing.get("attempts") or []),
        "control": pacing.get("control"),
        "control_tolerance": pacing.get("control_tolerance"),
        "inspection": _compare_inspection(before_reports, after_reports),
        "hostile": _compare_hostile(before_reports, after_reports),
        "left_out": _compare_left_out(before_reports, after_reports),
        "grading": grading,
    }


def _range_suffix(entry: dict, side: str) -> str:
    """Format a metric side's sample range beside its median."""
    span = entry.get(f"{side}_range")
    if isinstance(span, (list, tuple)) and len(span) == 2:
        return f" ({span[0]}-{span[1]})"
    return ""


def _change_text(entry: dict) -> str:
    """Format one before-to-after metric change with each median's range."""
    before, after, change = entry["before"], entry["after"], entry["change_pct"]
    if before is None and after is None:
        return "missing"
    suffix = f" ({change:+.1f}%)" if change is not None else ""
    return (f"{before}{_range_suffix(entry, 'before')} -> "
            f"{after}{_range_suffix(entry, 'after')}{suffix}")


def _round_lines(comparison: dict) -> list[str]:
    """Render the recorded round attempts with controls and host load."""
    entries = comparison.get("attempts") or comparison.get("rounds") or []
    if not entries:
        return []
    lines = [
        "", "## Measurement rounds", "",
        "Control and host load while each measurement ran "
        "(host-wide figures include this benchmark's own processes; "
        "load: 1-minute average median/max and CPU busy percent).", "",
        "| Pair | Attempt | Order | Accepted | Control | Host load |",
        "| ---: | ---: | --- | --- | ---: | --- |",
    ]
    lines.extend(speed_rounds.round_markdown_rows(entries))
    return lines


def write_reports(out_dir: Path, comparison: dict) -> None:
    """Write the comparison JSON and Markdown documents."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "traffic-compare-report.json").write_text(
        json.dumps(comparison, indent=2) + "\n", encoding="utf-8")
    before, after = comparison["before"], comparison["after"]
    lines = [
        "# Traffic benchmark comparison", "",
        f"- Result: {str(comparison.get('result') or 'unknown').upper()}",
        f"- Mode: {comparison['mode']}",
        f"- Before: {before.get('image')} ({before.get('image_id', 'unknown')}) revision {before.get('source_revision')}",
        f"- After: {after.get('image')} ({after.get('image_id', 'unknown')}) revision {after.get('source_revision')}",
        f"- Host: {after.get('host', {}).get('cpu_model')}, {after.get('host', {}).get('available_cpus')} CPUs, "
        f"{after.get('host', {}).get('platform')}",
    ]
    if comparison.get("reason"):
        lines.append(f"- Disturbed: {comparison['reason']}")
    lines += _round_lines(comparison)
    lines += [
        "", "## Inspection-heavy traffic", "",
        "Each cell is `median (min-max) -> median (min-max) (+change%)` across the accepted rounds.",
        "",
        "| Variant | Workload | Req/s per core | p50 ms | p99 ms | Allocated B/req |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in comparison["inspection"]:
        lines.append(f"| {row['variant']} | {row['workload']} | "
                     f"{_change_text(row['per_core_requests_per_second'])} | "
                     f"{_change_text(row['p50_ms'])} | {_change_text(row['p99_ms'])} | "
                     f"{_change_text(row['allocated_bytes_per_request'])} |")
    lines += [
        "", "## Hostile traffic with normal visitors", "",
        "| Phase | Correct during | During p99 ms | Recovery s | CPU ms/request | CPU ms/KB | Peak RSS MB | Uninspected before/after |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in comparison["hostile"]:
        lines.append(
            f"| {row['id']} | {_change_text(row['correct_ratio_during'])} | "
            f"{_change_text(row['p99_ms_during'])} | {_change_text(row['recovery_seconds'])} | "
            f"{_change_text(row['aegis_cpu_ms_per_attack_request'])} | "
            f"{_change_text(row['aegis_cpu_ms_per_attack_kb'])} | {_change_text(row['peak_rss_mb'])} | "
            f"{row['uninspected']['before']}/{row['uninspected']['after']} |")
    lines += ["", "Grading: before hard failures "
              f"{comparison['grading']['before'].get('hard_failures') or 'none'}, after hard failures "
              f"{comparison['grading']['after'].get('hard_failures') or 'none'}."]
    left_out = comparison.get("left_out") or []
    if left_out:
        lines += ["", "## Left out (not counted as passed)", ""]
        for row in left_out:
            lines.append(f"- `{row['part']}` (before {row['before']}, after {row['after']}): {row['reason']}")
    lines.append("")
    (out_dir / "traffic-compare-report.md").write_text("\n".join(lines), encoding="utf-8")


def _measure_callback(args: argparse.Namespace, out_dir: Path, run: BenchmarkRun):
    """Build the paced-round callback that benchmarks one image and attempt."""
    def measure(side: str, pair_index: int, attempt: int):
        image = args.before if side == "before" else args.after
        target = out_dir / f"round-{pair_index + 1}-attempt-{attempt}" / side
        load_sampler = speed_rounds.LoadSampler()
        control_sampler = speed_rounds.ControlSampler()
        load_sampler.start()
        control_sampler.start()
        failure: str | None = None
        report: object = None
        try:
            report = run_benchmark(image, target, run)
        except (RuntimeError, ValueError, OSError) as error:
            failure = str(error)
        finally:
            load = load_sampler.stop()
            control = control_sampler.stop()
        if failure is not None:
            return speed_rounds.Result(False, None, failure)
        return speed_rounds.Result(True, speed_rounds.Measurement(
            float(control["median"]), load, report), None)
    return measure


def exit_code_for_result(result: str) -> int:
    """Return the process exit code for a comparison's result value."""
    if result == "pass":
        return 0
    if result == "disturbed":
        return DISTURBED_EXIT_CODE
    return 1


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run both images in paced rounds and write the comparison."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    _validate_short_mode(parser, args)
    out_dir = Path(args.out).resolve()
    baseline = args.baseline or (str(DEFAULT_BASELINE) if DEFAULT_BASELINE.is_file() else "")
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        capabilities = shared_capabilities(args, out_dir)
        run = BenchmarkRun(args.long, baseline, str(capabilities or ""), args.short_workload)
        paced = speed_rounds.run_paced_rounds(
            _measure_callback(args, out_dir, run),
            progress=lambda message: print(message, flush=True))
        if not paced.status:
            raise RuntimeError(paced.error)
    except (RuntimeError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    summary = speed_rounds.round_summaries(paced.output)
    rounds = paced.output["rounds"]
    before_reports = [entry["before"].report for entry in rounds]
    after_reports = [entry["after"].report for entry in rounds]
    comparison = build_comparison(before_reports, after_reports, pacing=summary)
    write_reports(out_dir, comparison)
    print(f"comparison: {out_dir / 'traffic-compare-report.md'}", flush=True)
    print(f"result: {comparison['result']}", flush=True)
    return exit_code_for_result(comparison["result"])


if __name__ == "__main__":
    sys.exit(main())
