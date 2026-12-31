#!/usr/bin/env python3
"""Compare two Aegis images on the inspection-heavy and hostile benchmarks.

Runs ``tests/traffic-benchmark.py`` with the same computer and mode for each
image, then compares every inspection row and hostile-traffic phase: requests
per second per CPU core, p50, p99, allocated bytes per request, normal-visitor
correct share and latency, recovery time, Aegis CPU cost per request and per KB,
memory, reservations and uninspected passes. Use ``--long`` for the full
release matrix; the default is the about-one-minute short mode.
"""

from __future__ import annotations

import argparse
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

HARNESS = ROOT / "tests" / "traffic-benchmark.py"
DEFAULT_BASELINE = ROOT / "tests" / "traffic_benchmark_baseline.json"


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


def shared_capabilities(args: argparse.Namespace, out_dir: Path) -> Path | None:
    """Return one capability file both builds share, probing each image once."""
    if args.capabilities:
        image_capabilities.load_capabilities(Path(args.capabilities))
        return Path(args.capabilities)
    documents = []
    for side, image in (("before", args.before), ("after", args.after)):
        print(f"probing capabilities of the {side} image {image}", flush=True)
        documents.append(image_capabilities.probe_image(image))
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
        command.append("--short")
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


def _change(before, after) -> dict:
    """Return before, after and the signed percentage change."""
    change = None
    if isinstance(before, (int, float)) and isinstance(after, (int, float)) and before != 0:
        change = round((after - before) / abs(before) * 100.0, 2)
    return {"before": before, "after": after, "change_pct": change}


def _inspection_index(report: dict) -> dict:
    """Index inspection rows by variant and workload."""
    return {(row["variant"], row["workload"]): row
            for row in (report.get("inspection") or {}).get("rows", [])}


def _compare_inspection(before: dict, after: dict) -> list[dict]:
    """Compare matching inspection rows across both reports."""
    old, new = _inspection_index(before), _inspection_index(after)
    rows = []
    for key in sorted(set(old) | set(new)):
        left, right = old.get(key, {}), new.get(key, {})
        rows.append({
            "variant": key[0], "workload": key[1],
            "per_core_requests_per_second": _change(
                left.get("per_core_requests_per_second"), right.get("per_core_requests_per_second")),
            "p50_ms": _change(left.get("p50_ms"), right.get("p50_ms")),
            "p99_ms": _change(left.get("p99_ms"), right.get("p99_ms")),
            "allocated_bytes_per_request": _change(
                left.get("allocated_bytes_per_request"), right.get("allocated_bytes_per_request")),
        })
    return rows


def _object(record: dict, key: str) -> dict:
    """Return a nested record value, treating missing or null as empty."""
    value = record.get(key)
    return value if isinstance(value, dict) else {}


def _hostile_row(phase_id: str, left: dict, right: dict) -> dict:
    """Build one hostile-phase comparison row."""
    left_during = _object(_object(left, "visitors"), "during")
    right_during = _object(_object(right, "visitors"), "during")
    left_cost, right_cost = _object(left, "attacker_cost"), _object(right, "attacker_cost")
    left_resources, right_resources = _object(left, "resources"), _object(right, "resources")
    left_recovery, right_recovery = _object(left, "recovery"), _object(right, "recovery")
    left_replica, right_replica = _object(left, "replica"), _object(right, "replica")
    return {
        "id": phase_id,
        "correct_ratio_during": _change(left_during.get("correct_ratio"), right_during.get("correct_ratio")),
        "p99_ms_during": _change(left_during.get("p99_ms"), right_during.get("p99_ms")),
        "recovery_seconds": _change(left_recovery.get("seconds"), right_recovery.get("seconds")),
        "aegis_cpu_ms_per_attack_request": _change(
            left_cost.get("aegis_cpu_ms_per_attack_request"),
            right_cost.get("aegis_cpu_ms_per_attack_request")),
        "aegis_cpu_ms_per_attack_kb": _change(
            left_cost.get("aegis_cpu_ms_per_attack_kb"), right_cost.get("aegis_cpu_ms_per_attack_kb")),
        "peak_rss_mb": _change(left_resources.get("peak_rss_mb"), right_resources.get("peak_rss_mb")),
        "uninspected": {"before": bool(left.get("passed_without_inspection")),
                        "after": bool(right.get("passed_without_inspection"))},
        "replica_crashed": {"before": bool(left_replica.get("crashed")),
                            "after": bool(right_replica.get("crashed"))},
    }


def _compare_hostile(before: dict, after: dict) -> list[dict]:
    """Compare matching hostile phases across both reports."""
    old = {phase["id"]: phase for phase in (before.get("hostile") or {}).get("phases", [])}
    new = {phase["id"]: phase for phase in (after.get("hostile") or {}).get("phases", [])}
    return [_hostile_row(phase_id, old.get(phase_id, {}), new.get(phase_id, {}))
            for phase_id in sorted(set(old) | set(new))]


def _left_out_map(report: dict) -> dict[str, str]:
    """Return one report's left-out parts keyed by part name."""
    return {str(item.get("part")): str(item.get("reason"))
            for item in report.get("left_out") or [] if isinstance(item, dict)}


def _compare_left_out(before: dict, after: dict) -> list[dict]:
    """Merge the left-out lists of both reports, marking which side left each part out."""
    old, new = _left_out_map(before), _left_out_map(after)
    entries: list[dict] = []
    for part in sorted(set(old) | set(new)):
        entries.append({"part": part, "reason": old.get(part) or new.get(part) or "",
                        "before": part in old, "after": part in new})
    return entries


def build_comparison(before: dict, after: dict) -> dict:
    """Build the complete comparison document from two reports."""
    return {
        "mode": (after.get("meta") or {}).get("mode", ""),
        "before": (before.get("meta") or {}),
        "after": (after.get("meta") or {}),
        "inspection": _compare_inspection(before, after),
        "hostile": _compare_hostile(before, after),
        "left_out": _compare_left_out(before, after),
        "grading": {"before": before.get("grading") or {}, "after": after.get("grading") or {}},
    }


def _change_text(entry: dict) -> str:
    """Format one before-to-after metric change."""
    before, after, change = entry["before"], entry["after"], entry["change_pct"]
    if before is None and after is None:
        return "missing"
    suffix = f" ({change:+.1f}%)" if change is not None else ""
    return f"{before} -> {after}{suffix}"


def write_reports(out_dir: Path, comparison: dict) -> None:
    """Write the comparison JSON and Markdown documents."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "traffic-compare-report.json").write_text(
        json.dumps(comparison, indent=2) + "\n", encoding="utf-8")
    before, after = comparison["before"], comparison["after"]
    lines = [
        "# Traffic benchmark comparison", "",
        f"- Mode: {comparison['mode']}",
        f"- Before: {before.get('image')} ({before.get('image_id', 'unknown')}) revision {before.get('source_revision')}",
        f"- After: {after.get('image')} ({after.get('image_id', 'unknown')}) revision {after.get('source_revision')}",
        f"- Host: {after.get('host', {}).get('cpu_model')}, {after.get('host', {}).get('available_cpus')} CPUs, "
        f"{after.get('host', {}).get('platform')}", "",
        "## Inspection-heavy traffic", "",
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


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run both images and write the comparison."""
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
        before = run_benchmark(args.before, out_dir / "before", run)
        after = run_benchmark(args.after, out_dir / "after", run)
    except (RuntimeError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    comparison = build_comparison(before, after)
    write_reports(out_dir, comparison)
    print(f"comparison: {out_dir / 'traffic-compare-report.md'}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
