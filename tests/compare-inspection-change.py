#!/usr/bin/env python3
"""Compare an inspection change on speed and detection, before and after (#1266).

Given a before and an after Aegis image on the same computer, this command runs
the three speed benchmark families of #1244 and the request-by-request
detection comparison for both builds:

- normal traffic: ``tests/compare-speed-images.py`` runs the four normal
  request shapes through the container fixture on both images;
- inspection-heavy and hostile traffic with normal visitors:
  ``tests/compare-traffic.py`` runs both images through the traffic benchmark
  and grades them against the stored pass-mark baseline;
- detection: ``tests/compare-detection.py`` runs the full attack, legitimate
  and held-out sets on both images through the #1265 comparison engine.

It writes ``inspection-comparison.md`` with the two paste-ready pull-request
sections ``## Speed, before and after`` and ``## Detection for each request,
before and after``. The sections carry figures and counts and name no case.
The full per-case listing is written separately to ``inspection-cases.md``
(and the named difference list to ``inspection-differences.md``) so the author
can attach it privately.

Exit status: 0 when both sections pass, 1 when a speed check fails or an
unintended detection difference is found, 2 for usage or setup errors.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple, NoReturn

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
sys.path.insert(0, str(TESTS))

import detection_comparison  # noqa: E402
import image_capabilities  # noqa: E402
import inspection_comparison  # noqa: E402

DEPENDENCIES: list[str] = []
NORMAL_TIMEOUT_SECONDS = 14400
TRAFFIC_TIMEOUT_SECONDS = 14400
DETECTION_TIMEOUT_SECONDS = 14400
DEFAULT_BASELINE = TESTS / "traffic_benchmark_baseline.json"


class Result(NamedTuple):
    """Return matrix for fallible steps."""

    status: bool
    output: object = None
    error: str | None = None


class Component(NamedTuple):
    """One comparison tool to run and the report file it must produce."""

    name: str
    argv: list[str]
    log_path: Path
    report_path: Path
    timeout: int


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Usage errors print the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error, then the full help, and exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=__doc__,
        epilog=(
            "Examples:\n"
            "  %(prog)s --before-image aegis-waf:before --after-image aegis-waf:after --out /tmp/inspection\n"
            "  %(prog)s --before-image aegis-waf:before --after-image aegis-waf:after "
            "--intended intended.txt --long --out /tmp/inspection\n"
            "Exit status: 0 pass, 1 failure or unintended difference, 2 usage or setup error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--before-image", required=True,
                        help="Docker image tag of the before build")
    parser.add_argument("--after-image", required=True,
                        help="Docker image tag of the after build")
    parser.add_argument("--out", default=".",
                        help="directory for the sections and reports (default: current directory)")
    parser.add_argument("--intended", default="",
                        help="file naming intended detection differences, one stable request name per line")
    parser.add_argument("--long", action="store_true",
                        help="use the full release matrix for the traffic benchmarks")
    parser.add_argument("--baseline", default="",
                        help="traffic pass-mark baseline JSON (default: tests/traffic_benchmark_baseline.json)")
    parser.add_argument("--capabilities", default="",
                        help="capability JSON shared with another comparison (probed from both images when omitted)")
    return parser


def normal_speed_component(args: argparse.Namespace, out_dir: Path,
                           capabilities_path: str = "") -> Component:
    """Build the normal-traffic image comparison command."""
    output = out_dir / "speed"
    argv = [sys.executable, str(TESTS / "compare-speed-images.py"),
            "--base-image", args.before_image, "--after-image", args.after_image,
            "--out", str(output)]
    if capabilities_path:
        argv += ["--capabilities", capabilities_path]
    return Component("normal traffic comparison", argv, output / "compare.log",
                     output / "image-speed-comparison.json", NORMAL_TIMEOUT_SECONDS)


def traffic_component(args: argparse.Namespace, out_dir: Path,
                      capabilities_path: str = "") -> Component:
    """Build the inspection-heavy and hostile traffic comparison command."""
    output = out_dir / "traffic"
    argv = [sys.executable, str(TESTS / "compare-traffic.py"),
            "--before", args.before_image, "--after", args.after_image,
            "--out", str(output)]
    if args.long:
        argv.append("--long")
    if args.baseline:
        argv += ["--baseline", args.baseline]
    if capabilities_path:
        argv += ["--capabilities", capabilities_path]
    return Component("traffic comparison", argv, output / "compare.log",
                     output / "traffic-compare-report.json", TRAFFIC_TIMEOUT_SECONDS)


def detection_component(args: argparse.Namespace, out_dir: Path,
                        capabilities_path: str = "") -> Component:
    """Build the request-by-request detection comparison command."""
    output = out_dir / "detection"
    argv = [sys.executable, str(TESTS / "compare-detection.py"),
            "--before-image", args.before_image, "--after-image", args.after_image,
            "--out", str(output)]
    if args.intended:
        argv += ["--intended", args.intended]
    if capabilities_path:
        argv += ["--capabilities", capabilities_path]
    return Component("detection comparison", argv, output / "compare.log",
                     output / "detection-comparison.json", DETECTION_TIMEOUT_SECONDS)


def shared_capabilities(args: argparse.Namespace, out_dir: Path) -> Result:
    """Return one capability file all three comparisons share."""
    if args.capabilities:
        try:
            image_capabilities.load_capabilities(Path(args.capabilities))
        except ValueError as error:
            return Result(False, None, str(error))
        return Result(True, args.capabilities, None)
    documents = []
    for side, image in (("before", args.before_image), ("after", args.after_image)):
        print(f"probing capabilities of the {side} image {image}", flush=True)
        try:
            documents.append(image_capabilities.probe_image(image))
        except (RuntimeError, OSError, AssertionError) as error:
            return Result(False, None, f"{side} image {image}: capability probe failed: {error}")
    path = out_dir / "capabilities.json"
    try:
        image_capabilities.write_capabilities(path, image_capabilities.merge_capabilities(documents))
    except RuntimeError as error:
        return Result(False, None, str(error))
    return Result(True, str(path), None)


def _log_tail(path: Path, limit: int) -> str:
    """Return the last characters of a log file, or an empty string."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")[-limit:].strip()
    except OSError:
        return ""


def load_json_report(path: Path, label: str) -> Result:
    """Load one JSON report file and return it as a mapping."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        return Result(False, None, f"cannot read {label} report {path}: {error}")
    except ValueError as error:
        return Result(False, None, f"{label} report {path} is not valid JSON: {error}")
    if not isinstance(data, dict):
        return Result(False, None, f"{label} report {path} is not a JSON object")
    return Result(True, data, None)


def run_component(component: Component, allowed_codes: tuple[int, ...]) -> Result:
    """Run one comparison tool and load the report file it writes."""
    try:
        component.log_path.parent.mkdir(parents=True, exist_ok=True)
        with component.log_path.open("wb") as log:
            completed = subprocess.run(component.argv, cwd=ROOT, stdout=log,
                                       stderr=subprocess.STDOUT, check=False,
                                       timeout=component.timeout)
    except (subprocess.SubprocessError, OSError) as error:
        return Result(False, None, f"{component.name}: could not run: {error}")
    if completed.returncode not in allowed_codes:
        tail = _log_tail(component.log_path, 2000)
        return Result(False, None, f"{component.name} exited {completed.returncode}: {tail}")
    return load_json_report(component.report_path, component.name)


def load_baseline(args: argparse.Namespace) -> Result:
    """Load the traffic pass-mark baseline file when it exists."""
    path = Path(args.baseline) if args.baseline else DEFAULT_BASELINE
    if not path.is_file():
        if args.baseline:
            return Result(False, None, f"baseline file does not exist: {path}")
        return Result(True, {}, None)
    loaded = load_json_report(path, "baseline")
    if not loaded.status:
        return loaded
    data = dict(loaded.output)
    data["file"] = path.name
    return Result(True, data, None)


def load_snapshots(out_dir: Path) -> Result:
    """Load both detection request snapshots written by the detection comparison."""
    directory = out_dir / "detection"
    before = detection_comparison.load_snapshot(directory / "before-requests.json")
    if not before.status:
        return before
    after = detection_comparison.load_snapshot(directory / "after-requests.json")
    if not after.status:
        return after
    return Result(True, {"before": before.output, "after": after.output}, None)


def collect_results(args: argparse.Namespace, out_dir: Path) -> Result:
    """Run the three comparisons and assemble their results."""
    out_dir.mkdir(parents=True, exist_ok=True)
    shared = shared_capabilities(args, out_dir)
    if not shared.status:
        return shared
    capabilities_path = str(shared.output)
    normal = run_component(normal_speed_component(args, out_dir, capabilities_path), (0, 1, 3))
    if not normal.status:
        return normal
    traffic = run_component(traffic_component(args, out_dir, capabilities_path), (0, 1, 3))
    if not traffic.status:
        return traffic
    detection = run_component(detection_component(args, out_dir, capabilities_path), (0, 1))
    if not detection.status:
        return detection
    baseline = load_baseline(args)
    if not baseline.status:
        return baseline
    snapshots = load_snapshots(out_dir)
    if not snapshots.status:
        return snapshots
    public = inspection_comparison.build_public_result(
        normal.output, traffic.output, detection.output, baseline.output)
    return Result(True, {
        "public": public,
        "detection": detection.output,
        "before_snapshot": snapshots.output["before"],
        "after_snapshot": snapshots.output["after"],
    }, None)


def write_outputs(out_dir: Path, collected: dict) -> Result:
    """Write the sections, the public JSON and the private per-case listings."""
    paths = {
        "json": out_dir / "inspection-comparison.json",
        "sections": out_dir / "inspection-comparison.md",
        "differences": out_dir / "inspection-differences.md",
        "cases": out_dir / "inspection-cases.md",
    }
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        paths["json"].write_text(json.dumps(collected["public"], indent=2) + "\n",
                                 encoding="utf-8")
        paths["sections"].write_text(
            inspection_comparison.render_sections(collected["public"]), encoding="utf-8")
        paths["differences"].write_text(
            inspection_comparison.render_private_differences(collected["detection"]),
            encoding="utf-8")
        paths["cases"].write_text(
            inspection_comparison.render_case_listing(
                collected["before_snapshot"], collected["after_snapshot"],
                collected["detection"]),
            encoding="utf-8")
    except (OSError, ValueError) as error:
        return Result(False, None, f"cannot write comparison output: {error}")
    return Result(True, paths, None)


def main(argv: list[str] | None = None) -> int:
    """Run the comparison; returns the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    if args.intended and not Path(args.intended).is_file():
        parser.error(f"intended differences file does not exist: {args.intended}")
    if args.baseline and not Path(args.baseline).is_file():
        parser.error(f"baseline file does not exist: {args.baseline}")
    out_dir = Path(args.out).resolve()
    collected = collect_results(args, out_dir)
    if not collected.status:
        print(f"error: {collected.error}", file=sys.stderr)
        return 2
    written = write_outputs(out_dir, collected.output)
    if not written.status:
        print(f"error: {written.error}", file=sys.stderr)
        return 2
    print(inspection_comparison.render_sections(collected.output["public"]), end="")
    print(f"JSON: {written.output['json']}")
    print(f"Sections: {written.output['sections']}")
    print(f"Private per-case listing: {written.output['cases']}")
    print(f"Private difference listing: {written.output['differences']}")
    return 0 if collected.output["public"]["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
