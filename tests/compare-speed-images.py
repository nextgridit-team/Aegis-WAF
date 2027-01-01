#!/usr/bin/env python3
"""Compare normal-request speed between two Aegis images.

Runs ``tests/container-smoke.py`` with ``AEGIS_BENCHMARK_REPORT`` for both
images in alternating rounds (before, after, after, before, at least three
pairs) on the same host, repeats a round when the direct-upstream control
moves by more than 10 percent, and compares the medians of every phase, repeat
and workload's throughput and latency percentiles with
``tests/image_speed_comparison.py``. Every round records the host load while
each measurement ran (host-wide figures include this benchmark's own
processes; the control value flags other load); each median is shown with its
range. Both images must
already exist locally (build or pull them first).
``AEGIS_BENCHMARK_PHASE_ORDER``, ``AEGIS_BENCHMARK_REPEATS`` and
``AEGIS_COMPARE_PROXIES`` pass through to the fixture unchanged. The exit
status is 0 for a pass, 1 for a clear slowdown, 2 for a usage or setup error
and 3 when the rounds stayed disturbed.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple, NoReturn

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
sys.path.insert(0, str(TESTS))

import image_capabilities
import image_speed_comparison
import speed_rounds

DEPENDENCIES: list[str] = []
FIXTURE_TIMEOUT_SECONDS = 7200
PREFLIGHT_TIMEOUT_SECONDS = 60
DISTURBED_EXIT_CODE = 3


class Result(NamedTuple):
    """Return matrix for fallible steps."""

    status: bool
    output: object = None
    error: str | None = None


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Usage errors print the full help (B2)."""

    def error(self, message: str) -> NoReturn:
        """Print the error, then the full help, and exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def positive_float(value: str) -> float:
    """Parse a positive number option value."""
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive number") from error
    if not number > 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=__doc__,
        epilog=(
            "Examples:\n"
            "  %(prog)s --base-image aegis-waf:v1.0.1 --after-image aegis-waf:v1.0.2 --out /tmp/speed-images\n"
            "  %(prog)s --base-image aegis-waf:v1.0.1 --after-image aegis-waf:release --slowdown-percent 25\n"
            "Exit status: 0 pass, 1 clear slowdown, 2 usage or setup error, 3 disturbed."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--base-image", required=True,
                        help="local Docker image of the base version to compare against")
    parser.add_argument("--after-image", required=True,
                        help="local Docker image of the changed version")
    parser.add_argument("--out", default=".",
                        help="directory for image-speed-comparison.json / .md (default: current directory)")
    parser.add_argument("--slowdown-percent", type=positive_float, default=50.0,
                        help="allowed throughput drop and latency growth in percent (default: %(default)s)")
    parser.add_argument("--capabilities", default="",
                        help="capability JSON shared with another comparison (probed from both images when omitted)")
    return parser


def run_command(argv: list[str], cwd: Path, timeout: int) -> Result:
    """Run a short command to completion and return its combined output."""
    try:
        completed = subprocess.run(argv, cwd=cwd, text=True, capture_output=True,
                                   check=False, timeout=timeout)
    except (subprocess.SubprocessError, OSError) as error:
        return Result(False, None, f"could not run {argv[0]}: {error}")
    output = completed.stdout + completed.stderr
    if completed.returncode != 0:
        return Result(False, None, f"{argv[0]} exited {completed.returncode}: {output[-2000:].strip()}")
    return Result(True, output, None)


def require_clean_tree() -> Result:
    """Refuse to compare from a working tree with uncommitted changes."""
    result = run_command(["git", "-C", str(ROOT), "status", "--porcelain"], ROOT, 60)
    if not result.status:
        return result
    if str(result.output).strip():
        return Result(False, None, "working tree is not clean; commit or stash changes before comparing")
    return Result(True, None, None)


def image_present(image: str) -> Result:
    """Check that one Docker image exists locally."""
    result = run_command(["docker", "image", "inspect", image], ROOT, PREFLIGHT_TIMEOUT_SECONDS)
    if not result.status:
        return Result(False, None, f"image {image} is not present locally; build or pull it first: {result.error}")
    return Result(True, None, None)


def run_fixture(image: str, report_path: Path, log_path: Path,
                capabilities_path: Path | None = None) -> Result:
    """Run the container speed fixture for one image, writing its report file."""
    env = os.environ.copy()
    env["AEGIS_BENCHMARK_REPORT"] = str(report_path)
    if capabilities_path is not None:
        env["AEGIS_IMAGE_CAPABILITIES"] = str(capabilities_path)
    argv = [sys.executable, str(TESTS / "container-smoke.py"), image]
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("wb") as log:
            completed = subprocess.run(argv, cwd=ROOT, env=env, stdout=log,
                                       stderr=subprocess.STDOUT, check=False,
                                       timeout=FIXTURE_TIMEOUT_SECONDS)
    except (subprocess.SubprocessError, OSError) as error:
        return Result(False, None, f"could not run the container speed fixture for {image}: {error}")
    if completed.returncode != 0:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-2000:].strip()
        return Result(False, None, f"container speed fixture for {image} exited {completed.returncode}: {tail}")
    return Result(True, report_path, None)


def load_report(path: Path) -> Result:
    """Load one container speed report JSON file."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        return Result(False, None, f"cannot read speed report {path.name}: {error}")
    try:
        report = json.loads(text)
    except ValueError as error:
        return Result(False, None, f"speed report {path.name} is not valid JSON: {error}")
    checked = image_speed_comparison.validate_report(report)
    if not checked.status:
        return Result(False, None, f"speed report {path.name}: {checked.error}")
    return Result(True, report, None)


def measure_image(image: str, work_dir: Path, side: str,
                  capabilities_path: Path | None = None) -> Result:
    """Run the fixture for one image and return its speed measurement."""
    report_path = work_dir / f"{side}-speed-report.json"
    log_path = work_dir / f"{side}-fixture.log"
    load_sampler = speed_rounds.LoadSampler()
    load_sampler.start()
    try:
        ran = run_fixture(image, report_path, log_path, capabilities_path)
    finally:
        load = load_sampler.stop()
    if not ran.status:
        return ran
    loaded = load_report(report_path)
    if not loaded.status:
        return loaded
    control = speed_rounds.direct_upstream_control(loaded.output)
    if not control.status:
        return Result(False, None, f"speed report {report_path.name}: {control.error}")
    return Result(True, speed_rounds.Measurement(control.output, load, loaded.output), None)


def shared_capabilities(args: argparse.Namespace, work_dir: Path) -> Result:
    """Return one capability file both images share, probing each image once."""
    if args.capabilities:
        try:
            image_capabilities.load_capabilities(Path(args.capabilities))
        except ValueError as error:
            return Result(False, None, str(error))
        return Result(True, Path(args.capabilities), None)
    documents = []
    for side, image in (("base", args.base_image), ("after", args.after_image)):
        print(f"probing capabilities of the {side} image {image}", flush=True)
        try:
            documents.append(image_capabilities.probe_image(image))
        except (RuntimeError, OSError, AssertionError) as error:
            return Result(False, None, f"{side} image {image}: capability probe failed: {error}")
    path = work_dir / "capabilities.json"
    try:
        image_capabilities.write_capabilities(path, image_capabilities.merge_capabilities(documents))
    except RuntimeError as error:
        return Result(False, None, str(error))
    return Result(True, path, None)


def side_provenance(image: str, report: dict) -> dict:
    """Build the provenance block for one measured image."""
    return {
        "image": image,
        "image_id": report.get("image_id"),
        "source_revision": report.get("source_revision"),
        "request_types": report.get("request_types"),
        "phase_order": report.get("phase_order"),
        "repeats": report.get("repeats"),
        "left_out": report.get("left_out") or [],
    }


def _measure_callback(args: argparse.Namespace, work_dir: Path,
                      capabilities_path: Path | None):
    """Build the paced-round callback that measures one side for one attempt."""
    def measure(side: str, pair_index: int, attempt: int):
        image = args.base_image if side == "before" else args.after_image
        attempt_dir = work_dir / f"round-{pair_index + 1}-attempt-{attempt}"
        return measure_image(image, attempt_dir, side, capabilities_path)
    return measure


def _first_report(paced: dict, side: str) -> dict:
    """Return the first accepted round's report for one side, or an empty map."""
    rounds = paced.get("rounds") or []
    if not rounds:
        return {}
    return rounds[0][side].report


def compare_images(args: argparse.Namespace, work_dir: Path) -> Result:
    """Measure both images in paced rounds, compare medians and return the result."""
    for image in (args.base_image, args.after_image):
        present = image_present(image)
        if not present.status:
            return present
    shared = shared_capabilities(args, work_dir)
    if not shared.status:
        return shared
    paced = speed_rounds.run_paced_rounds(
        _measure_callback(args, work_dir, shared.output),
        progress=lambda message: print(message, flush=True))
    if not paced.status:
        return paced
    summary = speed_rounds.round_summaries(paced.output)
    thresholds = image_speed_comparison.Thresholds(slowdown=args.slowdown_percent / 100.0)
    base_provenance = side_provenance(args.base_image, _first_report(paced.output, "before"))
    after_provenance = side_provenance(args.after_image, _first_report(paced.output, "after"))
    if paced.output["disturbed"]:
        result = {
            **summary, "result": "disturbed",
            "thresholds": {"slowdown": thresholds.slowdown},
            "rounds_per_side": len(paced.output["rounds"]),
            "rows": [], "regressions": [], "left_out": [],
            "base": base_provenance, "after": after_provenance,
        }
        return Result(True, result, None)
    rounds = paced.output["rounds"]
    base_reports = [entry["before"].report for entry in rounds]
    after_reports = [entry["after"].report for entry in rounds]
    compared = image_speed_comparison.compare_report_series(base_reports, after_reports, thresholds)
    if not compared.status:
        return compared
    result = {
        **compared.output, **summary,
        "base": base_provenance, "after": after_provenance,
    }
    return Result(True, result, None)


def write_outputs(out_dir: Path, result: dict) -> Result:
    """Write the machine-readable JSON and Markdown summary."""
    json_path = out_dir / "image-speed-comparison.json"
    md_path = out_dir / "image-speed-comparison.md"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(image_speed_comparison.render_markdown(result), encoding="utf-8")
    except OSError as error:
        return Result(False, None, f"cannot write comparison output: {error}")
    return Result(True, {"json": json_path, "markdown": md_path}, None)


def exit_code_for_result(result: dict) -> int:
    """Return the process exit code for a completed comparison result."""
    if result.get("result") == "pass":
        return 0
    if result.get("result") == "disturbed":
        return DISTURBED_EXIT_CODE
    return 1


def main(argv: list[str] | None = None) -> int:
    """Run the comparison; returns the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    clean = require_clean_tree()
    if not clean.status:
        print(f"error: {clean.error}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="aegis-speed-images-") as temp:
        compared = compare_images(args, Path(temp))
    if not compared.status:
        print(f"error: {compared.error}", file=sys.stderr)
        return 2
    result = compared.output
    written = write_outputs(Path(args.out), result)
    if not written.status:
        print(f"error: {written.error}", file=sys.stderr)
        return 2
    print(image_speed_comparison.render_markdown(result), end="")
    print(f"JSON: {written.output['json']}")
    print(f"Markdown: {written.output['markdown']}")
    return exit_code_for_result(result)


if __name__ == "__main__":
    sys.exit(main())
