#!/usr/bin/env python3
"""Compare normal-request speed between two Aegis images.

Runs ``tests/container-smoke.py`` with ``AEGIS_BENCHMARK_REPORT`` once per
image in turn on the same host and compares every phase, repeat and workload's
throughput and latency percentiles with ``tests/image_speed_comparison.py``.
Both images must already exist locally (build or pull them first).
``AEGIS_BENCHMARK_PHASE_ORDER``, ``AEGIS_BENCHMARK_REPEATS`` and
``AEGIS_COMPARE_PROXIES`` pass through to the fixture unchanged. The exit
status is 0 for a pass, 1 for a clear slowdown and 2 for a usage or setup
error.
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

import image_speed_comparison

DEPENDENCIES: list[str] = []
FIXTURE_TIMEOUT_SECONDS = 7200
PREFLIGHT_TIMEOUT_SECONDS = 60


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
            "Exit status: 0 pass, 1 clear slowdown, 2 usage or setup error."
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


def run_fixture(image: str, report_path: Path, log_path: Path) -> Result:
    """Run the container speed fixture for one image, writing its report file."""
    env = os.environ.copy()
    env["AEGIS_BENCHMARK_REPORT"] = str(report_path)
    argv = [sys.executable, str(TESTS / "container-smoke.py"), image]
    try:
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


def measure_image(image: str, work_dir: Path, side: str) -> Result:
    """Run the fixture for one image and return its loaded speed report."""
    report_path = work_dir / f"{side}-speed-report.json"
    log_path = work_dir / f"{side}-fixture.log"
    ran = run_fixture(image, report_path, log_path)
    if not ran.status:
        return ran
    return load_report(report_path)


def side_provenance(image: str, report: dict) -> dict:
    """Build the provenance block for one measured image."""
    return {
        "image": image,
        "image_id": report.get("image_id"),
        "source_revision": report.get("source_revision"),
        "request_types": report.get("request_types"),
        "phase_order": report.get("phase_order"),
        "repeats": report.get("repeats"),
    }


def compare_images(args: argparse.Namespace, work_dir: Path) -> Result:
    """Measure both images, compare their reports and return the result."""
    for image in (args.base_image, args.after_image):
        present = image_present(image)
        if not present.status:
            return present
    base = measure_image(args.base_image, work_dir, "base")
    if not base.status:
        return Result(False, None, f"base: {base.error}")
    after = measure_image(args.after_image, work_dir, "after")
    if not after.status:
        return Result(False, None, f"after: {after.error}")
    thresholds = image_speed_comparison.Thresholds(slowdown=args.slowdown_percent / 100.0)
    compared = image_speed_comparison.compare_reports(base.output, after.output, thresholds)
    if not compared.status:
        return compared
    result = {
        **compared.output,
        "base": side_provenance(args.base_image, base.output),
        "after": side_provenance(args.after_image, after.output),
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
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
