#!/usr/bin/env python3
"""Compare detection request by request between two Aegis images (#1265).

Runs ``tests/efficacy.py --request-records`` once per image (the full attack,
legitimate and held-out sets, GoTestWAF cases included), using the script and
test data from this checkout for both isolated stacks so only the images
differ. Each run writes one snapshot with decision, matched rules, anomaly
score and inspection state for every request under a stable name. The two
snapshots are compared request by request; every difference is listed and the
command exits 1 when a difference is not named in the explicit intended list.

Two saved snapshot files can be compared directly with --before-file and
--after-file, without running a stack.

Examples:
  python3 tests/compare-detection.py --before-image aegis-waf:before --after-image aegis-waf:after --out /tmp/detection
  python3 tests/compare-detection.py --before-file before.json --after-file after.json --out /tmp/detection --intended intended.txt
Exit status: 0 match (or only intended differences), 1 a difference was found, 2 usage or setup error.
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

import detection_comparison
import image_capabilities

DEPENDENCIES: list[str] = []
EFFICACY_TIMEOUT_SECONDS = 7200


class Result(NamedTuple):
    """Return matrix for fallible steps."""

    status: bool
    output: object = None
    error: str | None = None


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
            "  %(prog)s --before-image aegis-waf:before --after-image aegis-waf:after --out /tmp/detection\n"
            "  %(prog)s --before-file before.json --after-file after.json --intended intended.txt --out /tmp/detection\n"
            "Exit status: 0 match, 1 unintended difference, 2 usage or setup error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--before-image", default="",
                        help="Aegis image tag of the before build")
    parser.add_argument("--after-image", default="",
                        help="Aegis image tag of the after build")
    parser.add_argument("--before-file", default="",
                        help="existing before snapshot JSON instead of running --before-image")
    parser.add_argument("--after-file", default="",
                        help="existing after snapshot JSON instead of running --after-image")
    parser.add_argument("--out", default=".",
                        help="directory for snapshots, reports and side logs (default: current directory)")
    parser.add_argument("--intended", default="",
                        help="file naming intended differences, one stable request name per line")
    parser.add_argument("--capabilities", default="",
                        help="capability JSON shared with another comparison (probed from both images when omitted)")
    return parser


def run_logged(argv: list[str], cwd: Path, timeout: int, log_path: Path) -> Result:
    """Run a long command with its output redirected to a log file."""
    try:
        with log_path.open("wb") as log:
            completed = subprocess.run(argv, cwd=cwd, stdout=log,
                                       stderr=subprocess.STDOUT, timeout=timeout)
    except (subprocess.SubprocessError, OSError) as error:
        return Result(False, None, f"could not run {argv[0]}: {error}")
    if completed.returncode != 0:
        return Result(False, None, f"{argv[0]} exited {completed.returncode}; see {log_path.name}")
    return Result(True, log_path, None)


def _mode_error(args: argparse.Namespace) -> str:
    """Return a message when the image/file comparison mode is invalid."""
    images = (args.before_image, args.after_image)
    files = (args.before_file, args.after_file)
    if any(images) and any(files):
        return "use either --before-image/--after-image or --before-file/--after-file, not both"
    if not any(images) and not any(files):
        return "provide --before-image and --after-image, or --before-file and --after-file"
    if any(images) and not all(images):
        return "provide both --before-image and --after-image"
    if any(files) and not all(files):
        return "provide both --before-file and --after-file"
    return ""


def _check_mode(args: argparse.Namespace, parser: FullHelpArgumentParser) -> None:
    """Refuse a missing or mixed image/file comparison mode."""
    message = _mode_error(args)
    if message:
        parser.error(message)


def run_image_side(side: str, image: str, out_dir: Path, capabilities_path: str = "") -> Result:
    """Run the efficacy harness against one image and load its request snapshot."""
    side_dir = out_dir / side
    records_path = out_dir / f"{side}-requests.json"
    side_dir.mkdir(parents=True, exist_ok=True)
    argv = [sys.executable, str(TESTS / "efficacy.py"), "--image", image, "--no-build",
            "--out", str(side_dir), "--request-records", str(records_path)]
    if capabilities_path:
        argv += ["--capabilities", str(capabilities_path)]
    print(f"running efficacy harness for the {side} image {image} (log: {side_dir / 'efficacy.log'})",
          flush=True)
    logged = run_logged(argv, ROOT, EFFICACY_TIMEOUT_SECONDS, side_dir / "efficacy.log")
    if not logged.status:
        return Result(False, None, f"{side} image {image}: {logged.error}")
    loaded = detection_comparison.load_snapshot(records_path)
    if not loaded.status:
        return Result(False, None, f"{side} image {image}: {loaded.error}")
    return Result(True, loaded.output, None)


def shared_capabilities(args: argparse.Namespace, out_dir: Path) -> Result:
    """Return one capability file both builds share, probing each image once."""
    if args.capabilities:
        try:
            image_capabilities.load_capabilities(Path(args.capabilities))
        except ValueError as error:
            return Result(False, None, str(error))
        return Result(True, Path(args.capabilities), None)
    out_dir.mkdir(parents=True, exist_ok=True)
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
    return Result(True, path, None)


def load_file_side(path: str) -> Result:
    """Load one saved request snapshot file."""
    return detection_comparison.load_snapshot(Path(path))


def gather_snapshots(args: argparse.Namespace, out_dir: Path) -> Result:
    """Load or record both sides' request snapshots."""
    if args.before_file:
        before = load_file_side(args.before_file)
        if not before.status:
            return before
        after = load_file_side(args.after_file)
        if not after.status:
            return after
        return Result(True, {"before": before.output, "after": after.output}, None)
    out_dir.mkdir(parents=True, exist_ok=True)
    shared = shared_capabilities(args, out_dir)
    if not shared.status:
        return shared
    before = run_image_side("before", args.before_image, out_dir, str(shared.output))
    if not before.status:
        return before
    after = run_image_side("after", args.after_image, out_dir, str(shared.output))
    if not after.status:
        return after
    return Result(True, {"before": before.output, "after": after.output}, None)


def write_outputs(out_dir: Path, result: dict) -> Result:
    """Write the comparison JSON and Markdown report."""
    json_path = out_dir / "detection-comparison.json"
    md_path = out_dir / "detection-comparison.md"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(detection_comparison.render_markdown(result), encoding="utf-8")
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
    _check_mode(args, parser)
    intended = set()
    if args.intended:
        parsed = detection_comparison.parse_intended(Path(args.intended))
        if not parsed.status:
            print(f"error: {parsed.error}", file=sys.stderr)
            return 2
        intended = parsed.output
    out_dir = Path(args.out)
    snapshots = gather_snapshots(args, out_dir)
    if not snapshots.status:
        print(f"error: {snapshots.error}", file=sys.stderr)
        return 2
    result = detection_comparison.compare_snapshots(
        snapshots.output["before"], snapshots.output["after"], intended)
    written = write_outputs(out_dir, result)
    if not written.status:
        print(f"error: {written.error}", file=sys.stderr)
        return 2
    print(detection_comparison.render_markdown(result), end="")
    print(f"JSON: {written.output['json']}")
    print(f"Markdown: {written.output['markdown']}")
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
