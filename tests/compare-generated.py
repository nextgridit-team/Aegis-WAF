#!/usr/bin/env python3
"""Compare two Aegis builds on generated requests (#1339).

The recorded comparison in ``tests/compare-detection.py`` compares requests a
corpus already holds. A change that lets a rule, a pass or a cache read less
can still pass it while behaving differently for requests nobody recorded.
This command builds a deterministic request plan from parts (rule-family
payloads, carriers, surroundings and encodings), sends the same plan to both
images in isolated throwaway stacks and compares every request with the
detection comparison rules: identical snapshots pass, any unintended
difference fails, and in particular a request the before build refuses and
the after build lets pass is a failure. Saved snapshots can also be compared
directly with --before-file and --after-file.

Examples:
  python3 tests/compare-generated.py --before-image aegis-waf:before --after-image aegis-waf:after --out /tmp/generated
  python3 tests/compare-generated.py --before-image aegis-waf:before --after-image aegis-waf:after --profile small --out /tmp/generated
  python3 tests/compare-generated.py --before-file before.json --after-file after.json --out /tmp/generated
Exit status: 0 match (or only intended differences), 1 a difference was found, 2 usage or setup error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import NamedTuple, NoReturn

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import detection_comparison
import generated_comparison_stack
import generated_requests

DEPENDENCIES: list[str] = []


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


def positive_int(value: str) -> int:
    """Parse a positive integer option value."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=__doc__,
        epilog=(
            "Examples:\n"
            "  %(prog)s --before-image aegis-waf:before --after-image aegis-waf:after --out /tmp/generated\n"
            "  %(prog)s --before-image aegis-waf:before --after-image aegis-waf:after --profile small\n"
            "  %(prog)s --before-file before.json --after-file after.json --intended intended.txt --out /tmp/generated\n"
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
    parser.add_argument("--seed", type=positive_int, default=generated_requests.DEFAULT_SEED,
                        help="generated plan seed (default: %(default)s)")
    parser.add_argument("--profile", choices=generated_requests.PROFILES, default="full",
                        help="generated plan size: full for the complete set, small for the ordinary-test subset (default: full)")
    return parser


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


def _write_side_file(out_dir: Path, name: str, snapshot: dict) -> Result:
    """Write one recorded generated snapshot for both builds."""
    path = out_dir / name
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as error:
        return Result(False, None, f"cannot write snapshot {path}: {error}")
    return Result(True, path, None)


def _run_image_side(side: str, image: str, args: argparse.Namespace, out_dir: Path) -> Result:
    """Run the generated plan on one image and keep its snapshot."""
    print(f"running generated requests on the {side} image {image} "
          f"(seed {args.seed}, profile {args.profile})", flush=True)
    run = generated_comparison_stack.run_image(image, args.seed, args.profile)
    if not run.status:
        return Result(False, None, f"{side} image {image}: {run.error}")
    written = _write_side_file(out_dir, f"{side}-generated.json", run.output)
    if not written.status:
        return written
    return Result(True, run.output, None)


def _load_file_side(path: str) -> Result:
    """Load one saved generated snapshot file."""
    return detection_comparison.load_snapshot(Path(path))


def _gather_snapshots(args: argparse.Namespace, out_dir: Path) -> Result:
    """Load or record both sides' generated snapshots."""
    if args.before_file:
        before = _load_file_side(args.before_file)
        if not before.status:
            return before
        after = _load_file_side(args.after_file)
        if not after.status:
            return after
        return Result(True, {"before": before.output, "after": after.output}, None)
    before = _run_image_side("before", args.before_image, args, out_dir)
    if not before.status:
        return before
    after = _run_image_side("after", args.after_image, args, out_dir)
    if not after.status:
        return after
    return Result(True, {"before": before.output, "after": after.output}, None)


def _write_outputs(out_dir: Path, result: dict) -> Result:
    """Write the comparison JSON and Markdown report."""
    json_path = out_dir / "generated-comparison.json"
    md_path = out_dir / "generated-comparison.md"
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
    intended: set[str] = set()
    if args.intended:
        parsed = detection_comparison.parse_intended(Path(args.intended))
        if not parsed.status:
            print(f"error: {parsed.error}", file=sys.stderr)
            return 2
        intended = parsed.output
    out_dir = Path(args.out)
    snapshots = _gather_snapshots(args, out_dir)
    if not snapshots.status:
        print(f"error: {snapshots.error}", file=sys.stderr)
        return 2
    result = detection_comparison.compare_snapshots(
        snapshots.output["before"], snapshots.output["after"], intended)
    written = _write_outputs(out_dir, result)
    if not written.status:
        print(f"error: {written.error}", file=sys.stderr)
        return 2
    print(detection_comparison.render_markdown(result), end="")
    print(f"JSON: {written.output['json']}")
    print(f"Markdown: {written.output['markdown']}")
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
