#!/usr/bin/env python3
"""Compare the normal-request Go benchmarks of a change with its base.

Extracts the merge-base tree and the checked-out commit into temporary
directories, copies the head benchmark definitions into the base tree so both
sides run the same four request shapes, and runs BenchmarkNormalRequests on
the same runner for both trees in alternating base/head and head/base rounds.
Allocations must stay within a narrow margin (5% by default); wall-clock time
has a wide margin (50% by default) because a shared runner is noisy. The exit
status is 0 for a pass, 1 for a clear slowdown and 2 for a usage or setup error.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import NamedTuple, NoReturn

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
sys.path.insert(0, str(TESTS))

import speed_comparison

DEPENDENCIES: list[str] = []
BENCHMARK_SOURCES: tuple[str, ...] = (
    "internal/app/normal_request_benchmark_test.go",
    "internal/loadtest/loadtest.go",
)
BENCHMARK_PATTERN = "^BenchmarkNormalRequests$"
BENCHTIME_PATTERN = re.compile(r"^\d+(?:\.\d+)?(?:ms|s)$")
COMMAND_TIMEOUT_SECONDS = 1200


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


def positive_int(value: str) -> int:
    """Parse a positive integer option value."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def positive_float(value: str) -> float:
    """Parse a positive number option value."""
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive number") from error
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


def positive_benchtime(value: str) -> str:
    """Parse a positive Go benchmark duration such as 500ms or 2s."""
    if not BENCHTIME_PATTERN.match(value):
        raise argparse.ArgumentTypeError("must be a positive Go duration such as 500ms or 2s")
    if float(re.sub(r"(?:ms|s)$", "", value)) <= 0:
        raise argparse.ArgumentTypeError("must be a positive Go duration such as 500ms or 2s")
    return value


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=__doc__,
        epilog=(
            "Examples:\n"
            "  %(prog)s --base origin/main --out /tmp/speed\n"
            "  %(prog)s --base \"$BASE_SHA\" --count 5 --benchtime 500ms\n"
            "Exit status: 0 pass, 1 clear slowdown, 2 usage or setup error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--base", default="origin/main",
                        help="Git ref of the base commit to compare against (default: origin/main)")
    parser.add_argument("--after", default="HEAD",
                        help="Git ref of the changed commit; defaults to HEAD, which must match the checked-out commit")
    parser.add_argument("--out", default=".",
                        help="directory for speed-comparison.json / .md (default: current directory)")
    parser.add_argument("--count", type=positive_int, default=5,
                        help="Go benchmark repetitions per side (default: %(default)s)")
    parser.add_argument("--benchtime", type=positive_benchtime, default="500ms",
                        help="Go benchmark duration per workload (default: %(default)s)")
    parser.add_argument("--allocation-growth-percent", type=positive_float, default=5.0,
                        help="allowed growth of allocation bytes and counts in percent (default: %(default)s)")
    parser.add_argument("--time-growth-percent", type=positive_float, default=50.0,
                        help="allowed growth of benchmark time in percent (default: %(default)s)")
    return parser


def run_command(argv: list[str], cwd: Path, timeout: int = COMMAND_TIMEOUT_SECONDS) -> Result:
    """Run a command to completion and return its combined output."""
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


def resolve_commit(ref: str) -> Result:
    """Resolve one git ref to its commit hash."""
    result = run_command(["git", "-C", str(ROOT), "rev-parse", "--verify",
                          "--end-of-options", f"{ref}^{{commit}}"], ROOT, 60)
    if not result.status:
        return Result(False, None, f"cannot resolve ref {ref}: {result.error}")
    return Result(True, str(result.output).strip(), None)


def merge_base(first: str, second: str) -> Result:
    """Return the merge-base commit of two commits."""
    result = run_command(["git", "-C", str(ROOT), "merge-base", first, second], ROOT, 60)
    if not result.status:
        return Result(False, None, f"cannot find the merge base of {first[:12]} and {second[:12]}: {result.error}")
    return Result(True, str(result.output).strip(), None)


def extract_tree(commit: str, destination: Path) -> Result:
    """Extract one commit's tracked files into a fresh directory."""
    tar_path = destination.parent / f"{destination.name}.tar"
    archived = run_command(["git", "-C", str(ROOT), "archive", "--format=tar",
                            "-o", str(tar_path), commit], ROOT, 300)
    if not archived.status:
        return archived
    try:
        destination.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tar_path) as archive:
            archive.extractall(destination, filter="data")
    except (tarfile.TarError, OSError, TypeError) as error:
        return Result(False, None, f"cannot extract tree {commit[:12]}: {error}")
    return Result(True, destination, None)


def sync_benchmark_sources(head_tree: Path, base_tree: Path) -> Result:
    """Copy the head benchmark definitions into the base tree."""
    for relative in BENCHMARK_SOURCES:
        source = head_tree / relative
        if not source.is_file():
            return Result(False, None, f"{relative} is missing from the head tree")
        destination = base_tree / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copyfile(source, destination)
        except OSError as error:
            return Result(False, None, f"cannot copy {relative} into the base tree: {error}")
    return Result(True, None, None)


def run_benchmarks(tree: Path, count: int, benchtime: str) -> Result:
    """Run BenchmarkNormalRequests in one extracted tree and parse its output."""
    argv = ["go", "test", "./internal/app", "-run", "^$", "-bench", BENCHMARK_PATTERN,
            "-benchmem", "-benchtime", benchtime, "-count", str(count)]
    run = run_command(argv, tree)
    if not run.status:
        return run
    return speed_comparison.parse_benchmark_output(str(run.output))


def write_outputs(out_dir: Path, result: dict) -> Result:
    """Write the machine-readable JSON and Markdown summary."""
    json_path = out_dir / "speed-comparison.json"
    md_path = out_dir / "speed-comparison.md"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(speed_comparison.render_markdown(result), encoding="utf-8")
    except OSError as error:
        return Result(False, None, f"cannot write comparison output: {error}")
    return Result(True, {"json": json_path, "markdown": md_path}, None)


def resolve_refs(args: argparse.Namespace) -> Result:
    """Resolve the base, after and checked-out commits."""
    base = resolve_commit(args.base)
    if not base.status:
        return base
    after = resolve_commit(args.after)
    if not after.status:
        return after
    head = resolve_commit("HEAD")
    if not head.status:
        return head
    if after.output != head.output:
        return Result(False, None, f"--after ({str(after.output)[:12]}) must name the checked-out "
                                    f"commit ({str(head.output)[:12]}); check out that commit first")
    ancestor = merge_base(str(base.output), str(after.output))
    if not ancestor.status:
        return ancestor
    return Result(True, {
        "base_ref": args.base,
        "base_commit": ancestor.output,
        "base_requested": base.output,
        "after_ref": args.after,
        "after_commit": after.output,
    }, None)


def compare_trees(refs: dict, args: argparse.Namespace, work_dir: Path) -> Result:
    """Extract both trees, run the benchmarks and evaluate the comparison."""
    base_tree = work_dir / "tree-base"
    head_tree = work_dir / "tree-head"
    for commit, tree in ((str(refs["base_commit"]), base_tree), (str(refs["after_commit"]), head_tree)):
        extracted = extract_tree(commit, tree)
        if not extracted.status:
            return extracted
    synced = sync_benchmark_sources(head_tree, base_tree)
    if not synced.status:
        return synced
    base_runs: dict[str, dict[str, list[float]]] = {}
    head_runs: dict[str, dict[str, list[float]]] = {}
    for round_index in range(args.count):
        pair = (("base", base_tree), ("head", head_tree))
        if round_index % 2 == 1:
            pair = (("head", head_tree), ("base", base_tree))
        for side, tree in pair:
            run = run_benchmarks(tree, 1, args.benchtime)
            if not run.status:
                return Result(False, None, f"{side} benchmarks round {round_index + 1} failed: {run.error}")
            if side == "base":
                base_runs = speed_comparison.merge_benchmark_runs(base_runs, run.output)
            else:
                head_runs = speed_comparison.merge_benchmark_runs(head_runs, run.output)
    thresholds = speed_comparison.Thresholds(
        allocation_growth=args.allocation_growth_percent / 100.0,
        time_growth=args.time_growth_percent / 100.0,
    )
    compared = speed_comparison.compare_runs(base_runs, head_runs, thresholds)
    if not compared.status:
        return compared
    result = {**refs, "count": args.count, "benchtime": args.benchtime, **compared.output}
    return Result(True, result, None)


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
    refs = resolve_refs(args)
    if not refs.status:
        print(f"error: {refs.error}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="aegis-speed-") as temp:
        compared = compare_trees(refs.output, args, Path(temp))
    if not compared.status:
        print(f"error: {compared.error}", file=sys.stderr)
        return 2
    result = compared.output
    written = write_outputs(Path(args.out), result)
    if not written.status:
        print(f"error: {written.error}", file=sys.stderr)
        return 2
    print(speed_comparison.render_markdown(result), end="")
    print(f"JSON: {written.output['json']}")
    print(f"Markdown: {written.output['markdown']}")
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
