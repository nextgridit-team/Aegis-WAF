#!/usr/bin/env python3
"""Compare Aegis protection before and after a Coraza or CRS update.

Builds one application image from each named git version, runs the efficacy
harness with the generated value variations against both isolated stacks, and
writes a case-by-case comparison: a Markdown table for the pull request and a
machine-readable JSON result. The result passes only when no attack blocked
before gets through, no normal request that passed before is blocked, no
unresolved, failed or missing case exists, both runs inspected every generated
variation completely with the detection pack mounted, the harmless control
values passed, and the bundled-set rule number check passed for both trees.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import NamedTuple, NoReturn

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
sys.path.insert(0, str(TESTS))

import protection_comparison
import protection_variations

DEPENDENCIES: list[str] = []


class Result(NamedTuple):
    """Return matrix for fallible steps."""

    status: bool
    output: object = None
    error: str | None = None


class SideConfig(NamedTuple):
    """What one side of the comparison needs."""

    side: str
    ref: str
    commit: str
    work_dir: Path
    max_variations: int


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


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=__doc__,
        epilog=(
            "Examples:\n"
            "  %(prog)s --before origin/main --after HEAD --out /tmp/protection\n"
            "  %(prog)s --before v1.0.0 --after HEAD --max-variations 600 --out /tmp/protection\n"
            "Exit status: 0 pass, 1 comparison failed, 2 usage or setup error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--before", required=True,
                        help="Git ref of the version before the update (for example origin/main)")
    parser.add_argument("--after", default="HEAD",
                        help="Git ref of the version after the update; defaults to HEAD, which must match the checked-out commit")
    parser.add_argument("--out", default=".",
                        help="directory for protection-comparison.json / .md (default: current directory)")
    parser.add_argument("--max-variations", type=positive_int,
                        default=protection_variations.MAX_VARIATION_TOTAL,
                        help="upper bound on generated value variations per run (default: %(default)s)")
    return parser


def run_command(argv: list[str], cwd: Path, timeout: int) -> Result:
    """Run a command to completion and return its combined output."""
    try:
        completed = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, timeout=timeout)
    except (subprocess.SubprocessError, OSError) as error:
        return Result(False, None, f"could not run {argv[0]}: {error}")
    output = completed.stdout + completed.stderr
    if completed.returncode != 0:
        return Result(False, None, f"{argv[0]} exited {completed.returncode}: {output[-2000:].strip()}")
    return Result(True, output, None)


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


def _file_digest(path: Path) -> str | None:
    """Return the SHA-256 of one file, or None when it is absent."""
    try:
        with path.open("rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None


def battery_manifest(tree: Path) -> dict:
    """Return the battery file digests that both versions must share."""
    paths = [tree / "tests/efficacy/legit/corpus.json"]
    paths += sorted(tree.glob("tests/efficacy/heldout/*/cases.json"))
    return {path.relative_to(tree).as_posix(): _file_digest(path) for path in paths}


def run_rule_numbers(tree: Path) -> Result:
    """Run the bundled-set rule number test (#714) in one extracted tree."""
    argv = ["go", "test", "./internal/app", "-run", "^TestRuleNumbersExistInBundledSet$",
            "-count=1", "-v"]
    try:
        completed = subprocess.run(argv, cwd=tree, text=True, capture_output=True, timeout=900)
    except (subprocess.SubprocessError, OSError) as error:
        return Result(False, None, f"could not run the rule number check: {error}")
    output = completed.stdout + completed.stderr
    record = protection_comparison.summarize_rule_number_test(completed.returncode, output)
    return Result(True, record, None)


def build_image(image: str, tree: Path, log_path: Path) -> Result:
    """Build the application image from one extracted tree."""
    return run_logged(["docker", "build", "-t", image, str(tree)], tree, 3600, log_path)


def run_efficacy(image: str, out_dir: Path, log_path: Path, max_variations: int) -> Result:
    """Run the efficacy harness with value variations against one image."""
    out_dir.mkdir(parents=True, exist_ok=True)
    argv = [sys.executable, str(TESTS / "efficacy.py"), "--image", image, "--no-build",
            "--out", str(out_dir), "--variations", "--max-variations", str(max_variations)]
    return run_logged(argv, ROOT, 7200, log_path)


def prepare_side(config: SideConfig) -> Result:
    """Extract, check, build and measure one side of the comparison."""
    tree = config.work_dir / f"tree-{config.side}"
    out_dir = config.work_dir / f"out-{config.side}"
    image = f"aegis-waf:compare-{config.side}-{config.commit[:12]}"
    extracted = extract_tree(config.commit, tree)
    if not extracted.status:
        return extracted
    rule_numbers = run_rule_numbers(tree)
    if not rule_numbers.status:
        return rule_numbers
    built = build_image(image, tree, config.work_dir / f"build-{config.side}.log")
    if not built.status:
        return built
    measured = run_efficacy(image, out_dir, config.work_dir / f"efficacy-{config.side}.log",
                            config.max_variations)
    if not measured.status:
        return measured
    loaded = protection_comparison.load_report(out_dir / "efficacy-report.json")
    if not loaded.status:
        return loaded
    return Result(True, {"ref": config.ref, "commit": config.commit, "image": image,
                         "rule_numbers": rule_numbers.output, "manifest": battery_manifest(tree),
                         "report": loaded.output}, None)


def _resolve_refs(args: argparse.Namespace) -> Result:
    """Resolve the before, after and checked-out commits."""
    before = resolve_commit(args.before)
    if not before.status:
        return before
    after = resolve_commit(args.after)
    if not after.status:
        return after
    head = resolve_commit("HEAD")
    if not head.status:
        return head
    if after.output != head.output:
        return Result(False, None, f"--after ({after.output[:12]}) must name the checked-out "
                                    f"commit ({str(head.output)[:12]}); check out that commit first")
    return Result(True, {"before": before.output, "after": after.output, "head": head.output}, None)


def _side_provenance(side: dict) -> dict:
    """Return the provenance block for one prepared side."""
    return {"ref": side["ref"], "commit": side["commit"], "image": side["image"]}


def _prepare_sides(args: argparse.Namespace, refs: dict, work: Path) -> Result:
    """Prepare both sides sequentially and return their bundles."""
    sides = {}
    for side, ref in (("before", args.before), ("after", args.after)):
        config = SideConfig(side, ref, refs[side], work, args.max_variations)
        prepared = prepare_side(config)
        if not prepared.status:
            return Result(False, None, f"{side}: {prepared.error}")
        sides[side] = prepared.output
    return Result(True, sides, None)


def write_outputs(out_dir: Path, result: dict) -> Result:
    """Write the machine-readable JSON and the Markdown table for the PR."""
    json_path = out_dir / "protection-comparison.json"
    md_path = out_dir / "protection-comparison.md"
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(protection_comparison.render_markdown(result), encoding="utf-8")
    except OSError as error:
        return Result(False, None, f"cannot write comparison output: {error}")
    return Result(True, {"json": json_path, "markdown": md_path}, None)


def write_side_reports(out_dir: Path, sides: dict) -> Result:
    """Write each side's full efficacy report beside the comparison result."""
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        for side, name in (("before", "before-efficacy-report.json"),
                           ("after", "after-efficacy-report.json")):
            path = out_dir / name
            path.write_text(json.dumps(sides[side]["report"], indent=2) + "\n", encoding="utf-8")
    except OSError as error:
        return Result(False, None, f"cannot write side efficacy reports: {error}")
    return Result(True, None, None)


def _compare_prepared(args: argparse.Namespace, refs: dict, work: Path) -> Result:
    """Prepare both sides, evaluate the comparison and write its outputs."""
    prepared = _prepare_sides(args, refs, work)
    if not prepared.status:
        return prepared
    sides = prepared.output
    battery_reasons = protection_comparison.compare_battery_manifests(
        sides["before"]["manifest"], sides["after"]["manifest"])
    provenance = {
        "before": {**_side_provenance(sides["before"]),
                   "report": "before-efficacy-report.json"},
        "after": {**_side_provenance(sides["after"]),
                  "report": "after-efficacy-report.json"},
        "battery": {"commit": refs["head"]}}
    result = protection_comparison.evaluate(
        sides["before"]["report"], sides["after"]["report"],
        rule_numbers={"before": sides["before"]["rule_numbers"],
                      "after": sides["after"]["rule_numbers"]},
        provenance=provenance, battery_reasons=battery_reasons)
    reports = write_side_reports(Path(args.out), sides)
    if not reports.status:
        return reports
    written = write_outputs(Path(args.out), result)
    if not written.status:
        return written
    return Result(True, {"comparison": result, "written": written.output}, None)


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
    refs = _resolve_refs(args)
    if not refs.status:
        print(f"error: {refs.error}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="aegis-compare-") as temp:
        compared = _compare_prepared(args, refs.output, Path(temp))
    if not compared.status:
        print(f"error: {compared.error}", file=sys.stderr)
        return 2
    result = compared.output["comparison"]
    print(protection_comparison.render_markdown(result), end="")
    print(f"JSON: {compared.output['written']['json']}")
    print(f"Markdown: {compared.output['written']['markdown']}")
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
