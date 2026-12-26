#!/usr/bin/env python3
"""Decide whether every changed file of a change counts as documentation.

The CI checks read the changed file list of a pull request or a merge-queue
group and run every check unless every changed file is documentation. This
script holds that rule in one place: README.md, CONTRIBUTING.md, CHANGELOG.md
and plain text, image or JSON files under docs/ and changelog.d/ are
documentation, except the parts of docs/ and skills/ that ship inside the
product or are generated from it (docs/management-api/**, docs/glossary.md and
skills/**). Code files inside docs/, symbolic links and executable files count
as code, renames count under both the old and the new path, and an empty or
unreadable list is not documentation only, so every check runs when the script
cannot answer.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple, NoReturn, Sequence

DEPENDENCIES: list[str] = []

DOCUMENTATION_FILES = ("README.md", "CONTRIBUTING.md", "CHANGELOG.md")
DOCUMENTATION_PREFIXES = ("changelog.d/", "docs/")
DOCUMENTATION_SUFFIXES = (".md", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".json", ".txt")
PRODUCT_FILES = ("docs/glossary.md",)
PRODUCT_PREFIXES = ("docs/management-api/", "skills/")
PLAIN_MODES = ("100644", "000000")
SAFE_REVISION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._/^~{}-]*$")
REPORTED_PRODUCT_PATHS = 5


class Result(NamedTuple):
    """Return matrix for fallible functions."""

    status: bool
    output: object = None
    error: str | None = None


class Decision(NamedTuple):
    """The classification of one change's file list."""

    documentation_only: bool
    product_paths: tuple[str, ...]
    reason: str


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Usage errors print the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error and the full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def is_documentation(path: str) -> bool:
    """Return True when one repository-relative path counts as documentation."""
    if not path or path.startswith("/"):
        return False
    if path in PRODUCT_FILES or path.startswith(PRODUCT_PREFIXES):
        return False
    if path in DOCUMENTATION_FILES:
        return True
    if not path.startswith(DOCUMENTATION_PREFIXES):
        return False
    return Path(path).suffix.lower() in DOCUMENTATION_SUFFIXES


def classify_changes(changes: Sequence[tuple[str, bool]]) -> Result:
    """Classify (path, plain-file) pairs; an empty list is not documentation only."""
    entries = [(path, plain) for path, plain in changes if path]
    if not entries:
        return Result(True, Decision(False, (), "no changed files were reported"), None)
    product = tuple(path for path, plain in entries if not plain or not is_documentation(path))
    if product:
        listed = ", ".join(product[:REPORTED_PRODUCT_PATHS])
        if len(product) > REPORTED_PRODUCT_PATHS:
            listed += f" and {len(product) - REPORTED_PRODUCT_PATHS} more"
        reason = f"{len(product)} changed file(s) are not plain documentation: {listed}"
        return Result(True, Decision(False, product, reason), None)
    reason = f"all {len(entries)} changed file(s) are documentation"
    return Result(True, Decision(True, (), reason), None)


def classify_paths(paths: Sequence[str]) -> Result:
    """Classify a list of changed paths that are all plain files."""
    return classify_changes([(path, True) for path in paths])


def git_output(arguments: Sequence[str], root: Path) -> Result:
    """Run git in one repository root and return its standard output."""
    try:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return Result(False, None, f"git {arguments[0]} failed: {exc}")
    return Result(True, completed.stdout, None)


def resolve_commit(revision: str, root: Path) -> Result:
    """Resolve one revision to a full commit id, refusing option-like input."""
    if not SAFE_REVISION.match(revision):
        return Result(False, None, f"revision is not a plain commit name: {revision!r}")
    return git_output(
        ["rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"], root
    )


def parse_raw_diff(fields: list[str]) -> Result:
    """Return (path, plain-file) pairs from one `git diff --raw -z` output."""
    if len(fields) % 2:
        return Result(False, None, "git returned an incomplete file list")
    entries: list[tuple[str, bool]] = []
    for index in range(0, len(fields), 2):
        record = fields[index]
        parts = record.lstrip(":").split()
        if not record.startswith(":") or len(parts) < 2:
            return Result(False, None, f"unreadable diff record: {record!r}")
        plain = all(mode in PLAIN_MODES for mode in parts[:2])
        entries.append((fields[index + 1], plain))
    return Result(True, entries, None)


def changed_entries(base: str, head: str, root: Path) -> Result:
    """Return the files changed from the merge base of base and head to head.

    Each entry is a path and whether both of its sides are plain files.
    Rename detection is off, so a rename is reported under both its old and its
    new path and either path can make the change non-documentation.
    """
    base_commit = resolve_commit(base, root)
    if not base_commit.status:
        return base_commit
    head_commit = resolve_commit(head, root)
    if not head_commit.status:
        return head_commit
    base_id = str(base_commit.output).strip()
    head_id = str(head_commit.output).strip()
    merge_base = git_output(["merge-base", base_id, head_id], root)
    if not merge_base.status:
        return merge_base
    merge_id = str(merge_base.output).strip().splitlines()[0]
    diff = git_output(
        ["diff", "--raw", "-z", "--no-renames", "--no-abbrev", merge_id, head_id, "--"], root
    )
    if not diff.status:
        return diff
    fields = str(diff.output).split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    return parse_raw_diff(fields)


def decide(base: str, head: str, root: Path) -> Result:
    """Classify every file changed between base and head."""
    entries = changed_entries(base, head, root)
    if not entries.status:
        return entries
    return classify_changes(entries.output)


def build_parser() -> FullHelpArgumentParser:
    """Build the command-line parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=(
            "Decide whether every file changed between two commits is "
            "documentation; prints documentation-only=true or false for "
            "$GITHUB_OUTPUT and fails when the file list cannot be read."
        ),
        epilog=(
            "Examples:\n"
            "  %(prog)s --base origin/main --head HEAD\n"
            "  %(prog)s --base 0123456789abcdef0123456789abcdef01234567 --head HEAD --root .\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--base", required=True, help="Commit the change is compared against")
    parser.add_argument("--head", required=True, help="Commit whose changed files are classified")
    parser.add_argument(
        "--root", default=".", help="Repository root to inspect (default: current directory)"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the classifier and return the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    result = decide(args.base, args.head, Path(args.root).resolve())
    if not result.status:
        print(f"error: {result.error}", file=sys.stderr)
        return 1
    decision = result.output
    assert isinstance(decision, Decision), "decide returns a Decision on success"
    answer = "true" if decision.documentation_only else "false"
    print(f"documentation-only={answer}")
    print(f"classification: {decision.reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
