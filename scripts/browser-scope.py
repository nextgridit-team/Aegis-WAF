#!/usr/bin/env python3
"""Decide whether a change needs the complete browser suite before merging.

The complete browser suite (tests/acme-browser.py) runs in the merge queue
only when a change touches the dashboard (web/) or one of the two files that
drive the suite: tests/browser.cjs or tests/acme-browser.py. Every other
change, and every pull request, reports the check as skipped, which GitHub
counts as passed. An unreadable file list prints no answer and exits nonzero,
so the workflow runs the suite instead of skipping it.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple, NoReturn, Sequence

DEPENDENCIES: list[str] = []

BROWSER_DIRECTORY = "web/"
BROWSER_FILES = ("tests/browser.cjs", "tests/acme-browser.py")
SAFE_REVISION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._/^~{}-]*$")
REPORTED_PATHS = 5


class Result(NamedTuple):
    """Return matrix for fallible functions."""

    status: bool
    output: object = None
    error: str | None = None


class Decision(NamedTuple):
    """The classification of one change's file list."""

    browser_needed: bool
    browser_paths: tuple[str, ...]
    reason: str


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Usage errors print the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error and the full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def is_browser_path(path: str) -> bool:
    """Return True when one repository-relative path requires the browser suite."""
    if not path or path.startswith("/"):
        return False
    if path in BROWSER_FILES:
        return True
    return path.startswith(BROWSER_DIRECTORY) and len(path) > len(BROWSER_DIRECTORY)


def classify_paths(paths: Sequence[str]) -> Result:
    """Classify changed paths; an empty list needs no browser suite."""
    entries = [path for path in paths if path]
    if not entries:
        return Result(True, Decision(False, (), "no changed files were reported"), None)
    browser = tuple(path for path in entries if is_browser_path(path))
    if browser:
        listed = ", ".join(browser[:REPORTED_PATHS])
        if len(browser) > REPORTED_PATHS:
            listed += f" and {len(browser) - REPORTED_PATHS} more"
        reason = f"{len(browser)} changed file(s) require the complete browser suite: {listed}"
        return Result(True, Decision(True, browser, reason), None)
    reason = (
        f"none of the {len(entries)} changed file(s) touch web/, "
        "tests/browser.cjs or tests/acme-browser.py"
    )
    return Result(True, Decision(False, (), reason), None)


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


def parse_paths(output: str) -> Result:
    """Return the changed paths from one `git diff --name-only -z` output."""
    fields = output.split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    return Result(True, fields, None)


def changed_paths(base: str, head: str, root: Path) -> Result:
    """Return the files changed from the merge base of base and head to head.

    Rename detection is off, so a rename is reported under both its old and
    its new path and either path can require the browser suite.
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
        ["diff", "--name-only", "-z", "--no-renames", "--no-abbrev", merge_id, head_id, "--"],
        root,
    )
    if not diff.status:
        return diff
    return parse_paths(str(diff.output))


def decide(base: str, head: str, root: Path) -> Result:
    """Classify every file changed between base and head."""
    paths = changed_paths(base, head, root)
    if not paths.status:
        return paths
    return classify_paths(paths.output)


def build_parser() -> FullHelpArgumentParser:
    """Build the command-line parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=(
            "Decide whether files changed between two commits require the "
            "complete browser suite before merging; prints browser-needed=true "
            "or false for $GITHUB_OUTPUT and fails without an answer when the "
            "file list cannot be read."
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
    answer = "true" if decision.browser_needed else "false"
    print(f"browser-needed={answer}")
    print(f"classification: {decision.reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
