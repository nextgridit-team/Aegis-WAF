#!/usr/bin/env python3
"""Generate the management API documentation twins from the split area files.

The files under docs/management-api/ named [0-9][0-9]-*.md are the single
source of truth: one file per area, concatenated in numeric name order.
This script concatenates them and writes the result to the two generated
twins, docs/management-api.md and internal/app/agent_management_contract.md,
which must stay byte-identical because the second is embedded in the Go
binary and served by the get_management_contract MCP tool. The twins are
never hand-edited; a change is made in the area files and regenerated.

With --check nothing is written: the script verifies that both committed
twins match the concatenation of the area files and exits nonzero naming
any drifted file, so continuous integration can fail on drift.

Exit status: 0 success (or check passed), 1 drift or failure, 2 usage.
"""
import argparse
import sys
from pathlib import Path
from typing import NoReturn

# D1: stdlib only; no third-party dependencies.
DEPENDENCIES = []

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE_GLOB = "[0-9][0-9]-*.md"
SOURCE_DIR = REPO_ROOT / "docs" / "management-api"
GENERATED_TWINS = (
    REPO_ROOT / "docs" / "management-api.md",
    REPO_ROOT / "internal" / "app" / "agent_management_contract.md",
)


class FullHelpArgumentParser(argparse.ArgumentParser):
    """B2: any usage error prints the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error, then the full help, and exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=(
            "Generate the management API documentation twins "
            "(docs/management-api.md and internal/app/agent_management_contract.md) "
            "from the split area files in docs/management-api/, or verify that the "
            "committed twins match them."
        ),
        epilog=(
            "Examples:\n"
            "  %(prog)s --check\n"
            "      Verify both committed twins against the area files; write nothing.\n"
            "  %(prog)s --write\n"
            "      Regenerate both twins from the area files."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify that both committed twins match the area files; exit 1 naming any drifted file.",
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="Regenerate both twins from the area files (never hand-edit the twins).",
    )
    return parser


def concatenated_sources() -> bytes:
    """Return the concatenation of the area files in sorted name order.

    Validates the source layout at entry and raises ValueError for a missing
    source directory, no matching area files or an empty area file; file read
    errors propagate as OSError. The caller owns the returned bytes.
    """
    if not SOURCE_DIR.is_dir():
        raise ValueError(f"missing source directory: {SOURCE_DIR}")
    paths = sorted(SOURCE_DIR.glob(SOURCE_GLOB))
    if not paths:
        raise ValueError(f"no area files match {SOURCE_DIR / SOURCE_GLOB}")
    chunks = []
    for path in paths:
        data = path.read_bytes()
        if not data:
            raise ValueError(f"area file is empty: {path.name}")
        chunks.append(data)
    return b"".join(chunks)


def write_twin(path: Path, content: bytes) -> str:
    """Write one generated twin atomically; returns 'rewrote' or 'unchanged'."""
    if path.is_file() and path.read_bytes() == content:
        return "unchanged"
    temp = path.with_name(path.name + ".tmp")
    temp.write_bytes(content)
    temp.replace(path)
    return "rewrote"


def run_check(content: bytes) -> int:
    """Compare both committed twins with the generated content; returns exit code."""
    drifted = False
    for twin in GENERATED_TWINS:
        if not twin.is_file():
            print(f"drift: {twin.relative_to(REPO_ROOT)} is missing", file=sys.stderr)
            drifted = True
        elif twin.read_bytes() != content:
            print(
                f"drift: {twin.relative_to(REPO_ROOT)} does not match the area "
                "files in docs/management-api/ — never hand-edit a generated "
                "twin; make the change in the area file, then run "
                "scripts/generate-management-contract.py --write",
                file=sys.stderr,
            )
            drifted = True
    if not drifted:
        print(
            "management contract check: both twins match "
            "docs/management-api/[0-9][0-9]-*.md"
        )
        return 0
    return 1


def run_write(content: bytes) -> int:
    """Regenerate both twins; returns the exit code."""
    for twin in GENERATED_TWINS:
        outcome = write_twin(twin, content)
        print(f"{twin.relative_to(REPO_ROOT)}: {outcome}")
    return 0


def main(argv: list | None = None) -> int:
    """Run the tool; returns the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:  # B1: no args -> help
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    try:
        content = concatenated_sources()
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.check:
        return run_check(content)
    return run_write(content)


if __name__ == "__main__":
    sys.exit(main())
