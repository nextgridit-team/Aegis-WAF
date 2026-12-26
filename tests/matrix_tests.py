#!/usr/bin/env python3
"""Run the complete generated matrix tests without the race detector.

The race build runs a fixed rotation sample of these tests so it stays fast;
every code change also runs the complete matrix in the local full gate and in
the "Complete matrix tests without race" GitHub job, through this script. The
list is checked against every test that branches on raceDetectorEnabled so a
new sampled matrix test cannot be left out, and any reference outside a listed
test body or the two constant-definition files is an error, so a branch moved
into a shared helper cannot escape the check.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "internal/app"
MATRIX_TESTS = (
    "TestGraphQLBatchLiteralsAlwaysInspected",
    "TestJobAdSentencesBlockCommandsInEveryPlacement",
    "TestJobAdSentencesMatchMain",
    "TestJobAdTimeFragmentsStayRefused",
    "TestJobAdTimeLetterVariantsMatchMain",
    "TestJobAdTimeShapesMatchMain",
    "TestJobAdTimeUnicodeSpaces",
)
# The two build-tagged files that define the raceDetectorEnabled constant.
CONSTANT_FILES = {"race_detector_race_test.go", "race_detector_norace_test.go"}
REFERENCE = re.compile(r"\braceDetectorEnabled\b")
FUNCTION = re.compile(r"^func (?:\([^)]*\)\s*)?(\w+)\(", re.M)


def references(text: str) -> list[str | None]:
    """Enclosing top-level function of each code reference to raceDetectorEnabled."""
    found = []
    offset = 0
    for line in text.splitlines(keepends=True):
        if REFERENCE.search(line.split("//", 1)[0]):
            enclosing = [match.group(1) for match in FUNCTION.finditer(text[:offset])]
            found.append(enclosing[-1] if enclosing else None)
        offset += len(line)
    return found


def discovered_tests() -> set[str]:
    names = set()
    for path in sorted(APP.glob("*_test.go")):
        if path.name in CONSTANT_FILES:
            continue
        text = path.read_text(encoding="utf-8")
        for function in references(text):
            if function is not None and function.startswith("Test"):
                names.add(function)
    return names


def unlisted_references() -> list[str]:
    """References outside a listed matrix test body or the constant-definition files."""
    outside = []
    for path in sorted(APP.glob("*_test.go")):
        if path.name in CONSTANT_FILES:
            continue
        text = path.read_text(encoding="utf-8")
        for function in references(text):
            if function not in MATRIX_TESTS:
                outside.append("%s:%s" % (path.name, function or "<top level>"))
    return outside


def pattern() -> str:
    discovered = discovered_tests()
    listed = set(MATRIX_TESTS)
    outside = unlisted_references()
    if discovered != listed or outside:
        raise SystemExit(
            "matrix test list mismatch: unlisted=%s stale=%s outside=%s"
            % (sorted(discovered - listed), sorted(listed - discovered), outside)
        )
    return "^(" + "|".join(sorted(listed)) + ")$"


def run() -> int:
    command = ["go", "test", "-count=1", "-timeout=15m", "./internal/app", "-run", pattern()]
    result = subprocess.run(command, cwd=ROOT, check=False, timeout=16 * 60)
    return result.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Examples: matrix_tests.py run | matrix_tests.py --check | matrix_tests.py --pattern",
        usage="%(prog)s [run | --check | --pattern]",
    )
    parser.add_argument("command", nargs="?", choices=("run",), help="run the complete matrix tests")
    parser.add_argument("--check", action="store_true", help="verify the matrix test list is complete")
    parser.add_argument("--pattern", action="store_true", help="print the go test -run pattern")
    return parser


def main() -> int:
    if len(sys.argv) == 1:
        build_parser().print_help()
        return 2
    args = build_parser().parse_args()
    if args.pattern:
        print(pattern())
        return 0
    if args.check:
        pattern()
        print(f"matrix tests: {len(MATRIX_TESTS)} complete")
        return 0
    if args.command == "run":
        return run()
    return 2


if __name__ == "__main__":
    sys.exit(main())
