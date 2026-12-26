#!/usr/bin/env python3
"""Run the complete generated matrix tests without the race detector.

The race build runs a fixed rotation sample of these tests so it stays fast;
every code change also runs the complete matrix in the local full gate and in
the "Complete matrix tests without race" GitHub job, through this script. The
list is checked against every test that branches on raceDetectorEnabled so a
new sampled matrix test cannot be left out.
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


def discovered_tests() -> set[str]:
    names = set()
    for path in sorted(APP.glob("*_test.go")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"^func (Test\w+)\(t \*testing\.T\) \{", text, re.M):
            rest = text[match.end():]
            following = re.search(r"^func ", rest, re.M)
            body = rest[:following.start()] if following else rest
            if "raceDetectorEnabled" in body:
                names.add(match.group(1))
    return names


def pattern() -> str:
    discovered = discovered_tests()
    listed = set(MATRIX_TESTS)
    if discovered != listed:
        raise SystemExit(
            "matrix test list mismatch: unlisted=%s stale=%s"
            % (sorted(discovered - listed), sorted(listed - discovered))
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
