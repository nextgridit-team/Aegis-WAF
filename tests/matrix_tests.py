#!/usr/bin/env python3
"""Run the complete matrix and large-input tests without the race detector.

The race build runs a fixed rotation sample or a smaller input of these tests
so it stays fast; every code change also runs the complete case set in the
local full gate and in the "Complete matrix tests without race" GitHub job,
through this script. The list is checked against every test that branches on
raceDetectorEnabled so a new sampled test cannot be left out, and any
reference outside a listed test body or the two constant-definition files is
an error, so a branch moved into a shared helper or a package-level
initializer cannot escape the check.

The GitHub job runs the tests in three parts side by side. MATRIX_PARTS
assigns every listed test to exactly one part, and the check refuses a part
that is empty, repeats a test, misses a listed test or names an unknown one.
A part runs with a Go timeout shorter than its job limit so a slow run stops
inside the test binary and names the test.
"""
import argparse
import bisect
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "internal/app"
MATRIX_TESTS = (
    "TestArgumentLimitBulkAndTuning",
    "TestGraphQLBatchLiteralsAlwaysInspected",
    "TestJavaCastExplanationsThroughEngine",
    "TestJobAdSentencesBlockCommandsInEveryPlacement",
    "TestJobAdSentencesMatchMain",
    "TestJobAdTimeFragmentsStayRefused",
    "TestJobAdTimeLetterVariantsMatchMain",
    "TestJobAdTimeShapesMatchMain",
    "TestJobAdTimeUnicodeSpaces",
    "TestJobAdWordSentencesMatchMain",
    "TestJobAdWordSentencesMatchMainSecondHalf",
    "TestMarkupConfirmationRepeatedValuesStayLinear",
    "TestSentenceTimeCommandSyntaxThroughRequests",
    "TestTextMediaTypes",
)
# Three parts, split by measured processor time: the three heaviest tests take
# most of it, so they never share a part. check_parts() enforces the exact
# coverage.
MATRIX_PARTS = (
    (
        "TestJobAdSentencesMatchMain",
        "TestJobAdTimeFragmentsStayRefused",
        "TestJobAdTimeLetterVariantsMatchMain",
        "TestJobAdTimeShapesMatchMain",
    ),
    ("TestJobAdWordSentencesMatchMain",),
    (
        "TestArgumentLimitBulkAndTuning",
        "TestGraphQLBatchLiteralsAlwaysInspected",
        "TestJavaCastExplanationsThroughEngine",
        "TestJobAdSentencesBlockCommandsInEveryPlacement",
        "TestJobAdTimeUnicodeSpaces",
        "TestJobAdWordSentencesMatchMainSecondHalf",
        "TestMarkupConfirmationRepeatedValuesStayLinear",
        "TestSentenceTimeCommandSyntaxThroughRequests",
        "TestTextMediaTypes",
    ),
)
RUN_TIMEOUT_MINUTES = 15
PART_TIMEOUT_MINUTES = 8
# The two build-tagged files that define the raceDetectorEnabled constant.
CONSTANT_FILES = {"race_detector_race_test.go", "race_detector_norace_test.go"}
REFERENCE = re.compile(r"\braceDetectorEnabled\b")
FUNCTION = re.compile(r"^func (?:\([^)]*\)\s*)?(\w+)\(", re.M)

BACKSLASH = chr(92)
INLINE_TYPE = re.compile("(?:^|[^A-Za-z0-9_])(?:interface|struct)[ \t\r\n]*$")
TYPE_WINDOW = 32


def _literal_end(text: str, start: int, quote: str) -> int:
    """Offset just past the quoted literal that opens at start."""
    offset = start + 1
    while offset < len(text):
        char = text[offset]
        if char == BACKSLASH and quote != "`":
            offset += 2
        elif char == quote:
            return offset + 1
        elif char == "\n" and quote != "`":
            return offset
        else:
            offset += 1
    return len(text)


def code_mask(text: str) -> bytearray:
    """Mark the offsets of text that hold Go code rather than comments and literals."""
    mask = bytearray(len(text))
    offset = 0
    while offset < len(text):
        if text.startswith("//", offset):
            end = text.find("\n", offset)
            offset = len(text) if end < 0 else end
        elif text.startswith("/*", offset):
            end = text.find("*/", offset + 2)
            offset = len(text) if end < 0 else end + 2
        elif text[offset] in "\"'`":
            offset = _literal_end(text, offset, text[offset])
        else:
            mask[offset] = 1
            offset += 1
    return mask


def top_level_braces(text: str, mask: bytearray) -> list[tuple[int, int]]:
    """Sorted (open, close) offsets of every brace pair that is not nested in another."""
    open_offsets: list[int] = []
    pairs: list[tuple[int, int]] = []
    for offset, is_code in enumerate(mask):
        if not is_code:
            continue
        if text[offset] == "{":
            open_offsets.append(offset)
        elif text[offset] == "}" and open_offsets:
            start = open_offsets.pop()
            if not open_offsets:
                pairs.append((start, offset))
    return pairs


def inline_type_brace(text: str, offset: int) -> bool:
    """Whether a top-level brace at offset opens an inline struct or interface type."""
    window = text[max(0, offset - TYPE_WINDOW):offset]
    return INLINE_TYPE.search(window) is not None


def function_bodies(text: str, mask: bytearray) -> list[tuple[str, int, int]]:
    """Name and (start, end) offsets of every top-level function body."""
    pairs = top_level_braces(text, mask)
    starts = [start for start, _ in pairs]
    bodies: list[tuple[str, int, int]] = []
    for match in FUNCTION.finditer(text):
        if not mask[match.start()]:
            continue
        index = bisect.bisect_right(starts, match.end())
        while index < len(pairs) and inline_type_brace(text, pairs[index][0]):
            index += 1
        if index < len(pairs):
            start, end = pairs[index]
            bodies.append((match.group(1), start, end))
    return bodies


def enclosing(bodies: list[tuple[str, int, int]], offset: int) -> str | None:
    """Name of the function whose body holds offset, or None at package level."""
    for name, start, end in bodies:
        if start < offset < end:
            return name
    return None


def references(text: str) -> list[str | None]:
    """Enclosing top-level function of each code reference to raceDetectorEnabled."""
    mask = code_mask(text)
    bodies = function_bodies(text, mask)
    found: list[str | None] = []
    for match in REFERENCE.finditer(text):
        if not mask[match.start()]:
            continue
        found.append(enclosing(bodies, match.start()))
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


def check_parts() -> None:
    """Fail unless every listed matrix test appears in exactly one part."""
    if len(set(MATRIX_TESTS)) != len(MATRIX_TESTS):
        raise SystemExit("matrix test list has duplicates")
    seen: dict[str, int] = {}
    for number, names in enumerate(MATRIX_PARTS, start=1):
        if not names:
            raise SystemExit(f"matrix test part {number} is empty")
        for name in names:
            if name in seen:
                raise SystemExit(f"matrix test {name} is in parts {seen[name]} and {number}")
            seen[name] = number
    missing = sorted(set(MATRIX_TESTS) - set(seen))
    unknown = sorted(set(seen) - set(MATRIX_TESTS))
    if missing or unknown:
        raise SystemExit(f"matrix test parts mismatch: missing={missing} unknown={unknown}")


def part_tests(part: int) -> tuple[str, ...]:
    """Return the tests assigned to one 1-based part."""
    if not 1 <= part <= len(MATRIX_PARTS):
        raise SystemExit(f"matrix test part {part} is not between 1 and {len(MATRIX_PARTS)}")
    return MATRIX_PARTS[part - 1]


def pattern(part: int | None = None) -> str:
    check_parts()
    discovered = discovered_tests()
    listed = set(MATRIX_TESTS)
    outside = unlisted_references()
    if discovered != listed or outside:
        raise SystemExit(
            "matrix test list mismatch: unlisted=%s stale=%s outside=%s"
            % (sorted(discovered - listed), sorted(listed - discovered), outside)
        )
    chosen = listed if part is None else set(part_tests(part))
    return "^(" + "|".join(sorted(chosen)) + ")$"


def run(part: int | None = None) -> int:
    minutes = RUN_TIMEOUT_MINUTES if part is None else PART_TIMEOUT_MINUTES
    command = [
        "go",
        "test",
        "-count=1",
        "-timeout",
        f"{minutes}m",
        "./internal/app",
        "-run",
        pattern(part),
    ]
    result = subprocess.run(command, cwd=ROOT, check=False, timeout=(minutes + 1) * 60)
    return result.returncode


def part_number(value: str) -> int:
    """Parse one 1-based part number for argparse."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"part must be a number: {value!r}") from error
    if number < 1:
        raise argparse.ArgumentTypeError("part must be at least 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Examples: matrix_tests.py run [--part N] | matrix_tests.py --check | matrix_tests.py --pattern [--part N]",
        usage="%(prog)s [run [--part N] | --check | --pattern [--part N]]",
    )
    parser.add_argument("command", nargs="?", choices=("run",), help="run the complete matrix tests")
    parser.add_argument("--check", action="store_true", help="verify the matrix test list and parts are complete")
    parser.add_argument("--pattern", action="store_true", help="print the go test -run pattern")
    parser.add_argument("--part", type=part_number, metavar="N", help="run or print the pattern of one 1-based part")
    return parser


def main() -> int:
    parser = build_parser()
    if len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args()
    if args.part is not None:
        if args.part > len(MATRIX_PARTS):
            parser.error(f"part must be between 1 and {len(MATRIX_PARTS)}")
        if not args.pattern and args.command != "run":
            parser.error("--part needs run or --pattern")
    if args.pattern:
        print(pattern(args.part))
        return 0
    if args.check:
        pattern()
        print(f"matrix tests: {len(MATRIX_TESTS)} complete in {len(MATRIX_PARTS)} parts")
        return 0
    if args.command == "run":
        return run(args.part)
    return 2


if __name__ == "__main__":
    sys.exit(main())
