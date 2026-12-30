#!/usr/bin/env python3
"""Run the race-enabled integration tests in side-by-side parts.

The pull request integration workflow runs every part in its own job with its
own PostgreSQL and Redis service. The complete list of tests is discovered
with `go test -list` across all packages, and every test lands in exactly one
part: the measured heaviest tests are pinned to balance the parts and every
other test is assigned by a stable hash of its name, so a new test joins one
part without moving the others. check_parts() refuses a part that is empty, a
test that is in no part or in two, and a test name that appears in two parts.
A part runs with a Go timeout shorter than its job limit, so a slow run stops
inside the test binary and names the test; it runs `go test -json`, prints each
test's elapsed time and the part's total against the timeout, and warns in the
GitHub job summary from 80 percent of the timeout on. `run` without a part runs
every part in order.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIST_PATTERN = "^(Test|Fuzz|Example)"
TEST_NAME = re.compile(r"^(?:Test|Fuzz|Example)[A-Za-z0-9_]*$")
PACKAGES = ("./...",)
PART_COUNT = 4
# The 40 heaviest tests by per-test elapsed, read from the four part logs of
# the PostgreSQL integration and race checks run 52708527132 on the head
# 7d1f6df3 merged into the default branch. Pinned tests are placed by weight
# so the four parts carry the same total; every other test is assigned by hash.
PINNED_TESTS: dict[int, tuple[str, ...]] = {
    1: (
        "TestCuratedSignatureIntegration",
        "TestFormatSpecifierRunMemberMatrixRefused",
        "TestGrantPrivilegeStatementsRefused",
        "TestJavaExceptionReflectionAndCamelWordsThroughEngine",
        "TestJobAdTimeFragmentsStayRefused",
        "TestManagedEquivalenceMatrix",
        "TestMarkupConfirmationRepeatedValuesStayLinear",
    ),
    2: (
        "TestAccessSpoolKillRecovery",
        "TestBaselineCommunityUpgradeAtAssignedCapacity",
        "TestContractEveryCatalogOperationHasDocumentation",
        "TestGraphQLEscapedLiteralsInspectedWhenReadingRefuses",
        "TestHeldOutLegitCasesMatchRefusedList",
        "TestJavaExceptionPassesWithEvidence",
        "TestManagedSignaturesIntegration",
        "TestPolicyNamedEditsPreserveEveryOtherField",
    ),
    3: (
        "TestCommunityAssignmentCapacity",
        "TestDetectionPackHeldOutCases",
        "TestEngineStarterWordSentenceRest",
        "TestFormatSpecifierRunsRefused",
        "TestJavaCastExplanationsThroughEngine",
        "TestJobAdSentencesBlockCommandsInEveryPlacement",
        "TestJobAdWordSentencesMatchMainSecondHalf",
        "TestNumberStatementHeldOutSet",
        "TestSAMLValuesBeyondTheBounds",
        "TestXMLJoinedTextEarlyEndPair",
        "TestXMLJoinedTextRunDenseCutPair",
        "TestXMLReferenceValuesReadBound",
    ),
    4: (
        "TestAgentTightenBuiltInPolicySave",
        "TestArgumentLimitBoundary",
        "TestArgumentLimitBulkAndTuning",
        "TestCarriedDocumentReaderMatrix",
        "TestDecodeInspectionBoundsFailClosed",
        "TestGranteeStatementsRefused",
        "TestInstallScriptSelfTest",
        "TestJavaCastExplanationIdentifiersThroughEngine",
        "TestPolicyCapacityPreflight",
        "TestProtectionCreationCapacityRollback",
        "TestSaveSiteEnableToggleAcceptsNewConfigurations",
        "TestTextMediaTypes",
        "TestWebsocketCommandNameRuleDataCoverage",
    ),
}
PART_TIMEOUT_MINUTES = 15
SLOW_WARNING_PERCENT = 80
TEST_OUTPUT_LIMIT = 64 * 1024
DISCOVERY_TIMEOUT_SECONDS = 600


def parse_list(output: str) -> list[tuple[str, str]]:
    """Return the sorted (package, test) pairs in go test -json -list output."""
    tests: set[tuple[str, str]] = set()
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as error:
            raise SystemExit(f"go test -list printed a non-JSON line: {line[:120]!r}") from error
        if not isinstance(event, dict) or event.get("Action") != "output":
            continue
        package = event.get("Package")
        text = event.get("Output")
        if not isinstance(package, str) or not isinstance(text, str):
            raise SystemExit(f"go test -list printed an unexpected event: {event!r}")
        name = text.strip()
        if TEST_NAME.fullmatch(name):
            tests.add((package, name))
    return sorted(tests)


def discover_tests(
    packages: tuple[str, ...] = PACKAGES, timeout: int = DISCOVERY_TIMEOUT_SECONDS
) -> list[tuple[str, str]]:
    """Return every test reported by go test -list for the packages."""
    command = ["go", "test", "-race", "-json", "-list", LIST_PATTERN, *packages]
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise SystemExit(f"go test -list timed out after {timeout} seconds") from error
    if result.returncode != 0:
        detail = result.stderr.strip().replace("\n", " ")[:400]
        raise SystemExit(f"go test -list failed with exit {result.returncode}: {detail}")
    tests = parse_list(result.stdout)
    if not tests:
        raise SystemExit("go test -list reported no tests")
    return tests


def part_for_name(name: str) -> int:
    """Return the 1-based part a test name is assigned to by its stable hash."""
    digest = hashlib.sha256(name.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % PART_COUNT + 1


def check_parts(complete: list[tuple[str, str]], parts: dict[int, list[tuple[str, str]]]) -> None:
    """Refuse parts that do not cover every test exactly once by identity and name."""
    expected = set(complete)
    if len(expected) != len(complete):
        raise SystemExit("go test -list reported the same test twice")
    seen: dict[tuple[str, str], int] = {}
    name_parts: dict[str, int] = {}
    for part in range(1, PART_COUNT + 1):
        if part not in parts:
            raise SystemExit(f"race test part {part} is missing")
        if not parts[part]:
            raise SystemExit(f"race test part {part} is empty")
        for test in parts[part]:
            if test in seen:
                raise SystemExit(
                    f"race test {test[0]} {test[1]} is in parts {seen[test]} and {part}"
                )
            seen[test] = part
            earlier = name_parts.setdefault(test[1], part)
            if earlier != part:
                raise SystemExit(f"test name {test[1]} is in parts {earlier} and {part}")
    missing = sorted(expected - set(seen))
    unknown = sorted(set(seen) - expected)
    if missing or unknown:
        raise SystemExit(
            "race test parts mismatch: missing=%s unknown=%s" % (missing, unknown)
        )


def build_parts(complete: list[tuple[str, str]]) -> dict[int, list[tuple[str, str]]]:
    """Assign every test to exactly one part and verify the partition."""
    names = {name for _, name in complete}
    pinned: dict[str, int] = {}
    for part, pinned_names in PINNED_TESTS.items():
        if not 1 <= part <= PART_COUNT:
            raise SystemExit(f"pinned race test part {part} is not between 1 and {PART_COUNT}")
        for name in pinned_names:
            if name in pinned:
                raise SystemExit(f"pinned race test {name} is in parts {pinned[name]} and {part}")
            if name not in names:
                raise SystemExit(f"pinned race test {name} is not in the discovered test list")
            pinned[name] = part
    parts: dict[int, list[tuple[str, str]]] = {
        part: [] for part in range(1, PART_COUNT + 1)
    }
    for package, name in complete:
        part = pinned[name] if name in pinned else part_for_name(name)
        parts[part].append((package, name))
    check_parts(complete, parts)
    return parts


def part_names(part: int | None, complete: list[tuple[str, str]]) -> list[str]:
    """Return the sorted test names selected by one 1-based part or all of them."""
    if part is None:
        return sorted({name for _, name in complete})
    parts = build_parts(complete)
    if not 1 <= part <= PART_COUNT:
        raise SystemExit(f"race test part {part} is not between 1 and {PART_COUNT}")
    return sorted({name for _, name in parts[part]})


def pattern_from_parts(part: int, parts: dict[int, list[tuple[str, str]]]) -> str:
    """Return the go test -run pattern for one part of an already checked split."""
    if not 1 <= part <= PART_COUNT:
        raise SystemExit(f"race test part {part} is not between 1 and {PART_COUNT}")
    names = sorted({name for _, name in parts[part]})
    return "^(" + "|".join(names) + ")$"


def pattern(part: int | None = None) -> str:
    """Return the go test -run pattern for one part or for the complete list."""
    complete = discover_tests()
    parts = build_parts(complete)
    if part is None:
        return "^(" + "|".join(part_names(None, complete)) + ")$"
    return pattern_from_parts(part, parts)


def slow_part_seconds() -> float:
    """Return the elapsed seconds at which a part warns about its limit."""
    return PART_TIMEOUT_MINUTES * 60 * SLOW_WARNING_PERCENT / 100


def format_elapsed(seconds: float) -> str:
    """Return an elapsed time as a short minutes-and-seconds string."""
    whole = max(0, int(round(seconds)))
    minutes, remainder = divmod(whole, 60)
    if minutes:
        return f"{minutes}m{remainder:02d}s"
    return f"{remainder}s"


def append_job_summary(line: str) -> None:
    """Append one line to the GitHub job summary when its path is set."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as summary:
            summary.write(line + "\n")
    except OSError as error:
        print(f"could not write the job summary: {error}", file=sys.stderr)


def slow_warning_text(number: int, elapsed: float) -> str:
    """Return the warning text for a part that reached the warning share."""
    percent = elapsed * 100 / (PART_TIMEOUT_MINUTES * 60)
    return (
        f"race test part {number} of {PART_COUNT} reached {format_elapsed(elapsed)} "
        f"({percent:.0f}% of the {PART_TIMEOUT_MINUTES}-minute limit)"
    )


def announce_slow_part(number: int, elapsed: float) -> None:
    """Print and record the job-summary warning for one slow part."""
    message = slow_warning_text(number, elapsed)
    print(f"::warning::{message}", flush=True)
    append_job_summary(f"- {message}")


def warn_slow_part(
    number: int, started: float, guard: threading.Lock, state: dict[str, bool]
) -> None:
    """Warn once while a running part reaches the warning share."""
    elapsed = time.monotonic() - started
    with guard:
        if state["done"] or state["warned"]:
            return
        state["warned"] = True
    announce_slow_part(number, elapsed)


def check_slow_warning(
    number: int, elapsed: float, guard: threading.Lock, state: dict[str, bool]
) -> None:
    """Warn on completion too when the timer did not fire before the part ended."""
    if elapsed < slow_part_seconds():
        return
    with guard:
        if state["warned"]:
            return
        state["warned"] = True
    announce_slow_part(number, elapsed)


def part_time_line(number: int, elapsed: float) -> str:
    """Return the line that reports how long a part took against its limit."""
    percent = elapsed * 100 / (PART_TIMEOUT_MINUTES * 60)
    return (
        f"race test part {number} of {PART_COUNT} finished in {format_elapsed(elapsed)} "
        f"({percent:.0f}% of the {PART_TIMEOUT_MINUTES}-minute limit)"
    )


def record_test_output(
    event: dict,
    buffers: dict[tuple[str, str], list[str]],
    sizes: dict[tuple[str, str], int],
) -> None:
    """Hold one running test's output up to the buffer limit, or print package text."""
    text = event.get("Output")
    if not isinstance(text, str):
        return
    test = event.get("Test")
    if not isinstance(test, str):
        print(text, end="", flush=True)
        return
    key = (str(event.get("Package", "")), test)
    size = sizes.get(key, 0)
    if size >= TEST_OUTPUT_LIMIT:
        return
    piece = text[: TEST_OUTPUT_LIMIT - size]
    buffers.setdefault(key, []).append(piece)
    sizes[key] = size + len(piece)


def flush_test_buffer(
    buffers: dict[tuple[str, str], list[str]],
    sizes: dict[tuple[str, str], int],
    key: tuple[str, str],
) -> None:
    """Print and clear the buffered output of one test."""
    chunks = buffers.pop(key, [])
    size = sizes.pop(key, 0)
    if not chunks:
        return
    package, test = key
    print(f"--- output of {test} ({package}) ---", flush=True)
    text = "".join(chunks)
    print(text, end="", flush=True)
    if not text.endswith("\n"):
        print("", flush=True)
    if size >= TEST_OUTPUT_LIMIT:
        print(f"[output of {test} truncated at {TEST_OUTPUT_LIMIT} bytes]", flush=True)


def drop_test_buffers(
    buffers: dict[tuple[str, str], list[str]],
    sizes: dict[tuple[str, str], int],
    package: str,
    test: str,
) -> None:
    """Discard the buffers of a finished test and its subtests."""
    for key in list(buffers):
        if key[0] == package and (key[1] == test or key[1].startswith(test + "/")):
            buffers.pop(key, None)
            sizes.pop(key, None)


def finish_test_event(
    event: dict,
    buffers: dict[tuple[str, str], list[str]],
    sizes: dict[tuple[str, str], int],
) -> None:
    """Print a finished test's result line and its output when it failed."""
    action = str(event.get("Action"))
    test = event.get("Test")
    if not isinstance(test, str):
        return
    package = str(event.get("Package", ""))
    key = (package, test)
    if action == "fail":
        flush_test_buffer(buffers, sizes, key)
    else:
        buffers.pop(key, None)
        sizes.pop(key, None)
    if "/" in test:
        return
    try:
        seconds = float(event.get("Elapsed", 0.0))
    except (TypeError, ValueError):
        seconds = 0.0
    print(f"race test {test} {action} {seconds:.2f}s", flush=True)
    drop_test_buffers(buffers, sizes, package, test)


def print_run_output(output: str) -> None:
    """Print per-test times and failure output from go test -json lines."""
    buffers: dict[tuple[str, str], list[str]] = {}
    sizes: dict[tuple[str, str], int] = {}
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            print(line, flush=True)
            continue
        if not isinstance(event, dict):
            print(line, flush=True)
            continue
        action = event.get("Action")
        if action == "output":
            record_test_output(event, buffers, sizes)
        elif action in ("build-output", "build-fail"):
            print(event.get("Output", ""), end="", flush=True)
        elif action in ("pass", "fail", "skip") and event.get("Test") is not None:
            finish_test_event(event, buffers, sizes)
    for key in list(buffers):
        flush_test_buffer(buffers, sizes, key)


def stop_part_timer(
    timer: threading.Timer,
    guard: threading.Lock,
    state: dict[str, bool],
    started: float,
) -> float:
    """Stop the warning timer, wait for a started warning, and return how long the part took."""
    elapsed = time.monotonic() - started
    with guard:
        state["done"] = True
    timer.cancel()
    if timer.is_alive():
        timer.join()
    return elapsed


def run_part(number: int, parts: dict[int, list[tuple[str, str]]]) -> int:
    """Run one race test part with the part timeout and return its exit code."""
    if not 1 <= number <= PART_COUNT:
        raise SystemExit(f"race test part {number} is not between 1 and {PART_COUNT}")
    command = [
        "go",
        "test",
        "-race",
        "-count=1",
        "-json",
        "-timeout",
        f"{PART_TIMEOUT_MINUTES}m",
        *PACKAGES,
        "-run",
        pattern_from_parts(number, parts),
    ]
    print(f"race tests part {number} of {PART_COUNT}", flush=True)
    started = time.monotonic()
    state = {"done": False, "warned": False}
    guard = threading.Lock()
    timer = threading.Timer(
        slow_part_seconds(), warn_slow_part, args=(number, started, guard, state)
    )
    timer.daemon = True
    timer.start()
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            check=False,
            stdout=subprocess.PIPE,
            text=True,
            timeout=(PART_TIMEOUT_MINUTES + 1) * 60,
        )
    except subprocess.TimeoutExpired as error:
        elapsed = stop_part_timer(timer, guard, state, started)
        check_slow_warning(number, elapsed, guard, state)
        output = getattr(error, "stdout", None) or getattr(error, "output", None)
        print_run_output(output if isinstance(output, str) else "")
        print(part_time_line(number, elapsed), flush=True)
        print(
            f"race test part {number} did not finish within {PART_TIMEOUT_MINUTES + 1} minutes",
            file=sys.stderr,
        )
        return 1
    elapsed = stop_part_timer(timer, guard, state, started)
    check_slow_warning(number, elapsed, guard, state)
    print_run_output(result.stdout if isinstance(result.stdout, str) else "")
    print(part_time_line(number, elapsed), flush=True)
    return result.returncode


def run(part: int | None = None) -> int:
    """Run one part, or every part in order when no part is given."""
    complete = discover_tests()
    parts = build_parts(complete)
    selected = range(1, PART_COUNT + 1) if part is None else [part]
    for number in selected:
        if not 1 <= number <= PART_COUNT:
            raise SystemExit(f"race test part {number} is not between 1 and {PART_COUNT}")
        code = run_part(number, parts)
        if code != 0:
            return code
    return 0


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
        epilog="Examples: race_tests.py run [--part N] | race_tests.py --check | race_tests.py --pattern [--part N]",
        usage="%(prog)s [run [--part N] | --check | --pattern [--part N]]",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=("run",),
        help="run one part or every part in order",
    )
    parser.add_argument(
        "--check", action="store_true", help="verify the race test parts cover every test exactly once"
    )
    parser.add_argument("--pattern", action="store_true", help="print the go test -run pattern")
    parser.add_argument(
        "--part", type=part_number, metavar="N", help="run or print the pattern of one 1-based part"
    )
    return parser


def main() -> int:
    parser = build_parser()
    if len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args()
    if args.part is not None:
        if args.part > PART_COUNT:
            parser.error(f"part must be between 1 and {PART_COUNT}")
        if not args.pattern and args.command != "run":
            parser.error("--part needs run or --pattern")
    if args.pattern:
        print(pattern(args.part))
        return 0
    if args.check:
        complete = discover_tests()
        parts = build_parts(complete)
        counts = ", ".join(f"part {part}: {len(parts[part])}" for part in sorted(parts))
        print(f"race tests: {len(complete)} complete in {PART_COUNT} parts ({counts})")
        return 0
    if args.command == "run":
        return run(args.part)
    return 2


if __name__ == "__main__":
    sys.exit(main())
