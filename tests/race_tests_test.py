#!/usr/bin/env python3
"""Self-test for the race test part split in tests/race_tests.py."""
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "tests" / "race_tests.py"
_SPEC = importlib.util.spec_from_file_location("race_tests", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
race_tests = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(race_tests)

WORKFLOWS = _ROOT / ".github" / "workflows"
PR_INTEGRATION = WORKFLOWS / "pr-integration.yml"
IMAGE = WORKFLOWS / "image.yml"
JOB_LINE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
SKIP_ANSWER = "needs.scope.outputs.documentation-only != 'true'"
INTEGRATION_SUITE = "PostgreSQL integration and race checks"
GUARD_STEP = "Confirm every integration test part passed"
STATIC_STEP = "Formatting and static checks"


def top_level(text: str, key: str) -> str:
    """Return the block of one top-level workflow key, without its key line."""
    collected: list[str] = []
    inside = False
    for line in text.splitlines():
        if line and not line[0].isspace():
            if line.lstrip().startswith("#"):
                continue
            if inside:
                break
            inside = line.startswith(key + ":")
            continue
        if inside:
            collected.append(line)
    return "\n".join(collected)


def job_blocks(text: str) -> dict[str, str]:
    """Return every job under `jobs:` mapped to its block text."""
    jobs: dict[str, list[str]] = {}
    current: str | None = None
    for line in top_level(text, "jobs").splitlines():
        match = JOB_LINE.match(line)
        if match:
            current = match.group(1)
            jobs[current] = []
            continue
        if current is not None:
            jobs[current].append(line)
    return {name: "\n".join(lines) for name, lines in jobs.items()}


def job_if(block: str) -> str:
    """Return the job-level `if:` condition of one job block, or an empty string."""
    for line in block.splitlines():
        if line.startswith("    if:"):
            return line.split("if:", 1)[1].strip()
    return ""


def needs_jobs(block: str) -> list[str]:
    """Return the job ids named on one job block's `needs:` line."""
    for line in block.splitlines():
        stripped = line.strip()
        if not stripped.startswith("needs:"):
            continue
        value = stripped[len("needs:"):].strip()
        if value.startswith("[") and value.endswith("]"):
            return [name.strip() for name in value[1:-1].split(",") if name.strip()]
        return [value]
    return []


def step_block(text: str, name: str) -> str:
    """Return the lines below one named step's `- name:` line."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == f"- name: {name}":
            indent = len(line) - len(line.lstrip())
            collected: list[str] = []
            for follow in lines[index + 1:]:
                if follow.strip() and (len(follow) - len(follow.lstrip())) <= indent:
                    break
                collected.append(follow)
            return "\n".join(collected)
    raise AssertionError(f"workflow has no step named {name!r}")


def step_if(text: str, name: str) -> str:
    """Return the `if:` condition of one named step, or an empty string."""
    for line in step_block(text, name).splitlines():
        stripped = line.strip()
        if stripped.startswith("if: "):
            return stripped[len("if: "):]
    return ""


def step_script(text: str, name: str) -> str:
    """Return the dedented `run:` script body of one named workflow step."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == f"- name: {name}":
            return run_body(lines, index, len(line) - len(line.lstrip()))
    raise AssertionError(f"workflow has no step named {name!r}")


def step_run(text: str, name: str) -> str:
    """Return the run command of one named step, inline or block form."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != f"- name: {name}":
            continue
        indent = len(line) - len(line.lstrip())
        for follow in lines[index + 1:]:
            if follow.strip() and (len(follow) - len(follow.lstrip())) <= indent:
                break
            stripped = follow.strip()
            if not stripped.startswith("run:"):
                continue
            value = stripped[len("run:"):].strip()
            if value in ("|", "|-", ">"):
                return run_body(lines, index, indent)
            return value
        raise AssertionError(f"step {name!r} has no run command")
    raise AssertionError(f"workflow has no step named {name!r}")


def run_body(lines: list[str], index: int, indent: int) -> str:
    """Return the dedented `run: |` body that follows one step header."""
    body: list[str] = []
    run_indent: int | None = None
    for follow in lines[index + 1:]:
        if not follow.strip():
            if run_indent is not None:
                body.append("")
            continue
        current = len(follow) - len(follow.lstrip())
        if current <= indent:
            break
        if run_indent is None:
            if follow.strip() == "run: |":
                run_indent = current
            continue
        if current <= run_indent:
            break
        body.append(follow)
    return textwrap.dedent("\n".join(body))


def sample_tests(count: int = 60) -> list[tuple[str, str]]:
    """Return a synthetic complete test list across several packages."""
    tests = [("example/app", f"TestCase{index:03d}") for index in range(1, count + 1)]
    tests.extend(
        [
            ("example/tests", "TestOther"),
            ("example/cmd", "TestCmd"),
            ("example/app", "FuzzThing"),
        ]
    )
    return tests


class PartitionTests(unittest.TestCase):
    """Every discovered test is assigned to exactly one part."""

    def test_every_test_is_in_exactly_one_part(self) -> None:
        complete = sample_tests()
        with mock.patch.object(race_tests, "PINNED_TESTS", {}):
            parts = race_tests.build_parts(complete)
        covered: dict[tuple[str, str], int] = {}
        name_parts: dict[str, int] = {}
        for part, tests in parts.items():
            self.assertTrue(tests, f"part {part} is empty")
            for test in tests:
                self.assertNotIn(test, covered)
                covered[test] = part
                self.assertEqual(name_parts.setdefault(test[1], part), part)
        self.assertEqual(set(covered), set(complete))

    def test_a_new_test_lands_in_one_part_without_moving_the_others(self) -> None:
        original = sample_tests()
        added = ("example/app", "TestNewlyAdded")
        with mock.patch.object(race_tests, "PINNED_TESTS", {}):
            before = race_tests.build_parts(original)
            after = race_tests.build_parts(original + [added])
        before_part = {test: part for part, tests in before.items() for test in tests}
        after_part = {test: part for part, tests in after.items() for test in tests}
        homes = [part for part, tests in after.items() if added in tests]
        self.assertEqual(homes, [after_part[added]])
        for test, part in before_part.items():
            self.assertEqual(after_part[test], part)

    def test_pinned_tests_are_disjoint_real_and_inside_the_parts(self) -> None:
        pinned: dict[str, int] = {}
        for part, names in race_tests.PINNED_TESTS.items():
            self.assertGreaterEqual(part, 1)
            self.assertLessEqual(part, race_tests.PART_COUNT)
            for name in names:
                with self.subTest(name=name):
                    self.assertNotIn(name, pinned, "a pinned test appears in two parts")
                    pinned[name] = part
        sources = []
        for folder in ("internal/app", "tests", "cmd/aegis-waf"):
            for path in sorted((_ROOT / folder).rglob("*_test.go")):
                sources.append(path.read_text(encoding="utf-8"))
        text = "\n".join(sources)
        for name in pinned:
            with self.subTest(name=name):
                self.assertIn(f"func {name}(", text)

    def test_check_parts_refuses_missing_duplicate_empty_and_split_name(self) -> None:
        complete = [("p", f"Test{index}") for index in range(1, 6)]
        valid = {
            1: [("p", "Test1"), ("p", "Test2")],
            2: [("p", "Test3")],
            3: [("p", "Test4")],
            4: [("p", "Test5")],
        }
        race_tests.check_parts(complete, valid)
        missing = {part: list(tests) for part, tests in valid.items()}
        missing[1].pop()
        with self.assertRaises(SystemExit):
            race_tests.check_parts(complete, missing)
        duplicate = {part: list(tests) for part, tests in valid.items()}
        duplicate[2].append(("p", "Test1"))
        with self.assertRaises(SystemExit):
            race_tests.check_parts(complete, duplicate)
        empty = {part: list(tests) for part, tests in valid.items()}
        empty[1] = []
        with self.assertRaises(SystemExit):
            race_tests.check_parts(complete, empty)
        unknown = {part: list(tests) for part, tests in valid.items()}
        unknown[2] = [("p", "TestGhost")]
        with self.assertRaises(SystemExit):
            race_tests.check_parts(complete, unknown)
        split = [("p1", "TestSame"), ("p2", "TestSame"), ("p", "Test3"), ("p", "Test4")]
        split_parts = {
            1: [("p1", "TestSame")],
            2: [("p2", "TestSame")],
            3: [("p", "Test3")],
            4: [("p", "Test4")],
        }
        with self.assertRaises(SystemExit):
            race_tests.check_parts(split, split_parts)

    def test_part_patterns_are_disjoint_and_cover_the_complete_pattern(self) -> None:
        complete = sample_tests()
        with mock.patch.object(race_tests, "PINNED_TESTS", {}), mock.patch.object(
            race_tests, "discover_tests", return_value=complete
        ):
            parts = race_tests.build_parts(complete)
            complete_pattern = race_tests.pattern()
            patterns = [
                race_tests.pattern(part) for part in range(1, race_tests.PART_COUNT + 1)
            ]
            with self.assertRaises(SystemExit):
                race_tests.pattern(0)
            with self.assertRaises(SystemExit):
                race_tests.pattern(race_tests.PART_COUNT + 1)
        names = {name for _, name in complete}
        covered: set[str] = set()
        self.assertEqual(len(patterns), len(set(patterns)))
        for part, pattern in enumerate(patterns, start=1):
            matched = {name for name in names if re.fullmatch(pattern, name)}
            self.assertEqual(matched, {name for _, name in parts[part]})
            self.assertTrue(covered.isdisjoint(matched))
            covered |= matched
        self.assertEqual(covered, names)
        for name in names:
            self.assertRegex(name, complete_pattern)

    def test_run_without_part_runs_every_part_in_order(self) -> None:
        complete = sample_tests()
        results = [mock.Mock(returncode=0) for _ in range(race_tests.PART_COUNT)]
        with mock.patch.object(race_tests, "PINNED_TESTS", {}), mock.patch.object(
            race_tests, "discover_tests", return_value=complete
        ), mock.patch.object(race_tests.subprocess, "run", side_effect=results) as run:
            parts = race_tests.build_parts(complete)
            self.assertEqual(race_tests.run(), 0)
        self.assertEqual(run.call_count, race_tests.PART_COUNT)
        names = {name for _, name in complete}
        for number, call in enumerate(run.call_args_list, start=1):
            command = call.args[0]
            self.assertEqual(command[:2], ["go", "test"])
            self.assertIn("-race", command)
            self.assertIn("-json", command)
            self.assertEqual(
                command[command.index("-timeout") + 1],
                f"{race_tests.PART_TIMEOUT_MINUTES}m",
            )
            self.assertEqual(
                call.kwargs["timeout"], (race_tests.PART_TIMEOUT_MINUTES + 1) * 60
            )
            pattern = command[command.index("-run") + 1]
            matched = {name for name in names if re.fullmatch(pattern, name)}
            self.assertEqual(matched, {name for _, name in parts[number]})

    def test_run_stops_on_the_first_failing_or_timed_out_part(self) -> None:
        complete = sample_tests()
        results = [mock.Mock(returncode=0), mock.Mock(returncode=1), mock.Mock(returncode=0)]
        with mock.patch.object(race_tests, "PINNED_TESTS", {}), mock.patch.object(
            race_tests, "discover_tests", return_value=complete
        ), mock.patch.object(race_tests.subprocess, "run", side_effect=results) as run:
            self.assertEqual(race_tests.run(), 1)
        self.assertEqual(run.call_count, 2)
        with mock.patch.object(race_tests, "PINNED_TESTS", {}), mock.patch.object(
            race_tests, "discover_tests", return_value=complete
        ), mock.patch.object(
            race_tests.subprocess, "run", side_effect=subprocess.TimeoutExpired("go", 780)
        ) as run:
            self.assertEqual(race_tests.run(1), 1)
        self.assertEqual(run.call_count, 1)


class PartTimingTests(unittest.TestCase):
    """A part reports its time, per-test times and warns near its limit."""

    def sample_parts(self) -> dict[int, list[tuple[str, str]]]:
        complete = sample_tests()
        with mock.patch.object(race_tests, "PINNED_TESTS", {}):
            return race_tests.build_parts(complete)

    def test_warning_starts_at_eighty_percent_of_the_limit(self) -> None:
        with mock.patch.object(race_tests, "PART_TIMEOUT_MINUTES", 10):
            self.assertEqual(race_tests.slow_part_seconds(), 480.0)
            warning = race_tests.slow_warning_text(2, 480)
            self.assertIn("part 2 of 4", warning)
            self.assertIn("8m00s", warning)
            self.assertIn("80%", warning)
            self.assertIn("10-minute limit", warning)
            elapsed = race_tests.part_time_line(3, 500)
            self.assertIn("part 3 of 4 finished in 8m20s", elapsed)
            self.assertIn("83%", elapsed)

    def test_print_run_output_keeps_per_test_times_and_only_failure_output(self) -> None:
        events = [
            {"Action": "output", "Package": "pkg/app", "Test": "TestPass", "Output": "hidden log\n"},
            {"Action": "pass", "Package": "pkg/app", "Test": "TestPass", "Elapsed": 1.5},
            {"Action": "output", "Package": "pkg/app", "Test": "TestFail", "Output": "failure detail\n"},
            {"Action": "fail", "Package": "pkg/app", "Test": "TestFail", "Elapsed": 2.25},
            {"Action": "output", "Package": "pkg/app", "Output": "ok  \tpkg/app\t4.00s\n"},
            {"Action": "build-output", "Package": "pkg/other", "Output": "compile note\n"},
        ]
        text = "\n".join(json.dumps(event) for event in events) + "\nstray line\n"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            race_tests.print_run_output(text)
        printed = output.getvalue()
        self.assertIn("race test TestPass pass 1.50s", printed)
        self.assertIn("race test TestFail fail 2.25s", printed)
        self.assertIn("--- output of TestFail (pkg/app) ---", printed)
        self.assertIn("failure detail", printed)
        self.assertNotIn("hidden log", printed)
        self.assertIn("ok  \tpkg/app\t4.00s", printed)
        self.assertIn("compile note", printed)
        self.assertIn("stray line", printed)

    def test_print_run_output_bounds_a_failing_test_output(self) -> None:
        events = [
            {
                "Action": "output",
                "Package": "pkg/app",
                "Test": "TestNoisy",
                "Output": "x" * (race_tests.TEST_OUTPUT_LIMIT + 100),
            },
            {"Action": "fail", "Package": "pkg/app", "Test": "TestNoisy", "Elapsed": 3.0},
        ]
        text = "\n".join(json.dumps(event) for event in events)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            race_tests.print_run_output(text)
        printed = output.getvalue()
        self.assertIn("truncated at", printed)
        self.assertLessEqual(printed.count("x"), race_tests.TEST_OUTPUT_LIMIT)

    def test_run_part_warns_in_the_job_summary_from_the_warning_share(self) -> None:
        parts = self.sample_parts()
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / "summary.md"
            result = mock.Mock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "Action": "pass",
                        "Package": "example/app",
                        "Test": "TestCase001",
                        "Elapsed": 1.25,
                    }
                )
                + "\n",
            )

            def slow_run(*_args: object, **_kwargs: object) -> mock.Mock:
                time.sleep(0.3)
                return result

            output = io.StringIO()
            with mock.patch.object(
                race_tests, "slow_part_seconds", return_value=0.05
            ), mock.patch.object(
                race_tests.subprocess, "run", side_effect=slow_run
            ), mock.patch.dict(
                os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}
            ), contextlib.redirect_stdout(output):
                code = race_tests.run_part(1, parts)
            printed = output.getvalue()
            self.assertEqual(code, 0)
            self.assertIn("::warning::race test part 1 of 4 reached", printed)
            self.assertIn("race test TestCase001 pass 1.25s", printed)
            self.assertIn("race test part 1 of 4 finished in", printed)
            summary_text = summary.read_text(encoding="utf-8")
            self.assertIn("- race test part 1 of 4 reached", summary_text)

    def test_run_part_waits_for_a_started_warning_to_finish(self) -> None:
        """A warning thread paused mid-write finishes before run_part returns."""
        parts = self.sample_parts()
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / "summary.md"
            entered = threading.Event()
            release = threading.Event()
            subprocess_returned = threading.Event()
            finished = threading.Event()
            codes: list[int] = []
            original_append = race_tests.append_job_summary

            def paused_append(line: str) -> None:
                entered.set()
                release.wait(timeout=10)
                original_append(line)

            def slow_run(*_args: object, **_kwargs: object) -> mock.Mock:
                self.assertTrue(entered.wait(timeout=10), "the warning never started")
                subprocess_returned.set()
                return mock.Mock(returncode=0, stdout="")

            def run_in_thread() -> None:
                try:
                    codes.append(race_tests.run_part(1, parts))
                finally:
                    finished.set()

            output = io.StringIO()
            runner = threading.Thread(target=run_in_thread, daemon=True)
            try:
                with mock.patch.object(
                    race_tests, "slow_part_seconds", return_value=0.05
                ), mock.patch.object(
                    race_tests.subprocess, "run", side_effect=slow_run
                ), mock.patch.object(
                    race_tests, "append_job_summary", side_effect=paused_append
                ), mock.patch.dict(
                    os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}
                ), contextlib.redirect_stdout(output):
                    runner.start()
                    self.assertTrue(entered.wait(timeout=10), "the warning never started")
                    self.assertTrue(subprocess_returned.wait(timeout=10))
                    self.assertFalse(
                        finished.wait(timeout=1.0),
                        "run_part returned before the started warning finished",
                    )
                    release.set()
                    runner.join(timeout=10)
            finally:
                release.set()
                runner.join(timeout=10)
            self.assertFalse(runner.is_alive())
            self.assertEqual(codes, [0])
            printed = output.getvalue()
            self.assertIn("::warning::race test part 1 of 4 reached", printed)
            summary_text = summary.read_text(encoding="utf-8")
            self.assertIn("- race test part 1 of 4 reached", summary_text)

    def test_check_slow_warning_warns_on_completion_when_due(self) -> None:
        state = {"done": True, "warned": False}
        guard = race_tests.threading.Lock()
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / "summary.md"
            output = io.StringIO()
            with mock.patch.object(
                race_tests, "slow_part_seconds", return_value=0.5
            ), mock.patch.dict(
                os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}
            ), contextlib.redirect_stdout(output):
                race_tests.check_slow_warning(4, 0.5, guard, state)
                race_tests.check_slow_warning(4, 0.6, guard, state)
            self.assertEqual(output.getvalue().count("::warning::"), 1)
            self.assertEqual(summary.read_text(encoding="utf-8").count("part 4"), 1)
            self.assertTrue(state["warned"])

    def test_run_part_does_not_warn_before_the_warning_share(self) -> None:
        parts = self.sample_parts()
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / "summary.md"
            output = io.StringIO()
            with mock.patch.object(
                race_tests, "slow_part_seconds", return_value=30
            ), mock.patch.object(
                race_tests.subprocess,
                "run",
                return_value=mock.Mock(returncode=0, stdout=""),
            ), mock.patch.dict(
                os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}
            ), contextlib.redirect_stdout(output):
                code = race_tests.run_part(2, parts)
            printed = output.getvalue()
            self.assertEqual(code, 0)
            self.assertNotIn("::warning::", printed)
            self.assertIn("race test part 2 of 4 finished in", printed)
            self.assertFalse(summary.exists())


class DiscoveryTests(unittest.TestCase):
    """go test -list output is parsed strictly into package and test pairs."""

    def test_parse_list_keeps_only_test_example_and_fuzz_names(self) -> None:
        events = [
            {"Action": "start", "Package": "pkg/a"},
            {"Action": "output", "Package": "pkg/a", "Output": "TestB\n"},
            {"Action": "output", "Package": "pkg/a", "Output": "TestA\n"},
            {"Action": "output", "Package": "pkg/a", "Output": "BenchmarkIgnored\n"},
            {"Action": "output", "Package": "pkg/a", "Output": "ok  \tpkg/a\t0.001s\n"},
            {"Action": "output", "Package": "pkg/b", "Output": "FuzzC\n"},
            {"Action": "output", "Package": "pkg/b", "Output": "ExampleD\n"},
            {"Action": "output", "Package": "pkg/b", "Output": "Example\n"},
            {"Action": "output", "Package": "pkg/b", "Output": "?   \tpkg/b\t[no test files]\n"},
        ]
        output = "\n".join(json.dumps(event) for event in events)
        self.assertEqual(
            race_tests.parse_list(output),
            [
                ("pkg/a", "TestA"),
                ("pkg/a", "TestB"),
                ("pkg/b", "Example"),
                ("pkg/b", "ExampleD"),
                ("pkg/b", "FuzzC"),
            ],
        )

    def test_parse_list_refuses_malformed_lines_and_events(self) -> None:
        with self.assertRaises(SystemExit):
            race_tests.parse_list("not json at all\n")
        bad_event = json.dumps({"Action": "output", "Package": "pkg", "Output": 5})
        with self.assertRaises(SystemExit):
            race_tests.parse_list(bad_event)

    def test_discover_tests_uses_race_list_and_handles_failures(self) -> None:
        good = mock.Mock(
            returncode=0,
            stdout=json.dumps(
                {"Action": "output", "Package": "pkg/a", "Output": "TestA\n"}
            )
            + "\n",
            stderr="",
        )
        with mock.patch.object(race_tests.subprocess, "run", return_value=good) as run:
            tests = race_tests.discover_tests(packages=("./tests",), timeout=5)
        self.assertEqual(tests, [("pkg/a", "TestA")])
        args = run.call_args.args[0]
        self.assertIn("-race", args)
        self.assertIn("-list", args)
        self.assertEqual(args[-1], "./tests")
        self.assertEqual(run.call_args.kwargs["timeout"], 5)
        self.assertFalse(run.call_args.kwargs["check"])
        bad = mock.Mock(returncode=1, stdout="", stderr="compile error\nmore")
        with mock.patch.object(race_tests.subprocess, "run", return_value=bad):
            with self.assertRaises(SystemExit) as raised:
                race_tests.discover_tests()
        self.assertIn("exit 1", str(raised.exception))
        self.assertIn("compile error", str(raised.exception))
        with mock.patch.object(
            race_tests.subprocess, "run", side_effect=subprocess.TimeoutExpired("go", 600)
        ):
            with self.assertRaises(SystemExit) as raised:
                race_tests.discover_tests()
        self.assertIn("timed out", str(raised.exception))
        empty = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(race_tests.subprocess, "run", return_value=empty):
            with self.assertRaises(SystemExit) as raised:
                race_tests.discover_tests()
        self.assertIn("no tests", str(raised.exception))


class CommandLineTests(unittest.TestCase):
    """Part numbers are validated before any discovery runs."""

    def run_script(self, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(_SCRIPT), *arguments],
            cwd=str(_ROOT),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def test_bad_part_values_exit_with_a_usage_error(self) -> None:
        for value in ("0", "-1", "one"):
            with self.subTest(value=value):
                completed = self.run_script("run", "--part", value)
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertNotIn("Traceback", completed.stderr)

    def test_a_part_beyond_the_parts_exits_with_a_usage_error(self) -> None:
        part = race_tests.PART_COUNT + 1
        completed = self.run_script("--pattern", "--part", str(part))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn(f"between 1 and {race_tests.PART_COUNT}", completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)

    def test_part_needs_run_or_pattern(self) -> None:
        completed = self.run_script("--part", "1")
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn("needs run or --pattern", completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)


class WorkflowWiringTests(unittest.TestCase):
    """Part jobs run side by side under one final required check."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = PR_INTEGRATION.read_text(encoding="utf-8")
        cls.jobs = job_blocks(cls.text)
        cls.parts = race_tests.PART_COUNT
        cls.part_jobs = [f"integration-part-{number}" for number in range(1, cls.parts + 1)]

    def test_each_part_job_runs_one_part_with_its_own_services(self) -> None:
        scheduled = sorted(name for name in self.jobs if name.startswith("integration-part-"))
        self.assertEqual(scheduled, sorted(self.part_jobs))
        for number, job_id in enumerate(self.part_jobs, start=1):
            with self.subTest(job=job_id):
                block = self.jobs[job_id]
                self.assertIn(f"    name: {INTEGRATION_SUITE} part {number}", block)
                self.assertEqual(job_if(block), f"${{{{ always() && {SKIP_ANSWER} }}}}")
                self.assertEqual(needs_jobs(block), ["scope"])
                self.assertEqual(
                    step_run(block, f"Run integration test part {number}"),
                    f"python3 tests/race_tests.py run --part {number}",
                )
                self.assertIn("actions/checkout@", block)
                self.assertIn("persist-credentials: false", block)
                self.assertIn("actions/setup-go@", block)
                self.assertIn("go-version-file: go.mod", block)
                self.assertIn("image: postgres:18-alpine", block)
                self.assertIn("image: redis:8-alpine", block)
                self.assertIn("TEST_DATABASE_URL:", block)
                self.assertIn("TEST_REDIS_ADDRESS:", block)
                self.assertNotIn("permissions:", block)
                limits = [
                    int(line.split(":", 1)[1].strip())
                    for line in block.splitlines()
                    if line.strip().startswith("timeout-minutes:")
                ]
                self.assertEqual(len(limits), 1, block)
                self.assertEqual(limits[0], 20)
                self.assertLess(
                    race_tests.PART_TIMEOUT_MINUTES,
                    limits[0],
                    "the Go timeout must be shorter than the job limit",
                )

    def test_final_required_check_waits_for_every_part_and_keeps_the_name(self) -> None:
        block = self.jobs["integration"]
        self.assertIn(f"    name: {INTEGRATION_SUITE}", block)
        self.assertEqual(needs_jobs(block), ["scope", *self.part_jobs])
        self.assertEqual(job_if(block), f"${{{{ always() && {SKIP_ANSWER} }}}}")
        self.assertNotIn("continue-on-error", block)
        self.assertEqual(top_level(self.text, "permissions").strip(), "contents: read")
        for job_id, job_block in self.jobs.items():
            with self.subTest(job=job_id):
                self.assertNotIn("permissions:", job_block)
        self.assertIn("actions/checkout@", block)
        self.assertIn("actions/setup-go@", block)
        static = step_script(block, STATIC_STEP)
        self.assertIn("gofmt -l cmd internal skills rules/community", static)
        self.assertIn("TestAgentManagementContractMatchesAreaFiles", static)
        self.assertIn("go vet ./...", static)

    def test_final_check_reads_every_part_result(self) -> None:
        step = step_block(self.jobs["integration"], GUARD_STEP)
        for number, job_id in enumerate(self.part_jobs, start=1):
            with self.subTest(part=number):
                self.assertIn(
                    f"PART_{number}_RESULT: ${{{{ needs.{job_id}.result }}}}", step
                )

    def guard_environment(self, **overrides: str) -> dict[str, str]:
        environment = {
            "PATH": f"/usr/bin{os.pathsep}/bin",
            "HOME": tempfile.gettempdir(),
        }
        for number in range(1, self.parts + 1):
            environment[f"PART_{number}_RESULT"] = "success"
        environment.update(overrides)
        return environment

    def run_guard(self, **overrides: str) -> subprocess.CompletedProcess:
        script = step_script(self.jobs["integration"], GUARD_STEP)
        return subprocess.run(
            ["bash", "-c", script],
            env=self.guard_environment(**overrides),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def test_final_check_passes_only_when_every_part_succeeded(self) -> None:
        completed = self.run_guard()
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_final_check_fails_when_a_part_failed_was_skipped_or_was_cancelled(self) -> None:
        for number in range(1, self.parts + 1):
            for result in ("failure", "skipped", "cancelled", "missing"):
                value = "" if result == "missing" else result
                with self.subTest(part=number, result=result):
                    completed = self.run_guard(**{f"PART_{number}_RESULT": value})
                    output = completed.stdout + completed.stderr
                    self.assertNotEqual(completed.returncode, 0, output)
                    self.assertEqual(output.count("::error::"), 1, output)
                    self.assertIn(f"part {number}", output)

    def test_image_workflow_runs_the_suite_through_the_same_script(self) -> None:
        text = IMAGE.read_text(encoding="utf-8")
        build = job_blocks(text)["build-image"]
        self.assertEqual(
            step_run(build, INTEGRATION_SUITE), "python3 tests/race_tests.py run"
        )
        self.assertEqual(
            step_if(build, INTEGRATION_SUITE),
            "${{ steps.rebuild.outputs.build == 'true' && needs.merge-queue-passed.outputs.integration != 'passed' }}",
        )
        limits = [
            int(line.split(":", 1)[1].strip())
            for line in build.splitlines()
            if line.strip().startswith("timeout-minutes:")
        ]
        self.assertEqual(limits, [60])


if __name__ == "__main__":
    unittest.main()
