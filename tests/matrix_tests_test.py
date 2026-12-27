#!/usr/bin/env python3
"""Self-test for the reference attribution and part split in tests/matrix_tests.py."""
import importlib.util
import re
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "tests" / "matrix_tests.py"
_SPEC = importlib.util.spec_from_file_location("matrix_tests", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
matrix_tests = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(matrix_tests)


class ReferenceAttribution(unittest.TestCase):
    """Each raceDetectorEnabled reference belongs to the body that really holds it."""

    def test_inline_test_and_helper_are_named(self) -> None:
        text = textwrap.dedent("""\
            package app

            func TestInline(t *testing.T) {
                if raceDetectorEnabled {
                    t.Skip()
                }
            }

            func helper(t *testing.T) {
                if raceDetectorEnabled {
                    t.Skip()
                }
            }
            """)
        self.assertEqual(matrix_tests.references(text), ["TestInline", "helper"])

    def test_package_level_declarations_are_top_level(self) -> None:
        text = textwrap.dedent("""\
            package app

            var probeBranch = func(t *testing.T) {
                if raceDetectorEnabled {
                    t.Skip()
                }
            }

            var probeFlag = raceDetectorEnabled

            func TestInline(t *testing.T) {
                if raceDetectorEnabled {
                    t.Skip()
                }
            }

            const probeConst = raceDetectorEnabled
            """)
        self.assertEqual(
            matrix_tests.references(text),
            [None, None, "TestInline", None],
        )

    def test_closure_inside_a_test_belongs_to_the_test(self) -> None:
        text = textwrap.dedent("""\
            package app

            func TestInline(t *testing.T) {
                run := func() {
                    if raceDetectorEnabled {
                        t.Skip()
                    }
                }
                run()
            }
            """)
        self.assertEqual(matrix_tests.references(text), ["TestInline"])

    def test_comments_and_literals_are_not_references(self) -> None:
        text = textwrap.dedent("""\
            package app

            // raceDetectorEnabled in a line comment
            /* raceDetectorEnabled in a block comment */
            func TestQuiet(t *testing.T) {
                text := "raceDetectorEnabled"
                raw := `raceDetectorEnabled {`
                letter := 'r'
                _, _, _ = text, raw, letter
            }
            """)
        self.assertEqual(matrix_tests.references(text), [])

    def test_inline_type_braces_do_not_take_the_body(self) -> None:
        text = textwrap.dedent("""\
            package app

            func helper(m interface{}) []struct{ enabled bool } {
                if raceDetectorEnabled {
                    return nil
                }
                return nil
            }
            """)
        self.assertEqual(matrix_tests.references(text), ["helper"])


class PartitionTests(unittest.TestCase):
    """The declared parts split the complete matrix list into disjoint covers."""

    def test_parts_cover_every_test_exactly_once(self) -> None:
        matrix_tests.check_parts()
        flat = [name for part in matrix_tests.MATRIX_PARTS for name in part]
        self.assertTrue(all(part for part in matrix_tests.MATRIX_PARTS))
        self.assertEqual(len(flat), len(set(flat)))
        self.assertEqual(set(flat), set(matrix_tests.MATRIX_TESTS))

    def test_part_patterns_are_disjoint_and_cover_the_complete_pattern(self) -> None:
        complete = matrix_tests.pattern()
        patterns = [
            matrix_tests.pattern(part)
            for part in range(1, len(matrix_tests.MATRIX_PARTS) + 1)
        ]
        self.assertEqual(len(patterns), len(set(patterns)))
        covered: set[str] = set()
        for part, pattern in enumerate(patterns, start=1):
            matched = {
                name
                for name in matrix_tests.MATRIX_TESTS
                if re.fullmatch(pattern, name)
            }
            self.assertEqual(matched, set(matrix_tests.MATRIX_PARTS[part - 1]))
            self.assertTrue(covered.isdisjoint(matched))
            covered |= matched
        self.assertEqual(covered, set(matrix_tests.MATRIX_TESTS))
        for name in matrix_tests.MATRIX_TESTS:
            self.assertRegex(name, complete)

    def test_an_unknown_part_is_refused(self) -> None:
        for part in (0, -1, len(matrix_tests.MATRIX_PARTS) + 1):
            with self.subTest(part=part):
                with self.assertRaises(SystemExit):
                    matrix_tests.pattern(part)


class CommandLineTests(unittest.TestCase):
    """The part option validates its number and selects one part."""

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
        part = len(matrix_tests.MATRIX_PARTS) + 1
        completed = self.run_script("--pattern", "--part", str(part))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn(f"between 1 and {len(matrix_tests.MATRIX_PARTS)}", completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)

    def test_pattern_prints_the_selected_part(self) -> None:
        completed = self.run_script("--pattern", "--part", "1")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), matrix_tests.pattern(1))


if __name__ == "__main__":
    unittest.main()
