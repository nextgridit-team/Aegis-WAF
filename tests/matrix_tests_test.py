#!/usr/bin/env python3
"""Self-test for the reference attribution in tests/matrix_tests.py."""
import importlib.util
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


if __name__ == "__main__":
    unittest.main()
