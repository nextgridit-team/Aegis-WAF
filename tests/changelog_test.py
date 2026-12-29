#!/usr/bin/env python3
"""Self-test for scripts/changelog.py (no network, no repository writes).

Exercises the command functions against throwaway trees in a temporary
directory: fragment validation, preview, assembly (including the empty-set,
missing-pointer and titled-section failures), malformed fragments, render
ordering, and the repository file's migration invariant.
"""
import importlib.util
import io
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

# Load the module under test by file path: stdlib-only, no sys.path mutation.
_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "changelog.py"
_spec = importlib.util.spec_from_file_location("changelog", _SCRIPT)
assert _spec is not None and _spec.loader is not None
changelog = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(changelog)

CHANGELOG = """# Change history

Intro paragraph.

## Unreleased

Pointer text that assembly must replace.

## v0.1.0 — 2026-12-01

- Old entry stays.
"""

VALID = """---
category: {category}
title: {title}
---
- **Body.** {note}
"""


class ChangelogToolTest(unittest.TestCase):
    """Each test builds a throwaway repository root in a temp directory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "changelog.d").mkdir()
        (self.root / "CHANGELOG.md").write_text(CHANGELOG, encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def fragment(self, name: str, category: str = "Added", title: str = "T",
                 note: str = "entry", text: str | None = None) -> Path:
        """Write one fragment file and return its path."""
        path = self.root / "changelog.d" / name
        path.write_text(text if text is not None
                        else VALID.format(category=category, title=title, note=note),
                        encoding="utf-8")
        return path

    def run_check(self) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_check(self.root)
        return code, out.getvalue() + err.getvalue()

    def test_check_accepts_valid_fragments(self) -> None:
        self.fragment("231-inert-html.md", category="Changed", title="Inert HTML")
        self.fragment("192-rich-text.md", category="Added", title="Rich text")
        self.fragment("legacy-oidc.md", category="Added", title="OIDC")
        code, output = self.run_check()
        self.assertEqual((code, "3 fragment(s) valid" in output), (0, True))

    def test_check_ignores_readme_and_subdirectories(self) -> None:
        self.fragment("231-inert-html.md")
        (self.root / "changelog.d" / "README.md").write_text("guide\n", encoding="utf-8")
        (self.root / "changelog.d" / "notes").mkdir()
        self.assertEqual(self.run_check()[0], 0)

    def test_malformed_fragments_fail_check(self) -> None:
        cases = {
            "bad name": ("rules-update.md", VALID.format(category="Added", title="T", note="x")),
            "bad category": ("5-one.md", VALID.format(category="Removed", title="T", note="x")),
            "missing title": ("5-one.md", "---\ncategory: Added\ntitle:\n---\n- body\n"),
            "empty body": ("5-one.md", "---\ncategory: Added\ntitle: T\n---\n\n\n"),
            "no fence": ("5-one.md", "category: Added\ntitle: T\n- body\n"),
            "unclosed fence": ("5-one.md", "---\ncategory: Added\ntitle: T\n- body\n"),
            "stray key": ("5-one.md", "---\ncategory: Added\ntitle: T\nimpact: high\n---\n- b\n"),
        }
        for label, (name, text) in cases.items():
            with self.subTest(label=label):
                # A fresh root per case so the assertion names this fragment.
                self.tearDown()
                self.setUp()
                self.fragment(name, text=text)
                code, output = self.run_check()
                self.assertEqual(code, 1, label)
                self.assertIn(name, output, label)

    def test_preview_renders_without_touching_files(self) -> None:
        path = self.fragment("231-inert-html.md", category="Changed", title="Inert HTML")
        before = path.read_text(encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_preview(self.root)
        rendered = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("## Unreleased", rendered)
        self.assertIn("### Changed", rendered)
        self.assertIn("#### Inert HTML (#231)", rendered)
        self.assertEqual(path.read_text(encoding="utf-8"), before)
        self.assertIn("Pointer text", self.root.joinpath("CHANGELOG.md").read_text(encoding="utf-8"))

    def test_assemble_moves_fragments_into_dated_section(self) -> None:
        self.fragment("231-inert-html.md", category="Changed", title="Inert HTML", note="A")
        self.fragment("192-rich-text.md", category="Added", title="Rich text", note="B")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-22")
        self.assertEqual(code, 0)
        text = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## Unreleased", text)
        self.assertIn("Pointer text that assembly must replace.", text)
        self.assertIn("## v0.2.0 — 2026-12-22", text)
        self.assertLess(text.index("## Unreleased"), text.index("## v0.2.0 — 2026-12-22"))
        self.assertLess(text.index("## v0.2.0 — 2026-12-22"), text.index("## v0.1.0 — 2026-12-01"))
        self.assertEqual(re.findall(r"^## Unreleased$", text, re.MULTILINE), ["## Unreleased"])
        self.assertIn("#### Inert HTML (#231)", text)
        self.assertIn("- **Body.** A", text)
        self.assertIn("- Old entry stays.", text)
        self.assertEqual(list((self.root / "changelog.d").glob("*.md")), [])

    def test_assemble_keeps_newest_release_above_older_ones(self) -> None:
        self.fragment("231-inert-html.md", title="First", note="A")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-22"), 0)
        self.fragment("232-second.md", title="Second", note="B")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(changelog.cmd_assemble(self.root, "v0.3.0", "2026-12-23"), 0)
        text = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertLess(text.index("## Unreleased"), text.index("## v0.3.0 — 2026-12-23"))
        self.assertLess(text.index("## v0.3.0 — 2026-12-23"), text.index("## v0.2.0 — 2026-12-22"))
        self.assertLess(text.index("## v0.2.0 — 2026-12-22"), text.index("## v0.1.0 — 2026-12-01"))
        self.assertEqual(re.findall(r"^## Unreleased$", text, re.MULTILINE), ["## Unreleased"])

    def test_assemble_places_older_release_below_newer_release(self) -> None:
        self.fragment("231-inert-html.md", title="Newer", note="A")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(changelog.cmd_assemble(self.root, "v0.4.0", "2026-12-23"), 0)
        self.fragment("232-older.md", title="Older", note="B")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(changelog.cmd_assemble(self.root, "v0.3.5", "2026-12-22"), 0)
        text = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertLess(text.index("## Unreleased"), text.index("## v0.4.0 — 2026-12-23"))
        self.assertLess(text.index("## v0.4.0 — 2026-12-23"), text.index("## v0.3.5 — 2026-12-22"))
        self.assertLess(text.index("## v0.3.5 — 2026-12-22"), text.index("## v0.1.0 — 2026-12-01"))

    def test_assemble_second_run_for_same_version_changes_nothing(self) -> None:
        self.fragment("231-inert-html.md", category="Changed", title="Inert HTML", note="A")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-22"), 0)
        assembled = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-23")
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("already assembled", out.getvalue())
        self.assertEqual((self.root / "CHANGELOG.md").read_text(encoding="utf-8"), assembled)

    def test_assemble_already_assembled_version_with_new_fragments_refuses(self) -> None:
        """A second assembly of the same version with a new fragment present
        refuses: the fragment stays and no duplicate dated section is written."""
        self.fragment("231-inert-html.md", category="Changed", title="Inert HTML", note="A")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-22"), 0)
        assembled = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        fragment = self.fragment("232-second.md", title="Second", note="B")
        before = fragment.read_text(encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-23")
        self.assertEqual(code, 1)
        self.assertIn("already carries a dated section for v0.2.0", err.getvalue())
        self.assertEqual((self.root / "CHANGELOG.md").read_text(encoding="utf-8"), assembled)
        self.assertEqual(fragment.read_text(encoding="utf-8"), before)
        self.assertEqual(re.findall(r"^## v0\.2\.0 — .*$", assembled, re.MULTILINE),
                         ["## v0.2.0 — 2026-12-22"])

    def test_assemble_already_assembled_accepts_only_its_own_version(self) -> None:
        self.fragment("231-inert-html.md", category="Changed", title="Inert HTML", note="A")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-22"), 0)
        assembled = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_assemble(self.root, "v0.3.0", "2026-12-23")
        self.assertEqual(code, 1)
        self.assertIn("no fragments", err.getvalue())
        self.assertEqual((self.root / "CHANGELOG.md").read_text(encoding="utf-8"), assembled)

    def test_assemble_empty_set_fails_and_changes_nothing(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-22")
        self.assertEqual(code, 1)
        self.assertIn("no fragments", err.getvalue())
        self.assertIn("Pointer text", self.root.joinpath("CHANGELOG.md").read_text(encoding="utf-8"))

    def test_assemble_without_unreleased_pointer_fails(self) -> None:
        (self.root / "CHANGELOG.md").write_text("# Change history\n\n## v0.1.0 — 2026-12-01\n",
                                                encoding="utf-8")
        self.fragment("5-one.md")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-22")
        self.assertEqual(code, 1)
        self.assertIn("no `## Unreleased`", err.getvalue())

    def test_assemble_rejects_titled_unreleased_sections(self) -> None:
        """A titled section is never an assembly target: a file that carries
        only titled `## Unreleased — …` sections has no pointer, so assembly
        fails before anything is written and no fragment is consumed."""
        (self.root / "CHANGELOG.md").write_text(
            "# Change history\n\n"
            "## Unreleased — Old migration leftover (#5)\n\n- Kept.\n",
            encoding="utf-8")
        path = self.fragment("5-one.md")
        before = path.read_text(encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = changelog.cmd_assemble(self.root, "v0.2.0", "2026-12-22")
        self.assertEqual(code, 1)
        self.assertIn("no `## Unreleased`", err.getvalue())
        self.assertEqual(path.read_text(encoding="utf-8"), before)
        self.assertIn("- Kept.", self.root.joinpath("CHANGELOG.md").read_text(encoding="utf-8"))

    def test_repository_changelog_is_fully_migrated(self) -> None:
        """The repository's own CHANGELOG.md carries no titled Unreleased
        sections once the fragment convention is active: every unreleased
        entry lives in changelog.d/ and only the pointer remains."""
        repo = Path(__file__).resolve().parent.parent
        if not (repo / "changelog.d").is_dir():
            self.skipTest("fragment convention not active in this tree")
        text = (repo / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"^## Unreleased — .*$", text, re.MULTILINE), [])
        self.assertEqual(re.findall(r"^## Unreleased$", text, re.MULTILINE),
                         ["## Unreleased"])

    def test_assemble_rejects_bad_version_and_date(self) -> None:
        self.fragment("5-one.md")
        for version, date in [("latest", "2026-12-22"), ("v0.2.0", "Dec 22")]:
            with self.subTest(version=version, date=date):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    code = changelog.cmd_assemble(self.root, version, date)
                self.assertEqual(code, 1)
                self.assertIn("Pointer text",
                              self.root.joinpath("CHANGELOG.md").read_text(encoding="utf-8"))

    def test_render_order_is_deterministic(self) -> None:
        for name, category, title in [
            ("148-prose.md", "Added", "Prose"),
            ("192-rich-text.md", "Added", "Rich text"),
            ("231-inert.md", "Changed", "Inert"),
            ("201-gojose.md", "Security", "go-jose"),
            ("legacy-oidc.md", "Added", "OIDC"),
        ]:
            self.fragment(name, category=category, title=title)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(changelog.cmd_preview(self.root), 0)
        rendered = out.getvalue()
        self.assertLess(rendered.index("### Added"), rendered.index("### Changed"))
        self.assertLess(rendered.index("### Changed"), rendered.index("### Security"))
        # newest issue first inside a category; legacy entries after numbered ones
        self.assertLess(rendered.index("Rich text (#192)"), rendered.index("Prose (#148)"))
        self.assertLess(rendered.index("Prose (#148)"), rendered.index("OIDC"))


if __name__ == "__main__":
    unittest.main()
