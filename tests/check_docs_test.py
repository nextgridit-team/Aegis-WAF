#!/usr/bin/env python3
"""Self-test for scripts/check-docs.py using throwaway documentation trees."""
import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check-docs.py"
_spec = importlib.util.spec_from_file_location("check_docs", _SCRIPT)
assert _spec is not None and _spec.loader is not None
check_docs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_docs)


class CheckDocsTest(unittest.TestCase):
    """Each test builds a small documentation tree in a temporary directory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "docs" / "screenshots").mkdir(parents=True)
        (self.root / "docs" / "guide.md").write_text(
            "# Guide\n\n## A heading\n\n## A heading\n\n<a id=\"custom\"></a>\n",
            encoding="utf-8",
        )
        (self.root / "docs" / "shots.md").write_text("# Shots\n", encoding="utf-8")
        (self.root / "docs" / "screenshots" / "one.png").write_bytes(b"png")
        (self.root / "README.md").write_text(
            "# Project\n\nSee [the guide](docs/guide.md#a-heading-1), "
            "[custom](docs/guide.md#custom) and [the shot](docs/screenshots/one.png).\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_check(self) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = check_docs.main(["--root", str(self.root)])
        return code, out.getvalue()

    def test_accepts_valid_links_anchors_and_pictures(self) -> None:
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.assertIn("no broken links", output)

    def test_reports_missing_target(self) -> None:
        (self.root / "README.md").write_text(
            "# Project\n\n[missing](docs/nope.md) and [shot](docs/screenshots/one.png)\n",
            encoding="utf-8",
        )
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing target docs/nope.md", output)

    def test_reports_missing_anchor_and_handles_em_dash_slug(self) -> None:
        (self.root / "docs" / "shots.md").write_text(
            "# Shots\n\n## Status — 2026-12-25\n\n[ok](#status--2026-12-25)\n",
            encoding="utf-8",
        )
        (self.root / "README.md").write_text(
            "# Project\n\n[bad](docs/guide.md#absent) and [shot](docs/screenshots/one.png)\n",
            encoding="utf-8",
        )
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing anchor docs/guide.md#absent", output)
        self.assertNotIn("status--2026-12-25", output)

    def test_reports_unlinked_picture(self) -> None:
        (self.root / "docs" / "screenshots" / "unused.png").write_bytes(b"png")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("unused.png: unlinked picture", output)

    def test_html_picture_source_counts_as_linked_and_code_is_ignored(self) -> None:
        (self.root / "README.md").write_text(
            "# Project\n\n<picture><source srcset=\"docs/screenshots/one.png\">"
            "</picture>\n\n```sh\n[ignored](docs/missing.md#nope)\n```\n",
            encoding="utf-8",
        )
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_duplicate_headings_get_numbered_anchors(self) -> None:
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.assertIn("a-heading-1", check_docs.anchors_for(self.root / "docs" / "guide.md"))

    def test_long_prose_line_is_accepted_outside_the_limited_files(self) -> None:
        (self.root / "docs" / "notes.md").write_text(
            "# Notes\n\n" + "word " * 200 + "\n", encoding="utf-8"
        )
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_long_prose_line_in_an_area_file_is_reported(self) -> None:
        area = self.root / "docs" / "management-api" / "00-overview.md"
        area.parent.mkdir(parents=True)
        area.write_text("# Management API\n\n" + "word " * 200 + "\n", encoding="utf-8")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("00-overview.md:3: line has 1000 characters (limit 600)", output)

    def test_long_prose_line_in_agent_access_is_reported(self) -> None:
        (self.root / "docs" / "agent-access.md").write_text(
            "# Agents\n\n" + "word " * 200 + "\n", encoding="utf-8"
        )
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("agent-access.md:3: line has 1000 characters (limit 600)", output)

    def test_table_rows_and_code_blocks_may_exceed_the_limit(self) -> None:
        area = self.root / "docs" / "management-api" / "00-overview.md"
        area.parent.mkdir(parents=True)
        area.write_text(
            "# Management API\n\n| a | " + "b" * 700 + " |\n\n```\n" + "c" * 700 + "\n```\n",
            encoding="utf-8",
        )
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_reports_readme_naming_a_version_as_a_finished_release(self) -> None:
        for line in (
            "`v1.0.0` is the finished release.",
            "For the finished release, read [the v1.0.0 page](https://example.com).",
            "Version 1.0 is released and ready to use.",
            "1.0.0 is the finished release.",
            "The v1.0 release is finished and ready.",
            "The 1.0 release is the finished one.",
            "Version 1 is the finished release.",
            "v1 is released.",
            "v1.0.0 is the current stable build.",
        ):
            with self.subTest(line=line):
                (self.root / "README.md").write_text(
                    "# Project\n\n[the shot](docs/screenshots/one.png)\n\n" + line + "\n",
                    encoding="utf-8",
                )
                code, output = self.run_check()
                self.assertEqual(code, 1)
                self.assertIn("names a specific version in a release sentence", output)

    def test_accepts_newest_finished_release_wording_and_version_option(self) -> None:
        (self.root / "README.md").write_text(
            "# Project\n\n"
            "This page describes the newest build. For the newest finished release, "
            "read [the newest release](https://github.com/example/repo/releases/latest).\n\n"
            "Pass `--version stable` to install the newest finished release, or "
            "`--version v1.0.0` to stay on a version, or `--version v1.0` or "
            "`--version v1` for an older tag. "
            "[The shot](docs/screenshots/one.png)\n",
            encoding="utf-8",
        )
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_release_claim_inside_a_code_block_is_ignored(self) -> None:
        (self.root / "README.md").write_text(
            "# Project\n\n```sh\nv1.0.0 is the finished release\n```\n\n"
            "[The shot](docs/screenshots/one.png)\n",
            encoding="utf-8",
        )
        code, output = self.run_check()
        self.assertEqual(code, 0, output)


if __name__ == "__main__":
    unittest.main()
