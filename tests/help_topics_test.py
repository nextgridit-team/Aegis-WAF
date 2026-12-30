#!/usr/bin/env python3
"""Self-test for the one-file-per-topic help catalogue build."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "web" / "scripts" / "build-help.mjs"
TOPICS_DIR = ROOT / "web" / "src" / "help-topics"
CATALOGUE = ROOT / "web" / "src" / "help-topics.json"
IGNORE = ROOT / ".gitignore"
TOPIC_FILE = re.compile(r"^\d{3}-[a-z][a-z0-9-]*\.json$")
NODE = shutil.which("node")


def topic(topic_id: str, label: str) -> dict:
    """Return one minimal valid help topic."""
    return {
        "id": topic_id,
        "title": "Title " + topic_id,
        "summary": "Summary for " + topic_id + " long enough to show.",
        "detail": "Detail for " + topic_id + ".",
        "guide": "development.md",
        "labels": [label],
    }


def stage(root: Path, topics: dict[str, str]) -> Path:
    """Create a repository-shaped tree holding the help build and its topics."""
    (root / "web" / "scripts").mkdir(parents=True)
    shutil.copy(SCRIPT, root / "web" / "scripts" / "build-help.mjs")
    folder = root / "web" / "src" / "help-topics"
    folder.mkdir(parents=True)
    for name, data in topics.items():
        (folder / name).write_text(data, encoding="utf-8")
    (root / "docs").mkdir()
    (root / "docs" / "development.md").write_text("# Guide\n", encoding="utf-8")
    return root


def run_build(root: Path, *args: str) -> subprocess.CompletedProcess:
    """Run the help build script in a staged tree and return its result."""
    return subprocess.run(
        [str(NODE), "web/scripts/build-help.mjs", *args],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


class RepositoryLayoutTests(unittest.TestCase):
    """The repository holds one file per topic and ignores the combined copy."""

    def test_one_help_topic_per_file(self) -> None:
        self.assertTrue(TOPICS_DIR.is_dir(), "web/src/help-topics/ holds the topics")
        names = sorted(entry.name for entry in TOPICS_DIR.iterdir())
        self.assertGreater(len(names), 1)
        for name in names:
            with self.subTest(name=name):
                self.assertRegex(name, TOPIC_FILE)
        ids = [json.loads((TOPICS_DIR / name).read_text(encoding="utf-8"))["id"] for name in names]
        self.assertEqual(len(ids), len(set(ids)), "each topic id appears once")

    def test_combined_catalogue_is_generated_and_ignored(self) -> None:
        self.assertIn("/web/src/help-topics.json", IGNORE.read_text(encoding="utf-8").splitlines())
        if not (ROOT / ".git").exists() or shutil.which("git") is None:
            self.skipTest("git is not available")
        listed = subprocess.run(
            ["git", "ls-files", "--error-unmatch", "web/src/help-topics.json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(listed.returncode, 0, "the combined catalogue is not committed")

    def test_repository_catalogue_check_passes(self) -> None:
        if NODE is None:
            self.skipTest("node is not available")
        result = run_build(ROOT, "--check")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("PASS:", result.stdout)


class BuildTests(unittest.TestCase):
    """The build combines topic files in filename order and checks freshness."""

    def setUp(self) -> None:
        if NODE is None:
            self.skipTest("node is not available")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_combine_follows_filename_order(self) -> None:
        stage(
            self.root,
            {
                "020-second.json": json.dumps(topic("second", "Second label")),
                "010-first.json": json.dumps(topic("first", "First label")),
            },
        )
        result = run_build(self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        combined = json.loads((self.root / "web/src/help-topics.json").read_text(encoding="utf-8"))
        self.assertEqual([item["id"] for item in combined], ["first", "second"])
        page = (self.root / "internal/app/assets/help.html").read_text(encoding="utf-8")
        self.assertLess(page.index('id="first"'), page.index('id="second"'))

    def test_declared_id_must_match_the_filename(self) -> None:
        stage(self.root, {"010-other.json": json.dumps(topic("first", "First label"))})
        result = run_build(self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid or duplicated help topic: 010-other.json", result.stderr)

    def test_duplicate_topic_id_is_refused(self) -> None:
        stage(
            self.root,
            {
                "010-first.json": json.dumps(topic("first", "First label")),
                "020-first.json": json.dumps(topic("first", "Other label")),
            },
        )
        result = run_build(self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid or duplicated help topic: 020-first.json", result.stderr)

    def test_duplicate_label_is_refused(self) -> None:
        stage(
            self.root,
            {
                "010-first.json": json.dumps(topic("first", "Shared label")),
                "020-second.json": json.dumps(topic("second", "shared label")),
            },
        )
        result = run_build(self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Duplicated help label: shared label", result.stderr)

    def test_unexpected_file_in_topics_folder_is_refused(self) -> None:
        stage(self.root, {"010-first.json": json.dumps(topic("first", "First label")), "notes.txt": "x"})
        result = run_build(self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid help topic file: notes.txt", result.stderr)

    def test_check_accepts_unbuilt_tree_and_refuses_stale_outputs(self) -> None:
        stage(self.root, {"010-first.json": json.dumps(topic("first", "First label"))})
        docs = run_build(self.root, "--docs")
        self.assertEqual(docs.returncode, 0, docs.stderr)
        shutil.rmtree(self.root / "internal")
        (self.root / "web/src/help-topics.json").unlink()
        unbuilt = run_build(self.root, "--check")
        self.assertEqual(unbuilt.returncode, 0, unbuilt.stderr)
        self.assertIn("dashboard not built", unbuilt.stdout)
        built = run_build(self.root)
        self.assertEqual(built.returncode, 0, built.stderr)
        fresh = run_build(self.root, "--check")
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        self.assertIn("generated help/docs match", fresh.stdout)
        (self.root / "web/src/help-topics.json").write_text("[]\n", encoding="utf-8")
        stale = run_build(self.root, "--check")
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn("Combined help catalogue is stale", stale.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
