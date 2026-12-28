#!/usr/bin/env python3
"""Self-test for the complete-browser-suite path classifier and workflow wiring.

The complete browser suite (tests/acme-browser.py) runs once per merge-queue
entry only when a change touches web/, tests/browser.cjs or
tests/acme-browser.py. This suite checks the rule on path lists and real
throwaway git repositories, runs the workflow's classification step against a
base-commit classifier, and checks that the new workflow keeps read-only
permissions, pinned actions, skipped/failed semantics and the existing nightly
and fixture-suite workflows.
"""
import importlib.util
import io
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "scripts" / "browser-scope.py"
_SPEC = importlib.util.spec_from_file_location("browser_scope", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
browser_scope = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(browser_scope)

WORKFLOWS = _ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOWS / "complete-browser-suite.yml"
NIGHTLY = WORKFLOWS / "nightly-browser.yml"
FIXTURE_SUITES = WORKFLOWS / "browser-suites.yml"
VERIFICATION = _ROOT / "docs" / "verification.md"
AGENT_WORKFLOW = _ROOT / "docs" / "agent-workflow.md"
CHANGELOG_FRAGMENT = _ROOT / "changelog.d" / "970-complete-browser-suite-before-merge.md"
PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
JOB_LINE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")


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
    """Return the job-level `if:` condition of one job block."""
    for line in block.splitlines():
        if line.startswith("    if:"):
            return line.split("if:", 1)[1].strip()
    return ""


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


def step_script(text: str, name: str) -> str:
    """Return the dedented `run:` script body of one named workflow step."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == f"- name: {name}":
            return run_body(lines, index, len(line) - len(line.lstrip()))
    raise AssertionError(f"workflow has no step named {name!r}")


def uses_values(workflow_text: str) -> list[str]:
    """Collect every `uses:` value from the workflow text."""
    values: list[str] = []
    for line in workflow_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("- uses:"):
            values.append(stripped[len("- uses:"):].strip().split(" ", 1)[0])
        elif stripped.startswith("uses:"):
            values.append(stripped[len("uses:"):].strip().split(" ", 1)[0])
    return values


class ClassificationTests(unittest.TestCase):
    """The browser-suite rule from the issue, one path list at a time."""

    def assertClassified(self, paths, expected):
        result = browser_scope.classify_paths(paths)
        self.assertTrue(result.status, result.error)
        self.assertIs(result.output.browser_needed, expected, result.output.reason)

    def test_dashboard_paths_require_the_complete_browser_suite(self):
        for path in (
            "web/index.html",
            "web/package.json",
            "web/src/pages/live-page.ts",
            "web/public/icons/logo.svg",
            "tests/browser.cjs",
            "tests/acme-browser.py",
        ):
            with self.subTest(path=path):
                self.assertClassified([path], True)

    def test_other_paths_skip_the_complete_browser_suite(self):
        for path in (
            "docs/development.md",
            "changelog.d/970-complete-browser-suite-before-merge.md",
            "internal/app/policy.go",
            "tests/browser-ui.cjs",
            "tests/acme-browser-helper.py",
            "tests/browser.cjs.bak",
            "tests/acme-browser.py.bak",
            "tests/other-ui.cjs",
            "web",
            "webx/index.html",
            "tests/browser.cjs/extra",
            "tests/acme-browser.py/extra",
            "/web/index.html",
            "scripts/browser-scope.py",
        ):
            with self.subTest(path=path):
                self.assertClassified([path], False)

    def test_a_mixed_change_requires_the_suite_and_names_the_browser_paths(self):
        result = browser_scope.classify_paths(
            ["docs/development.md", "web/src/app.ts", "internal/app/policy.go"]
        )
        self.assertTrue(result.status)
        self.assertTrue(result.output.browser_needed)
        self.assertEqual(result.output.browser_paths, ("web/src/app.ts",))
        self.assertIn("web/src/app.ts", result.output.reason)

    def test_empty_list_skips_the_suite(self):
        result = browser_scope.classify_paths([])
        self.assertTrue(result.status)
        self.assertFalse(result.output.browser_needed)
        self.assertIn("no changed files", result.output.reason)


class GitRepositoryTests(unittest.TestCase):
    """Classify real diffs, renames and merge bases in throwaway repositories."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *arguments: str) -> str:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=str(self.root),
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        return completed.stdout.strip()

    def commit_files(self, files: dict[str, str], message: str) -> str:
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self.git("add", "--", *files)
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def run_cli(self, base: str, head: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = browser_scope.main(["--base", base, "--head", head, "--root", str(self.root)])
        return code, out.getvalue(), err.getvalue()

    def test_dashboard_change_says_true(self) -> None:
        base = self.commit_files({"web/src/app.ts": "export const x = 1;\n"}, "base")
        head = self.commit_files({"web/src/app.ts": "export const x = 2;\n"}, "dashboard")
        code, out, err = self.run_cli(base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "browser-needed=true")

    def test_browser_driver_change_says_true(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n", "internal/a.go": "package a\n"}, "base")
        head = self.commit_files({"tests/browser.cjs": "// changed\n"}, "change browser.cjs")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "browser-needed=true")
        head = self.commit_files({"tests/acme-browser.py": "# changed\n"}, "change acme-browser.py")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "browser-needed=true")

    def test_unrelated_change_says_false(self) -> None:
        base = self.commit_files({"web/src/app.ts": "export const x = 1;\n", "internal/a.go": "package a\n"}, "base")
        head = self.commit_files({"internal/a.go": "package a\n\nconst X = 1\n"}, "backend")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "browser-needed=false")

    def test_rename_into_web_requires_the_suite(self) -> None:
        base = self.commit_files({"internal/a.ts": "export const x = 1;\n"}, "base")
        (self.root / "web").mkdir()
        self.git("mv", "internal/a.ts", "web/a.ts")
        self.git("commit", "-q", "-m", "move into web")
        head = self.git("rev-parse", "HEAD")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "browser-needed=true")

    def test_rename_out_of_web_still_requires_the_suite(self) -> None:
        base = self.commit_files({"web/a.ts": "export const x = 1;\n"}, "base")
        (self.root / "internal").mkdir()
        self.git("mv", "web/a.ts", "internal/a.ts")
        self.git("commit", "-q", "-m", "move out of web")
        head = self.git("rev-parse", "HEAD")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "browser-needed=true")

    def test_branch_change_is_compared_from_its_merge_base(self) -> None:
        self.commit_files({"docs/guide.md": "# Guide\n"}, "base")
        self.git("checkout", "-q", "-b", "feature")
        self.commit_files({"docs/notes.md": "# Notes\n"}, "docs on branch")
        feature = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-")
        base_tip = self.commit_files({"internal/a.go": "package a\n"}, "backend on base")
        code, out, err = self.run_cli(base_tip, feature)
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "browser-needed=false")

    def test_identical_commits_skip_the_suite(self) -> None:
        base = self.commit_files({"web/a.ts": "export const x = 1;\n"}, "base")
        code, out, _ = self.run_cli(base, base)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "browser-needed=false")

    def test_unreadable_list_fails_without_an_answer(self) -> None:
        self.commit_files({"docs/guide.md": "# Guide\n"}, "base")
        code, out, err = self.run_cli("no-such-commit", "HEAD")
        self.assertEqual(code, 1)
        self.assertNotIn("browser-needed", out)
        self.assertIn("error:", err)

    def test_option_like_revision_is_refused(self) -> None:
        result = browser_scope.decide("--output=/tmp/x", "HEAD", _ROOT)
        self.assertFalse(result.status)
        self.assertIn("plain commit name", result.error)

    def test_directory_without_git_fails_without_an_answer(self) -> None:
        with tempfile.TemporaryDirectory() as plain:
            result = browser_scope.decide("HEAD", "HEAD", Path(plain))
        self.assertFalse(result.status)
        self.assertIn("git", result.error)


class WorkflowWiringTests(unittest.TestCase):
    """The merge-queue workflow keeps the issue's check and skip semantics."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.jobs = job_blocks(cls.text)

    def test_triggers_are_pull_request_and_merge_queue_without_path_filters(self):
        triggers = top_level(self.text, "on")
        self.assertIn("pull_request:", triggers)
        self.assertIn("merge_group:", triggers)
        self.assertNotIn("push:", triggers)
        self.assertNotIn("paths:", triggers)

    def test_read_only_permissions_no_secrets_and_pinned_actions(self):
        self.assertEqual(top_level(self.text, "permissions").strip(), "contents: read")
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("continue-on-error", self.text)
        values = uses_values(self.text)
        self.assertTrue(values)
        for action in values:
            with self.subTest(action=action):
                self.assertRegex(action, PINNED)

    def test_scope_runs_only_in_the_merge_queue_and_reads_the_base_classifier(self):
        scope = self.jobs["scope"]
        self.assertEqual(job_if(scope), "github.event_name == 'merge_group'")
        self.assertIn("fetch-depth: 0", scope)
        self.assertIn("persist-credentials: false", scope)
        self.assertIn("browser-needed: ${{ steps.classify.outputs.browser-needed }}", scope)
        self.assertIn("github.event.merge_group.base_sha", scope)
        self.assertIn("github.event.merge_group.head_sha", scope)
        self.assertIn('git show "${BASE_SHA}:scripts/browser-scope.py"', scope)
        self.assertIn('python3 "$classifier" --base "$BASE_SHA" --head "$HEAD_SHA" --root .', scope)

    def test_complete_suite_runs_in_the_merge_queue_and_skips_other_cases(self):
        job = self.jobs["complete-browser-suite"]
        self.assertIn("name: Complete browser suite", job)
        self.assertIn("needs: scope", job)
        condition = job_if(job)
        self.assertIn("always()", condition)
        self.assertIn("github.event_name == 'merge_group'", condition)
        self.assertIn("needs.scope.outputs.browser-needed != 'false'", condition)
        self.assertIn("timeout-minutes: 30", job)
        self.assertIn(
            "python3 tests/acme-browser.py aegis-waf:ui-verification",
            step_script(self.text, "Run the full browser suite"),
        )
        build = step_block(self.text, "Build the application image")
        self.assertIn("load: true", build)
        self.assertIn("push: false", build)
        upload = step_block(self.text, "Keep screenshots and logs for seven days")
        self.assertIn("if: always()", upload)
        self.assertIn("retention-days: 7", upload)

    def test_classification_step_fails_closed_and_runs_the_suite(self):
        step = step_script(self.text, "Classify the changed files")
        self.assertIn('echo "browser-needed=true" >> "$GITHUB_OUTPUT"', step)
        self.assertIn('cat "$answer" >> "$GITHUB_OUTPUT"', step)
        self.assertIn("grep -Eq '^browser-needed=(true|false)$' \"$answer\"", step)

    def test_existing_nightly_and_fixture_suite_checks_stay(self):
        nightly = NIGHTLY.read_text(encoding="utf-8")
        triggers = top_level(nightly, "on")
        self.assertIn("schedule:", triggers)
        self.assertIn("workflow_dispatch:", triggers)
        self.assertNotIn("merge_group:", triggers)
        self.assertIn("browser-suite", job_blocks(nightly))
        fixture = FIXTURE_SUITES.read_text(encoding="utf-8")
        self.assertIn("browser-suites", job_blocks(fixture))
        self.assertNotIn("Nightly browser suite", self.text)

    def test_documentation_names_the_rule_and_paths(self):
        workflow_doc = AGENT_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("## Complete browser suite before merge", workflow_doc)
        for marker in (
            "web/",
            "tests/browser.cjs",
            "tests/acme-browser.py",
            "scripts/browser-scope.py",
            "merge queue",
        ):
            self.assertIn(marker, workflow_doc)
        verification = VERIFICATION.read_text(encoding="utf-8")
        self.assertIn("Complete browser suite before merge", verification)
        # The check is wired, not required by the ruleset yet; the docs and the
        # fragment must say so and name the owner action that makes it required.
        self.assertIn("not a required check yet", workflow_doc)
        self.assertIn("owner adds `Complete browser suite`", workflow_doc)
        fragment = CHANGELOG_FRAGMENT.read_text(encoding="utf-8")
        self.assertNotIn("adds a required `Complete browser suite` check", fragment)
        self.assertIn("wired but not required yet", fragment)
        self.assertIn("owner adds `Complete browser suite`", fragment)


class ClassificationStepTests(unittest.TestCase):
    """Run the workflow's classification step against throwaway repositories."""

    SCRIPT = step_script(WORKFLOW.read_text(encoding="utf-8"), "Classify the changed files")

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.runner_temp = self.root / "runner-temp"
        self.runner_temp.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit(
            {
                "scripts/browser-scope.py": _SCRIPT.read_text(encoding="utf-8"),
                "web/src/app.ts": "export const x = 1;\n",
                "docs/guide.md": "# Guide\n",
            },
            "base",
        )

    def git(self, *arguments: str) -> str:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=str(self.repo),
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        return completed.stdout.strip()

    def commit(self, files: dict[str, str], message: str) -> str:
        for name, content in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self.git("add", "--", *files)
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def classify(self, base: str, head: str) -> tuple[int, str, str]:
        output = self.root / "github_output"
        output.write_text("", encoding="utf-8")
        env = {
            "PATH": f"/usr/bin{os.pathsep}/bin",
            "HOME": str(self.root),
            "RUNNER_TEMP": str(self.runner_temp),
            "GITHUB_OUTPUT": str(output),
            "BASE_SHA": base,
            "HEAD_SHA": head,
        }
        completed = subprocess.run(
            ["bash", "-c", self.SCRIPT],
            cwd=str(self.repo),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        return completed.returncode, output.read_text(encoding="utf-8"), completed.stdout + completed.stderr

    def test_dashboard_change_answers_true(self) -> None:
        head = self.commit({"web/src/app.ts": "export const x = 2;\n"}, "dashboard")
        code, output, err = self.classify(self.base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(output.strip(), "browser-needed=true")

    def test_unrelated_change_answers_false(self) -> None:
        head = self.commit({"docs/guide.md": "# Guide\n\nMore.\n"}, "docs")
        code, output, err = self.classify(self.base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(output.strip(), "browser-needed=false")

    def test_head_cannot_rewrite_the_rule_that_skips_its_browser_run(self) -> None:
        tampered = "#!/usr/bin/env python3\nprint('browser-needed=false')\n"
        head = self.commit(
            {"scripts/browser-scope.py": tampered, "web/src/app.ts": "export const x = 2;\n"},
            "dashboard with a rewritten classifier",
        )
        code, output, err = self.classify(self.base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(output.strip(), "browser-needed=true")

    def test_base_without_the_classifier_runs_the_suite(self) -> None:
        self.commit({"docs/guide.md": "# Guide\n\nBase without a classifier.\n"}, "docs")
        self.git("rm", "-q", "scripts/browser-scope.py")
        self.git("commit", "-q", "-m", "drop the classifier")
        base = self.git("rev-parse", "HEAD")
        head = self.commit({"docs/guide.md": "# Guide\n\nDoc change.\n"}, "docs")
        code, output, combined = self.classify(base, head)
        self.assertEqual(code, 0, combined)
        self.assertEqual(output.strip(), "browser-needed=true")
        self.assertIn("running the complete browser suite", combined)

    def test_unreadable_change_runs_the_suite(self) -> None:
        code, output, combined = self.classify(self.base, self.base + "-missing")
        self.assertEqual(code, 0, combined)
        self.assertEqual(output.strip(), "browser-needed=true")
        self.assertIn("classification failed", combined)

    def test_garbage_classifier_answer_runs_the_suite(self) -> None:
        bad = "#!/usr/bin/env python3\nprint('browser-needed=maybe')\n"
        self.commit({"scripts/browser-scope.py": bad}, "base with a bad classifier")
        base = self.git("rev-parse", "HEAD")
        head = self.commit({"docs/guide.md": "# Guide\n\nMore.\n"}, "docs")
        code, output, combined = self.classify(base, head)
        self.assertEqual(code, 0, combined)
        self.assertEqual(output.strip(), "browser-needed=true")
        self.assertIn("no usable answer", combined)


if __name__ == "__main__":
    unittest.main()
