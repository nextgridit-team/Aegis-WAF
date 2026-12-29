#!/usr/bin/env python3
"""Self-test for scripts/doc-only.py and the workflows that use its answer."""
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
_SCRIPT = _ROOT / "scripts" / "doc-only.py"
_SPEC = importlib.util.spec_from_file_location("doc_only", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
doc_only = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(doc_only)

WORKFLOWS = _ROOT / ".github" / "workflows"
JOB_LINE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
SKIP_ANSWER = "needs.scope.outputs.documentation-only != 'true'"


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


def if_line(block: str) -> str:
    """Return the job-level `if:` line of one job block, or an empty string."""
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


EVENT_OPERAND = "github.event_name"
ANSWER_OPERAND = "needs.scope.outputs.documentation-only"
CONDITION_CLAUSE = re.compile(
    r"^(?P<operand>[A-Za-z0-9_.-]+)(?: (?P<operator>==|!=) '(?P<answer>[^']*)')?$"
)


def condition_holds(condition: str, event: str, documentation_only: str) -> bool:
    """Return whether one job-level `if:` condition runs the job for an event."""
    expression = condition.strip()
    if expression.startswith("${{") and expression.endswith("}}"):
        expression = expression[3:-3].strip()
    return evaluate_condition(expression, event, documentation_only)


def evaluate_condition(expression: str, event: str, documentation_only: str) -> bool:
    """Evaluate `||` over `&&` over comparisons, and a parenthesised group."""
    branches = split_condition(expression, "||")
    if len(branches) > 1:
        return any(evaluate_condition(branch, event, documentation_only) for branch in branches)
    terms = split_condition(expression, "&&")
    if len(terms) > 1:
        return all(evaluate_condition(term, event, documentation_only) for term in terms)
    return clause_holds(expression.strip(), event, documentation_only)


def split_condition(expression: str, operator: str) -> list[str]:
    """Split a condition on one operator that sits outside parentheses."""
    parts: list[str] = []
    depth = 0
    start = 0
    index = 0
    while index < len(expression):
        character = expression[index]
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        if depth == 0 and expression.startswith(operator, index):
            parts.append(expression[start:index])
            index += len(operator)
            start = index
            continue
        index += 1
    parts.append(expression[start:])
    return parts


def clause_holds(clause: str, event: str, documentation_only: str) -> bool:
    """Decide one comparison or function clause of a job condition."""
    if clause in ("always()", "success()"):
        return True
    if clause.startswith("(") and clause.endswith(")"):
        return evaluate_condition(clause[1:-1], event, documentation_only)
    match = CONDITION_CLAUSE.fullmatch(clause)
    if match is None or match.group("operator") is None:
        raise AssertionError(f"unsupported condition clause: {clause!r}")
    operands = {EVENT_OPERAND: event, ANSWER_OPERAND: documentation_only}
    operand = match.group("operand")
    if operand not in operands:
        raise AssertionError(f"unknown condition operand: {operand!r}")
    equal = operands[operand] == match.group("answer")
    return equal if match.group("operator") == "==" else not equal


def step_script(text: str, step_name: str) -> str:
    """Return the dedented `run:` script body of one named workflow step."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == f"- name: {step_name}":
            return run_body(lines, index, len(line) - len(line.lstrip()))
    raise AssertionError(f"workflow has no step named {step_name!r}")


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


class ClassificationTests(unittest.TestCase):
    """The documentation-only rule from the issue, one path list at a time."""

    def assertClassified(self, paths, expected):
        result = doc_only.classify_paths(paths)
        self.assertTrue(result.status, result.error)
        self.assertIs(result.output.documentation_only, expected, result.output.reason)

    def test_documentation_only_paths(self) -> None:
        for path in (
            "README.md",
            "CONTRIBUTING.md",
            "CHANGELOG.md",
            "changelog.d/625-documentation-only-checks.md",
            "docs/README.md",
            "docs/development.md",
            "docs/research/deep/note.md",
            "docs/screenshots/console.png",
        ):
            with self.subTest(path=path):
                self.assertClassified([path], True)

    def test_documentation_only_change_with_several_files(self) -> None:
        self.assertClassified(
            ["README.md", "docs/development.md", "changelog.d/625-change.md"], True
        )

    def test_code_only_change(self) -> None:
        for path in (
            "internal/app/policy.go",
            "web/src/policy-page.ts",
            "cmd/aegis-waf/main.go",
            ".github/workflows/image.yml",
            "Dockerfile",
            "Makefile",
            "go.mod",
            "rules/community/detections/x.conf",
            "scripts/check-docs.py",
            "tests/doc_only_test.py",
        ):
            with self.subTest(path=path):
                self.assertClassified([path], False)

    def test_mixed_change_is_not_documentation_only(self) -> None:
        result = doc_only.classify_paths(["docs/development.md", "internal/app/policy.go"])
        self.assertTrue(result.status)
        self.assertFalse(result.output.documentation_only)
        self.assertEqual(result.output.product_paths, ("internal/app/policy.go",))
        self.assertIn("internal/app/policy.go", result.output.reason)

    def test_product_exceptions_are_never_documentation(self) -> None:
        for path in (
            "docs/management-api/00-overview.md",
            "docs/management-api/embed.go",
            "docs/glossary.md",
            "skills/aegis-waf/SKILL.md",
            "skills/bundle.go",
        ):
            with self.subTest(path=path):
                self.assertClassified([path], False)
                self.assertClassified(["README.md", path], False)

    def test_code_files_and_other_suffixes_under_docs_are_code(self) -> None:
        for path in (
            "docs/graphics/source/readme-graphics.py",
            "docs/deploy.sh",
            "docs/notes.yaml",
            "changelog.d/tool.py",
        ):
            with self.subTest(path=path):
                self.assertClassified([path], False)

    def test_symlinks_and_executables_are_code(self) -> None:
        for path, plain in (
            ("docs/guide.md", False),
            ("README.md", False),
            ("docs/screenshots/console.png", False),
        ):
            with self.subTest(path=path):
                result = doc_only.classify_changes([(path, plain)])
                self.assertTrue(result.status)
                self.assertFalse(result.output.documentation_only)
        result = doc_only.classify_changes([("docs/guide.md", True)])
        self.assertTrue(result.output.documentation_only)

    def test_prefix_boundaries_stay_code(self) -> None:
        for path in (
            "docs",
            "docs2/guide.md",
            "docsx/guide.md",
            "changelog.d",
            "changelog.dx/1.md",
            "README",
            "README.md.bak",
            "SECURITY.md",
            "NOTICE.md",
            "/docs/guide.md",
            "",
        ):
            with self.subTest(path=path):
                self.assertClassified([path], False)

    def test_empty_list_is_not_documentation_only(self) -> None:
        result = doc_only.classify_paths([])
        self.assertTrue(result.status)
        self.assertFalse(result.output.documentation_only)
        self.assertIn("no changed files", result.output.reason)

    def test_option_like_revision_is_refused(self) -> None:
        result = doc_only.decide("--output=/tmp/x", "HEAD", _ROOT)
        self.assertFalse(result.status)
        self.assertIn("plain commit name", result.error)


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
        self.git("config", "core.filemode", "true")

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
            code = doc_only.main(["--base", base, "--head", head, "--root", str(self.root)])
        return code, out.getvalue(), err.getvalue()

    def test_documentation_change_says_true(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n", "internal/a.go": "package a\n"}, "base")
        head = self.commit_files(
            {"docs/guide.md": "# Guide\n\nMore.\n", "changelog.d/625-test.md": "---\ncategory: Changed\n---\n- x\n"},
            "docs",
        )
        code, out, err = self.run_cli(base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "documentation-only=true")

    def test_code_change_says_false(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n", "internal/a.go": "package a\n"}, "base")
        head = self.commit_files({"internal/a.go": "package a\n\nconst X = 1\n"}, "code")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "documentation-only=false")

    def test_rename_between_two_documentation_paths_stays_documentation(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n", "internal/a.go": "package a\n"}, "base")
        self.git("mv", "docs/guide.md", "docs/handbook.md")
        self.git("commit", "-q", "-m", "rename")
        head = self.git("rev-parse", "HEAD")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "documentation-only=true")

    def test_rename_out_of_documentation_is_code(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n", "internal/a.go": "package a\n"}, "base")
        self.git("mv", "docs/guide.md", "internal/guide.go")
        self.git("commit", "-q", "-m", "rename")
        head = self.git("rev-parse", "HEAD")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "documentation-only=false")

    def test_rename_into_documentation_is_code(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n", "internal/a.go": "package a\n"}, "base")
        self.git("mv", "internal/a.go", "docs/a.md")
        self.git("commit", "-q", "-m", "rename")
        head = self.git("rev-parse", "HEAD")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "documentation-only=false")

    def test_script_under_docs_is_code(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n"}, "base")
        head = self.commit_files({"docs/graphics/plot.py": "print('x')\n"}, "script under docs")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "documentation-only=false")

    def test_symlink_added_under_docs_is_code(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n"}, "base")
        (self.root / "docs" / "link.md").symlink_to("guide.md")
        self.git("add", "--", "docs/link.md")
        self.git("commit", "-q", "-m", "symlink")
        head = self.git("rev-parse", "HEAD")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "documentation-only=false")

    def test_executable_documentation_file_is_code(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n"}, "base")
        (self.root / "docs" / "guide.md").chmod(0o755)
        self.git("add", "--", "docs/guide.md")
        self.git("commit", "-q", "-m", "executable bit")
        head = self.git("rev-parse", "HEAD")
        code, out, _ = self.run_cli(base, head)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "documentation-only=false")

    def test_branch_change_is_compared_from_its_merge_base(self) -> None:
        self.commit_files({"docs/guide.md": "# Guide\n"}, "base")
        self.git("checkout", "-q", "-b", "feature")
        self.commit_files({"docs/notes.md": "# Notes\n"}, "docs on branch")
        feature = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-")
        base_tip = self.commit_files({"internal/a.go": "package a\n"}, "code on base")
        code, out, err = self.run_cli(base_tip, feature)
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "documentation-only=true")

    def test_identical_commits_report_no_changed_files(self) -> None:
        base = self.commit_files({"docs/guide.md": "# Guide\n"}, "base")
        code, out, _ = self.run_cli(base, base)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "documentation-only=false")

    def test_unreadable_list_fails_without_an_answer(self) -> None:
        self.commit_files({"docs/guide.md": "# Guide\n"}, "base")
        code, out, err = self.run_cli("no-such-commit", "HEAD")
        self.assertEqual(code, 1)
        self.assertNotIn("documentation-only", out)
        self.assertIn("error:", err)

    def test_directory_without_git_fails_without_an_answer(self) -> None:
        with tempfile.TemporaryDirectory() as plain:
            result = doc_only.decide("HEAD", "HEAD", Path(plain))
        self.assertFalse(result.status)
        self.assertIn("git", result.error)


class WorkflowWiringTests(unittest.TestCase):
    """The workflows skip a check only on an explicit documentation-only answer."""

    def text(self, name: str) -> str:
        return (WORKFLOWS / name).read_text(encoding="utf-8")

    def test_branch_push_triggers_are_removed(self) -> None:
        for name in ("browser-suites.yml", "code-quality.yml", "security-checks.yml"):
            with self.subTest(workflow=name):
                triggers = top_level(self.text(name), "on")
                self.assertNotIn("push:", triggers)
                self.assertIn("pull_request:", triggers)

    def test_required_check_names_are_kept(self) -> None:
        checks = {
            "security-checks.yml": ("attack-regressions", ""),
            "browser-suites.yml": ("browser-suites", ""),
            "community-rules.yml": ("validate", "Community rule validation"),
            "pr-integration.yml": ("matrices", "Complete matrix tests without race"),
            "image.yml": ("pr-image", ""),
        }
        for name, (job, display) in checks.items():
            with self.subTest(check=job):
                block = job_blocks(self.text(name))[job]
                if display:
                    self.assertIn(f"name: {display}", block)
                else:
                    self.assertNotIn("    name:", block)

    def test_check_jobs_skip_only_on_an_explicit_documentation_only_answer(self) -> None:
        jobs = {
            "browser-suites.yml": ("browser-suites",),
            "security-checks.yml": ("attack-regressions", "release-integrity"),
            "code-quality.yml": ("lint", "govulncheck"),
            "community-rules.yml": ("validate",),
            "pr-integration.yml": (
                "integration",
                "integration-part-1",
                "integration-part-2",
                "integration-part-3",
                "integration-part-4",
                "matrix-part-1",
                "matrix-part-2",
                "matrix-part-3",
                "matrices",
            ),
            "install.yml": ("shellcheck", "self-test", "real-install", "kubernetes-install"),
            "image.yml": ("pr-image",),
        }
        for name, job_ids in jobs.items():
            blocks = job_blocks(self.text(name))
            for job in job_ids:
                with self.subTest(workflow=name, job=job):
                    block = blocks[job]
                    self.assertIn("scope", needs_jobs(block))
                    condition = if_line(block)
                    self.assertIn(SKIP_ANSWER, condition)
                    self.assertIn("always()", condition)

    def test_pr_image_is_skipped_on_a_pull_request_and_runs_in_the_merge_queue(self) -> None:
        text = self.text("image.yml")
        triggers = top_level(text, "on")
        for trigger in (
            "pull_request:",
            "merge_group:",
            "push:",
            "schedule:",
            "workflow_dispatch:",
            "workflow_call:",
        ):
            with self.subTest(trigger=trigger):
                self.assertIn(trigger, triggers)
        condition = if_line(job_blocks(text)["pr-image"])
        self.assertTrue(condition, "pr-image is skipped by a condition on the job")
        build = job_blocks(text)["build-image"]
        self.assertEqual(if_line(build), "inputs.release_tag != '' || github.ref == 'refs/heads/main'")
        cases = (
            ("pull_request", "false", False),
            ("pull_request", "true", False),
            ("pull_request", "", False),
            ("merge_group", "false", True),
            ("merge_group", "", True),
            ("merge_group", "true", False),
            ("push", "", False),
        )
        for event, documentation_only, expected in cases:
            with self.subTest(event=event, documentation_only=documentation_only):
                self.assertIs(
                    condition_holds(condition, event, documentation_only), expected
                )

    def test_every_workflow_with_a_check_classifies_with_the_shared_job(self) -> None:
        for name in (
            "browser-suites.yml",
            "security-checks.yml",
            "code-quality.yml",
            "community-rules.yml",
            "pr-integration.yml",
            "install.yml",
            "image.yml",
            "change-scope.yml",
            "docs-checks.yml",
        ):
            with self.subTest(workflow=name):
                blocks = job_blocks(self.text(name))
                if name == "change-scope.yml":
                    self.assertIn("scope", blocks)
                    continue
                self.assertIn("uses: ./.github/workflows/change-scope.yml", blocks["scope"])

    def test_scope_classifies_with_the_script(self) -> None:
        scope = self.text("change-scope.yml")
        outputs = top_level(scope, "on")
        self.assertIn("workflow_call:", outputs)
        self.assertIn("documentation-only:", outputs)
        block = job_blocks(scope)["scope"]
        self.assertIn("github.event_name == 'pull_request' || github.event_name == 'merge_group'", block)
        self.assertIn('git show "${BASE_SHA}:scripts/doc-only.py"', block)
        self.assertIn('python3 "$classifier" --base "$BASE_SHA" --head "$HEAD_SHA" --root .', block)
        self.assertIn('>> "$GITHUB_OUTPUT"', block)
        self.assertIn("pull_request.base.sha", block)
        self.assertIn("merge_group.base_sha", block)
        self.assertIn("fetch-depth: 0", block)
        self.assertIn("permissions:\n  contents: read", scope)

    def test_documentation_only_changes_run_the_light_check_instead(self) -> None:
        text = self.text("docs-checks.yml")
        triggers = top_level(text, "on")
        self.assertIn("pull_request:", triggers)
        self.assertIn("merge_group:", triggers)
        self.assertNotIn("paths:", triggers)
        blocks = job_blocks(text)
        self.assertIn("uses: ./.github/workflows/change-scope.yml", blocks["scope"])
        docs = blocks["docs"]
        self.assertIn("needs: scope", docs)
        self.assertIn("needs.scope.outputs.documentation-only == 'true'", if_line(docs))
        self.assertIn("python3 scripts/check-docs.py --root .", docs)
        self.assertIn("python3 scripts/changelog.py check", docs)

    def test_required_check_workflows_have_no_paths_filter(self) -> None:
        for name in (
            "browser-suites.yml",
            "security-checks.yml",
            "pr-integration.yml",
            "image.yml",
            "docs-checks.yml",
        ):
            with self.subTest(workflow=name):
                self.assertNotIn("paths:", top_level(self.text(name), "on"))
        pull_request = top_level(top_level(self.text("community-rules.yml"), "on"), "  pull_request")
        self.assertEqual(pull_request.strip(), "")

    def test_main_image_rebuild_checks_the_published_revision(self) -> None:
        blocks = job_blocks(self.text("image.yml"))
        for job in ("build-image", "arm-build"):
            with self.subTest(job=job):
                build = blocks[job]
                self.assertIn("org.opencontainers.image.revision", build)
                self.assertIn('"$EVENT_NAME" = push', build)
                self.assertIn('"$REF" = refs/heads/main', build)
                self.assertIn('-z "$RELEASE_TAG"', build)
                self.assertIn('python3 scripts/doc-only.py --base "$published" --head "$GITHUB_SHA"', build)
                self.assertIn("documentation-only=true", build)
                self.assertIn("fetch-depth: 0", build)
        build = blocks["build-image"]
        gated = [
            line
            for line in build.splitlines()
            if line.strip() == "if: ${{ steps.rebuild.outputs.build == 'true' }}"
        ]
        self.assertGreaterEqual(len(gated), 10, "every build, test and publish step stays gated")
        self.assertIn(
            "needs: [main-security-regressions, main-community-rules, main-browser-suites, merge-queue-passed]",
            build,
        )
        self.assertIn("if: inputs.release_tag != '' || github.ref == 'refs/heads/main'", build)

    def test_docs_explain_the_documentation_only_rule(self) -> None:
        workflow_doc = (_ROOT / "docs" / "agent-workflow.md").read_text(encoding="utf-8")
        self.assertIn("## Documentation-only changes", workflow_doc)
        for marker in (
            "scripts/doc-only.py",
            "docs/management-api/**",
            "docs/glossary.md",
            "skills/**",
            "merge queue",
            "relative links",
            "changelog fragments",
        ):
            self.assertIn(marker, workflow_doc)
        for name in ("image-builds.md", "development.md"):
            with self.subTest(doc=name):
                text = (_ROOT / "docs" / name).read_text(encoding="utf-8")
                self.assertIn("agent-workflow.md#documentation-only-changes", text)

    def test_no_new_permission_kinds_are_introduced(self) -> None:
        allowed = {
            ("actions", "read"),
            ("contents", "read"),
            ("contents", "write"),
            ("packages", "write"),
            ("id-token", "write"),
        }
        entry = re.compile(r"^(\s+)([a-z-]+):\s*(\S+)\s*$")
        for path in sorted(WORKFLOWS.glob("*.yml")):
            lines = path.read_text(encoding="utf-8").splitlines()
            for index, line in enumerate(lines):
                if line.strip() != "permissions:":
                    continue
                base_indent = len(line) - len(line.lstrip())
                for follow in lines[index + 1:]:
                    if not follow.strip():
                        continue
                    indent = len(follow) - len(follow.lstrip())
                    if indent <= base_indent:
                        break
                    match = entry.match(follow)
                    if match is None:
                        continue
                    pair = (match.group(2), match.group(3))
                    with self.subTest(workflow=path.name, permission=pair):
                        self.assertIn(pair, allowed)


class ChangeScopeStepTests(unittest.TestCase):
    """Run the shared classification step against throwaway repositories."""

    SCRIPT = step_script(
        (WORKFLOWS / "change-scope.yml").read_text(encoding="utf-8"),
        "Classify the changed files",
    )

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
                "scripts/doc-only.py": _SCRIPT.read_text(encoding="utf-8"),
                "docs/guide.md": "# Guide\n",
                "internal/a.go": "package a\n",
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

    def test_documentation_only_change_answers_true(self) -> None:
        docs = self.commit({"docs/guide.md": "# Guide\n\nMore.\n"}, "docs")
        code, output, err = self.classify(self.base, docs)
        self.assertEqual(code, 0, err)
        self.assertEqual(output.strip(), "documentation-only=true")

    def test_head_cannot_rewrite_the_rule_that_skips_its_checks(self) -> None:
        tampered = "#!/usr/bin/env python3\nprint('documentation-only=true')\n"
        head = self.commit(
            {"scripts/doc-only.py": tampered, "internal/a.go": "package a\n\nconst X = 1\n"},
            "code with a rewritten classifier",
        )
        code, output, err = self.classify(self.base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(output.strip(), "documentation-only=false")

    def test_base_without_the_classifier_runs_every_check(self) -> None:
        self.commit({"docs/guide.md": "# Guide\n\nBase without a classifier.\n"}, "docs")
        self.git("rm", "-q", "scripts/doc-only.py")
        self.git("commit", "-q", "-m", "drop the classifier")
        base = self.git("rev-parse", "HEAD")
        head = self.commit({"docs/guide.md": "# Guide\n\nDoc change.\n"}, "docs")
        code, output, combined = self.classify(base, head)
        self.assertEqual(code, 0, combined)
        self.assertEqual(output.strip(), "documentation-only=false")
        self.assertIn("running every check", combined)

    def test_unreadable_change_fails_without_an_answer(self) -> None:
        docs = self.commit({"docs/guide.md": "# Guide\n\nMore.\n"}, "docs")
        code, output, err = self.classify(self.base, docs + "-missing")
        self.assertNotEqual(code, 0)
        self.assertEqual(output.strip(), "")
        self.assertIn("error:", err)


class ImageRebuildDecisionTests(unittest.TestCase):
    """Run the image job's rebuild decision with a stand-in docker client."""

    SCRIPT = step_script(
        (WORKFLOWS / "image.yml").read_text(encoding="utf-8"),
        "Decide whether the image needs building",
    )

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        stubs = self.root / "stubs"
        stubs.mkdir()
        self.stubs = stubs
        docker = stubs / "docker"
        docker.write_text(
            "#!/usr/bin/env bash\nprintf '%s' \"${STUB_REVISION:-}\"\n", encoding="utf-8"
        )
        docker.chmod(0o755)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit(
            {
                "scripts/doc-only.py": _SCRIPT.read_text(encoding="utf-8"),
                "docs/guide.md": "# Guide\n",
                "internal/a.go": "package a\n",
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

    def decide(self, head: str, published: str, **env_extra: str) -> str:
        output = self.root / "github_output"
        output.write_text("", encoding="utf-8")
        env = {
            "PATH": f"{self.stubs}{os.pathsep}/usr/bin{os.pathsep}/bin",
            "HOME": str(self.root),
            "IMAGE": "ghcr.io/nextgridit-team/aegis-waf",
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(self.root / "summary.md"),
            "GITHUB_SHA": head,
            "STUB_REVISION": published,
            "EVENT_NAME": "push",
            "REF": "refs/heads/main",
            "RELEASE_TAG": "",
            **env_extra,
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
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return output.read_text(encoding="utf-8")

    def test_documentation_only_push_leaves_latest_alone(self) -> None:
        docs = self.commit({"docs/guide.md": "# Guide\n\nMore.\n"}, "docs")
        self.assertEqual(self.decide(docs, self.base).strip(), "build=false")

    def test_code_change_since_the_published_revision_builds(self) -> None:
        code = self.commit({"internal/a.go": "package a\n\nconst X = 1\n"}, "code")
        self.assertEqual(self.decide(code, self.base).strip(), "build=true")

    def test_unfinished_earlier_code_change_still_builds(self) -> None:
        self.commit({"internal/a.go": "package a\n\nconst X = 1\n"}, "code")
        docs = self.commit({"docs/guide.md": "# Guide\n\nAfter the code.\n"}, "docs")
        self.assertEqual(self.decide(docs, self.base).strip(), "build=true")

    def test_published_revision_already_at_head_leaves_latest_alone(self) -> None:
        docs = self.commit({"docs/guide.md": "# Guide\n\nRerun.\n"}, "docs")
        self.assertEqual(self.decide(docs, docs).strip(), "build=false")

    def test_unknown_published_revision_builds(self) -> None:
        docs = self.commit({"docs/guide.md": "# Guide\n\nMore.\n"}, "docs")
        self.assertEqual(self.decide(docs, "").strip(), "build=true")
        self.assertEqual(self.decide(docs, "no-such-revision").strip(), "build=true")

    def test_release_nightly_manual_and_branch_pushes_always_build(self) -> None:
        docs = self.commit({"docs/guide.md": "# Guide\n\nMore.\n"}, "docs")
        cases = (
            {"EVENT_NAME": "push", "REF": "refs/tags/v1.0.0-rc1", "RELEASE_TAG": "v1.0.0-rc1"},
            {"EVENT_NAME": "schedule"},
            {"EVENT_NAME": "workflow_dispatch"},
            {"EVENT_NAME": "push", "REF": "refs/heads/feature"},
            {"EVENT_NAME": "push", "REF": "refs/heads/main", "RELEASE_TAG": "v1.0.0"},
        )
        for case in cases:
            with self.subTest(case=case):
                self.assertEqual(self.decide(docs, self.base, **case).strip(), "build=true")


if __name__ == "__main__":
    unittest.main()
