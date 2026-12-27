#!/usr/bin/env python3
"""Guard the nightly browser suite workflow and its documentation.

The full browser suite (tests/acme-browser.py) runs every night on main and on
demand. The workflow must build its own image under a 20-minute limit with
read-only permissions and no secrets, pin every action to a commit, keep its
screenshots and logs as a seven-day artifact when it fails, and never become a
merge check or a prerequisite for publishing images.

The workflow is parsed into its mapping and sequence structure before the
settings are checked, so a YAML comment that quotes a setting cannot satisfy a
check and trailing whitespace or a comment cannot hide a `uses:` line.
"""
import re
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "nightly-browser.yml"
WORKFLOWS = ROOT / ".github" / "workflows"
VERIFICATION = ROOT / "docs" / "verification.md"

PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
CRON = re.compile(r"^(\d+) (\d+) \* \* \*$")


def _strip_inline_comment(content: str) -> str:
    """Remove an unquoted trailing ` #` comment from one workflow line."""
    quote = ""
    for position, char in enumerate(content):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in "'\"":
            quote = char
        elif char == "#" and (position == 0 or content[position - 1].isspace()):
            return content[:position].rstrip()
    return content


class _Line:
    """One non-blank workflow line with its indentation and comment state."""

    __slots__ = ("indent", "content", "raw", "comment")

    def __init__(self, raw: str) -> None:
        stripped = raw.lstrip(" ").rstrip()
        self.raw = raw
        self.indent = len(raw) - len(raw.lstrip(" "))
        self.comment = stripped.startswith("#")
        self.content = stripped if self.comment else _strip_inline_comment(stripped)


def _scalar(value: str) -> Any:
    """Convert one scalar from the workflow's YAML subset to a Python value."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    if value in ("true", "false"):
        return value == "true"
    if value.isdigit():
        return int(value)
    return value


def _looks_like_mapping(text: str) -> bool:
    """Return whether inline sequence-item text starts a `key: value` mapping."""
    key, separator, _ = text.partition(":")
    return bool(separator) and bool(key.strip()) and " " not in key.strip()


class _WorkflowParser:
    """Parse the block mappings, sequences and literal blocks a workflow uses."""

    def __init__(self, text: str) -> None:
        self.lines = [_Line(raw) for raw in text.splitlines() if raw.strip()]
        self.index = 0

    def parse(self) -> dict[str, Any]:
        """Parse the whole workflow document as a mapping."""
        line = self._peek()
        if line is None or line.indent != 0 or line.content.startswith("- "):
            raise AssertionError("workflow has no top-level mapping")
        return self._parse_mapping(0)

    def _peek(self) -> _Line | None:
        """Return the next non-comment line without consuming it."""
        for line in self.lines[self.index:]:
            if not line.comment:
                return line
        return None

    def _consume(self) -> _Line:
        """Return the next non-comment line and advance past it."""
        while self.index < len(self.lines):
            line = self.lines[self.index]
            self.index += 1
            if not line.comment:
                return line
        raise AssertionError("unexpected end of workflow")

    def _parse_node(self, indent: int) -> Any | None:
        """Parse the mapping or sequence that starts at `indent`."""
        line = self._peek()
        if line is None:
            return None
        if line.content.startswith("- "):
            return self._parse_sequence(indent)
        return self._parse_mapping(indent)

    def _parse_nested(self, parent_indent: int) -> Any | None:
        """Parse the indented block belonging to a key with an empty value."""
        line = self._peek()
        if line is None or line.indent <= parent_indent:
            return None
        return self._parse_node(line.indent)

    def _parse_mapping(self, indent: int) -> dict[str, Any]:
        """Parse the mapping entries at `indent`."""
        result: dict[str, Any] = {}
        while self.index < len(self.lines):
            line = self._peek()
            if line is None or line.indent != indent or line.content.startswith("- "):
                break
            self._consume()
            key, separator, value = line.content.partition(":")
            if not separator:
                raise AssertionError(f"workflow line is not a mapping entry: {line.raw!r}")
            key = key.strip()
            if value.strip() == "|":
                result[key] = self._block_scalar(indent)
            elif value.strip():
                result[key] = _scalar(value)
            else:
                result[key] = self._parse_nested(indent)
        return result

    def _parse_sequence(self, indent: int) -> list[Any]:
        """Parse the `- ` sequence items at `indent`."""
        items: list[Any] = []
        while self.index < len(self.lines):
            line = self._peek()
            if line is None or line.indent != indent or not line.content.startswith("-"):
                break
            self._consume()
            rest = line.content[1:].strip()
            if _looks_like_mapping(rest):
                items.append(self._sequence_mapping(rest, indent))
            elif rest:
                items.append(_scalar(rest))
            else:
                items.append(self._parse_nested(indent))
        return items

    def _sequence_mapping(self, rest: str, indent: int) -> dict[str, Any]:
        """Parse a mapping whose first entry starts on a sequence item's line."""
        key, _, value = rest.partition(":")
        item: dict[str, Any] = {key.strip(): _scalar(value)}
        following = self._peek()
        if following is not None and following.indent == indent + 2 and not following.content.startswith("- "):
            item.update(self._parse_mapping(indent + 2))
        return item

    def _block_scalar(self, parent_indent: int) -> str:
        """Collect the indented literal lines of a `key: |` block."""
        collected: list[str] = []
        while self.index < len(self.lines):
            line = self.lines[self.index]
            if line.indent <= parent_indent:
                break
            collected.append(line.raw)
            self.index += 1
        indents = [len(raw) - len(raw.lstrip(" ")) for raw in collected if raw.strip()]
        base = min(indents) if indents else 0
        return "\n".join(raw[base:] if raw.strip() else "" for raw in collected).strip("\n")


def parse_workflow(text: str) -> dict[str, Any]:
    """Parse the workflow's YAML subset into nested mappings and lists."""
    return _WorkflowParser(text).parse()


def walk_nodes(node: Any) -> Iterator[Any]:
    """Yield a parsed value and every nested mapping and sequence in it."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        if isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def uses_values(workflow: dict[str, Any]) -> list[str]:
    """Collect every `uses:` value from a parsed workflow."""
    return [
        node["uses"]
        for node in walk_nodes(workflow)
        if isinstance(node, dict) and isinstance(node.get("uses"), str)
    ]


def has_key(workflow: dict[str, Any], name: str) -> bool:
    """Return whether any mapping in the parsed workflow declares `name`."""
    for node in walk_nodes(workflow):
        if isinstance(node, dict) and name in node:
            return True
    return False


def iter_strings(workflow: dict[str, Any]) -> Iterator[str]:
    """Yield every string leaf of a parsed workflow."""
    for node in walk_nodes(workflow):
        if isinstance(node, str):
            yield node


def browser_job(workflow: dict[str, Any]) -> dict[str, Any]:
    """Return the workflow's browser-suite job mapping."""
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        raise AssertionError("workflow has no jobs mapping")
    job = jobs.get("browser-suite")
    if not isinstance(job, dict):
        raise AssertionError("workflow has no browser-suite job")
    return job


def step_using(workflow: dict[str, Any], action: str) -> dict[str, Any]:
    """Return the single step whose `uses:` value starts with `action`."""
    matches = [
        node
        for node in walk_nodes(workflow)
        if isinstance(node, dict)
        and isinstance(node.get("uses"), str)
        and node["uses"].startswith(action)
    ]
    if len(matches) != 1:
        raise AssertionError(f"expected one step using {action!r}, found {len(matches)}")
    return matches[0]


def run_lines(workflow: dict[str, Any]) -> list[str]:
    """Return every non-comment line of every step's run script."""
    lines: list[str] = []
    for node in walk_nodes(workflow):
        script = node.get("run") if isinstance(node, dict) else None
        if not isinstance(script, str):
            continue
        for line in script.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                lines.append(stripped)
    return lines


def nightly_cron(workflow: dict[str, Any]) -> tuple[int, int]:
    """Return the minute and hour of the single daily cron trigger."""
    triggers = workflow.get("on")
    if not isinstance(triggers, dict) or set(triggers) != {"schedule", "workflow_dispatch"}:
        raise AssertionError(f"unexpected workflow triggers: {triggers!r}")
    schedule = triggers.get("schedule")
    if not isinstance(schedule, list) or len(schedule) != 1:
        raise AssertionError(f"expected one schedule entry, found {schedule!r}")
    entry = schedule[0]
    cron = entry.get("cron") if isinstance(entry, dict) else None
    match = CRON.match(cron) if isinstance(cron, str) else None
    if match is None:
        raise AssertionError(f"invalid nightly cron: {entry!r}")
    return int(match.group(1)), int(match.group(2))


def check_read_only(workflow: dict[str, Any]) -> None:
    """Require read-only permissions, a 20-minute limit and no secrets."""
    if workflow.get("permissions") != {"contents": "read"}:
        raise AssertionError(f"top-level permissions drifted: {workflow.get('permissions')!r}")
    job = browser_job(workflow)
    if job.get("permissions") != {"contents": "read"}:
        raise AssertionError(f"job permissions drifted: {job.get('permissions')!r}")
    if job.get("timeout-minutes") != 20:
        raise AssertionError(f"job timeout-minutes drifted: {job.get('timeout-minutes')!r}")
    checkout = step_using(workflow, "actions/checkout@")
    settings = checkout.get("with")
    if not isinstance(settings, dict) or settings.get("persist-credentials") is not False:
        raise AssertionError("checkout step must set persist-credentials: false")
    for text in iter_strings(workflow):
        if "secrets." in text:
            raise AssertionError(f"workflow references a secret: {text!r}")
    if has_key(workflow, "continue-on-error"):
        raise AssertionError("workflow sets continue-on-error")


def check_build(workflow: dict[str, Any]) -> None:
    """Require a loaded image build step and the full suite commands."""
    build = step_using(workflow, "docker/build-push-action@")
    settings = build.get("with")
    if not isinstance(settings, dict):
        raise AssertionError("image build step has no with mapping")
    if settings.get("load") is not True:
        raise AssertionError("image build step must set load: true")
    if settings.get("push") is not False:
        raise AssertionError("image build step must set push: false")
    lines = run_lines(workflow)
    commands = (
        "npm --prefix tests ci",
        "tests/node_modules/.bin/playwright install --with-deps chromium",
    )
    for command in commands:
        if command not in lines:
            raise AssertionError(f"workflow does not run {command!r}")
    if not any("python3 tests/acme-browser.py aegis-waf:ui-verification" in line for line in lines):
        raise AssertionError("workflow does not run the full browser suite")


def check_pinned(workflow: dict[str, Any]) -> None:
    """Require every action reference to be pinned to a full commit sha."""
    used = uses_values(workflow)
    if not used:
        raise AssertionError("workflow uses no actions")
    for action in used:
        if not PINNED.match(action):
            raise AssertionError(f"action is not pinned to a commit: {action!r}")


def _upload_settings(workflow: dict[str, Any]) -> dict[str, Any]:
    """Return the artifact upload step's with mapping and always() guard."""
    upload = step_using(workflow, "actions/upload-artifact@")
    if upload.get("if") != "always()":
        raise AssertionError("artifact upload step is not conditional on always()")
    settings = upload.get("with")
    if not isinstance(settings, dict):
        raise AssertionError("artifact upload step has no with mapping")
    return settings


def _check_artifact_logs(workflow: dict[str, Any]) -> None:
    """Require the artifact directory and suite log capture in the job."""
    env = browser_job(workflow).get("env")
    if not isinstance(env, dict) or env.get("BROWSER_ARTIFACT_DIR") != "/tmp/aegis-ui-review":
        raise AssertionError(f"artifact directory env drifted: {env!r}")
    lines = run_lines(workflow)
    if not any("| tee " in line for line in lines):
        raise AssertionError("suite output is not teed to the artifact directory")
    if not any("pipefail" in line for line in lines):
        raise AssertionError("suite step does not set pipefail")


def check_failure_artifact(workflow: dict[str, Any]) -> None:
    """Require a seven-day artifact upload on failure with the suite log."""
    settings = _upload_settings(workflow)
    if settings.get("retention-days") != 7:
        raise AssertionError(f"artifact retention drifted: {settings.get('retention-days')!r}")
    if settings.get("path") != "/tmp/aegis-ui-review":
        raise AssertionError(f"artifact path drifted: {settings.get('path')!r}")
    _check_artifact_logs(workflow)


def referencing_workflows(workflows_dir: Path, workflow: Path = WORKFLOW) -> list[str]:
    """Return other workflow filenames that mention the nightly workflow's name."""
    found: list[str] = []
    for other in sorted(workflows_dir.glob("*.y*ml")):
        if other.resolve() == workflow.resolve():
            continue
        if workflow.name in other.read_text(encoding="utf-8"):
            found.append(other.name)
    return found


class NightlyBrowserWorkflowTests(unittest.TestCase):
    """The nightly browser workflow and its guide stay within the issue bar."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.workflow = parse_workflow(cls.text)

    def test_scheduled_every_night_and_startable_by_hand(self) -> None:
        nightly_cron(self.workflow)

    def test_read_only_no_secrets_and_twenty_minute_limit(self) -> None:
        check_read_only(self.workflow)

    def test_builds_its_own_image_and_runs_the_full_suite(self) -> None:
        check_build(self.workflow)

    def test_every_action_is_pinned_to_a_commit(self) -> None:
        check_pinned(self.workflow)

    def test_failure_is_red_and_artifacts_are_kept_for_seven_days(self) -> None:
        check_failure_artifact(self.workflow)

    def test_does_not_gate_merges_or_image_publication(self) -> None:
        self.assertEqual(referencing_workflows(WORKFLOWS), [])

    def test_verification_guide_states_schedule_and_local_command(self) -> None:
        guide = VERIFICATION.read_text(encoding="utf-8")
        minute, hour = nightly_cron(self.workflow)
        self.assertIn(f"{hour:02d}:{minute:02d} UTC", guide)
        self.assertIn("## Nightly browser suite", guide)
        self.assertIn("python3 tests/acme-browser.py", guide)
        self.assertIn("make browser-test", guide)


class NightlyBrowserGuardTests(unittest.TestCase):
    """Seeded workflow drift that the guard must catch."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def mutated(self, old: str, new: str) -> dict[str, Any]:
        """Parse the real workflow with one exact line replacement."""
        self.assertIn(old, self.text)
        return parse_workflow(self.text.replace(old, new, 1))

    def test_comment_cannot_satisfy_timeout_limit(self) -> None:
        workflow = self.mutated(
            "    timeout-minutes: 20\n",
            "    # timeout-minutes: 20\n",
        )
        with self.assertRaisesRegex(AssertionError, "timeout-minutes"):
            check_read_only(workflow)

    def test_comment_cannot_satisfy_artifact_retention(self) -> None:
        workflow = self.mutated(
            "          retention-days: 7\n",
            "          # retention-days: 7\n",
        )
        with self.assertRaisesRegex(AssertionError, "retention"):
            check_failure_artifact(workflow)

    def test_comment_cannot_satisfy_image_load(self) -> None:
        workflow = self.mutated(
            "          load: true\n",
            "          # load: true\n",
        )
        with self.assertRaisesRegex(AssertionError, "load"):
            check_build(workflow)

    def test_comment_cannot_satisfy_the_schedule(self) -> None:
        workflow = self.mutated(
            "    - cron: '43 3 * * *'\n",
            "    # - cron: '43 3 * * *'\n",
        )
        with self.assertRaisesRegex(AssertionError, "schedule"):
            nightly_cron(workflow)

    def test_trailing_whitespace_uses_line_is_still_checked(self) -> None:
        pinned = self.text.replace(
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1   ",
            1,
        )
        check_pinned(parse_workflow(pinned))
        unpinned = self.text.replace(
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
            "      - uses: actions/checkout@v7   \n",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "not pinned"):
            check_pinned(parse_workflow(unpinned))

    def test_comment_only_action_line_is_not_collected(self) -> None:
        workflow = parse_workflow(self.text + "# - uses: actions/checkout@v7\n")
        check_pinned(workflow)

    def test_yaml_workflow_naming_the_suite_is_found(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "nightly-browser.yml"
            workflow.write_text(self.text, encoding="utf-8")
            (root / "other.yml").write_text("name: Other\n", encoding="utf-8")
            (root / "other.yaml").write_text(
                "jobs:\n  call:\n    uses: ./.github/workflows/nightly-browser.yml\n",
                encoding="utf-8",
            )
            self.assertEqual(referencing_workflows(root, workflow), ["other.yaml"])


if __name__ == "__main__":
    unittest.main()
