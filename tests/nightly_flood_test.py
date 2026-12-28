#!/usr/bin/env python3
"""Guard the nightly flood test workflow and its documentation.

The short flood suite (tests/flood-test.py --short) runs every night on main
and on demand. The workflow must build its own image under a 30-minute limit
with read-only permissions and no secrets, pin every action to a commit, keep
its reports and logs as a seven-day artifact when it fails, and never become a
merge check or a prerequisite for publishing images.
"""
import importlib.util
import re
from pathlib import Path
import tempfile
import unittest
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "nightly-flood.yml"
WORKFLOWS = ROOT / ".github" / "workflows"
GUIDE = ROOT / "docs" / "flood-results.md"

_BRIDGE = Path(__file__).resolve().parent / "nightly-browser_test.py"
_SPEC = importlib.util.spec_from_file_location("nightly_browser_test", _BRIDGE)
assert _SPEC is not None and _SPEC.loader is not None
nbt = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(nbt)

PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
CRON = re.compile(r"^(\d+) (\d+) \* \* \*$")


def flood_job(workflow: dict[str, Any]) -> dict[str, Any]:
    """Return the workflow's flood-suite job mapping."""
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        raise AssertionError("workflow has no jobs mapping")
    job = jobs.get("flood-suite")
    if not isinstance(job, dict):
        raise AssertionError("workflow has no flood-suite job")
    return job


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
    """Require read-only permissions, a 30-minute limit and no secrets."""
    if workflow.get("permissions") != {"contents": "read"}:
        raise AssertionError(f"top-level permissions drifted: {workflow.get('permissions')!r}")
    job = flood_job(workflow)
    if job.get("permissions") != {"contents": "read"}:
        raise AssertionError(f"job permissions drifted: {job.get('permissions')!r}")
    if job.get("timeout-minutes") != 30:
        raise AssertionError(f"job timeout-minutes drifted: {job.get('timeout-minutes')!r}")
    checkout = nbt.step_using(workflow, "actions/checkout@")
    settings = checkout.get("with")
    if not isinstance(settings, dict) or settings.get("persist-credentials") is not False:
        raise AssertionError("checkout step must set persist-credentials: false")
    for text in nbt.iter_strings(workflow):
        if "secrets." in text:
            raise AssertionError(f"workflow references a secret: {text!r}")
    if nbt.has_key(workflow, "continue-on-error"):
        raise AssertionError("workflow sets continue-on-error")


def check_build_and_run(workflow: dict[str, Any]) -> None:
    """Require a loaded image build step and the short flood command with output capture."""
    build = nbt.step_using(workflow, "docker/build-push-action@")
    settings = build.get("with")
    if not isinstance(settings, dict):
        raise AssertionError("image build step has no with mapping")
    if settings.get("load") is not True or settings.get("push") is not False:
        raise AssertionError("image build step must load the image and not push")
    if settings.get("tags") != "aegis-waf:flood-test":
        raise AssertionError(f"image build tag drifted: {settings.get('tags')!r}")
    env = flood_job(workflow).get("env")
    if not isinstance(env, dict) or env.get("FLOOD_ARTIFACT_DIR") != "/tmp/aegis-flood-test":
        raise AssertionError(f"artifact directory env drifted: {env!r}")
    lines = nbt.run_lines(workflow)
    command = "python3 tests/flood-test.py --short --no-build --image aegis-waf:flood-test"
    if not any(command in line for line in lines):
        raise AssertionError("workflow does not run the short flood suite")
    if not any("pipefail" in line for line in lines):
        raise AssertionError("suite step does not set pipefail")
    if not any("| tee " in line for line in lines):
        raise AssertionError("suite output is not teed to the artifact directory")


def check_failure_artifact(workflow: dict[str, Any]) -> None:
    """Require a seven-day artifact upload on failure with the flood reports."""
    upload = nbt.step_using(workflow, "actions/upload-artifact@")
    if upload.get("if") != "always()":
        raise AssertionError("artifact upload step is not conditional on always()")
    settings = upload.get("with")
    if not isinstance(settings, dict):
        raise AssertionError("artifact upload step has no with mapping")
    if settings.get("retention-days") != 7:
        raise AssertionError(f"artifact retention drifted: {settings.get('retention-days')!r}")
    if settings.get("path") != "/tmp/aegis-flood-test":
        raise AssertionError(f"artifact path drifted: {settings.get('path')!r}")


def check_pinned(workflow: dict[str, Any]) -> None:
    """Require every action reference to be pinned to a full commit sha."""
    used = nbt.uses_values(workflow)
    if not used:
        raise AssertionError("workflow uses no actions")
    for action in used:
        if not PINNED.match(action):
            raise AssertionError(f"action is not pinned to a commit: {action!r}")


class NightlyFloodWorkflowTests(unittest.TestCase):
    """The nightly flood workflow and its guide stay within the issue bar."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.workflow = nbt.parse_workflow(cls.text)

    def test_scheduled_every_night_and_startable_by_hand(self) -> None:
        nightly_cron(self.workflow)

    def test_read_only_no_secrets_and_thirty_minute_limit(self) -> None:
        check_read_only(self.workflow)

    def test_builds_its_own_image_and_runs_the_short_suite(self) -> None:
        check_build_and_run(self.workflow)

    def test_every_action_is_pinned_to_a_commit(self) -> None:
        check_pinned(self.workflow)

    def test_failure_is_red_and_artifacts_are_kept_for_seven_days(self) -> None:
        check_failure_artifact(self.workflow)

    def test_does_not_gate_merges_or_image_publication(self) -> None:
        self.assertEqual(nbt.referencing_workflows(WORKFLOWS, WORKFLOW), [])

    def test_guide_states_schedule_and_local_command(self) -> None:
        guide = GUIDE.read_text(encoding="utf-8")
        minute, hour = nightly_cron(self.workflow)
        self.assertIn(f"{hour:02d}:{minute:02d} UTC", guide)
        self.assertIn("## Nightly short run", guide)
        self.assertIn("python3 tests/flood-test.py --short", guide)
        self.assertIn("make flood-test", guide)


class NightlyFloodGuardTests(unittest.TestCase):
    """Seeded workflow drift that the guard must catch."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def mutated(self, old: str, new: str) -> dict[str, Any]:
        """Parse the real workflow with one exact line replacement."""
        self.assertIn(old, self.text)
        return nbt.parse_workflow(self.text.replace(old, new, 1))

    def test_comment_cannot_satisfy_timeout_limit(self) -> None:
        workflow = self.mutated("    timeout-minutes: 30\n", "    # timeout-minutes: 30\n")
        with self.assertRaisesRegex(AssertionError, "timeout-minutes"):
            check_read_only(workflow)

    def test_comment_cannot_satisfy_artifact_retention(self) -> None:
        workflow = self.mutated("          retention-days: 7\n",
                                "          # retention-days: 7\n")
        with self.assertRaisesRegex(AssertionError, "retention"):
            check_failure_artifact(workflow)

    def test_comment_cannot_satisfy_image_load(self) -> None:
        workflow = self.mutated("          load: true\n", "          # load: true\n")
        with self.assertRaisesRegex(AssertionError, "load"):
            check_build_and_run(workflow)

    def test_comment_cannot_satisfy_the_schedule(self) -> None:
        workflow = self.mutated("    - cron: '17 4 * * *'\n", "    # - cron: '17 4 * * *'\n")
        with self.assertRaisesRegex(AssertionError, "schedule"):
            nightly_cron(workflow)

    def test_unpinned_action_is_caught(self) -> None:
        unpinned = self.text.replace(
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
            "      - uses: actions/checkout@v7\n", 1)
        with self.assertRaisesRegex(AssertionError, "not pinned"):
            check_pinned(nbt.parse_workflow(unpinned))

    def test_yaml_workflow_naming_the_suite_is_found(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "nightly-flood.yml"
            workflow.write_text(self.text, encoding="utf-8")
            (root / "other.yml").write_text(
                "jobs:\n  call:\n    uses: ./.github/workflows/nightly-flood.yml\n",
                encoding="utf-8")
            self.assertEqual(nbt.referencing_workflows(root, workflow), ["other.yml"])


if __name__ == "__main__":
    unittest.main()
