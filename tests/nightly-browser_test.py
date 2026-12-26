#!/usr/bin/env python3
"""Guard the nightly browser suite workflow and its documentation.

The full browser suite (tests/acme-browser.py) runs every night on main and on
demand. The workflow must build its own image under a 20-minute limit with
read-only permissions and no secrets, pin every action to a commit, keep its
screenshots and logs as a seven-day artifact when it fails, and never become a
merge check or a prerequisite for publishing images.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "nightly-browser.yml"
WORKFLOWS = ROOT / ".github" / "workflows"
VERIFICATION = ROOT / "docs" / "verification.md"

USES = re.compile(r"^\s*(?:- )?uses:\s*(\S+)(?:\s+#.*)?$")
PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
CRON = re.compile(r"^- cron: '(\d+) (\d+) \* \* \*'$")


def top_level_block(text: str, key: str) -> list[str]:
    """Return the non-empty indented lines under a top-level workflow key."""
    lines = text.splitlines()
    if f"{key}:" not in lines:
        return []
    block: list[str] = []
    for line in lines[lines.index(f"{key}:") + 1:]:
        if line and not line.startswith(" "):
            break
        if line.strip():
            block.append(line.strip())
    return block


class NightlyBrowserWorkflowTests(unittest.TestCase):
    """The nightly browser workflow and its guide stay within the issue bar."""

    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_scheduled_every_night_and_startable_by_hand(self) -> None:
        triggers = top_level_block(self.text, "on")
        self.assertIn("schedule:", triggers)
        self.assertIn("workflow_dispatch:", triggers)
        for unwanted in ("pull_request:", "merge_group:", "push:", "workflow_call:"):
            self.assertNotIn(unwanted, triggers)
        self.assertTrue(any(CRON.match(line) for line in triggers), triggers)

    def test_read_only_no_secrets_and_twenty_minute_limit(self) -> None:
        self.assertEqual(top_level_block(self.text, "permissions"), ["contents: read"])
        self.assertIn("timeout-minutes: 20", self.text)
        self.assertIn("persist-credentials: false", self.text)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("continue-on-error", self.text)

    def test_builds_its_own_image_and_runs_the_full_suite(self) -> None:
        self.assertIn("docker/build-push-action@", self.text)
        self.assertIn("load: true", self.text)
        self.assertIn("push: false", self.text)
        self.assertIn("npm --prefix tests ci", self.text)
        self.assertIn("playwright install --with-deps chromium", self.text)
        self.assertIn("python3 tests/acme-browser.py aegis-waf:ui-verification", self.text)

    def test_every_action_is_pinned_to_a_commit(self) -> None:
        used = [match.group(1) for line in self.text.splitlines() if (match := USES.match(line))]
        self.assertTrue(used, "workflow uses no actions")
        for action in used:
            self.assertRegex(action, PINNED)

    def test_failure_is_red_and_artifacts_are_kept_for_seven_days(self) -> None:
        self.assertIn("actions/upload-artifact@", self.text)
        self.assertIn("if: always()", self.text)
        self.assertIn("retention-days: 7", self.text)
        self.assertIn("BROWSER_ARTIFACT_DIR", self.text)
        self.assertIn("/tmp/aegis-ui-review", self.text)
        self.assertIn("| tee ", self.text)
        self.assertIn("pipefail", self.text)

    def test_does_not_gate_merges_or_image_publication(self) -> None:
        name = WORKFLOW.name
        for other in sorted(WORKFLOWS.glob("*.yml")):
            if other == WORKFLOW:
                continue
            self.assertNotIn(name, other.read_text(encoding="utf-8"), str(other))

    def test_verification_guide_states_schedule_and_local_command(self) -> None:
        guide = VERIFICATION.read_text(encoding="utf-8")
        crons = [CRON.match(line.strip()) for line in self.text.splitlines()]
        cron = next((match for match in crons if match), None)
        self.assertIsNotNone(cron, "workflow has no daily cron schedule")
        minute, hour = cron.groups()
        self.assertIn(f"{int(hour):02d}:{int(minute):02d} UTC", guide)
        self.assertIn("## Nightly browser suite", guide)
        self.assertIn("python3 tests/acme-browser.py", guide)
        self.assertIn("make browser-test", guide)


if __name__ == "__main__":
    unittest.main()
