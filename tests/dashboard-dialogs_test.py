#!/usr/bin/env python3
"""Checks that dashboard source code never calls a browser pop-up (issue #472).

Every question the dashboard asks uses the in-system dialog in
web/src/confirm-dialog.ts. The browser's confirm(), alert() and prompt() boxes
ignore the theme and cannot explain what happens, so this self-test fails when
one of them reappears under web/src. `go test ./...` runs it through the Go
wrapper beside it.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "web" / "src"

# A call to one of the browser's blocking pop-up functions. The lookbehind keeps
# a longer identifier such as confirmDialog() or an HTML attribute name such as
# data-confirm-dismiss out of the match.
POPUP_CALL = re.compile(r"(?<![A-Za-z0-9_$])(confirm|alert|prompt)\s*\(")


def popup_calls(text: str) -> list[str]:
    """Return each browser pop-up call found in text."""
    return [match.group(0) for match in POPUP_CALL.finditer(text)]


def source_files(root: Path) -> list[Path]:
    """Return every file under the dashboard source directory, sorted."""
    if not root.is_dir():
        return []
    return sorted(path for path in root.rglob("*") if path.is_file())


class DashboardDialogsTest(unittest.TestCase):
    def test_dashboard_source_calls_no_browser_popup(self) -> None:
        files = source_files(SOURCE)
        self.assertTrue(files, f"no dashboard source files found under {SOURCE}")
        offenders: list[str] = []
        for path in files:
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for call in popup_calls(text):
                offenders.append(f"{path.relative_to(ROOT)}: {call}")
        self.assertEqual(
            offenders,
            [],
            "browser pop-up calls remain; use confirmDialog() or chooseDialog() "
            "from web/src/confirm-dialog.ts instead:\n" + "\n".join(offenders),
        )

    def test_detector_matches_every_popup_and_ignores_the_dialog(self) -> None:
        cases = [
            'if (confirm("Delete this?")) {}',
            "window.confirm('Delete this?')",
            'alert("Saved")',
            "prompt('Name')",
            "value = alert (`x`)",
        ]
        for case in cases:
            self.assertEqual(len(popup_calls(case)), 1, case)
        allowed = [
            "confirmDialog({ title: 'Delete', body: '', action: 'Delete' })",
            '<button data-confirm-dismiss aria-label="Close dialog">',
            "latestAlertBadge",
        ]
        for case in allowed:
            self.assertEqual(popup_calls(case), [], case)


if __name__ == "__main__":
    unittest.main()
