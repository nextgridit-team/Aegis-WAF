#!/usr/bin/env python3
"""Self-test for the activity view split into one module per view (issue #408).

The activity page is one shell, web/src/activity.ts, over one module per view
in web/src/activity/: the tab addresses, the filter forms and URL hash, the
application requests list, the administrative audit list and saved searches.
The shell composes the views and owns the page state; each view owns its
markup and actions, so a change to one view edits its own file instead of the
shared page. Request details are already their own module in
web/src/request-details.ts.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "web" / "src"
SHELL = SRC / "activity.ts"
VIEWS = SRC / "activity"


class ActivityViewLayoutTest(unittest.TestCase):
    """The shell composes the activity views; each view module owns its markup."""

    def test_each_view_lives_in_its_own_module(self) -> None:
        expectations = {
            "views.ts": (
                "export const activityViews",
                'href: "#activity/audit"',
                "export function viewFromAddress",
                "export function viewBase",
            ),
            "filters.ts": (
                "export const accessFilters",
                "export const auditFilters",
                "export function filterForm",
                "export function filterChips",
                "remove-filter",
                "activity-more-filters",
                "export function applyFilters",
                "export function filterSummary",
            ),
            "requests.ts": (
                "export function accessMarkup",
                "<h2>Application requests</h2>",
                "riskSignalLabels",
                "Export the filtered window",
            ),
            "audit.ts": (
                "export function auditMarkup",
                "<h2>Administrative audit</h2>",
                "auditResource",
                "Open policy history",
            ),
            "saved-searches.ts": (
                "export function savedSearchesMarkup",
                "<h2>Saved searches</h2>",
                "saved-search-form",
                "export async function saveCurrentSearch",
            ),
        }
        for name, markers in expectations.items():
            path = VIEWS / name
            self.assertTrue(path.is_file(), f"web/src/activity/{name} is a view module")
            text = path.read_text(encoding="utf-8")
            for marker in markers:
                with self.subTest(module=name, marker=marker):
                    self.assertIn(marker, text)

    def test_shell_composes_the_views(self) -> None:
        shell = SHELL.read_text(encoding="utf-8")
        for marker in (
            'from "./activity/filters"',
            'from "./activity/requests"',
            'from "./activity/audit"',
            'from "./activity/saved-searches"',
            'from "./activity/views"',
            'viewTabs("Activity views", tabs)',
            'filterSection("access-filters", "Request filters", accessFilters)',
            'filterSection("audit-filters", "Audit trail filters", auditFilters)',
            "filterForm(id, filters, state.sites, state.moreOpen)",
            'auditMarkup(state)',
            "accessMarkup(state)",
            'savedSearchesMarkup(state, c.canManage())',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, shell)

    def test_shell_does_not_hold_view_markup(self) -> None:
        shell = SHELL.read_text(encoding="utf-8")
        for token in (
            "function accessMarkup",
            "function auditMarkup",
            "function savedSearchesMarkup",
            "function filterInput",
            "function filterForm",
            "function auditResource",
            "function riskColumn",
            "riskSignalLabels",
            "min_risk_tier",
            "emptyState(",
            "filter-chip",
            "activity-more-filters",
        ):
            with self.subTest(token=token):
                self.assertNotIn(token, shell)

    def test_every_view_module_is_wired_into_the_shell(self) -> None:
        shell = SHELL.read_text(encoding="utf-8")
        found = sorted(VIEWS.glob("*.ts"))
        self.assertTrue(found, "web/src/activity/ holds the view modules")
        for path in found:
            if path.stem in {"types", "parts"}:
                continue
            with self.subTest(module=path.name):
                self.assertIn(f'from "./activity/{path.stem}"', shell)

    def test_activity_page_is_reached_through_the_shell(self) -> None:
        shell = SHELL.read_text(encoding="utf-8")
        self.assertIn("export function makeActivityPage(", shell)
        self.assertIn("pageHeader({", shell)
        self.assertIn("refresh: true", shell)
        main = (SRC / "main.ts").read_text(encoding="utf-8")
        self.assertEqual(main.count('from "./activity"'), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
