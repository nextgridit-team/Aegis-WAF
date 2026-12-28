#!/usr/bin/env python3
"""Checks the shared dashboard page header and addressed view tabs (issue #468).

Every workspace page renders the header from web/src/page-header.ts: one
title, one short description and one action area where Refresh is the first,
small icon button and at most one other action is the main button. The
Alerts views and the application page sections are addressed tabs. The
rendered contract is checked by tests/page-header-ui.cjs; this self-test
guards the structure without a browser.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "web" / "src"
PAGE_HEADER = SRC / "page-header.ts"
UI = SRC / "ui.ts"

# Modules that render a workspace page with the shared header.
PAGES = [
    "main.ts",
    "dashboard.ts",
    "applications.ts",
    "policies.ts",
    "policy-page.ts",
    "address-objects.ts",
    "alerts.ts",
    "account.ts",
    "activity.ts",
    "application-access.ts",
    "agent-access.ts",
    "proposals.ts",
    "system.ts",
    "feeds.ts",
    "signature-sets.ts",
]
# Pages that carry the shared Refresh control.
REFRESH_PAGES = ["applications.ts", "activity.ts", "alerts.ts", "application-access.ts", "policies.ts"]


class PageHeaderTest(unittest.TestCase):
    def test_only_the_shared_module_builds_the_page_header(self) -> None:
        for path in sorted(SRC.glob("*.ts")):
            if path.name == "page-header.ts":
                continue
            self.assertNotIn('class="page-heading"', path.read_text(encoding="utf-8"), path.name)
        text = PAGE_HEADER.read_text(encoding="utf-8")
        self.assertIn('<div class="page-heading">', text)
        self.assertIn("<h1>", text)
        self.assertIn("<p>", text)
        self.assertIn('<div class="heading-actions">', text)
        self.assertNotIn("export const heading", UI.read_text(encoding="utf-8"))

    def test_every_workspace_page_uses_the_shared_header(self) -> None:
        for name in PAGES:
            self.assertIn("pageHeader({", (SRC / name).read_text(encoding="utf-8"), name)

    def test_refresh_is_the_first_small_icon_button(self) -> None:
        text = PAGE_HEADER.read_text(encoding="utf-8")
        self.assertIn('class="icon-button"', text)
        self.assertIn('data-action="refresh"', text)
        self.assertIn('aria-label="Refresh"', text)
        self.assertIn("...(options.refresh ? [refreshButton()] : []),", text)
        for name in REFRESH_PAGES:
            self.assertIn("refresh: true", (SRC / name).read_text(encoding="utf-8"), name)

    def test_alerts_views_are_addressed_tabs(self) -> None:
        alerts = (SRC / "alerts.ts").read_text(encoding="utf-8")
        self.assertIn('viewTabs("Alert views", tabs)', alerts)
        self.assertIn('view.key === "inbox" ? "#alerts" : `#alerts/${view.key}`', alerts)
        for key in ('"inbox"', '"rules"', '"destinations"'):
            self.assertIn(key, alerts)

    def test_application_sections_are_addressed_tabs(self) -> None:
        apps = (SRC / "applications.ts").read_text(encoding="utf-8")
        self.assertIn('viewTabs("Application sections", tabs)', apps)
        self.assertIn("`#applications/${site.id}/${item.key}`", apps)
        for key in ('"connection"', '"declarations"', '"protection"', '"traffic"'):
            self.assertIn(key, apps)

    def test_routes_accept_the_tab_addresses(self) -> None:
        main = (SRC / "main.ts").read_text(encoding="utf-8")
        self.assertIn("/^applications\\/\\d+(\\/[a-z-]+)?$/", main)
        self.assertIn("/^alerts(\\/[a-z]+)?$/", main)
        self.assertIn("/^#applications\\/(\\d+)/", main)


if __name__ == "__main__":
    unittest.main(verbosity=2)
