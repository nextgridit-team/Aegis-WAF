#!/usr/bin/env python3
"""Checks the shared dashboard spacing layouts (issue #464).

Page, card and section spacing comes from the shared stacks at the end of
web/src/style.css and the spacing scale tokens; pages and cards no longer own
per-page vertical margins. The rendered sibling-gap check lives in
tests/dashboard-spacing-ui.cjs; this self-test guards the structural contract
so a regression is caught without a browser.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STYLE = ROOT / "web" / "src" / "style.css"
MAIN = ROOT / "web" / "src" / "main.ts"
DASHBOARD = ROOT / "web" / "src" / "dashboard.ts"
ADDRESS = ROOT / "web" / "src" / "address-objects.ts"
ALERTS = ROOT / "web" / "src" / "alerts.ts"
THEME = ROOT / "web" / "src" / "theme.ts"


def strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def top_level_blocks(css: str) -> list[tuple[str, str]]:
    blocks = []
    i = 0
    while i < len(css):
        brace = css.find("{", i)
        if brace == -1:
            break
        depth = 0
        j = brace
        while j < len(css):
            if css[j] == "{":
                depth += 1
            elif css[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        blocks.append((css[i:brace].strip(), css[brace + 1 : j]))
        i = j + 1
    return blocks


def declarations(body: str) -> dict[str, str]:
    return {
        prop.strip().lower(): value.strip()
        for prop, value in re.findall(r"([a-zA-Z-]+)\s*:\s*([^;]+);", body)
    }


class StyleRules(unittest.TestCase):
    def setUp(self) -> None:
        self.css = strip_comments(STYLE.read_text(encoding="utf-8"))
        self.blocks = top_level_blocks(self.css)

    def rule(self, selector: str) -> dict[str, str]:
        """Declarations for the first top-level block whose selector list is this."""
        for sel, body in self.blocks:
            parts = [part.strip() for part in sel.split(",")]
            if selector in parts and not sel.startswith("@"):
                return declarations(body)
        self.fail(f"no rule for {selector}")

    def test_page_stack_owns_page_spacing(self) -> None:
        rule = self.rule(".page-stack > * + *")
        self.assertEqual(rule.get("margin-top"), "var(--space-5)")
        self.assertIn('<div id="view" class="page-stack">', MAIN.read_text(encoding="utf-8"))
        self.assertIn(
            '<div id="dashboard-data" class="page-stack"',
            DASHBOARD.read_text(encoding="utf-8"),
        )

    def test_pages_do_not_set_their_own_vertical_margins(self) -> None:
        heading = self.rule(".page-heading")
        self.assertNotIn("margin-bottom", heading)
        panel = self.rule(".dashboard-panel")
        self.assertNotIn("margin-bottom", panel)
        app_panel = self.rule(".application-panel")
        self.assertNotIn("margin-bottom", app_panel)
        # The section layout is spaced by the shared stack, not a per-page rule.
        self.assertFalse(
            any(sel == ".section" and "margin-top" in declarations(body) for sel, body in self.blocks)
        )

    def test_card_and_section_stacks_space_children(self) -> None:
        found = False
        for sel, body in self.blocks:
            parts = [part.strip() for part in sel.split(",")]
            if ".dashboard-panel > * + *" in parts:
                found = True
                for required in (
                    ".application-panel > * + *",
                    ".application-attention > * + *",
                    ".info-panel > * + *",
                    ".empty-state > * + *",
                    ".simple-empty > * + *",
                    ".section > * + *",
                    ".request-detail > * + *",
                    ".policy-editor-section > * + *",
                ):
                    self.assertIn(required, parts)
                self.assertEqual(declarations(body).get("margin-top"), "var(--space-4)")
        self.assertTrue(found, "no shared card stack rule")
        self.assertEqual(self.rule(".stack > * + *").get("margin-top"), "var(--space-4)")
        # Contiguous dashboard rows stay one list; forms inside cards share the gap.
        self.assertEqual(
            self.rule(".dashboard-panel > .dashboard-row + .dashboard-row").get("margin-top"),
            "0",
        )
        self.assertEqual(
            self.rule(".dashboard-panel > form > * + *").get("margin-top"),
            "var(--space-4)",
        )

    def test_adjacent_buttons_keep_their_gap(self) -> None:
        self.assertEqual(self.rule(".tab-bar").get("gap"), "var(--space-2)")
        self.assertEqual(self.rule(".button-row").get("gap"), "var(--space-2)")
        self.assertEqual(self.rule("td > button + button").get("margin-left"), "var(--space-2)")
        alerts = ALERTS.read_text(encoding="utf-8")
        self.assertIn('<div class="tab-bar" role="group" aria-label="Alert views">', alerts)
        address = ADDRESS.read_text(encoding="utf-8")
        self.assertIn('<div class="heading-actions">', address)
        self.assertNotIn('<div class="actions">', address)

    def test_dashboard_chart_and_controls(self) -> None:
        dashboard = DASHBOARD.read_text(encoding="utf-8")
        self.assertIn('class="traffic-chart" viewBox="0 0 700 145" preserveAspectRatio="none"', dashboard)
        self.assertIn('<div class="chart-heading"><h2>Traffic over time</h2>', dashboard)
        check = self.rule(".dashboard-controls .check")
        self.assertEqual(check.get("display"), "flex")
        self.assertEqual(check.get("gap"), "var(--space-2)")
        self.assertEqual(check.get("margin"), "0")

    def test_collapsed_details_hide_their_content(self) -> None:
        self.assertEqual(
            self.rule("details:not([open]) > :not(summary)").get("display"), "none"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
