#!/usr/bin/env python3
"""Checks the shared dashboard field component (issue #465).

Every page and dialog renders form fields through one component: a caption
row with the help trigger beside the label, the control and one short hint.
The rendered checks live in tests/dashboard-fields-ui.cjs; this self-test
guards the structural contract without a browser.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIELD = ROOT / "web" / "src" / "field-layout.ts"
CONTEXT_HELP = ROOT / "web" / "src" / "context-help.ts"
MAIN = ROOT / "web" / "src" / "main.ts"
POLICY_FORM = ROOT / "web" / "src" / "policy-sections" / "form.ts"
LOG_SETTINGS = ROOT / "web" / "src" / "log-settings.ts"
AI = ROOT / "web" / "src" / "ai.ts"
STYLE = ROOT / "web" / "src" / "style.css"


def strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def block(css: str, selector: str) -> str:
    pattern = re.escape(selector) + r"\s*\{([^}]*)\}"
    match = re.search(pattern, css)
    return match.group(1) if match else ""


class FieldComponent(unittest.TestCase):
    def setUp(self) -> None:
        self.field = FIELD.read_text(encoding="utf-8")
        self.css = strip_comments(STYLE.read_text(encoding="utf-8"))

    def test_one_component_builds_the_caption_row_and_control(self) -> None:
        self.assertIn("export function installFieldLayout", self.field)
        self.assertIn("export function upgradeFields", self.field)
        self.assertIn("export function fieldGroupFor", self.field)
        for part in (
            'group.className = "field-group"',
            'head.className = "field-head"',
            'hint.classList.add("field-hint")',
            "label.htmlFor = control.id",
            "group.append(control)",
        ):
            self.assertIn(part, self.field)

    def test_every_render_path_mounts_the_component_before_help(self) -> None:
        main = MAIN.read_text(encoding="utf-8")
        self.assertIn("installFieldLayout(root)", main)
        self.assertLess(
            main.index("installFieldLayout(root)"),
            main.index("installContextHelp(root)"),
        )
        policy = POLICY_FORM.read_text(encoding="utf-8")
        self.assertIn("upgradeFields(template.content)", policy)
        self.assertLess(
            policy.index("upgradeFields(template.content)"),
            policy.index("Array.from(template.content.childNodes)"),
        )

    def test_help_trigger_sits_beside_the_caption_in_normal_flow(self) -> None:
        help_source = CONTEXT_HELP.read_text(encoding="utf-8")
        self.assertIn('classList.contains("field-head")', help_source)
        self.assertIn("element.parentElement.append(button)", help_source)
        head = block(self.css, ".field-head > .context-help-trigger")
        self.assertIn("position: static", head)

    def test_control_widths_follow_content(self) -> None:
        control = block(
            self.css,
            '.field-group > input,\n.field-group > select,\n.field-group > textarea',
        )
        self.assertIn("max-width: 40rem", control)
        self.assertIn("min-width: 0", control)
        number = block(self.css, '.field-group > input[type="number"]')
        self.assertIn("max-width: 9rem", number)
        self.assertIn(
            "display: none",
            block(self.css, ".field-group[hidden]"),
        )

    def test_long_hints_wrap_in_narrow_dialogs(self) -> None:
        hint = block(
            self.css,
            ".field-group > .field-hint,\n.field-group > .field-note",
        )
        self.assertIn("overflow-wrap: anywhere", hint)

    def test_log_retention_hours_appear_only_for_custom(self) -> None:
        log = LOG_SETTINGS.read_text(encoding="utf-8")
        self.assertIn('trafficCustom ? "" : " hidden"', log)
        self.assertIn('trafficCustom ? "" : " disabled"', log)
        self.assertIn('auditCustom ? "" : " hidden"', log)
        self.assertIn("select.value === \"custom\"", log)
        self.assertIn("Number(input.value) : Number(select.value)", log)

    def test_one_action_bar_closes_the_ai_form(self) -> None:
        ai = AI.read_text(encoding="utf-8")
        self.assertEqual(ai.count('<div class="form-actions">'), 1)
        self.assertIn('<div class="field-action-row">', ai)


if __name__ == "__main__":
    unittest.main()
