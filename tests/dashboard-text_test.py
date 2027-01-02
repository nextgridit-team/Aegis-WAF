#!/usr/bin/env python3
"""Checks dashboard text sizes, form controls and monospace use (issue #463).

The browser fixture `tests/dashboard-text-ui.cjs` walks every page and checks
the rendered result. This self-test guards the stylesheet rules so `go test`
catches a regression without a browser: form controls stay at normal weight
and at 14 px or more from the type scale, placeholders use the muted tone at
full opacity, the shared text area keeps the sans stack, and monospace is
limited to addresses, IDs, paths and code.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STYLE = ROOT / "web" / "src" / "style.css"

ALLOWED_MONO_SELECTORS = {
    ".domain",
    ".mono",
    ".json-editor",
    ".json-view",
    ".live-scroll code",
    ".live-agaddrs code",
    ".live-agaddr code",
    ".live-gact-pick code",
}
CONTROL_PATTERN = re.compile(r"(?:^|[\s>+~])(input|select|textarea)(?=$|[\s\[.#:])")
PLACEHOLDER_SELECTOR = "input::placeholder, textarea::placeholder"


def strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def blocks(css: str) -> list[tuple[str, str]]:
    """Return (selector, declarations) for every declaration block."""
    found: list[tuple[str, str]] = []
    stack: list[str] = []
    start = 0
    for index, char in enumerate(css):
        if char == "{":
            stack.append(css[start:index].strip())
            start = index + 1
        elif char == "}":
            body = css[start:index]
            selector = stack.pop() if stack else ""
            if "{" not in body:
                found.append((selector, body))
            start = index + 1
    return found


def declarations(body: str) -> dict[str, str]:
    return {
        prop.lower(): value.strip()
        for prop, value in re.findall(r"([a-zA-Z-]+)\s*:\s*([^;]+);", body)
    }


def type_tokens(css: str) -> dict[str, float]:
    root = next(body for selector, body in blocks(css) if selector == ":root")
    return {
        name: float(value.removesuffix("px"))
        for name, value in re.findall(r"(--text-[a-z0-9]+)\s*:\s*(\d+(?:\.\d+)?px)", root)
    }


def selector_list(selector: str) -> list[str]:
    return [part.strip() for part in selector.split(",") if part.strip()]


def normalised_placeholder(selector: str) -> str:
    return ", ".join(" ".join(part.split()) for part in selector_list(selector))


class DashboardTextStylesheetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.css = strip_comments(STYLE.read_text(encoding="utf-8"))
        self.rules = blocks(self.css)
        self.text = type_tokens(self.css)

    def test_form_controls_use_normal_weight_at_14_px_or_more(self) -> None:
        base = [
            declarations(body)
            for selector, body in self.rules
            if " ".join(selector.split()) == "input, select, textarea"
        ]
        self.assertTrue(base)
        self.assertTrue(any(style.get("font-weight") == "400" for style in base))
        self.assertTrue(any("font-size" in style for style in base))
        failures = []
        for selector, body in self.rules:
            parts = selector_list(selector)
            controls = [part for part in parts if CONTROL_PATTERN.search(part)]
            if not controls:
                continue
            style = declarations(body)
            if "font-size" in style:
                value = style["font-size"]
                match = re.fullmatch(r"var\((--text-[a-z0-9]+)\)", value)
                if not match or self.text.get(match.group(1), 0) < 14:
                    failures.append(f"{selector}: font-size {value}")
            if "font-weight" in style and style["font-weight"] != "400":
                failures.append(f"{selector}: font-weight {style['font-weight']}")
        self.assertEqual(failures, [])
        editors = [
            declarations(body)
            for selector, body in self.rules
            if " ".join(selector.split()) == ".json-editor"
        ]
        self.assertTrue(any(style.get("font-family") == "var(--font-mono)" for style in editors))
        sizes = [style.get("font-size", "") for style in editors if "font-size" in style]
        self.assertTrue(sizes)
        for size in sizes:
            self.assertRegex(size, r"^var\(--text-[a-z0-9]+\)$")
            self.assertGreaterEqual(self.text[size.removeprefix("var(").removesuffix(")")], 14)

    def test_placeholders_are_muted_at_full_opacity(self) -> None:
        placeholder = next(
            declarations(body)
            for selector, body in self.rules
            if normalised_placeholder(selector) == PLACEHOLDER_SELECTOR
        )
        self.assertEqual(placeholder.get("color"), "var(--text-muted)")
        self.assertEqual(placeholder.get("opacity"), "1")

    def test_text_areas_default_to_the_sans_stack(self) -> None:
        bare = [body for selector, body in self.rules if selector == "textarea"]
        self.assertEqual(len(bare), 1)
        self.assertNotIn("font-family", declarations(bare[0]))

    def test_monospace_is_limited_to_addresses_ids_paths_and_code(self) -> None:
        failures = []
        for selector, body in self.rules:
            if declarations(body).get("font-family") != "var(--font-mono)":
                continue
            for part in selector_list(selector):
                if part not in ALLOWED_MONO_SELECTORS:
                    failures.append(part)
        self.assertEqual(sorted(failures), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
