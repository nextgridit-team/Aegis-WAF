#!/usr/bin/env python3
"""Checks the dashboard design tokens (issue #341).

The dashboard keeps every colour, type size, spacing step, radius, elevation
and duration in one token set on :root and :root[data-theme="dark"]. This
suite guards the invariants the stylesheet promises: one definition per token,
text and non-text contrast in both themes, component CSS that only references
tokens, no declared-but-unshipped font, and a distinct icon per navigable
destination.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STYLE = ROOT / "web" / "src" / "style.css"
HELP_STYLE = ROOT / "web" / "src" / "help.css"
UI = ROOT / "web" / "src" / "ui.ts"
NAVIGATION = ROOT / "web" / "src" / "navigation.ts"
ASSETS = ROOT / "internal" / "app" / "assets"

TEXT_TOKENS = [
    "--text-primary",
    "--text-secondary",
    "--text-muted",
    "--accent",
    "--accent-hover",
    "--success",
    "--warning",
    "--danger",
    "--info",
    "--lan",
]
SURFACE_TOKENS = [
    "--surface",
    "--surface-raised",
    "--surface-sunken",
    "--accent-tint",
    "--success-tint",
    "--warning-tint",
    "--danger-tint",
    "--info-tint",
]
NON_TEXT_TOKENS = [
    "--accent",
    "--success",
    "--warning",
    "--danger",
    "--info",
    "--lan",
    "--line-strong",
]
# The QR plate stays light in both themes so the code keeps scanning.
THEME_INVARIANT_COLOUR_TOKENS = {"--qr-surface"}
SPACING_PROPERTIES = {
    "padding",
    "padding-top",
    "padding-right",
    "padding-bottom",
    "padding-left",
    "margin",
    "margin-top",
    "margin-right",
    "margin-bottom",
    "margin-left",
    "gap",
    "row-gap",
    "column-gap",
    "outline-offset",
}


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


def tokens_of(body: str) -> dict[str, str]:
    return {
        name: value.strip()
        for name, value in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", body)
    }


def declarations(css: str):
    """Yield (property, value) for every declaration, inline or indented."""
    for match in re.finditer(r"([a-zA-Z-]+)\s*:\s*([^;{}]+?)\s*([;}]|$)", css):
        start = match.start()
        k = start - 1
        while k >= 0 and css[k] in " \t\r\n":
            k -= 1
        if k < 0 or css[k] not in "{;":
            continue
        yield match.group(1).lower(), match.group(2).strip()


def parse_colour(value: str) -> tuple[int, int, int]:
    value = value.strip()
    if value.startswith("#"):
        digits = value[1:]
        if len(digits) == 3:
            digits = "".join(ch * 2 for ch in digits)
        return int(digits[0:2], 16), int(digits[2:4], 16), int(digits[4:6], 16)
    match = re.fullmatch(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,[^)]*)?\)", value)
    if match:
        return int(match.group(1)), int(match.group(2)), int(match.group(3))
    raise ValueError(f"not a colour literal: {value}")


def relative_luminance(rgb: tuple[int, int, int]) -> float:
    def channel(byte: int) -> float:
        c = byte / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (channel(x) for x in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(one: str, two: str) -> float:
    first = relative_luminance(parse_colour(one))
    second = relative_luminance(parse_colour(two))
    high, low = max(first, second), min(first, second)
    return (high + 0.05) / (low + 0.05)


def style_tokens() -> tuple[dict[str, str], dict[str, str], str]:
    """Return (light tokens, dark tokens, component CSS without token blocks)."""
    css = strip_comments(STYLE.read_text(encoding="utf-8"))
    light: dict[str, str] = {}
    dark: dict[str, str] = {}
    component_blocks: list[str] = []
    for selector, body in top_level_blocks(css):
        if selector == ":root":
            light = tokens_of(body)
        elif selector == ':root[data-theme="dark"]':
            dark = tokens_of(body)
        else:
            component_blocks.append(selector + "{" + body + "}")
    return light, dark, "\n".join(component_blocks)


class TokenDefinitionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.light, self.dark, self.component = style_tokens()

    def test_core_tokens_are_defined_on_root(self) -> None:
        expected = (
            TEXT_TOKENS
            + SURFACE_TOKENS
            + ["--line", "--line-strong", "--accent-text", "--focus-ring"]
            + ["--font-sans", "--font-mono"]
            + ["--text-xs", "--text-sm", "--text-md", "--text-lg", "--text-xl", "--text-2xl"]
            + ["--space-1", "--space-2", "--space-3", "--space-4", "--space-5", "--space-6", "--space-7"]
            + ["--radius-sm", "--radius-md", "--radius-lg", "--radius-pill", "--radius-round"]
            + ["--shadow-raised", "--shadow-dialog"]
            + ["--control-sm", "--control-md", "--control-lg"]
            + ["--duration-fast", "--duration-slow"]
        )
        missing = [name for name in expected if name not in self.light]
        self.assertEqual(missing, [])

    def test_dark_theme_redefines_every_colour_token(self) -> None:
        missing = []
        for name, value in self.light.items():
            if name in THEME_INVARIANT_COLOUR_TOKENS:
                continue
            if value.startswith("#") or value.startswith("rgb"):
                if name not in self.dark:
                    missing.append(name)
        self.assertEqual(missing, [])
        self.assertEqual(sorted(set(self.dark) - set(self.light)), [])

    def test_dark_theme_is_tokens_only(self) -> None:
        # The single dark selector defines tokens; no component rule re-styles
        # itself by theme.
        self.assertTrue("data-theme" not in self.component)
        self.assertEqual(self.dark["--surface"], "#0d1418")


class ContrastTest(unittest.TestCase):
    def setUp(self) -> None:
        self.themes = {}
        light, dark, _ = style_tokens()
        for name, tokens in (("light", light), ("dark", dark)):
            self.themes[name] = tokens

    def test_text_tokens_clear_4_5_on_every_surface(self) -> None:
        failures = []
        for theme, tokens in self.themes.items():
            for text in TEXT_TOKENS:
                for surface in SURFACE_TOKENS:
                    ratio = contrast(tokens[text], tokens[surface])
                    if ratio < 4.5:
                        failures.append(f"{theme}: {text} on {surface} = {ratio:.2f}")
        self.assertEqual(failures, [])

    def test_accent_text_on_accent(self) -> None:
        for theme, tokens in self.themes.items():
            self.assertGreaterEqual(
                contrast(tokens["--accent-text"], tokens["--accent"]), 4.5, theme
            )
            self.assertGreaterEqual(
                contrast(tokens["--accent-text"], tokens["--accent-hover"]), 4.5, theme
            )

    def test_non_text_ui_tokens_clear_3(self) -> None:
        failures = []
        for theme, tokens in self.themes.items():
            for token in NON_TEXT_TOKENS:
                for surface in ("--surface", "--surface-raised", "--surface-sunken"):
                    ratio = contrast(tokens[token], tokens[surface])
                    if ratio < 3:
                        failures.append(f"{theme}: {token} on {surface} = {ratio:.2f}")
        self.assertEqual(failures, [])

    def test_type_scale_starts_at_12_px(self) -> None:
        scale = ("--text-xs", "--text-sm", "--text-md", "--text-lg", "--text-xl", "--text-2xl")
        for name in scale:
            value = self.themes["light"][name]
            self.assertTrue(value.endswith("px"), name)
            self.assertGreaterEqual(float(value.removesuffix("px")), 12, name)


class ComponentStylesheetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.light, _, self.component = style_tokens()

    def test_no_colour_literals_outside_tokens(self) -> None:
        found = re.findall(r"#[0-9a-fA-F]{3,8}\b", self.component)
        self.assertEqual(found, [])
        found = re.findall(r"rgba?\([^)]*\)", self.component)
        self.assertEqual(found, [])
        self.assertIsNone(re.search(r"(?<![-\w])white(?![-\w])", self.component))

    def test_typography_uses_tokens(self) -> None:
        failures = []
        for prop, value in declarations(self.component):
            if prop == "font-size" and not value.startswith("var(--text-"):
                failures.append(f"font-size: {value}")
            elif prop == "line-height" and not value.startswith("var(--leading-"):
                failures.append(f"line-height: {value}")
            elif prop == "font-family" and not value.startswith("var(--font-"):
                failures.append(f"font-family: {value}")
            elif prop == "font" and value != "inherit":
                failures.append(f"font: {value}")
        self.assertEqual(failures, [])

    def test_spacing_and_radius_use_tokens(self) -> None:
        failures = []
        for prop, value in declarations(self.component):
            if prop in SPACING_PROPERTIES and re.search(r"\d+(?:px|rem)", value):
                failures.append(f"{prop}: {value}")
            if prop == "border-radius":
                cleaned = re.sub(r"var\(--radius-[a-z]+\)", "", value).strip()
                if cleaned not in ("", "0"):
                    failures.append(f"border-radius: {value}")
            if prop == "transition" and re.search(r"\d+m?s", value):
                failures.append(f"transition: {value}")
        self.assertEqual(failures, [])

    def test_focus_ring_token_is_used(self) -> None:
        self.assertIn("var(--focus-ring)", self.component)
        self.assertIn("--focus-ring", self.component + str(self.light))


class FontDeclarationTest(unittest.TestCase):
    def test_no_family_is_declared_without_shipping_it(self) -> None:
        style = strip_comments(STYLE.read_text(encoding="utf-8"))
        self.assertNotIn("Inter", style)
        self.assertNotIn("@font-face", style)
        help_css = HELP_STYLE.read_text(encoding="utf-8")
        self.assertNotIn("Inter", help_css)
        self.assertIn("-apple-system", help_css)
        shipped_fonts = [p.name for p in ASSETS.iterdir() if p.suffix in (".woff", ".woff2", ".ttf", ".otf")]
        self.assertEqual(shipped_fonts, [])

    def test_font_sans_names_the_system_stack(self) -> None:
        light, _, _ = style_tokens()
        self.assertTrue(light["--font-sans"].startswith("-apple-system"))
        self.assertNotIn("Inter", light["--font-sans"])


class NavigationIconTest(unittest.TestCase):
    def setUp(self) -> None:
        navigation_ts = NAVIGATION.read_text(encoding="utf-8")
        self.pages = re.findall(
            r'\{ id: "([a-z-]+)", label: "[^"]+", icon: "([a-z]+)" \}', navigation_ts
        )
        ui_ts = UI.read_text(encoding="utf-8")
        block = ui_ts.split("export const icons: Record<string, string> = {")[1].split("};")[0]
        self.icons = dict(re.findall(r'([a-z]+):\s*"([^"]*)"', block, re.S))

    def test_every_destination_has_its_own_icon(self) -> None:
        self.assertGreaterEqual(len(self.pages), 14)
        ids = [page_id for page_id, _ in self.pages]
        self.assertEqual(sorted(ids), sorted(set(ids)), ids)
        names = [icon for _, icon in self.pages]
        self.assertEqual(sorted(names), sorted(set(names)), names)
        missing = [icon for icon in names if not self.icons.get(icon)]
        self.assertEqual(missing, [])

    def test_authorities_keeps_a_distinct_icon(self) -> None:
        pages = dict(self.pages)
        authority_icon = pages.get("authorities")
        self.assertIsNotNone(authority_icon)
        self.assertIn(authority_icon, self.icons)
        others = [icon for page_id, icon in self.pages if page_id != "authorities"]
        self.assertNotIn(authority_icon, others)


if __name__ == "__main__":
    unittest.main(verbosity=2)
