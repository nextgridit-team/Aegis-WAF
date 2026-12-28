#!/usr/bin/env python3
"""Checks the dashboard asset packaging contract (issue #931).

The generated dashboard files under internal/app/assets are built where they
are needed instead of being stored in the repository. A source copy carries a
placeholder page and the Go build serves it until the dashboard is built, while
a release image must contain only the generated files. These tests cover the
helpers the image checks use and the repository wiring that keeps the
placeholder out of a release image.
"""
import http.server
import re
import subprocess
import threading
import unittest
from pathlib import Path

import dashboard_assets

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "internal" / "app" / "assets"
PLACEHOLDER = ASSETS / "placeholder.html"
PLACEHOLDER_CSS = ASSETS / "placeholder.css"
STYLE_SOURCE = ROOT / "web" / "src" / "style.css"
DOCKERFILE = ROOT / "Dockerfile"
GITIGNORE = ROOT / ".gitignore"
DOCKERIGNORE = ROOT / ".dockerignore"
MAKEFILE = ROOT / "Makefile"
DEVELOPMENT_DOC = ROOT / "docs" / "development.md"
BUILD_HELP = ROOT / "web" / "scripts" / "build-help.mjs"
WORKFLOWS = ROOT / ".github" / "workflows"
BUILT_FILES = ("app.js", "style.css", "help.css", "help.html", "index.html")
HASH = "0123456789abcdef"
JOB_LINE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")

REAL_PAGE = (
    '<!doctype html><html lang="en"><head>'
    f'<link rel="stylesheet" href="/static/{HASH}/style.css" />'
    f'<script type="module" src="/static/{HASH}/app.js"></script>'
    '</head><body><div id="app"></div></body></html>'
)
REAL_ASSETS = {
    "/": REAL_PAGE.encode(),
    f"/static/{HASH}/app.js": b"console.log('dashboard');\n" * 40,
    f"/static/{HASH}/style.css": b"body { color: black; }\n" * 40,
    "/help.html": (
        "<!doctype html><h1>Security settings, explained simply.</h1>"
        + "<p>glossary</p>" * 80
    ).encode(),
    "/help.css": b"main { padding: 1rem; }\n" * 40,
}


def css_block(css: str, marker: str) -> str:
    """Return the inside of the CSS block opened right after marker."""
    start = css.index(marker) + len(marker)
    depth = 1
    for index in range(start, len(css)):
        if css[index] == "{":
            depth += 1
        elif css[index] == "}":
            depth -= 1
            if depth == 0:
                return css[start:index]
    raise AssertionError(f"unterminated CSS block after {marker!r}")


def css_declarations(block: str) -> dict[str, str]:
    """Return the --name: value declarations of a CSS block, whitespace collapsed."""
    body = re.sub(r"/\*.*?\*/", "", block, flags=re.DOTALL)
    return {
        name: " ".join(value.split())
        for name, value in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", body)
    }


def job_blocks(text: str) -> dict[str, str]:
    """Return each job under a workflow's `jobs:` key mapped to its block text."""
    jobs: dict[str, list[str]] = {}
    current: str | None = None
    inside = False
    for line in text.splitlines():
        if line and not line[0].isspace():
            if line.startswith("jobs:"):
                inside = True
                continue
            if inside:
                break
        if not inside:
            continue
        match = JOB_LINE.match(line)
        if match:
            current = match.group(1)
            jobs[current] = []
        elif current is not None:
            jobs[current].append(line)
    return {name: "\n".join(lines) for name, lines in jobs.items()}


class AssetServer:
    """Serve one in-memory mapping of console paths for the helper tests."""

    def __init__(self, files: dict[str, bytes]):
        content = files

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler name
                body = content.get(self.path)
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> int:
        self.thread.start()
        return self.server.server_address[1]

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class ServedDashboardHelpers(unittest.TestCase):
    """The image check accepts only the built dashboard and refuses the placeholder."""

    def test_real_page_returns_both_hashed_asset_paths(self) -> None:
        paths = dashboard_assets.check_built_page(REAL_PAGE)
        self.assertEqual(paths["app.js"], f"/static/{HASH}/app.js")
        self.assertEqual(paths["style.css"], f"/static/{HASH}/style.css")

    def test_placeholder_page_is_refused(self) -> None:
        page = PLACEHOLDER.read_text(encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "placeholder"):
            dashboard_assets.check_built_page(page)

    def test_page_without_both_hashed_assets_is_refused(self) -> None:
        for page in (
            f'<div id="app"></div><script src="/static/{HASH}/app.js"></script>',
            f'<script src="/static/{HASH}/app.js"></script><link href="/static/{HASH}/style.css" />',
            '<div id="app"></div><script src="/app.js"></script><link href="/style.css" />',
        ):
            with self.subTest(page=page):
                with self.assertRaises(AssertionError):
                    dashboard_assets.check_built_page(page)

    def test_asset_checks_refuse_placeholder_small_and_stale_content(self) -> None:
        with self.assertRaisesRegex(AssertionError, "placeholder"):
            dashboard_assets.check_built_asset(
                "app.js", b"// aegis-dashboard-placeholder\n" * 40
            )
        with self.assertRaisesRegex(AssertionError, "too small"):
            dashboard_assets.check_built_asset("style.css", b"body {}")
        with self.assertRaisesRegex(AssertionError, "glossary"):
            dashboard_assets.check_built_asset("help.html", b"<html><p>old help</p></html>" * 40)

    def test_served_dashboard_passes_with_real_files(self) -> None:
        with AssetServer(dict(REAL_ASSETS)) as port:
            dashboard_assets.check_served_dashboard(port)

    def test_served_placeholder_is_refused(self) -> None:
        files = dict(REAL_ASSETS)
        files["/"] = (PLACEHOLDER.read_text(encoding="utf-8")).encode()
        with AssetServer(files) as port:
            with self.assertRaisesRegex(AssertionError, "placeholder"):
                dashboard_assets.check_served_dashboard(port)

    def test_served_asset_with_placeholder_marker_is_refused(self) -> None:
        files = dict(REAL_ASSETS)
        files[f"/static/{HASH}/app.js"] = (
            b"// aegis-dashboard-placeholder\n" + b"console.log(1);\n" * 100
        )
        with AssetServer(files) as port:
            with self.assertRaisesRegex(AssertionError, "placeholder"):
                dashboard_assets.check_served_dashboard(port)

    def test_missing_asset_is_refused(self) -> None:
        files = dict(REAL_ASSETS)
        del files["/help.css"]
        with AssetServer(files) as port:
            with self.assertRaisesRegex(AssertionError, "/help.css"):
                dashboard_assets.check_served_dashboard(port)


class RepositoryWiring(unittest.TestCase):
    """The repository keeps generated dashboard files out of source and release images."""

    def test_placeholder_page_explains_the_build_command(self) -> None:
        placeholder = PLACEHOLDER.read_text(encoding="utf-8")
        self.assertIn(dashboard_assets.PLACEHOLDER_MARKER, placeholder)
        self.assertIn("make dashboard", placeholder)
        self.assertIn('<meta name="color-scheme" content="light dark" />', placeholder)
        self.assertIn('<link rel="stylesheet" href="placeholder.css" />', placeholder)
        self.assertNotIn("<style", placeholder)
        self.assertNotIn("style=", placeholder)
        self.assertTrue((ASSETS / "placeholder.css").is_file())

    def test_placeholder_stylesheet_uses_the_shared_design_tokens(self) -> None:
        source = STYLE_SOURCE.read_text(encoding="utf-8")
        declared = PLACEHOLDER_CSS.read_text(encoding="utf-8")
        light_source = css_block(source, ":root {")
        dark_source = css_block(source, ':root[data-theme="dark"] {')
        light = css_declarations(light_source)
        dark = css_declarations(dark_source)
        light_placeholder = css_declarations(css_block(declared, ":root {"))
        dark_placeholder = css_declarations(css_block(declared, "@media (prefers-color-scheme: dark) {"))
        self.assertTrue(light_placeholder)
        self.assertTrue(dark_placeholder)
        self.assertLessEqual(set(dark_placeholder), set(light_placeholder))
        for name in light_placeholder:
            with self.subTest(theme="light", token=name):
                self.assertIn(name, light, f"{name} is not a shared design token")
                self.assertEqual(light_placeholder[name], light[name])
        for name in dark_placeholder:
            with self.subTest(theme="dark", token=name):
                self.assertIn(name, dark, f"{name} has no dark value in the shared tokens")
                self.assertEqual(dark_placeholder[name], dark[name])
        for name in ("--surface", "--surface-raised", "--surface-sunken", "--text-primary", "--text-secondary", "--line"):
            self.assertIn(name, dark_placeholder, f"{name} needs a dark theme value")

    def test_built_files_are_ignored_by_git_and_docker(self) -> None:
        gitignore = GITIGNORE.read_text(encoding="utf-8").splitlines()
        dockerignore = DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
        for name in BUILT_FILES:
            self.assertIn(f"/internal/app/assets/{name}", gitignore)
            self.assertIn(f"internal/app/assets/{name}", dockerignore)
        for name in ("placeholder.html", "placeholder.css"):
            self.assertNotIn(f"/internal/app/assets/{name}", gitignore)
            self.assertNotIn(f"internal/app/assets/{name}", dockerignore)

    def test_only_the_placeholder_is_tracked_in_the_assets_directory(self) -> None:
        if not (ROOT / ".git").exists():
            self.skipTest("git checkout not available")
        result = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "--", "internal/app/assets"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if result.returncode:
            self.skipTest("git index not readable")
        tracked = sorted(line for line in result.stdout.splitlines() if line)
        self.assertEqual(
            tracked,
            ["internal/app/assets/placeholder.css", "internal/app/assets/placeholder.html"],
        )

    def test_docker_build_generates_assets_and_removes_the_placeholder(self) -> None:
        text = DOCKERFILE.read_text(encoding="utf-8")
        dashboard_stage, backend_stage = text.split(
            "FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS backend", 1
        )
        self.assertIn("COPY web/package*.json ./", dashboard_stage)
        self.assertIn("RUN npm ci", dashboard_stage)
        self.assertIn("RUN npm run build", dashboard_stage)
        for name in BUILT_FILES:
            self.assertIn(f"test -s ../internal/app/assets/{name}", dashboard_stage)
        self.assertIn(
            "COPY --from=dashboard /build/internal/app/assets/ internal/app/assets/",
            backend_stage,
        )
        build = backend_stage.index("go build -trimpath")
        copy = backend_stage.index("COPY --from=dashboard")
        removal = backend_stage.index(
            "RUN rm -f internal/app/assets/placeholder.html internal/app/assets/placeholder.css"
        )
        self.assertGreater(removal, copy)
        self.assertLess(removal, build)
        for name in ("placeholder.html", "placeholder.css"):
            with self.subTest(placeholder=name):
                self.assertIn(f"test ! -e internal/app/assets/{name}", backend_stage[removal:build])

    def test_browser_suites_build_the_dashboard_before_using_it(self) -> None:
        text = (WORKFLOWS / "browser-suites.yml").read_text(encoding="utf-8")
        install = text.index("npm --prefix web ci")
        build = text.index("npm --prefix web run build")
        self.assertLess(install, build)
        self.assertLess(build, text.index("node web/scripts/build-help.mjs --check"))
        self.assertLess(build, text.index("python3 tests/browser_suites.py run"))
        self.assertIn("web/scripts/build-help.mjs --check", text)

    def test_pr_integration_builds_the_dashboard_before_go_tests(self) -> None:
        text = (WORKFLOWS / "pr-integration.yml").read_text(encoding="utf-8")
        parts = {
            name: block
            for name, block in job_blocks(text).items()
            if name.startswith("integration-part-")
        }
        self.assertTrue(parts, "the workflow has no integration part jobs")
        for name, block in parts.items():
            with self.subTest(job=name):
                install = block.index("npm --prefix web ci")
                build = block.index("npm --prefix web run build")
                run = block.index("python3 tests/race_tests.py run --part")
                self.assertLess(install, build)
                self.assertLess(build, run)
        self.assertIn("cache-dependency-path: web/package-lock.json", text)

    def test_image_workflow_builds_the_dashboard_before_the_go_tests(self) -> None:
        text = (WORKFLOWS / "image.yml").read_text(encoding="utf-8")
        build = text.index("Check and build dashboard")
        self.assertLess(build, text.index("Formatting and static checks"))
        after = text[build:]
        self.assertLess(after.index("Check and build dashboard"), after.index("go test -race"))
        step = after[: after.index("Formatting and static checks")]
        for command in ("npm --prefix web ci", "npm --prefix web audit --audit-level=high", "npm --prefix web run build"):
            self.assertIn(command, step)

    def test_make_targets_build_the_dashboard_in_one_command(self) -> None:
        text = MAKEFILE.read_text(encoding="utf-8")
        dashboard = text[text.index("dashboard:") : text.index("test: dashboard")]
        self.assertIn("npm ci", dashboard)
        self.assertIn("npm run build", dashboard)
        for target in ("test: dashboard", "integration: dashboard", "doc-screenshots: dashboard"):
            self.assertIn(target, text)

    def test_help_check_tolerates_a_source_copy_without_the_built_page(self) -> None:
        text = BUILD_HELP.read_text(encoding="utf-8")
        self.assertIn("docs/glossary.md is stale", text)
        self.assertIn('error.code !== "ENOENT"', text)
        self.assertIn("Generated help is stale", text)

    def test_documentation_lists_generated_and_committed_files(self) -> None:
        text = DEVELOPMENT_DOC.read_text(encoding="utf-8")
        section = text[text.index("## Dashboard assets") :]
        for name in BUILT_FILES:
            self.assertIn(f"`internal/app/assets/{name}`", section)
        for committed in (
            "`internal/app/assets/placeholder.html`",
            "`internal/app/assets/placeholder.css`",
            "`web/index.html`",
            "`web/src/`",
            "`web/package.json`",
            "`web/package-lock.json`",
            "`web/scripts/build-help.mjs`",
            "`docs/glossary.md`",
            "`make dashboard`",
        ):
            self.assertIn(committed, section)

    def test_image_checks_verify_the_served_dashboard_and_binary(self) -> None:
        for name in ("container-smoke.py", "arm-image-smoke.py"):
            with self.subTest(script=name):
                text = (ROOT / "tests" / name).read_text(encoding="utf-8")
                self.assertIn("check_served_dashboard", text)
                self.assertIn("PLACEHOLDER_MARKER", text)
                self.assertIn("/usr/local/bin/aegis-waf", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
