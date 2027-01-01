#!/usr/bin/env python3
"""Helpers that verify a running image serves the built dashboard.

A source copy carries a placeholder page and its stylesheet and serves them
until `make dashboard` generates the real dashboard files. A release image
must never carry or serve the placeholder, so the image checks
call these helpers on the console page, its content-hashed assets and the help
pages. Each check raises AssertionError naming the reason when the image is not
serving the generated dashboard.
"""
import re
import urllib.error
import urllib.request

PLACEHOLDER_MARKER = "aegis-dashboard-placeholder"
HASHED_ASSET = re.compile(r"/static/[0-9a-f]{16}/(?:app\.js|style\.css)")
FLAT_ASSET = re.compile(r'(?:src|href)="/(?:app\.js|style\.css)"')
MINIMUM_ASSET_BYTES = 512
APP_CONTAINER = 'id="app"'
HELP_HEADING = "Security settings, explained simply."
REQUEST_TIMEOUT_SECONDS = 10


def page_layout(html: str) -> str:
    """Return the console asset layout: "hashed", "flat" or "unknown".

    Release images built after the content-hashed layout change reference both
    assets under /static/<hash>/. Older release images reference /app.js and
    /style.css directly. Both are built pages; the strict check below still
    requires the content-hashed layout, and image checks leave the check out
    for an image that serves the older layout.
    """
    matches = HASHED_ASSET.findall(html)
    paths = {path.rsplit("/", 1)[1] for path in matches}
    if len(matches) == 2 and paths == {"app.js", "style.css"}:
        return "hashed"
    flat = set(FLAT_ASSET.findall(html))
    if 'src="/app.js"' in flat and 'href="/style.css"' in flat:
        return "flat"
    return "unknown"


def check_built_page(html: str) -> dict[str, str]:
    """Validate one served console page and return its hashed asset paths by name."""
    if PLACEHOLDER_MARKER in html:
        raise AssertionError("the management console serves the dashboard placeholder page")
    if APP_CONTAINER not in html:
        raise AssertionError("the console page has no application container")
    matches = HASHED_ASSET.findall(html)
    paths = {path.rsplit("/", 1)[1]: path for path in matches}
    if len(matches) != 2 or set(paths) != {"app.js", "style.css"}:
        raise AssertionError(f"the console page does not reference both hashed assets: {matches}")
    return paths


def check_built_asset(name: str, content: bytes) -> None:
    """Refuse the placeholder marker, an empty or tiny body, or a non-glossary help page."""
    if PLACEHOLDER_MARKER.encode() in content:
        raise AssertionError(f"{name} carries the dashboard placeholder marker")
    if len(content) < MINIMUM_ASSET_BYTES:
        raise AssertionError(
            f"{name} is too small to be a built dashboard file ({len(content)} bytes)"
        )
    if name == "help.html" and HELP_HEADING not in content.decode("utf-8", "replace"):
        raise AssertionError("help.html is not the generated glossary page")


def fetch_console_asset(port: int, path: str) -> bytes:
    """Fetch one path from the management console on a loopback port."""
    url = f"http://127.0.0.1:{port}{path}"
    try:
        with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            if response.status != 200:
                raise AssertionError(f"{path}: HTTP {response.status}")
            return response.read()
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        raise AssertionError(f"{path}: HTTP {status}") from error
    except urllib.error.URLError as error:
        raise AssertionError(f"{path}: {error}") from error


def check_served_dashboard(port: int) -> None:
    """Verify one running image serves the built dashboard, assets and help pages."""
    paths = check_built_page(fetch_console_asset(port, "/").decode("utf-8", "replace"))
    for name in ("app.js", "style.css"):
        check_built_asset(name, fetch_console_asset(port, paths[name]))
    for name in ("help.html", "help.css"):
        check_built_asset(name, fetch_console_asset(port, "/" + name))
