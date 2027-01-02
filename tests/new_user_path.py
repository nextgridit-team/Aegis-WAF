#!/usr/bin/env python3
"""Run the whole path a new user takes, automatically, on a fresh and empty Docker.

This is the executable half of issue #1297. Every command is read from the
guides (`README.md`, `docs/getting-started.md`, `docs/updating.md`) at run
time, so a guide that is out of date fails the run:

  1. the one-line install with `latest`, with `--version stable` and with the
     version tag the guides name, each on an empty Docker;
  2. the first start in a browser (`tests/new_user_path.cjs`): the setup code,
     the first certificate and application, an ordinary request answered and
     the README's marked test request getting the block page after Start
     blocking;
  3. stop and start again, the update command the installer printed, the
     guide's backup command, a restore with the original keys, and the guide's
     removal;
  4. no ERROR or WARN line in the application and database logs of the fresh
     `latest` installation; the published `stable` and version-tag images are
     fixed artifacts this pull request cannot change, so only `latest` is
     checked for log noise.

Usage:
  python3 tests/new_user_path.py [--report FILE] [--http-port N]
      [--https-port N] [--management-port N]

Prerequisites: Docker with Compose v2, `curl`, `openssl`, Node 22 with the
browser test dependencies (`npm --prefix tests ci`), network access to
raw.githubusercontent.com, api.github.com and ghcr.io, a private IPv4 address
on this computer, and an empty Docker: no Aegis containers, volumes or
networks, and no Aegis image tag or `postgres:18-alpine` left from an earlier
run (the harness removes those two images before every installation so each
install downloads them, like a new computer). Everything it creates is removed
on exit. Exit status 0 means every check passed, 1 a failed check and 2 a
usage error. No workflow runs it yet; the pull request for #1297 proposes one.
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import test_networks

ROOT = Path(__file__).resolve().parents[1]
BROWSER_SCRIPT = ROOT / "tests" / "new_user_path.cjs"
IMAGE = "ghcr.io/nextgridit-team/aegis-waf"
POSTGRES_IMAGE = "postgres:18-alpine"
UPSTREAM_IMAGE = "node:22-alpine"
UPSTREAM_BODY = "New user path synthetic upstream"
HOSTNAME = "welcome.example.com"
ADMIN_USERNAME = "admin"
INSTALL_PROJECT = "aegis-waf"
INSTALL_VOLUME = INSTALL_PROJECT + "_postgres"
INSTALL_NETWORK = INSTALL_PROJECT + "_default"
ARTIFACTS = Path(os.environ.get("NEW_USER_PATH_ARTIFACTS", "/tmp/aegis-new-user-path"))
SSL_CONTEXT = ssl._create_unverified_context()
SH_BLOCK = re.compile(r"^```sh\n(.*?)^```", re.MULTILINE | re.DOTALL)
DASHBOARD = re.compile(r"Dashboard:\s+(https?)://(\[[^\]]+\]|[^:/]+):(\d+)/")
SETUP_CODE = re.compile(r"^Setup code:\s+(\S+)\s*$", re.MULTILINE)
PRINTED_UPDATE = re.compile(r"To update Aegis to the newest build of this tag, run:\s*\n\s*(.+)")
DUMP_TARGET = re.compile(r">\s*([A-Za-z0-9_.-]+)\s*$")
WARN_OR_ERROR = frozenset({"WARN", "WARNING", "ERROR"})
NON_JSON_PROBLEM = re.compile(r"(^|\s)(ERROR|WARN|WARNING)(\s|:)")
DB_SEVERITY = re.compile(r"\b(ERROR|WARNING|FATAL):\s")

USAGE = """Run the whole path a new user takes, on a fresh and empty Docker.

Usage:
  python3 tests/new_user_path.py [options]

Options:
  --report <file>            Also write the JSON report to this file.
  --http-port <port>         Host port for web traffic (default: 80).
  --https-port <port>        Host port for secure web traffic (default: 443).
  --management-port <port>   Host port for the dashboard (default: 9090).
  -h, --help                 Show this help and exit.

The commands come from README.md, docs/getting-started.md and docs/updating.md.
Needs Docker with Compose v2, curl, openssl, Node with `npm --prefix tests ci`,
network access to GitHub and ghcr.io, a private IPv4 address and an empty Docker.
Example:
  python3 tests/new_user_path.py --report /tmp/aegis-new-user-path.json
"""


class UsageError(Exception):
    """A command-line option the harness cannot accept."""


@dataclass(frozen=True)
class Ports:
    """Host ports the installation publishes, defaulting to the guides' 80, 443 and 9090."""

    http: int = 80
    https: int = 443
    management: int = 9090

    def overrides(self) -> list[str]:
        """Return the guide's port options for every port that is not the default."""
        pairs = (("--http-port", self.http, 80), ("--https-port", self.https, 443), ("--management-port", self.management, 9090))
        arguments: list[str] = []
        for option, value, default in pairs:
            if value != default:
                arguments.extend([option, str(value)])
        return arguments


@dataclass(frozen=True)
class Options:
    """The harness command line."""

    ports: Ports = field(default_factory=Ports)
    report: str = ""


@dataclass(frozen=True)
class GuideCommands:
    """The commands and option values taken from the guides themselves."""

    install: str
    install_piped: str
    version_stable: str
    version_tag: str
    update: str
    stop: str
    start: str
    backup: str
    remove: str
    test_request: str


@dataclass
class Installation:
    """One installation made by running a guide's one-line install command."""

    version: str
    home: Path
    directory: Path
    scheme: str
    host: str
    port: int
    setup_code: str
    output: str
    ports: Ports
    network_override: Path = Path()

    def base_url(self) -> str:
        """Return the dashboard address the installer printed."""
        return f"{self.scheme}://{self.host}:{self.port}"


@dataclass
class RunContext:
    """What every step of one run shares."""

    commands: GuideCommands
    ports: Ports
    password: str
    address: str
    scratch: Path
    checks: list[dict[str, str]] = field(default_factory=list)
    upstream_name: str = ""
    touched_docker: bool = False


def shell_blocks(markdown: str) -> list[str]:
    """Return the fenced sh code blocks in a Markdown text, without the fence lines."""
    return [match.strip("\n") for match in SH_BLOCK.findall(markdown)]


def select_block(markdown: str, needle: str, source: str, forbidden: str = "") -> str:
    """Return the single distinct sh block that contains needle and not forbidden."""
    found: list[str] = []
    for block in shell_blocks(markdown):
        if needle not in block or (forbidden and forbidden in block):
            continue
        if block not in found:
            found.append(block)
    if len(found) != 1:
        raise AssertionError(f"{source}: expected one shell block naming {needle!r}, found {len(found)}")
    return found[0]


def compose_part(command: str) -> str:
    """Return the docker compose part of a guide command, without a leading cd."""
    head, separator, tail = command.strip().partition("&&")
    return tail.strip() if separator else head.strip()


def _guide_text(root: Path, relative: str) -> str:
    """Read one guide from the repository root and fail when it is missing."""
    path = root / relative
    if not path.is_file():
        raise AssertionError(f"the guide {relative} is missing")
    return path.read_text(encoding="utf-8")


def _install_command(readme: str, getting_started: str) -> str:
    """Return the one-line install command the README and getting-started both show."""
    from_readme = select_block(readme, "install.sh | sh", "README.md", "--target")
    from_guide = select_block(getting_started, "install.sh | sh", "docs/getting-started.md", "--target")
    if from_readme != from_guide:
        raise AssertionError("README.md and docs/getting-started.md show different one-line install commands")
    return from_readme


def _piped_install(getting_started: str) -> str:
    """Return the guide's one-line install with its piped argument form, through `| sh -s --`."""
    cluster = select_block(getting_started, "install.sh | sh -s -- --target kubernetes", "docs/getting-started.md")
    plain = select_block(getting_started, "install.sh | sh", "docs/getting-started.md", "--target")
    head, separator, _ = cluster.partition("| sh -s --")
    if not separator or head.strip() != plain.partition("| sh")[0].strip():
        raise AssertionError("docs/getting-started.md: the piped install form no longer matches the one-line install")
    return f"{head.strip()} | sh -s --"


def _assert_documented_options(getting_started: str) -> None:
    """Check that the option table in getting-started names every option the harness passes."""
    for option in ("--version <tag>", "--http-port <port>", "--https-port <port>", "--management-port <port>"):
        if option not in getting_started:
            raise AssertionError(f"docs/getting-started.md no longer documents the {option} option")


def _version_stable(getting_started: str) -> str:
    """Return the --version value the guide gives for the newest finished release."""
    match = re.search(r"`--version (stable)`", getting_started)
    if match is None:
        raise AssertionError("docs/getting-started.md no longer names `--version stable`")
    return match.group(1)


def _version_tag(readme: str, getting_started: str) -> str:
    """Return the example version tag the guides name for --version."""
    match = re.search(r"`--version (v\d[0-9A-Za-z.\-]*)`", readme)
    if match is None:
        raise AssertionError("README.md no longer names an example version tag for `--version`")
    tag = match.group(1)
    if f"`{tag}`" not in getting_started:
        raise AssertionError(f"docs/getting-started.md does not name the README's example version tag {tag}")
    return tag


def _update_command(getting_started: str, updating: str) -> str:
    """Return the update command the guides give for a script installation."""
    needle = "cd ~/aegis-waf && docker compose up -d --pull always"
    from_guide = select_block(getting_started, needle, "docs/getting-started.md")
    from_updating = select_block(updating, needle, "docs/updating.md")
    if compose_part(from_guide) != compose_part(from_updating):
        raise AssertionError("docs/updating.md and docs/getting-started.md give different update commands")
    return from_guide


def _stop_command(getting_started: str) -> str:
    """Return the guide's stop command that keeps the database volume and keys."""
    return select_block(getting_started, "docker compose down", "docs/getting-started.md", "down -v")


def _start_again(readme: str) -> str:
    """Return the guide's command that starts the compose stack again."""
    return select_block(readme, "docker compose up -d --wait", "README.md", "HTTP_PUBLISH")


def _backup_command(updating: str, getting_started: str) -> str:
    """Return the guides' database backup command."""
    from_updating = select_block(updating, "pg_dump", "docs/updating.md")
    from_guide = select_block(getting_started, "pg_dump", "docs/getting-started.md")
    if from_updating != from_guide:
        raise AssertionError("docs/getting-started.md and docs/updating.md give different backup commands")
    return from_updating


def _remove_all(getting_started: str) -> str:
    """Return the guide's command that removes Aegis and its data."""
    return select_block(getting_started, "rm -rf ~/aegis-waf", "docs/getting-started.md")


def _test_request(readme: str) -> str:
    """Return the marked test request query the README tells a new user to send."""
    match = re.search(r"`(\?test=[^`]+)`", readme)
    if match is None:
        raise AssertionError("README.md no longer names the marked test request `?test=...`")
    return match.group(1)


def read_guide_commands(root: Path) -> GuideCommands:
    """Read the new user's commands from the guides at root; fail when a guide drifted."""
    readme = _guide_text(root, "README.md")
    getting_started = _guide_text(root, "docs/getting-started.md")
    updating = _guide_text(root, "docs/updating.md")
    _assert_documented_options(getting_started)
    return GuideCommands(
        install=_install_command(readme, getting_started),
        install_piped=_piped_install(getting_started),
        version_stable=_version_stable(getting_started),
        version_tag=_version_tag(readme, getting_started),
        update=_update_command(getting_started, updating),
        stop=_stop_command(getting_started),
        start=_start_again(readme),
        backup=_backup_command(updating, getting_started),
        remove=_remove_all(getting_started),
        test_request=_test_request(readme),
    )


def install_command_for(commands: GuideCommands, version: str, ports: Ports) -> str:
    """Return the guide's install command for one version, adding only guide options."""
    arguments: list[str] = []
    if version != "latest":
        arguments.extend(["--version", version])
    arguments.extend(ports.overrides())
    if not arguments:
        return commands.install
    return f"{commands.install_piped} {' '.join(arguments)}"


def dump_name(backup_command: str) -> str:
    """Return the dump file name the guide's backup command redirects to."""
    match = DUMP_TARGET.search(backup_command.strip())
    if match is None:
        raise AssertionError(f"the guide's backup command names no output file: {backup_command!r}")
    return match.group(1)


def run(command: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    """Run a command without a terminal and return its result."""
    return subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)


def checked(command: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    """Run a command and fail with its output when it exits nonzero."""
    result = run(command, cwd=cwd, env=env, timeout=timeout)
    if result.returncode != 0:
        output = (result.stdout + result.stderr).strip()
        raise AssertionError(f"command failed ({result.returncode}): {' '.join(command)}\n{output[-1500:]}")
    return result


def docker(*arguments: str, cwd: Path | None = None, timeout: int = 300) -> str:
    """Run one docker command and return its trimmed stdout."""
    return checked(["docker", *arguments], cwd=cwd, timeout=timeout).stdout.strip()


def dashboard_from_output(output: str) -> tuple[str, str, str]:
    """Return the dashboard scheme, host and port the installer printed."""
    match = DASHBOARD.search(output)
    if match is None:
        raise AssertionError("the install output has no Dashboard address")
    return match.group(1), match.group(2), match.group(3)


def redact_setup_code(text: str) -> str:
    """Remove the setup code from captured installer output before it is reported."""
    return re.sub(r"Setup code:\s+\S+", "Setup code: ***", text)


def setup_code_from_output(output: str, directory: Path) -> str:
    """Return the printed setup code after checking it matches secrets/bootstrap_secret."""
    match = SETUP_CODE.search(output)
    secret_file = directory / "secrets" / "bootstrap_secret"
    if match is None or not secret_file.is_file():
        raise AssertionError("the install output or the secrets folder has no setup code")
    printed = match.group(1)
    stored = secret_file.read_text(encoding="utf-8").strip()
    if printed != stored:
        raise AssertionError("the printed setup code differs from secrets/bootstrap_secret")
    return printed


def printed_update_command(output: str) -> str:
    """Return the update command the installer printed."""
    match = PRINTED_UPDATE.search(output)
    if match is None:
        raise AssertionError("the install output has no update command")
    return match.group(1).strip()


def marked_request_path(query: str) -> str:
    """Return the README's marked test request as a request path."""
    name, separator, value = query.partition("=")
    if not query.startswith("?") or not separator:
        raise AssertionError(f"the README test request is not a query: {query!r}")
    return f"/{name}={urllib.parse.quote(value, safe='()')}"


def record_level(line: str) -> str:
    """Return the slog level of one JSON application log line, or an empty string for other lines."""
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return ""
    if not isinstance(record, dict):
        return ""
    return str(record.get("level", "")).upper()


def app_log_problems(log_text: str) -> list[str]:
    """Return every application log line that records a WARN or ERROR level."""
    problems: list[str] = []
    for line in log_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            if record_level(stripped) in WARN_OR_ERROR:
                problems.append(stripped[:300])
        elif NON_JSON_PROBLEM.search(stripped):
            problems.append(stripped[:300])
    return problems


def db_log_problems(log_text: str) -> list[str]:
    """Return every PostgreSQL log line that reports an ERROR, WARNING or FATAL severity."""
    return [line.strip()[:300] for line in log_text.splitlines() if DB_SEVERITY.search(line)]


def service_logs(directory: Path, service: str) -> str:
    """Return one service's log text from the deployment folder."""
    result = checked(["docker", "compose", "logs", "--no-color", "--no-log-prefix", service], cwd=directory, timeout=120)
    return result.stdout


def assert_clean_logs(directory: Path) -> None:
    """Fail when a fresh installation's application or database log holds an ERROR or WARN line."""
    problems = [f"app: {line}" for line in app_log_problems(service_logs(directory, "app"))]
    problems += [f"db: {line}" for line in db_log_problems(service_logs(directory, "db"))]
    if problems:
        raise AssertionError("the fresh installation log has ERROR or WARN lines:\n" + "\n".join(problems[:20]))


def aegis_image(version: str) -> str:
    """Return the image reference the install writes into .env for one version."""
    return f"{IMAGE}:{version}"


def read_env_value(path: Path, key: str) -> str:
    """Return one value from a .env file, or an empty string when the key is absent."""
    for line in path.read_text(encoding="utf-8").splitlines():
        name, separator, value = line.partition("=")
        if separator and name.strip() == key:
            return value.strip()
    return ""


def volume_exists(name: str) -> bool:
    """Return whether Docker holds a volume with this name."""
    return run(["docker", "volume", "inspect", name], timeout=60).returncode == 0


def network_exists(name: str) -> bool:
    """Return whether Docker holds a network with this name."""
    return run(["docker", "network", "inspect", name], timeout=60).returncode == 0


def project_containers() -> str:
    """Return the containers of the install's compose project, running or stopped."""
    return docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={INSTALL_PROJECT}")


def prepare_empty_docker(version: str) -> None:
    """Require an empty Docker for one installation and drop the images it downloads."""
    containers = project_containers()
    if containers:
        raise AssertionError(f"Docker is not empty: Aegis containers exist ({containers.split()[:5]}); stop that installation first")
    if volume_exists(INSTALL_VOLUME):
        raise AssertionError(f"Docker is not empty: the volume {INSTALL_VOLUME} exists; remove it first")
    if network_exists(INSTALL_NETWORK):
        raise AssertionError(f"Docker is not empty: the network {INSTALL_NETWORK} exists; run docker network rm {INSTALL_NETWORK}")
    for reference in (aegis_image(version), POSTGRES_IMAGE):
        removal = run(["docker", "image", "rm", reference], timeout=120)
        if removal.returncode == 0:
            print(f"[new-user-path] empty Docker: removed {reference}", flush=True)
        elif "No such image" not in removal.stderr:
            raise AssertionError(f"Docker is not empty: could not remove {reference}: {removal.stderr.strip()[-300:]}")


def ensure_image(reference: str) -> None:
    """Pull a fixture image when it is not present locally."""
    if run(["docker", "image", "inspect", reference], timeout=60).returncode == 0:
        return
    docker("pull", reference, timeout=600)


def app_container(directory: Path) -> str:
    """Return the id of the running app container of the deployment."""
    result = checked(["docker", "compose", "ps", "-q", "app"], cwd=directory, timeout=60)
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        raise AssertionError("the app container is not running")
    return lines[0]


def assert_healthy(directory: Path) -> None:
    """Fail unless the app container is healthy."""
    health = docker("inspect", "--format", "{{.State.Health.Status}}", app_container(directory))
    if health != "healthy":
        raise AssertionError(f"the app container is {health}, not healthy")


def new_opener() -> urllib.request.OpenerDirector:
    """Return a cookie-keeping opener that accepts the self-signed management certificate."""
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=SSL_CONTEXT),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )


def api_call(opener: urllib.request.OpenerDirector, method: str, url: str, payload: dict[str, object] | None = None, csrf: str = "") -> tuple[int, str]:
    """Send one management API request and return its status and body."""
    headers = {"X-Requested-With": "aegis-waf"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if csrf:
        headers["X-CSRF-Token"] = csrf
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(request, timeout=30) as response:
            return response.getcode(), response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def api_login(base: str, password: str) -> urllib.request.OpenerDirector:
    """Sign in as the created administrator and return the signed-in opener."""
    opener = new_opener()
    status, body = api_call(opener, "POST", base + "/api/login", {"username": ADMIN_USERNAME, "password": password})
    if status != 200:
        raise AssertionError(f"sign-in answered {status}: {body[:300]}")
    return opener


def eventually(probe: Callable[[], bool], description: str, timeout: float = 90) -> None:
    """Wait until probe returns true, or fail naming what was waited for."""
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            if probe():
                return
        except (AssertionError, OSError, urllib.error.URLError, json.JSONDecodeError) as error:
            last = str(error)
        time.sleep(0.5)
    raise AssertionError(f"{description} did not happen within {timeout:.0f}s: {last}")


def proxy_status(ports: Ports, path: str) -> tuple[int, str]:
    """Send one visitor request to the HTTP listener with the application's host name."""
    request = urllib.request.Request(
        f"http://127.0.0.1:{ports.http}{path}",
        headers={"Host": HOSTNAME, "User-Agent": "Aegis-new-user-path"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.getcode(), response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def wait_until_answered(ports: Ports) -> None:
    """Wait until an ordinary request is answered by the upstream application."""

    def probe() -> bool:
        status, body = proxy_status(ports, "/")
        return status == 200 and UPSTREAM_BODY in body

    eventually(probe, "an ordinary request answered by the upstream")


def wait_until_blocked(ports: Ports, path: str) -> None:
    """Wait until the marked test request receives the Aegis block page."""

    def probe() -> bool:
        status, body = proxy_status(ports, path)
        return status == 403 and "Request ID:" in body

    eventually(probe, "the marked test request answered with the block page")


def wait_until_signed_in(installation: Installation, password: str) -> None:
    """Wait until the created administrator can sign in and still sees the first application."""

    def probe() -> bool:
        opener = api_login(installation.base_url(), password)
        status, body = api_call(opener, "GET", installation.base_url() + "/api/sites")
        return status == 200 and HOSTNAME in body

    eventually(probe, "the created administrator signs in and sees the first application")


def wait_for_dashboard_page(installation: Installation) -> None:
    """Wait until the printed dashboard address answers with the setup page."""
    opener = new_opener()

    def probe() -> bool:
        status, page = api_call(opener, "GET", installation.base_url() + "/")
        return status == 200 and "<html" in page.lower()

    eventually(probe, f"the dashboard at {installation.base_url()} answers the setup page")


def _is_private(address: str) -> bool:
    """Return whether an IPv4 address is in a private range."""
    parts = address.split(".")
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        return False
    first, second = int(parts[0]), int(parts[1])
    return first == 10 or (first == 172 and 16 <= second <= 31) or (first == 192 and second == 168)


def private_ipv4() -> str:
    """Return this computer's private IPv4 address, failing when it has none."""
    result = run(["ip", "-4", "-o", "addr", "show", "scope", "global"], timeout=10)
    if result.returncode != 0:
        raise AssertionError("ip -4 addr failed; the new-user path runs on Linux")
    for line in result.stdout.splitlines():
        parts = line.split()
        if "inet" in parts:
            address = parts[parts.index("inet") + 1].split("/")[0]
            if _is_private(address):
                return address
    raise AssertionError("no private IPv4 address found; the dashboard and upstream fixtures need one")


def free_port(address: str) -> int:
    """Return one free TCP port on a local address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((address, 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def prepare_certificate(directory: Path, hostname: str) -> tuple[Path, Path]:
    """Create a self-signed certificate for the example domain and return its files."""
    certificate = directory / "certificate.pem"
    key = directory / "certificate.key"
    result = run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(certificate), "-days", "2",
            "-subj", f"/CN={hostname}",
            "-addext", f"subjectAltName=DNS:{hostname}",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
            "-addext", "extendedKeyUsage=serverAuth",
        ],
        timeout=120,
    )
    if result.returncode != 0:
        raise AssertionError(f"openssl could not create the certificate: {result.stderr[-400:]}")
    return certificate, key


def wait_for_upstream(url: str) -> None:
    """Wait until the synthetic upstream answers an ordinary request."""
    deadline = time.monotonic() + 60
    last = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url + "/", timeout=5) as response:
                if response.getcode() == 200 and UPSTREAM_BODY.encode() in response.read():
                    return
        except OSError as error:
            last = str(error)
        time.sleep(0.5)
    raise AssertionError(f"the synthetic upstream did not answer: {last}")


def start_upstream(address: str) -> tuple[str, str]:
    """Start a synthetic application container on a free private port and return its name and URL."""
    ensure_image(UPSTREAM_IMAGE)
    port = free_port(address)
    name = "aegis-new-user-path-upstream-" + secrets.token_hex(4)
    script = f"require('http').createServer((req,res)=>{{res.setHeader('Content-Type','text/html');res.end({json.dumps(UPSTREAM_BODY)})}}).listen(8000,'0.0.0.0')"
    docker("run", "-d", "--name", name, "--pull", "never", "-p", f"{address}:{port}:8000", UPSTREAM_IMAGE, "node", "-e", script)
    url = f"http://{address}:{port}"
    wait_for_upstream(url)
    return name, url


def directory_snapshot(directory: Path) -> dict[str, tuple[str, int, str]]:
    """Return every path, mode and file hash of a deployment folder."""
    items: dict[str, tuple[str, int, str]] = {}
    for path in sorted(directory.rglob("*")):
        relative = str(path.relative_to(directory))
        mode = stat.S_IMODE(path.stat().st_mode)
        kind, digest = ("file", hashlib.sha256(path.read_bytes()).hexdigest()) if path.is_file() else ("dir", "")
        items[relative] = (kind, mode, digest)
    return items


def _compose_files(version: str) -> tuple[str, ...]:
    """Return the shipped Compose files an installation of one version uses."""
    files = ["compose.yaml"]
    if version == "latest":
        files.append("compose.management-tls.yaml")
    return tuple(files)


def _home_env(context: RunContext, installation: Installation) -> dict[str, str]:
    """Return the environment that makes the guides' ~ the installation's temporary home."""
    environment = dict(os.environ, HOME=str(installation.home), TMPDIR=str(context.scratch))
    if installation.network_override != Path():
        environment = test_networks.compose_environment(
            environment, installation.network_override, *_compose_files(installation.version))
    return environment


def _env_for_home(context: RunContext, home: Path, version: str, network: Path) -> dict[str, str]:
    """Return the environment for a temporary home before its installation row exists."""
    environment = dict(os.environ, HOME=str(home), TMPDIR=str(context.scratch))
    return test_networks.compose_environment(
        environment, network, *_compose_files(version))


def install_fresh(context: RunContext, version: str) -> Installation:
    """Run the guide's one-line install command for one version on an empty Docker."""
    prepare_empty_docker(version)
    context.touched_docker = True
    home = context.scratch / f"home-{version}"
    home.mkdir(parents=True, exist_ok=True)
    network = test_networks.ComposeNetwork(INSTALL_PROJECT, home, filename=f"network-{version}.json")
    command = install_command_for(context.commands, version, context.ports)
    print(f"[new-user-path] installing {version}: {command}", flush=True)
    result = run(["/bin/sh", "-c", command], cwd=home,
                 env=_env_for_home(context, home, version, network.path), timeout=1800)
    output = result.stdout + result.stderr
    if result.returncode != 0:
        raise AssertionError(f"the one-line install for {version} failed ({result.returncode}):\n{redact_setup_code(output)[-2000:]}")
    directory = home / "aegis-waf"
    if not directory.is_dir():
        raise AssertionError(f"the install folder {directory.name} is missing after the install")
    scheme, host, port = dashboard_from_output(output)
    setup_code = setup_code_from_output(output, directory)
    image = read_env_value(directory / ".env", "AEGIS_IMAGE")
    if image != aegis_image(version):
        raise AssertionError(f"the installation uses image {image}, expected {aegis_image(version)}")
    assert_healthy(directory)
    return Installation(version, home, directory, scheme, host, int(port), setup_code, output,
                        context.ports, network.path)


def assert_documented_dashboard(installation: Installation) -> None:
    """Check the dashboard address against what docs/getting-started.md says the version installs with."""
    if installation.version == "latest":
        if installation.scheme != "https" or not _is_private(installation.host):
            raise AssertionError(f"latest installed the dashboard on {installation.scheme}://{installation.host}:{installation.port}, expected HTTPS on a private network address")
        if "certificate warning" not in installation.output:
            raise AssertionError("the install output does not mention the certificate warning the guide describes")
        return
    if installation.scheme != "http" or installation.host != "localhost":
        raise AssertionError(f"{installation.version} installed the dashboard on {installation.scheme}://{installation.host}:{installation.port}, expected http://localhost as the guide says")
    if f"http://localhost:{installation.port}/" not in installation.output or "ssh -L" not in installation.output:
        raise AssertionError(f"{installation.version} did not print the localhost dashboard and tunnel command the guide describes")


def run_browser_flow(context: RunContext, installation: Installation, upstream_url: str, certificate: tuple[Path, Path]) -> list[str]:
    """Drive the first start in a browser and return the checks it passed."""
    certificate_path, key_path = certificate
    report_file = context.scratch / "browser-report.json"
    env = dict(os.environ)
    env.update(
        {
            "NUP_BASE_URL": installation.base_url() + "/",
            "NUP_SETUP_CODE": installation.setup_code,
            "NUP_USERNAME": ADMIN_USERNAME,
            "NUP_PASSWORD": context.password,
            "NUP_HOSTNAME": HOSTNAME,
            "NUP_UPSTREAM_URL": upstream_url,
            "NUP_UPSTREAM_BODY": UPSTREAM_BODY,
            "NUP_CERT_FILE": str(certificate_path),
            "NUP_KEY_FILE": str(key_path),
            "NUP_HTTP_URL": f"http://127.0.0.1:{context.ports.http}",
            "NUP_TEST_PATH": marked_request_path(context.commands.test_request),
            "NUP_ARTIFACT_DIR": str(ARTIFACTS),
            "NUP_REPORT_FILE": str(report_file),
        }
    )
    print("[new-user-path] first start in a browser", flush=True)
    result = run(["node", str(BROWSER_SCRIPT)], cwd=ROOT, env=env, timeout=900)
    if result.returncode != 0:
        raise AssertionError(f"the browser first-start path failed ({result.returncode}):\n{(result.stdout + result.stderr)[-2000:]}")
    if not report_file.is_file():
        raise AssertionError("the browser first-start path wrote no report")
    return [str(name) for name in json.loads(report_file.read_text(encoding="utf-8")).get("checks", [])]


def _stop_keep_data(context: RunContext, installation: Installation, before: dict[str, tuple[str, int, str]]) -> None:
    """Stop the stack with the guide's command while keeping the volume and the keys."""
    result = run(["/bin/sh", "-c", context.commands.stop], cwd=installation.home, env=_home_env(context, installation), timeout=300)
    if result.returncode != 0:
        raise AssertionError(f"the guide's stop command failed: {(result.stdout + result.stderr)[-600:]}")
    if not installation.directory.is_dir() or directory_snapshot(installation.directory) != before:
        raise AssertionError("the stop command changed or removed the installation folder")
    if not volume_exists(INSTALL_VOLUME):
        raise AssertionError(f"the stop command removed the database volume {INSTALL_VOLUME}")
    if project_containers():
        raise AssertionError("the stop command left containers behind")


def _start_stack(context: RunContext, installation: Installation) -> None:
    """Start the deployment again with the guide's compose command."""
    result = run(["/bin/sh", "-c", context.commands.start], cwd=installation.directory, env=_home_env(context, installation), timeout=600)
    if result.returncode != 0:
        raise AssertionError(f"the guide's start command failed: {(result.stdout + result.stderr)[-600:]}")
    assert_healthy(installation.directory)


def restart_installation(context: RunContext, installation: Installation) -> None:
    """Stop the stack keeping its data, then start it again with the guide's commands."""
    before = directory_snapshot(installation.directory)
    _stop_keep_data(context, installation, before)
    _start_stack(context, installation)
    wait_until_signed_in(installation, context.password)
    wait_until_answered(context.ports)
    wait_until_blocked(context.ports, marked_request_path(context.commands.test_request))


def update_installation(context: RunContext, installation: Installation) -> str:
    """Run the update command the installer printed and check the data and files survived."""
    printed = printed_update_command(installation.output)
    guide = compose_part(context.commands.update)
    if compose_part(printed) != guide:
        raise AssertionError(f"the printed update command {printed!r} differs from the guide's {guide!r}")
    before = directory_snapshot(installation.directory)
    result = run(["/bin/sh", "-c", printed], cwd=installation.directory, env=_home_env(context, installation), timeout=1200)
    if result.returncode != 0:
        raise AssertionError(f"the printed update command failed: {(result.stdout + result.stderr)[-800:]}")
    if directory_snapshot(installation.directory) != before:
        raise AssertionError("the update command changed files in the installation folder")
    assert_healthy(installation.directory)
    wait_until_signed_in(installation, context.password)
    wait_until_answered(context.ports)
    wait_until_blocked(context.ports, marked_request_path(context.commands.test_request))
    return printed


def backup_database(context: RunContext, installation: Installation) -> Path:
    """Run the guide's backup command and return the dump it wrote."""
    result = run(["/bin/sh", "-c", context.commands.backup], cwd=installation.directory, env=_home_env(context, installation), timeout=300)
    if result.returncode != 0:
        raise AssertionError(f"the guide's backup command failed: {(result.stdout + result.stderr)[-600:]}")
    dump = installation.directory / dump_name(context.commands.backup)
    if not dump.is_file() or dump.stat().st_size == 0:
        raise AssertionError(f"the guide's backup command wrote no {dump.name}")
    mode = stat.S_IMODE(dump.stat().st_mode)
    if mode != 0o600:
        raise AssertionError(f"the backup {dump.name} is not private (mode {oct(mode)})")
    return dump


def _save_backup(context: RunContext, installation: Installation, name: str) -> Path:
    """Copy the deployment folder, keys and dump to the run's backup folder."""
    saved = context.scratch / "backup"
    if saved.exists():
        shutil.rmtree(saved)
    shutil.copytree(installation.directory, saved)
    if not (saved / name).is_file():
        raise AssertionError(f"the backup folder holds no {name}")
    return saved


def restore_database(context: RunContext, installation: Installation, name: str) -> None:
    """Start the database in the restored folder, load the backup and start the app."""
    env = _home_env(context, installation)
    started = run(["docker", "compose", "up", "-d", "--wait", "db"], cwd=installation.directory, env=env, timeout=600)
    if started.returncode != 0:
        raise AssertionError(f"starting the restored database failed: {(started.stdout + started.stderr)[-600:]}")
    command = f"docker compose exec -T db pg_restore -U aegis_waf -d aegis_waf --no-owner --exit-on-error < {name}"
    loaded = run(["/bin/sh", "-c", command], cwd=installation.directory, env=env, timeout=600)
    if loaded.returncode != 0:
        raise AssertionError(f"loading the backup failed: {(loaded.stdout + loaded.stderr)[-800:]}")
    _start_stack(context, installation)


def backup_and_restore(context: RunContext, installation: Installation) -> str:
    """Back up as the guide says, remove with the guide's command and restore with the original keys."""
    dump = backup_database(context, installation)
    saved = _save_backup(context, installation, dump.name)
    remove_installation(context, installation)
    shutil.copytree(saved, installation.directory)
    restore_database(context, installation, dump.name)
    wait_until_signed_in(installation, context.password)
    wait_until_answered(context.ports)
    wait_until_blocked(context.ports, marked_request_path(context.commands.test_request))
    return f"{dump.name}, {(saved / dump.name).stat().st_size} bytes"


def remove_installation(context: RunContext, installation: Installation) -> None:
    """Run the guide's removal command and check the folders, containers and data are gone."""
    result = run(["/bin/sh", "-c", context.commands.remove], cwd=installation.home, env=_home_env(context, installation), timeout=300)
    if result.returncode != 0:
        raise AssertionError(f"the guide's removal command failed: {(result.stdout + result.stderr)[-600:]}")
    if installation.directory.exists():
        raise AssertionError("the removal command left the installation folder behind")
    if project_containers():
        raise AssertionError("the removal command left containers behind")
    if volume_exists(INSTALL_VOLUME):
        raise AssertionError(f"the removal command left the database volume {INSTALL_VOLUME} behind")
    if network_exists(INSTALL_NETWORK):
        raise AssertionError(f"the removal command left the network {INSTALL_NETWORK} behind")


def record(context: RunContext, name: str, detail: str = "") -> None:
    """Record and print one passed check."""
    context.checks.append({"name": name, "detail": detail})
    print(f"[new-user-path] PASS: {name}" + (f" ({detail})" if detail else ""), flush=True)


def step_latest(context: RunContext) -> None:
    """Run the whole path on the latest build, including the browser first start."""
    installation = install_fresh(context, "latest")
    record(context, "one-line install with latest")
    assert_documented_dashboard(installation)
    record(context, "the latest dashboard is published on a private address over HTTPS")
    assert_clean_logs(installation.directory)
    record(context, "no ERROR or WARN line in the logs of the fresh installation")
    upstream_name, upstream_url = start_upstream(context.address)
    context.upstream_name = upstream_name
    certificate = prepare_certificate(context.scratch, HOSTNAME)
    for check in run_browser_flow(context, installation, upstream_url, certificate):
        record(context, "browser: " + check)
    restart_installation(context, installation)
    record(context, "stop and start again with the guide's commands keeps the data")
    printed = update_installation(context, installation)
    record(context, "the printed update command matches the guide and keeps the data", printed)
    record(context, "backup, removal and restore with the original keys", backup_and_restore(context, installation))
    remove_installation(context, installation)
    record(context, "remove Aegis and its data as the guide says")


def step_release(context: RunContext, version: str) -> None:
    """Install one other version the guide names, check it and remove it."""
    installation = install_fresh(context, version)
    record(context, f"one-line install with --version {version}")
    assert_documented_dashboard(installation)
    record(context, f"{version} keeps the dashboard on localhost and prints the tunnel command")
    wait_for_dashboard_page(installation)
    record(context, f"the {version} dashboard answers its setup page")
    remove_installation(context, installation)
    record(context, f"remove the {version} installation as the guide says")


def check_prerequisites() -> None:
    """Fail early when docker, compose, curl, openssl, node or the browser dependencies are missing."""
    for tool in ("docker", "curl", "openssl", "node"):
        if shutil.which(tool) is None:
            raise AssertionError(f"{tool} is required for the new-user path")
    if run(["docker", "compose", "version"], timeout=60).returncode != 0:
        raise AssertionError("Docker Compose v2 is required for the new-user path")
    info = run(["docker", "info"], timeout=60)
    if info.returncode != 0:
        raise AssertionError(f"the Docker daemon is not reachable: {info.stderr.strip()[-300:]}")
    if not (ROOT / "tests" / "node_modules" / "playwright").exists():
        raise AssertionError("the browser test dependencies are missing; run `npm --prefix tests ci` first")


def _cleanup_deployments(scratch: Path) -> None:
    """Take down every deployment folder the run left behind."""
    for directory in sorted(scratch.glob("home-*/aegis-waf")):
        if not (directory / "compose.yaml").is_file():
            continue
        result = run(["docker", "compose", "down", "-v", "--remove-orphans"], cwd=directory, timeout=300)
        if result.returncode != 0:
            print(f"[new-user-path] cleanup: docker compose down failed in {directory.name}: {result.stderr.strip()[-200:]}", file=sys.stderr)
    # Only the deployments this run installed under its scratch directory are
    # removed: the default project name aegis-waf is shared with every
    # installation on the host that uses the documented folder name.
    test_networks.cleanup_project(INSTALL_PROJECT, owner_root=scratch)


def _cleanup_upstream(name: str) -> None:
    """Remove the synthetic upstream container."""
    if not name:
        return
    result = run(["docker", "rm", "-f", name], timeout=120)
    if result.returncode != 0 and "No such container" not in result.stderr:
        print(f"[new-user-path] cleanup: could not remove {name}: {result.stderr.strip()[-200:]}", file=sys.stderr)


def _cleanup_volume() -> None:
    """Remove the install's database volume when a run left it behind."""
    if not volume_exists(INSTALL_VOLUME):
        return
    removal = run(["docker", "volume", "rm", INSTALL_VOLUME], timeout=60)
    if removal.returncode != 0:
        print(f"[new-user-path] cleanup: could not remove the database volume: {removal.stderr.strip()[-200:]}", file=sys.stderr)


def cleanup_run(context: RunContext) -> None:
    """Remove every container, volume, network and folder this run created."""
    _cleanup_deployments(context.scratch)
    _cleanup_upstream(context.upstream_name)
    if context.touched_docker:
        _cleanup_volume()
    shutil.rmtree(context.scratch, ignore_errors=True)


def build_report(context: RunContext) -> str:
    """Return the JSON report of one run."""
    payload = {
        "harness": "new_user_path",
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "command": "python3 tests/new_user_path.py",
        "passed": True,
        "installed_versions": ["latest", context.commands.version_stable, context.commands.version_tag],
        "checks": context.checks,
    }
    return json.dumps(payload, indent=2)


def _port(text: str, option: str) -> int:
    """Return a TCP port from an option value, refusing anything that is not 1-65535."""
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise UsageError(f"{option} needs a port number between 1 and 65535, got {text!r}")
    return int(text)


def parse_options(arguments: list[str]) -> Options:
    """Read the harness options; an unknown option or a bad port is a usage error."""
    if any(option in ("-h", "--help") for option in arguments):
        print(USAGE)
        raise SystemExit(0)
    values = {"--report": "", "--http-port": "80", "--https-port": "443", "--management-port": "9090"}
    remaining = list(arguments)
    while remaining:
        option = remaining.pop(0)
        if option not in values:
            raise UsageError(f"unknown option {option!r}")
        if not remaining:
            raise UsageError(f"{option} needs a value")
        values[option] = remaining.pop(0)
    ports = Ports(_port(values["--http-port"], "--http-port"), _port(values["--https-port"], "--https-port"), _port(values["--management-port"], "--management-port"))
    return Options(ports=ports, report=values["--report"])


def main(arguments: list[str]) -> int:
    """Run the whole new-user path and return 0 when every check passed."""
    options = parse_options(arguments)
    check_prerequisites()
    commands = read_guide_commands(ROOT)
    scratch = Path(tempfile.mkdtemp(prefix="aegis-new-user-path-"))
    context = RunContext(commands, options.ports, "new user path " + secrets.token_urlsafe(18), private_ipv4(), scratch)
    unregister = test_networks.register_cleanup(lambda: cleanup_run(context))
    try:
        step_latest(context)
        step_release(context, commands.version_stable)
        step_release(context, commands.version_tag)
    finally:
        unregister()
        cleanup_run(context)
    report = build_report(context)
    print(report)
    if options.report:
        Path(options.report).write_text(report + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        exit_status = main(sys.argv[1:])
    except UsageError as failure:
        print(f"new_user_path: {failure}\n", file=sys.stderr)
        print(USAGE, file=sys.stderr)
        exit_status = 2
    except (AssertionError, OSError, subprocess.SubprocessError, urllib.error.URLError, KeyError, ValueError) as failure:
        print(json.dumps({"harness": "new_user_path", "passed": False, "error": redact_setup_code(str(failure))}, indent=2))
        exit_status = 1
    sys.exit(exit_status)
