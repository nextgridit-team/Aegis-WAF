#!/usr/bin/env python3
"""Measure false alarms against real applications instead of invented requests.

Starts one well-known self-hosted application at a time in throwaway
containers on a closed-off network, drives ordinary everyday tasks in a real
browser (setup, sign in, write and save a page with pictures, tables and code,
upload files, search, change settings, comment, and use the application's own
interface for programs), and reports every request Aegis refuses or would
refuse in watch mode as a false alarm.

Each application runs twice with fresh data: once directly, without Aegis,
so a fault of the application itself is not counted, and then behind Aegis
with the default policy (the built-in Baseline protection, Observe, assigned
by default to new applications).  A task that already fails in the direct run
is excluded from the false-alarm count.  Every false alarm records the
application, the action, the rule and the part of the request it matched,
grouped by cause, and is written without secrets as a candidate legitimate
corpus entry.  One application runs after another with a memory cap per stack.
Everything the run creates is removed at the end.

Usage:
  python3 tests/real_applications.py --list
  python3 tests/real_applications.py --all --out /tmp/real-applications
  python3 tests/real_applications.py --app wordpress --app gitea

Prerequisites: Docker with Compose v2, Python 3, Node 22 with the browser test
dependencies (`npm --prefix tests ci`), and network access to pull the fixed
application images once.  `--image` or `--no-build` select the Aegis image as
with tests/efficacy.py.  This is a measurement tool, not a required check on
every pull request.
"""
from __future__ import annotations

import argparse
import http.cookiejar
import importlib.util
import json
import os
import secrets
import shutil
import socket
import ssl
import sys
import socketserver
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_applications_lib as lib  # noqa: E402  (local test helper module)
import test_networks  # noqa: E402  (shared test network helper)

DEPENDENCIES = ["real_applications_lib"]

DEFAULT_IMAGE = lib.AEGIS_IMAGE_DEFAULT
AEGIS_ADMIN = "real-apps-admin"
PROJECT_PREFIX = "aegis-realapps"


def positive_int(value: str) -> int:
    """Parse a positive integer CLI value."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser with documented options."""
    parser = argparse.ArgumentParser(
        prog="real_applications.py", usage="%(prog)s [--app NAME ... | --all] [options]",
        description=__doc__, epilog="Examples:\n  real_applications.py --list\n"
        "  real_applications.py --app wordpress --phase direct --out /tmp/ra\n"
        "  real_applications.py --all --save-recorded tests/efficacy/legit/real-applications.json",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--app", action="append", default=[], help="application name to measure (repeatable)")
    parser.add_argument("--all", action="store_true", help="measure every application, one after another")
    parser.add_argument("--list", action="store_true", help="list the applications and exit")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="Aegis image tag (built from this checkout unless --no-build)")
    parser.add_argument("--no-build", action="store_true", help="skip building the Aegis image")
    parser.add_argument("--out", default=".", help="directory for real-applications-report.json and .md")
    parser.add_argument("--phase", choices=("both", "direct", "behind"), default="both",
                        help="run the control run, the run behind Aegis, or both (default: both)")
    parser.add_argument("--timeout", type=positive_int, default=900,
                        help="seconds allowed for one application phase (default: %(default)s)")
    parser.add_argument("--artifacts", default="",
                        help="copy each run's raw browser records to this directory (outside the repository)")
    parser.add_argument("--save-recorded", default="",
                        help="save the recorded false-alarm requests, without secrets, into this legitimate "
                             "test-set file; existing entries are kept and only new ids are added")
    return parser


def load_applications() -> dict[str, Any]:
    """Load one application module per file under tests/real_applications/."""
    applications: dict[str, Any] = {}
    for path in sorted(lib.APPS_DIR.glob("*.py")):
        if path.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"real_app_{path.stem}", path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load application module {path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        applications[str(module.NAME)] = module
    return applications


@dataclass
class PhaseResult:
    """One browser run of an application: direct control or behind Aegis."""

    phase: str
    base_url: str
    tasks: list[dict[str, Any]]
    responses: int
    alarms: list[dict[str, Any]]
    browser_error: str = ""
    rows: list[dict[str, Any]] | None = None

    def failed_task_names(self) -> set[str]:
        """Return the names of tasks that failed in this phase."""
        return {str(task["name"]) for task in self.tasks if not task.get("ok")}


class Aegis:
    """Minimal management API client for one throwaway Aegis stack."""

    def __init__(self, port: int, bootstrap_secret: str) -> None:
        """Create the client for the management listener on 127.0.0.1:port."""
        self.base = f"http://127.0.0.1:{port}"
        self.bootstrap_secret = bootstrap_secret
        self.csrf = ""
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, path: str, method: str = "GET", body: Any = None, expected: int = 200) -> Any:
        """Send one management request and return the decoded JSON body."""
        request = urllib.request.Request(
            self.base + path, data=None if body is None else json.dumps(body).encode(), method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf", "X-CSRF-Token": self.csrf})
        try:
            response = self.opener.open(request, timeout=60)
        except urllib.error.HTTPError as error:
            raw = error.read()
            raise RuntimeError(f"Aegis {method} {path}: HTTP {error.code}, expected {expected}: {raw[:300]!r}") from None
        with response:
            raw = response.read()
            if response.status != expected:
                raise RuntimeError(f"Aegis {method} {path}: HTTP {response.status}, expected {expected}: {raw[:300]!r}")
            return json.loads(raw) if raw else {}

    def setup_and_login(self) -> None:
        """Create the first administrator and sign in."""
        password = secrets.token_urlsafe(24)
        self.call("/api/setup", "POST", {"username": AEGIS_ADMIN, "password": password,
                                         "secret": self.bootstrap_secret}, expected=201)
        login = self.call("/api/login", "POST", {"username": AEGIS_ADMIN, "password": password})
        self.csrf = str(login["csrf"])

    def create_site(self, host: str, upstream: str, certificate_id: int = 0) -> dict[str, Any]:
        """Create an application with the default policy and return it."""
        body: dict[str, Any] = {"name": host.split(".")[0], "hostnames": [host], "upstream": upstream,
                                "redirect_https": False, "preserve_host": True, "enabled": True}
        if certificate_id:
            body["certificate_id"] = certificate_id
        return self.call("/api/sites", "POST", body)

    def upload_certificate(self, host: str, cert: Path, key: Path) -> int:
        """Store a self-signed certificate for host and return its id."""
        created = self.call("/api/certificates", "POST", {
            "name": f"real-apps {host}", "chain_pem": cert.read_text(encoding="utf-8"),
            "private_key_pem": key.read_text(encoding="utf-8")})
        return int(created["id"])

    def access_rows(self, site_id: int, since: str) -> list[dict[str, Any]]:
        """Read every access-log row of one site since the given RFC3339 time."""
        collected: list[dict[str, Any]] = []
        cursor = ""
        for _ in range(400):
            query = f"?site_id={site_id}&limit=200&from={urllib.parse.quote(since, safe='')}"
            if cursor:
                query += "&cursor=" + urllib.parse.quote(cursor, safe="")
            page = self.call("/api/access-logs" + query)
            collected.extend(page.get("rows") or [])
            cursor = str(page.get("next_cursor") or "")
            if not cursor or not page.get("rows"):
                break
        return collected


def compose_overlay(module: Any, settings: lib.AppSettings, secrets_dir: Path,
                    image: str, phase: str) -> dict[str, Any]:
    """Build the computed compose override for one application phase."""
    services: dict[str, Any] = {}
    for name, service in module.services(settings).items():
        entry = dict(service)
        entry.setdefault("restart", "no")
        entry["networks"] = ["apps"]
        services[name] = entry
    overlay: dict[str, Any] = {"services": services, "secrets": {}, "volumes": dict(module.volumes()),
                               "networks": {"default": {}, "apps": {"internal": True}}}
    if phase == "behind":
        overlay["services"]["app"] = {"image": image, "pull_policy": "never", "networks": ["default", "apps"],
                                      "mem_limit": "1g"}
        overlay["services"]["db"] = {"mem_limit": "1g"}
        overlay["secrets"] = {name: {"file": str(secrets_dir / name)} for name in
                              ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")}
    return overlay


class ComposeProject:
    """One throwaway compose project built on the repository's compose.yaml."""

    def __init__(self, project: str, overlay_path: Path, environment: dict[str, str]) -> None:
        """Bind the project name, overlay file, network overrides and compose environment."""
        self.project = project
        self.network = test_networks.ComposeNetwork(project, overlay_path.parent)
        self.apps_network = test_networks.ComposeNetwork(
            project, overlay_path.parent,
            subnet=test_networks.pick_subnet(exclude={self.network.subnet}),
            network="apps", filename=f"network-{project}-apps.json")
        self.compose = ["docker", "compose", "-p", project, "-f", str(lib.ROOT / "compose.yaml"),
                        "-f", str(overlay_path), "-f", str(self.network.path), "-f", str(self.apps_network.path)]
        self.environment = {**os.environ, **environment}

    def call(self, *command: str, timeout: int = 300) -> str:
        """Run one compose command and return its stdout."""
        return lib.run(*self.compose, *command, env=self.environment, timeout=timeout).stdout

    def rewrite_networks(self) -> None:
        """Pick new subnets for both project networks and rewrite their overrides."""
        self.network.rewrite(exclude={self.apps_network.subnet})
        self.apps_network.rewrite(exclude={self.network.subnet})

    def up(self, services: list[str], timeout: int = 300) -> None:
        """Start the named services and wait until they are running, retrying another range on overlap."""
        def invoke() -> str:
            return self.call("up", "--no-build", "--wait", "--wait-timeout", str(min(timeout, 280)), *services,
                             timeout=timeout)
        test_networks.retry_on_overlap(invoke, self.rewrite_networks)

    def down(self) -> None:
        """Remove every container, network and volume this project created."""
        lib.try_run(*self.compose, "down", "--volumes", "--remove-orphans", env=self.environment, timeout=180)

    def container_ip(self, service: str) -> str:
        """Return the address of one running service on the closed-off network."""
        container = self.call("ps", "-q", service).strip().splitlines()[0]
        inspected = lib.docker("inspect", "-f",
                              "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", container)
        addresses = [item for item in inspected.stdout.split() if item]
        if not addresses:
            raise RuntimeError(f"service {service} has no address on the application network")
        return addresses[0]


class PortForward:
    """Forward one loopback port on this computer to a container on the closed-off network."""

    def __init__(self, listen_port: int, target_host: str, target_port: int) -> None:
        """Start forwarding 127.0.0.1:listen_port to target_host:target_port."""
        handler = self._handler(target_host, target_port)
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", listen_port), handler)
        self.server.allow_reuse_address = True
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @staticmethod
    def _handler(target_host: str, target_port: int) -> type[socketserver.BaseRequestHandler]:
        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                with socket.create_connection((target_host, target_port), timeout=30) as upstream:
                    readers = [threading.Thread(target=self._pipe, args=(self.request, upstream), daemon=True),
                               threading.Thread(target=self._pipe, args=(upstream, self.request), daemon=True)]
                    for reader in readers:
                        reader.start()
                    for reader in readers:
                        reader.join()

            @staticmethod
            def _pipe(source: socket.socket, sink: socket.socket) -> None:
                try:
                    for _ in range(1_000_000):
                        data = source.recv(65536)
                        if not data:
                            break
                        sink.sendall(data)
                except OSError:
                    return
                try:
                    sink.shutdown(socket.SHUT_WR)
                except OSError:
                    return
        return Handler

    def close(self) -> None:
        """Stop forwarding."""
        self.server.shutdown()
        self.server.server_close()


class RunContext:
    """Everything one application phase needs: its module, options and folders."""

    def __init__(self, module: Any, args: argparse.Namespace, run_dir: Path, secrets_dir: Path) -> None:
        """Bind the application module, command-line options and run folders."""
        self.module = module
        self.args = args
        self.run_dir = run_dir
        self.secrets_dir = secrets_dir


class BrowserRun:
    """How one browser scenario is launched and where its result is written."""

    def __init__(self, scenario: Path, base_url: str, out_file: Path, uploads: Path,
                 state: dict[str, str]) -> None:
        """Bind the scenario, address, result file, uploads and made-up state."""
        self.scenario = scenario
        self.base_url = base_url
        self.out_file = out_file
        self.uploads = uploads
        self.state = state
        self.host_resolve = ""
        self.api_base = ""
        self.api_host = ""
        self.secure_origin = ""


def run_browser(run: BrowserRun) -> dict[str, Any]:
    """Run one application scenario in a browser and return its recorded result."""
    state_file = run.out_file.with_suffix(".state.json")
    state_file.write_text(json.dumps(run.state), encoding="utf-8")
    command = ["node", str(lib.BROWSER_SCRIPT), f"--scenario={run.scenario}", f"--base-url={run.base_url}",
               f"--out={run.out_file}", f"--uploads={run.uploads}", f"--state={state_file}"]
    for flag, value in (("host-resolver", run.host_resolve), ("api-base", run.api_base),
                        ("api-host", run.api_host), ("secure-origin", run.secure_origin)):
        if value:
            command.append(f"--{flag}={value}")
    result = lib.try_run(*command, cwd=lib.ROOT / "tests", timeout=900)
    if not run.out_file.exists():
        raise RuntimeError(f"browser scenario wrote no result: {result.stdout[-1500:]}\n{result.stderr[-1500:]}")
    return json.loads(run.out_file.read_text(encoding="utf-8"))


def join_false_alarms(app_title: str, browser: dict[str, Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return every browser request Aegis refused or would refuse, with its row."""
    by_request = {str(row.get("request_id")): row for row in rows if row.get("request_id")}
    alarms = []
    for response in browser.get("responses") or []:
        row = by_request.get(str(response.get("request_id") or ""))
        if row is None or not lib.would_refuse(row):
            continue
        alarms.append(lib.false_alarm_entry(app_title, response, row))
    return alarms


def wait_for_rows(aegis: Aegis, site_id: int, since: str, wanted: set[str],
                  timeout: float = 60.0) -> list[dict[str, Any]]:
    """Poll the access log until every wanted request id has a row, else return what exists."""
    deadline = time.monotonic() + timeout
    rows: list[dict[str, Any]] = []
    for _ in range(40):
        rows = aegis.access_rows(site_id, since)
        seen = {str(row.get("request_id")) for row in rows}
        if wanted <= seen or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    return rows


def wait_application_ready(url: str, ready_path: str, timeout: float,
                           headers: dict[str, str] | None = None,
                           tls_context: ssl.SSLContext | None = None) -> None:
    """Wait until the application answers through the current path."""
    lib.wait_http(url + ready_path, timeout=timeout, headers=headers, tls_context=tls_context)


def direct_environment() -> dict[str, str]:
    """Return the compose publish-variable environment for the control run."""
    return {"HTTP_PUBLISH": "127.0.0.1:0", "HTTPS_PUBLISH": "127.0.0.1:0", "MANAGEMENT_PUBLISH": "127.0.0.1:0"}


def behind_environment(http_port: int, https_port: int, management_port: int) -> dict[str, str]:
    """Return the compose publish-variable environment for the behind-Aegis run."""
    return {"HTTP_PUBLISH": f"127.0.0.1:{http_port}", "HTTPS_PUBLISH": f"127.0.0.1:{https_port}",
            "MANAGEMENT_PUBLISH": f"127.0.0.1:{management_port}"}


def run_direct(ctx: RunContext) -> PhaseResult:
    """Run one application's tasks directly, without Aegis (the control run)."""
    module, run_dir, timeout = ctx.module, ctx.run_dir, ctx.args.timeout
    uploads = lib.make_upload_dir(run_dir / "direct")
    port = lib.free_port()
    https = bool(getattr(module, "HTTPS", False))
    scheme = "https" if https else "http"
    state = lib.new_state()
    if https:
        cert, key = lib.generate_certificate("127.0.0.1", run_dir / "direct-tls")
        state.update({"tls_cert_file": str(cert), "tls_key_file": str(key)})
    settings = lib.AppSettings(f"{scheme}://127.0.0.1:{port}", "127.0.0.1", port, "direct", uploads, state)
    services = list(module.services(settings))
    overlay_path = run_dir / "direct-overlay.json"
    overlay_path.write_text(json.dumps(compose_overlay(module, settings, run_dir, "", "direct")), encoding="utf-8")
    project = ComposeProject(f"{PROJECT_PREFIX}-{module.NAME}-direct-{secrets.token_hex(3)}", overlay_path,
                             direct_environment())
    browser: dict[str, Any] = {}
    forward: PortForward | None = None
    try:
        project.up(services, timeout=min(timeout, 300))
        upstream = urllib.parse.urlsplit(str(module.UPSTREAM))
        forward = PortForward(port, project.container_ip("target"), int(upstream.port or 80))
        wait_application_ready(settings.base_url, str(module.READY_PATH), timeout,
                               tls_context=lib.unverified_tls_context() if https else None)
        run = BrowserRun(lib.APPS_DIR / module.SCENARIO, settings.base_url, run_dir / "direct.json", uploads, state)
        if getattr(module, "SECURE_ORIGIN", False):
            run.secure_origin = settings.base_url
        browser = run_browser(run)
    finally:
        if forward:
            forward.close()
        project.down()
    return PhaseResult("direct", settings.base_url, browser.get("tasks") or [], len(browser.get("responses") or []),
                       [], str(browser.get("error") or ""))


def _aegis_site(ctx: RunContext, settings: lib.AppSettings, scheme: str,
                management_port: int) -> tuple[Aegis, dict[str, Any]]:
    """Start the Aegis stack for one run and create the application with the default policy."""
    module = ctx.module
    bootstrap = (ctx.secrets_dir / "bootstrap_secret").read_text(encoding="utf-8").strip()
    aegis = Aegis(management_port, bootstrap)
    lib.wait_http(f"http://127.0.0.1:{management_port}/", timeout=120, statuses=(200, 302, 401, 404))
    aegis.setup_and_login()
    certificate_id = 0
    if scheme == "https":
        certificate_id = aegis.upload_certificate(str(module.HOST), Path(settings.value("tls_cert_file")),
                                                 Path(settings.value("tls_key_file")))
    site = aegis.create_site(str(module.HOST), str(module.UPSTREAM), certificate_id=certificate_id)
    return aegis, site


def _wait_target_ready(module: Any, project: ComposeProject, timeout: float) -> None:
    """Wait until the application container itself answers, before driving the browser."""
    upstream = urllib.parse.urlsplit(str(module.UPSTREAM))
    url = f"http://{project.container_ip('target')}:{int(upstream.port or 80)}"
    wait_application_ready(url, str(module.READY_PATH), timeout)


def _wait_behind_ready(module: Any, project: ComposeProject, settings: lib.AppSettings, timeout: float) -> None:
    """Wait for the application, Aegis route reload and, with HTTPS, the host certificate."""
    _wait_target_ready(module, project, timeout)
    if settings.base_url.startswith("https://"):
        lib.wait_tls(str(module.HOST), settings.port, timeout=min(timeout, 120))
        return
    lib.wait_http(f"http://127.0.0.1:{settings.port}{module.READY_PATH}", timeout=min(timeout, 120),
                  headers={"Host": str(module.HOST)})


def run_behind(ctx: RunContext) -> PhaseResult:
    """Run one application's tasks behind Aegis with the default policy."""
    module, run_dir, timeout = ctx.module, ctx.run_dir, ctx.args.timeout
    uploads = lib.make_upload_dir(run_dir / "behind")
    http_port, https_port, management_port = lib.free_port(), lib.free_port(), lib.free_port()
    host = str(module.HOST)
    scheme = "https" if getattr(module, "HTTPS", False) else "http"
    port = https_port if scheme == "https" else http_port
    base_url = f"{scheme}://{host}:{port}"
    cert, key = lib.generate_certificate(host, run_dir / "behind-tls")
    state = lib.new_state()
    state.update({"tls_cert_file": str(cert), "tls_key_file": str(key)})
    settings = lib.AppSettings(base_url, host, port, "behind", uploads, state)
    services = list(module.services(settings))
    overlay_path = run_dir / "behind-overlay.json"
    overlay_path.write_text(json.dumps(compose_overlay(module, settings, ctx.secrets_dir, ctx.args.image, "behind")),
                            encoding="utf-8")
    project = ComposeProject(f"{PROJECT_PREFIX}-{module.NAME}-behind-{secrets.token_hex(3)}", overlay_path,
                             behind_environment(http_port, https_port, management_port))
    alarms: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    browser: dict[str, Any] = {}
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 5))
    try:
        project.up(["db", "app", *services], timeout=min(timeout, 300))
        aegis, site = _aegis_site(ctx, settings, scheme, management_port)
        _wait_behind_ready(module, project, settings, timeout)
        run = BrowserRun(lib.APPS_DIR / module.SCENARIO, base_url, run_dir / "behind.json", uploads, state)
        run.host_resolve = f"MAP {host} 127.0.0.1"
        run.api_base = f"http://127.0.0.1:{http_port}"
        run.api_host = f"{host}:{http_port}"
        if getattr(module, "SECURE_ORIGIN", False):
            run.secure_origin = base_url
        browser = run_browser(run)
        wanted = {str(item.get("request_id")) for item in browser.get("responses") or [] if item.get("request_id")}
        rows = wait_for_rows(aegis, int(site["id"]), started, wanted)
        (run_dir / "behind-rows.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
        alarms = join_false_alarms(str(module.TITLE), browser, rows)
    finally:
        project.down()
    return PhaseResult("behind", base_url, browser.get("tasks") or [], len(browser.get("responses") or []),
                       alarms, str(browser.get("error") or ""), rows)


def summarize_phase(phase: PhaseResult) -> dict[str, Any]:
    """Return the report form of one phase."""
    return {"phase": phase.phase, "base_url": phase.base_url, "tasks": phase.tasks,
            "responses": phase.responses, "browser_error": phase.browser_error,
            "false_alarms": [lib.compact_alarm(alarm) for alarm in phase.alarms]}


def _copy_artifacts(args: argparse.Namespace, module: Any, run_dir: Path) -> None:
    """Copy one application's raw run files to the requested artifacts directory."""
    if not args.artifacts:
        return
    target = Path(args.artifacts) / str(module.NAME)
    target.mkdir(parents=True, exist_ok=True)
    for item in run_dir.glob("*"):
        if item.is_file() and not item.name.endswith(".state.json"):
            shutil.copyfile(item, target / item.name)


def _counted_alarms(direct: PhaseResult | None,
                    behind: PhaseResult | None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split behind-Aegis alarms into counted false alarms and control-failure exclusions."""
    control_failed = direct.failed_task_names() if direct else set()
    alarms = behind.alarms if behind else []
    counted = [alarm for alarm in alarms if alarm["action"] not in control_failed]
    excluded = [alarm for alarm in alarms if alarm["action"] in control_failed]
    return counted, excluded


def _run_phase(name: str, runner: Any, ctx: RunContext) -> PhaseResult:
    """Run one phase; record a startup failure instead of stopping the whole measurement."""
    try:
        return runner(ctx)
    except (RuntimeError, AssertionError, OSError, KeyError, ValueError) as error:
        print(f"ERROR: {ctx.module.TITLE} {name}: {type(error).__name__}: {error}", flush=True)
        return PhaseResult(name, "", [], 0, [], f"{type(error).__name__}: {error}")


def run_one_application(module: Any, args: argparse.Namespace, run_root: Path, secrets_dir: Path) -> dict[str, Any]:
    """Run both phases of one application and return its report entry."""
    run_dir = run_root / str(module.NAME)
    run_dir.mkdir(parents=True, exist_ok=True)
    print(f"RUN: {module.TITLE} ({module.NAME})", flush=True)
    ctx = RunContext(module, args, run_dir, secrets_dir)
    direct = _run_phase("direct", run_direct, ctx) if args.phase in ("both", "direct") else None
    behind = _run_phase("behind", run_behind, ctx) if args.phase in ("both", "behind") else None
    _copy_artifacts(args, module, run_dir)
    counted, excluded = _counted_alarms(direct, behind)
    entry: dict[str, Any] = {"name": module.NAME, "title": module.TITLE, "images": list(module.IMAGES),
                             "direct": summarize_phase(direct) if direct else None,
                             "behind": summarize_phase(behind) if behind else None,
                             "false_alarms": [lib.compact_alarm(alarm) for alarm in counted],
                             "excluded_control_failed": [lib.compact_alarm(alarm) for alarm in excluded],
                             "causes": lib.group_alarms(counted)}
    print(f"RESULT: {module.TITLE}: {len(counted)} false alarms in {len(entry['direct']['tasks']) if direct else 0} "
          f"control tasks, {len(behind.tasks) if behind else 0} behind-Aegis tasks", flush=True)
    return {"entry": entry, "alarms": counted}


def _phase_passed(phase: dict[str, Any] | None) -> tuple[int, int]:
    """Return (passed tasks, total tasks) for one reported phase."""
    tasks = (phase or {}).get("tasks") or []
    return sum(1 for task in tasks if task.get("ok")), len(tasks)


def _summary_table(report: dict[str, Any]) -> list[str]:
    """Render the summary table of the Markdown report."""
    lines = ["| Application | Direct tasks passed | Behind-Aegis tasks passed | False alarms | Causes |",
             "| --- | ---: | ---: | ---: | ---: |"]
    for entry in report["applications"]:
        direct_passed, direct_total = _phase_passed(entry.get("direct"))
        behind_passed, behind_total = _phase_passed(entry.get("behind"))
        lines.append(f"| {entry['title']} | {direct_passed}/{direct_total} | "
                     f"{behind_passed}/{behind_total} | {len(entry['false_alarms'])} | {len(entry['causes'])} |")
    return lines


def _detail_lines(entry: dict[str, Any]) -> list[str]:
    """Render the per-application section of the Markdown report."""
    lines = [f"## {entry['title']}", ""]
    if entry.get("excluded_control_failed"):
        lines.append("Excluded (the same task failed without Aegis): "
                     + ", ".join(f"{a['action']} ({', '.join(str(r) for r in a['rules'])})"
                                 for a in entry["excluded_control_failed"]))
        lines.append("")
    for cause in entry["causes"]:
        rules = ", ".join(str(rule) for rule in cause["rules"]) or "(no rule id)"
        lines += [f"### Cause: rules {rules} on {', '.join(cause['parts']) or 'the request'} ({cause['count']} requests)",
                  "", "Applications: " + ", ".join(cause["applications"]),
                  "Actions: " + "; ".join(cause["actions"]), ""]
    if not entry["causes"]:
        lines += ["No false alarms.", ""]
    return lines


def markdown_report(report: dict[str, Any]) -> str:
    """Render the human-readable report of one real-applications run."""
    lines = ["# Real applications false-alarm report", "",
             f"Generated {report['generated_at']} at commit `{report['commit']}` with image `{report['image']}`.",
             "Policy: default (built-in Baseline protection, Observe, assigned automatically to new applications).", ""]
    lines += _summary_table(report) + [""]
    for entry in report["applications"]:
        lines += _detail_lines(entry)
    return "\n".join(lines) + "\n"


def write_report(report: dict[str, Any], out_dir: Path) -> None:
    """Write the JSON and Markdown reports into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "real-applications-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "real-applications-report.md").write_text(markdown_report(report), encoding="utf-8")


def prepare_aegis_image(args: argparse.Namespace) -> str:
    """Ensure the Aegis image exists, building it from this checkout when asked."""
    if not args.no_build:
        print(f"building Aegis image from {lib.ROOT} as {args.image}", flush=True)
        lib.docker("build", "-t", args.image, str(lib.ROOT), timeout=1800)
    inspect = lib.docker("image", "inspect", args.image, timeout=60)
    return str(json.loads(inspect.stdout)[0]["Id"])


def ensure_images(module: Any) -> None:
    """Pull the fixed application images when they are not present yet."""
    for image in module.IMAGES:
        if lib.try_docker("image", "inspect", image, timeout=60).returncode != 0:
            print(f"pulling {image}", flush=True)
            lib.docker("pull", image, timeout=900)


def record_corpus_entries(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Build the legitimate-corpus candidate entries for every counted false alarm."""
    captured = report["_captured"]
    entries = []
    for entry in report["applications"]:
        for index, raw in enumerate(captured.get(entry["name"], []), start=1):
            entries.append(lib.corpus_entry(str(entry["name"]), index, str(entry["title"]), raw))
    return entries


def save_recorded_set(path: Path, entries: list[dict[str, Any]]) -> tuple[int, int]:
    """Merge recorded requests into the saved test set without dropping existing entries."""
    existing: dict[str, Any] = {
        "schema_version": 1,
        "description": "Recorded traffic from tests/real_applications.py: ordinary requests real applications "
                       "made while a browser did everyday tasks, without credentials. Every entry comes from a "
                       "false alarm Aegis raised on that walk. Requests stay here; none is dropped.",
        "requests": [],
    }
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"))
    known = {str(entry["id"]) for entry in existing.get("requests", [])}
    added = [entry for entry in entries if str(entry["id"]) not in known]
    existing["requests"] = list(existing.get("requests", [])) + added
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return len(added), len(existing["requests"])


def bootstrap_secrets(temp_path: Path) -> Path:
    """Create fresh make-up secrets for the Aegis stack; return their directory."""
    aegis_root = temp_path / "aegis"
    (aegis_root / "scripts").mkdir(parents=True)
    shutil.copyfile(lib.ROOT / "scripts" / "bootstrap-secrets.py",
                    aegis_root / "scripts" / "bootstrap-secrets.py")
    lib.run(sys.executable, str(aegis_root / "scripts" / "bootstrap-secrets.py"), cwd=aegis_root)
    return aegis_root / "secrets"


def run_chosen(chosen: list[str], applications: dict[str, Any], args: argparse.Namespace,
               report: dict[str, Any]) -> None:
    """Measure each chosen application one after another into report."""
    with tempfile.TemporaryDirectory(prefix="aegis-real-applications-") as temp:
        temp_path = Path(temp)
        secrets_dir = bootstrap_secrets(temp_path)
        for name in chosen:
            module = applications[name]
            ensure_images(module)
            result = run_one_application(module, args, temp_path / "runs", secrets_dir)
            report["applications"].append(result["entry"])
            report["_captured"][name] = result["alarms"]


def _select_applications(args: argparse.Namespace,
                         applications: dict[str, Any]) -> tuple[list[str], int | None]:
    """Return the chosen application names, or an exit code when the choice is invalid."""
    if args.list:
        for name, module in applications.items():
            print(f"{name}\t{module.TITLE}\t{', '.join(module.IMAGES)}")
        return [], 0
    chosen = list(applications) if args.all else args.app
    unknown = [name for name in chosen if name not in applications]
    if unknown or not chosen:
        print(f"unknown application(s): {', '.join(unknown) or '(none chosen)'}", file=sys.stderr)
        return [], 2
    return chosen, None


def _write_outputs(args: argparse.Namespace, report: dict[str, Any]) -> None:
    """Save the recorded requests and write both reports."""
    corpus = record_corpus_entries(report)
    report.pop("_captured", None)
    report["recorded_requests"] = corpus
    if args.save_recorded:
        added, total = save_recorded_set(Path(args.save_recorded), corpus)
        print(f"saved recorded requests: {added} new, {total} in {args.save_recorded}", flush=True)
    write_report(report, Path(args.out))
    print(f"PASS: reports written to {Path(args.out).resolve()}/real-applications-report.json and .md", flush=True)


def main(argv: list[str] | None = None) -> int:
    """Run the requested applications and write the reports."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    applications = load_applications()
    chosen, exit_code = _select_applications(args, applications)
    if exit_code is not None:
        return exit_code
    image_id = prepare_aegis_image(args)
    report: dict[str, Any] = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                              "commit": lib.run("git", "-C", str(lib.ROOT), "rev-parse", "HEAD").stdout.strip(),
                              "image": args.image, "image_id": image_id, "applications": [], "_captured": {}}
    run_chosen(chosen, applications, args, report)
    _write_outputs(args, report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
