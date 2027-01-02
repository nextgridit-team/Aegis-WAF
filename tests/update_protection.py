#!/usr/bin/env python3
"""Check that an updated installation refuses everything it refused before.

The comparison starts the previous published image with an empty database,
creates four policy shapes on one application each (the built-in basic
protection, a policy that follows the community rules, one with every
community rule chosen, and one with its own selection), sends the recorded
requests, the generated requests and one stored sample request for every
active official community rule to every policy, records each decision, updates
the same installation to the candidate image, and sends the same requests
again.  The report lists every request refused before that passes after the
update, with the rule it is missing, counts refused ordinary requests before
and after, and counts how many community rule samples matched their own rule
before and after so a rule that lost its own refusal is named.

The upgrade itself is the documented one: ``docker compose up -d --no-deps
--wait app`` after pointing the deployment at the candidate image.  The feed
mode selects what the application sees at its official feed URL:

* ``blocked`` names the official host at the loopback address, so the feed
  sync fails and the stored policies show the update behaviour without a feed
  sync;
* ``local`` serves a prepared release directory from a local HTTPS fixture
  whose certificate the application trusts, with the official host resolving
  to the fixture inside the isolated Compose network;
* ``official`` uses the real official feed URL.

Examples:
  python3 tests/update_protection.py --previous-image IMAGE --candidate-image IMAGE \
      --feed-mode blocked --out /tmp/update-protection
  python3 tests/update_protection.py --previous-image IMAGE --candidate-image IMAGE \
      --feed-mode local --feed-dir DIR --feed-cert PEM --feed-ca PEM --feed-key PEM \
      --out /tmp/update-protection
  python3 tests/update_protection.py --profile small --skip-gotestwaf ...
Exit status: 0 every comparison ran and every check passed, 1 the comparison
is incomplete or a check failed, 2 usage or setup error.
"""
from __future__ import annotations

import argparse
import http.client
import http.cookiejar
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import detection_comparison  # noqa: E402
import efficacy_lib  # noqa: E402
import generated_requests  # noqa: E402
import image_capabilities  # noqa: E402
import resource_exhaustion_lib as rx  # noqa: E402
import test_networks  # noqa: E402

DEPENDENCIES: list[str] = []
DEFAULT_SEED = generated_requests.DEFAULT_SEED
POLICY_KEYS = ("basic", "follow", "all", "own")
HOSTS = {
    "basic": "basic.example.com",
    "follow": "follow.example.com",
    "all": "all.example.com",
    "own": "own.example.com",
}
API_HOSTS = {key: f"{key}-api.example.com" for key in HOSTS}
POLICY_TITLES = {
    "basic": "Basic protection",
    "follow": "Community follow",
    "all": "All community rules",
    "own": "Own selection",
}
FEED_HOST_LAST_OCTET = "53"
BLOCK_STATUS_CODES = "403,413,400"
TRACKED_TECHNOLOGIES = ["php", "nodejs"]
UPSTREAM_SCRIPT = ROOT / "tests" / "efficacy" / "upstream-echo.cjs"
RECORDER_PACKAGE = "./tests/efficacy/gotestwaf-recorder"
GOTESTWAF_IMAGE = efficacy_lib.GOTESTWAF_IMAGE

FEED_SERVER = r'''#!/usr/bin/env python3
import http.server
import ssl

ROOT = "/feed/data"
FILES = {
    "/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release-v5.json":
        "release-v5.json",
    "/repos/nextgridit-team/Aegis-WAF/contents/rules/community/community-rules-v5.zip":
        "community-rules-v5.zip",
}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        name = FILES.get(self.path.split("?", 1)[0])
        if name is None:
            self.send_response(404)
            self.end_headers()
            return
        with open(ROOT + "/" + name, "rb") as handle:
            body = handle.read()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.HTTPServer(("0.0.0.0", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/feed/cert.pem", "/feed/key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
'''


def positive_int(value: str) -> int:
    """Parse a positive integer CLI option."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


@dataclass(frozen=True)
class Entry:
    """One planned request with its stable name and kind."""

    name: str
    set_name: str
    kind: str
    method: str
    path: str
    headers: tuple[tuple[str, str], ...]
    body: bytes | None
    family: str = ""
    profile: str = "web"


@dataclass(frozen=True)
class Block:
    """Requests that share one declaration set."""

    declarations: list[dict[str, object]]
    entries: list[Entry]


def headers_tuple(headers: dict[str, str]) -> tuple[tuple[str, str], ...]:
    """Freeze a header mapping for one planned request."""
    return tuple(sorted(headers.items()))


def sample_cases(cases: list[dict[str, object]]) -> list[dict[str, object]]:
    """Pick a small deterministic sample of one held-out set."""
    attacks = [case for case in cases if case.get("expect") == "block"][:2]
    benign = [case for case in cases if case.get("expect") == "allow"][:1]
    return attacks + benign


def legit_entries() -> list[Entry]:
    """Build every legitimate-corpus request under its stable name."""
    entries: list[Entry] = []
    for item in efficacy_lib.corpus["requests"]:
        body = efficacy_lib.corpus_request_body(item)
        headers = efficacy_lib.corpus_headers(item)
        headers.update({"User-Agent": "Aegis-efficacy-corpus/1.0", "X-Efficacy-Id": item["id"]})
        if body is not None:
            headers.setdefault("Content-Type", "application/octet-stream")
        profile = "api" if item["category"] in efficacy_lib.API_PROFILE_CATEGORIES else "web"
        entries.append(Entry(f"legit/{item['id']}", "legit", "ordinary", item["method"],
                             item["path"], headers_tuple(headers), body, profile=profile))
    return entries


def generated_entries(seed: int, profile: str) -> list[Entry]:
    """Build the deterministic generated plan for one profile."""
    plan_profile = "full" if profile == "full" else "small"
    entries: list[Entry] = []
    for item in generated_requests.generate(seed, plan_profile):
        text = str(item.get("body") or "")
        family = str(item.get("family") or "")
        kind = "benign" if family.startswith("benign") else "attack"
        entries.append(Entry(str(item["name"]), "generated", kind, str(item["method"]),
                             str(item["path"]), headers_tuple(dict(item["headers"])),
                             text.encode("utf-8") if text else None, family))
    return entries


def heldout_blocks(capabilities: dict, profile: str) -> tuple[list[Block], list[dict]]:
    """Group runnable held-out cases by their declaration set."""
    sets = efficacy_lib.heldout_sets()
    runnable, left_out = efficacy_lib.heldout_plan(sets, capabilities)
    groups: dict[str, tuple[list[dict[str, object]], list[Entry]]] = {}
    for name in runnable:
        held = sets[name]
        declarations = list(held.get("declarations") or [])
        key = json.dumps(declarations, sort_keys=True, separators=(",", ":"))
        group = groups.setdefault(key, (declarations, []))
        cases = held["cases"] if profile == "full" else sample_cases(held["cases"])
        for case in cases:
            expanded = efficacy_lib.heldout_expand(case)
            body = efficacy_lib.corpus_request_body(expanded)
            headers = efficacy_lib.corpus_headers(expanded)
            headers.setdefault("User-Agent", "Aegis-efficacy-heldout/1.0")
            headers["X-Efficacy-Id"] = f"heldout-{name}-{expanded['id']}"
            if body is not None:
                headers.setdefault("Content-Type", "application/octet-stream")
            kind = "attack" if expanded.get("expect") == "block" else "benign"
            group[1].append(Entry(f"heldout/{name}/{expanded['id']}", "heldout", kind,
                                  expanded["method"], expanded["path"],
                                  headers_tuple(headers), body, name))
    blocks = [Block(declarations, entries) for _, (declarations, entries) in sorted(groups.items())]
    return blocks, left_out


def community_rule_entries() -> list[Entry]:
    """Build one stored sample request for every active official community rule."""
    entries: list[Entry] = []
    for path in sorted((ROOT / "rules" / "community").glob("*.json")):
        try:
            rule = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if not isinstance(rule, dict) or "id" not in rule or "tests" not in rule:
            continue
        if rule.get("deprecated_by"):
            continue
        test = next((item for item in rule.get("tests") or [] if item.get("expected_match")), None)
        if not isinstance(test, dict) or not test.get("path"):
            continue
        headers = dict(test.get("headers") or {})
        headers.setdefault("User-Agent", "Aegis-update-community/1.0")
        body = str(test.get("body") or "")
        entries.append(Entry(
            f"community-rule/{rule['id']}", "community-rule", "attack",
            str(test.get("method") or "GET"), str(test["path"]), headers_tuple(headers),
            body.encode("utf-8") if body else None, str(rule["id"])))
    return entries


def build_plan(capabilities: dict, profile: str,
               seed: int = DEFAULT_SEED) -> tuple[list[Block], list[dict]]:
    """Return the recorded, generated and community-sample plan for one profile."""
    heldout, left_out = heldout_blocks(capabilities, profile)
    entries = legit_entries() + generated_entries(seed, profile) + community_rule_entries()
    blocks = [Block([], entries)] + heldout
    return blocks, left_out


def entry_index(blocks: list[Block]) -> dict[str, Entry]:
    """Map every planned request name to its entry."""
    return {entry.name: entry for block in blocks for entry in block.entries}


def _rule_ids(rules: list[dict]) -> list:
    """Return the rule ids of a policy view's rule entries."""
    return [rule["rule_id"] for rule in rules]


def _write_groups(groups: list[dict]) -> list[dict]:
    """Translate stored groups into their management write shape."""
    return [{"name": group.get("name"), "path_prefix": group.get("path_prefix"),
             "methods": group.get("methods") or [],
             "rule_ids": _rule_ids(group.get("rules") or [])} for group in groups]


def _write_community(community: dict) -> dict:
    """Translate the stored community block into its management write shape."""
    return {"enabled": community.get("enabled"), "mode": community.get("mode"),
            "update_mode": community.get("update_mode"),
            "technologies": list(community.get("technologies") or []),
            "rule_ids": _rule_ids(community.get("rules") or [])}


def _with_technologies(spec: dict) -> dict:
    """Set the technology labels that make technology-scoped rules enforce."""
    community = spec.setdefault("community_mitigations", {"enabled": True, "mode": "inherit"})
    community["technologies"] = list(TRACKED_TECHNOLOGIES)
    return spec


def policy_write_spec(spec: dict) -> dict:
    """Translate one stored policy view into its management write shape."""
    writable = {key: value for key, value in spec.items()
                if key not in ("groups", "community_mitigations", "selection")}
    writable["groups"] = _write_groups(spec.get("groups") or [])
    if "community_mitigations" in spec:
        writable["community_mitigations"] = _write_community(spec["community_mitigations"])
    return writable


def policy_rule_labels(policy: dict) -> dict[str, str]:
    """Map custom-rule triggers to community entry names for one policy."""
    labels: dict[str, str] = {}
    community = (policy.get("spec") or {}).get("community_mitigations") or {}
    for rule in community.get("rules") or []:
        rule_id = str(rule.get("rule_id"))
        feed = rule.get("feed") or {}
        name = str(feed.get("entry_id") or (rule.get("spec") or {}).get("name") or rule_id)
        labels[f"custom:{rule_id}"] = name
    return labels


def community_rule_ids(policy: dict) -> list[int]:
    """Return the community rule ids stored on one policy view."""
    community = (policy.get("spec") or {}).get("community_mitigations") or {}
    return [int(rule["rule_id"]) for rule in community.get("rules") or []]


def policy_summary(policy: dict) -> dict[str, object]:
    """Return the policy fields the comparison compares across the update."""
    spec = policy.get("spec") or {}
    community = spec.get("community_mitigations") or {}
    return {
        "id": policy.get("id"),
        "name": spec.get("name"),
        "mode": spec.get("mode"),
        "update_mode": community.get("update_mode"),
        "selection": community.get("selection"),
        "rule_count": len(community.get("rules") or []),
        "rule_ids": community_rule_ids(policy),
    }


def attempt_request(connection: http.client.HTTPConnection, host: str,
                    entry: Entry) -> tuple[int, str]:
    """Send one planned request on an open connection and read its response."""
    headers = dict(entry.headers)
    headers["Host"] = host
    connection.request(entry.method, entry.path, body=entry.body, headers=headers)
    response = connection.getresponse()
    response.read()
    return response.status, response.getheader("X-Request-ID") or ""


def send_entries(port: int, host: str, entries: list[Entry]) -> list[dict[str, object]]:
    """Send one block of requests to one policy host on one keep-alive connection."""
    sent: list[dict[str, object]] = []
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        for entry in entries:
            try:
                status, request_id = attempt_request(connection, host, entry)
            except (OSError, http.client.HTTPException):
                connection.close()
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
                status, request_id = attempt_request(connection, host, entry)
            if not request_id:
                raise RuntimeError(f"{entry.name}: response carried no X-Request-ID")
            sent.append({"name": entry.name, "request_id": request_id, "status": status})
    finally:
        connection.close()
    return sent


class Client:
    """Management API session for one installation."""

    def __init__(self, stack: "Stack") -> None:
        self.stack = stack
        self.csrf = ""
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, method: str, path: str, body: object = None,
             expected: tuple[int, ...] = (200,)) -> object:
        """Call one management route and return its JSON body."""
        payload = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.stack.port('app', 9090)}{path}", data=payload,
            method=method, headers={"Content-Type": "application/json",
                                    "X-Requested-With": "aegis-waf", "X-CSRF-Token": self.csrf})
        try:
            response = self.opener.open(request, timeout=60)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            if response.status not in expected:
                raise RuntimeError(f"{method} {path}: HTTP {response.status} — {raw[:400]!r}")
            return json.loads(raw) if raw else None

    def get(self, path: str) -> object:
        """Read one management resource."""
        return self.call("GET", path)

    def post(self, path: str, body: object) -> object:
        """Create one management resource."""
        return self.call("POST", path, body, (200, 201, 202))

    def put(self, path: str, body: object) -> object:
        """Replace one management resource."""
        return self.call("PUT", path, body, (200, 201))

    def login(self, username: str, password: str) -> None:
        """Sign in and keep the session CSRF token."""
        data = self.call("POST", "/api/login", {"username": username, "password": password})
        if not isinstance(data, dict) or data.get("mfa_required"):
            raise RuntimeError("unexpected sign-in response")
        self.csrf = str(data.get("csrf") or "")


class Stack:
    """One isolated Compose project with its own database and fixture origin."""

    def __init__(self, project: str, temp: Path, image: str, feed_mode: str,
                 feed_dir: Path | None = None, feed_cert: Path | None = None,
                 feed_ca: Path | None = None, feed_key: Path | None = None,
                 gotestwaf: bool = False) -> None:
        self.project = project
        self.temp = temp
        self.image = image
        self.feed_mode = feed_mode
        self.feed_dir = feed_dir
        self.feed_cert = feed_cert
        self.feed_ca = feed_ca or feed_cert
        self.feed_key = feed_key
        self.gotestwaf = gotestwaf
        self.password = ""
        self.secret_dir = temp / "secrets"
        self.reports_dir = temp / "gotestwaf-reports"
        self.recorder_bin = temp / "gotestwaf-recorder"
        self.trust_file = temp / "feed-ca.pem"
        self._ports: dict[tuple[str, int], int] = {}
        self.overlay = temp / "override.json"
        self.networks = test_networks.ComposeNetwork(project, temp)
        self.compose = ["docker", "compose", "-p", project]

    def _env(self, image: str | None = None) -> dict[str, str]:
        """Return the compose process environment for one image."""
        env = dict(os.environ)
        env["AEGIS_IMAGE"] = image or self.image
        env["HTTP_PUBLISH"] = "127.0.0.1:0"
        env["HTTPS_PUBLISH"] = "127.0.0.1:0"
        env["MANAGEMENT_PUBLISH"] = "127.0.0.1:0"
        return env

    def write_fixture(self) -> None:
        """Write secrets, the Compose override, and the fixture files."""
        self.temp.chmod(0o755)
        scripts = self.temp / "scripts"
        scripts.mkdir(parents=True, exist_ok=True)
        scripts.chmod(0o755)
        self.secret_dir.mkdir(parents=True, exist_ok=True)
        self.secret_dir.chmod(0o755)
        shutil.copyfile(ROOT / "scripts" / "bootstrap-secrets.py", scripts / "bootstrap-secrets.py")
        rx.run_command([sys.executable, str(scripts / "bootstrap-secrets.py")], timeout=60)
        upstream = self.temp / "upstream-echo.cjs"
        shutil.copyfile(UPSTREAM_SCRIPT, upstream)
        upstream.chmod(0o644)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.chmod(0o777)
        recorder = self._build_recorder() if self.gotestwaf else None
        app: dict[str, object] = {
            "image": "${AEGIS_IMAGE}", "pull_policy": "never", "restart": "no",
            "extra_hosts": self._extra_hosts(),
        }
        if self.feed_mode == "local" and self.feed_ca:
            shutil.copyfile(self.feed_ca, self.trust_file)
            self.trust_file.chmod(0o644)
            app["environment"] = {"SSL_CERT_FILE": "/test-trust/feed-ca.pem"}
            app["volumes"] = [f"{self.trust_file}:/test-trust/feed-ca.pem:ro"]
        override: dict[str, object] = {
            "services": {
                "app": app,
                "upstream": self._upstream_service(upstream),
            },
            "secrets": {name: {"file": str(self.secret_dir / name)} for name in
                        ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
        }
        if self.feed_mode == "local":
            override["services"]["feed"] = self._feed_service()
        if self.gotestwaf and recorder:
            override["services"]["recorder"] = self._recorder_service(recorder)
            override["services"]["gotestwaf"] = self._gotestwaf_service()
        self.override_document = override
        self._write_overlay()
        self.compose += ["-f", str(ROOT / "compose.yaml"), "-f", str(self.overlay),
                         "-f", str(self.networks.path)]

    def _write_overlay(self) -> None:
        """Write the main override, refreshing the feed address for the current subnet."""
        if self.feed_mode == "local" and "feed" in self.override_document.get("services", {}):
            self.override_document["services"]["feed"]["networks"] = {
                "default": {"ipv4_address": self.feed_host_ip}}
        self.overlay.write_text(json.dumps(self.override_document))
        self.overlay.chmod(0o644)

    def _rewrite_network(self) -> str:
        """Pick another subnet and refresh both override files."""
        subnet = self.networks.rewrite()
        self._write_overlay()
        return subnet

    @property
    def feed_host_ip(self) -> str:
        """Return the fixture feed address inside the selected project subnet."""
        return self.networks.subnet.rsplit(".", 1)[0] + "." + FEED_HOST_LAST_OCTET

    def _extra_hosts(self) -> list[str]:
        """Return the official-feed host mapping for the selected mode."""
        if self.feed_mode == "local":
            return [f"api.github.com:{self.feed_host_ip}"]
        if self.feed_mode == "blocked":
            return ["api.github.com:127.0.0.1"]
        return []

    def _upstream_service(self, script: Path) -> dict[str, object]:
        """Return the echo upstream service definition."""
        return {
            "image": "node:22-alpine", "pull_policy": "never", "user": "10001:10001",
            "entrypoint": ["node"], "command": ["/echo/upstream-echo.cjs"],
            "volumes": [f"{script}:/echo/upstream-echo.cjs:ro"],
            "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
            "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        }

    def _feed_service(self) -> dict[str, object]:
        """Return the local HTTPS release fixture service."""
        assert self.feed_dir and self.feed_cert and self.feed_key
        data_dir = self.temp / "feed-data"
        data_dir.mkdir(exist_ok=True)
        data_dir.chmod(0o755)
        for name in ("release-v5.json", "community-rules-v5.zip"):
            shutil.copyfile(self.feed_dir / name, data_dir / name)
            (data_dir / name).chmod(0o644)
        server_cert = self.temp / "server-chain.pem"
        server_key = self.temp / "server-key.pem"
        shutil.copyfile(self.feed_cert, server_cert)
        shutil.copyfile(self.feed_key, server_key)
        server_cert.chmod(0o644)
        server_key.chmod(0o644)
        server = self.temp / "feed-server.py"
        server.write_text(FEED_SERVER, encoding="utf-8")
        server.chmod(0o644)
        return {
            "image": "python:3.13-alpine", "pull_policy": "never", "user": "10001:10001",
            "entrypoint": ["python3", "/feed/server.py"],
            "volumes": [f"{server}:/feed/server.py:ro", f"{data_dir}:/feed/data:ro",
                        f"{server_cert}:/feed/cert.pem:ro", f"{server_key}:/feed/key.pem:ro"],
            "networks": {"default": {"ipv4_address": self.feed_host_ip}},
            "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
            "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        }

    def _build_recorder(self) -> Path:
        """Build the GoTestWAF recording proxy for the fixture network."""
        env = dict(os.environ, CGO_ENABLED="0", GOOS="linux")
        result = subprocess.run(["go", "build", "-C", str(ROOT), "-o", str(self.recorder_bin),
                                 RECORDER_PACKAGE], text=True, capture_output=True, timeout=300, env=env)
        if result.returncode:
            raise RuntimeError(f"cannot build GoTestWAF recorder: {result.stderr[-1000:]}")
        self.recorder_bin.chmod(0o755)
        return self.recorder_bin

    def _recorder_service(self, binary: Path) -> dict[str, object]:
        """Return the recorder proxy definition with every policy host alias."""
        return {
            "image": "node:22-alpine", "pull_policy": "never", "user": "10001:10001",
            "entrypoint": ["/echo/gotestwaf-recorder"],
            "volumes": [f"{binary}:/echo/gotestwaf-recorder:ro"],
            "networks": {"default": {"aliases": list(HOSTS.values())}},
            "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
            "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        }

    def _gotestwaf_service(self) -> dict[str, object]:
        """Return the GoTestWAF fixture service definition."""
        return {
            "image": GOTESTWAF_IMAGE, "pull_policy": "never",
            "volumes": [f"{self.reports_dir}:/reports"],
        }

    def dc(self, *args: str, timeout: int = 600, image: str | None = None) -> str:
        """Run one docker compose command against this project."""
        command = self.compose + list(args)

        def invoke() -> str:
            result = subprocess.run(command, text=True, capture_output=True,
                                    timeout=timeout, env=self._env(image))
            if result.returncode:
                raise RuntimeError(f"command failed ({result.returncode}): "
                                   f"{' '.join(command)}\n{result.stderr[-2000:]}")
            return result.stdout

        if args and args[0] == "up":
            return test_networks.retry_on_overlap(invoke, self._rewrite_network)
        return invoke()

    def up(self, image: str | None = None) -> None:
        """Start the database, origin, application and optional sidecars."""
        services = ["db", "upstream", "app"]
        if self.feed_mode == "local":
            services.append("feed")
        if self.gotestwaf:
            services.append("recorder")
        self.dc("up", "--no-build", "--wait", "--wait-timeout", "180", *services,
                timeout=300, image=image)

    def upgrade(self, image: str) -> None:
        """Update the installation to one image with the documented command."""
        self.image = image
        self.dc("up", "-d", "--no-deps", "--wait", "--wait-timeout", "180", "app",
                timeout=300, image=image)
        self._ports.clear()

    def port(self, service: str, internal: int) -> int:
        """Return the loopback published port for one container port."""
        cached = self._ports.get((service, internal))
        if cached is not None:
            return cached
        value = self.dc("port", service, str(internal), timeout=60).strip()
        if not value.startswith("127.0.0.1:"):
            raise AssertionError(f"test port is not bound to localhost: {value!r}")
        self._ports[(service, internal)] = int(value.rsplit(":", 1)[1])
        return self._ports[(service, internal)]

    def container(self, service: str) -> str:
        """Return the container id of one Compose service."""
        container = self.dc("ps", "-a", "-q", service, timeout=60).strip()
        if not container:
            raise RuntimeError(f"no container for service {service}")
        return container

    def logs(self, service: str) -> str:
        """Return the full stdout/stderr text of one container."""
        return rx.run_command(["docker", "logs", self.container(service)], timeout=120)

    def close(self) -> None:
        """Remove only this project's containers, network and volumes."""
        try:
            result = subprocess.run(self.compose + ["down", "--volumes", "--remove-orphans"],
                                    text=True, capture_output=True, timeout=180, env=self._env())
            if result.returncode:
                print(f"cleanup warning: {result.stderr.strip()[-1000:]}", file=sys.stderr)
        finally:
            test_networks.cleanup_project(self.project)


def wait_ready(client: Client, seconds: int = 120) -> None:
    """Wait until the management listener reports readiness."""
    def probe() -> bool:
        client.call("GET", "/readyz")
        return True

    rx.eventually(probe, seconds=seconds)


def _create_site(client: Client, key: str, profile: str, host: str) -> int:
    """Create one web or API application for a policy and return its id."""
    payload: dict[str, object] = {
        "initial_policy_id": 0, "name": f"Update {POLICY_TITLES[key]} {profile}",
        "hostnames": [host], "upstream": "http://upstream:8000",
        "redirect_https": False, "preserve_host": True, "enabled": True}
    if profile == "api":
        payload["traffic_profile"] = "api"
    site = client.post("/api/sites", payload)
    if not isinstance(site, dict) or "id" not in site:
        raise RuntimeError(f"site creation failed for {key}/{profile}: {site!r}")
    return int(site["id"])


def create_sites(client: Client) -> dict[str, dict[str, int]]:
    """Create a web and an API application for each tracked policy."""
    sites: dict[str, dict[str, int]] = {}
    for key in POLICY_KEYS:
        sites[key] = {
            "web": _create_site(client, key, "web", HOSTS[key]),
            "api": _create_site(client, key, "api", API_HOSTS[key]),
        }
    return sites


def _find_baseline(client: Client) -> dict:
    """Return the built-in baseline protection policy view."""
    policies = client.get("/api/policies")
    if not isinstance(policies, list):
        raise RuntimeError("policy list is not a list")
    baseline = next((policy for policy in policies
                     if policy.get("built_in_key") == "baseline-protection"), None)
    if baseline is None:
        baseline = next(policy for policy in policies
                        if policy.get("built_in") and (policy.get("spec") or {}).get("mode") == "block")
    return baseline


def _applications(site_pair: dict[str, int]) -> list[dict[str, object]]:
    """Return policy bindings for one policy's web and API applications."""
    return [{"site_id": site_pair["web"], "source_cidrs": [], "priority": 10000},
            {"site_id": site_pair["api"], "source_cidrs": [], "priority": 10000}]


def _tracked_policy_spec(write_spec: dict, key: str, all_ids: list[int],
                         own_ids: list[int]) -> dict:
    """Return the write spec for one tracked custom policy."""
    spec = json.loads(json.dumps(write_spec))
    spec["name"] = POLICY_TITLES[key]
    spec["description"] = f"Update comparison policy: {POLICY_TITLES[key]}"
    community = spec.get("community_mitigations") or {"enabled": True, "mode": "inherit"}
    community.update({"enabled": True, "mode": "inherit",
                      "update_mode": "follow" if key == "follow" else "pinned",
                      "rule_ids": all_ids if key in ("follow", "all") else own_ids})
    spec["community_mitigations"] = community
    return spec


def setup_install(stack: Stack) -> tuple[Client, dict[str, dict[str, int]], dict[str, dict]]:
    """Create the administrator, the web/API applications and four policy shapes."""
    client = Client(stack)
    password = secrets.token_urlsafe(32)
    secret = (stack.secret_dir / "bootstrap_secret").read_text(encoding="utf-8").strip()
    client.call("POST", "/api/setup", {"username": "update-admin", "password": password,
                                       "secret": secret}, (201,))
    client.login("update-admin", password)
    stack.password = password
    sites = create_sites(client)
    baseline = _find_baseline(client)
    write_spec = _with_technologies(policy_write_spec(baseline["spec"]))
    client.put(f"/api/policies/{baseline['id']}", {
        "spec": write_spec, "revision": baseline["revision"],
        "applications": _applications(sites["basic"])})
    all_ids = community_rule_ids(baseline)
    if not all_ids:
        raise RuntimeError("baseline policy has no community rules")
    own_ids = all_ids[:5]
    ids: dict[str, dict] = {"basic": {"id": int(baseline["id"]),
                                     "site_ids": list(sites["basic"].values())}}
    for key in ("follow", "all", "own"):
        spec = _tracked_policy_spec(write_spec, key, all_ids, own_ids)
        created = client.post("/api/policies", {"spec": spec,
                                                "applications": _applications(sites[key])})
        ids[key] = {"id": int(created["id"]), "site_ids": list(sites[key].values())}
    return client, sites, ids


def apply_declarations(client: Client, sites: list[int],
                       declarations: list[dict[str, object]]) -> None:
    """Set one declaration set on every application and let the snapshot refresh."""
    for site_id in sites:
        current = client.get(f"/api/application-declarations/{site_id}")
        if not isinstance(current, dict):
            raise RuntimeError(f"application declarations for {site_id} are not an object")
        revision = int(current.get("revision") or 0)
        client.put(f"/api/application-declarations/{site_id}",
                   {"declarations": declarations, "revision": revision})
    time.sleep(3)


def _declaration_sites(client: Client) -> list[int]:
    """Return the application ids that carry declarations."""
    rows = client.get("/api/application-declarations")
    if not isinstance(rows, list):
        raise RuntimeError("application declarations list is not a list")
    return [int(row["site_id"]) for row in rows]


def split_block(block: Block) -> dict[tuple[str, str], list[Entry]]:
    """Return one block's requests grouped by policy key and site profile."""
    subsets: dict[tuple[str, str], list[Entry]] = {}
    for key in POLICY_KEYS:
        for profile in ("web", "api"):
            chosen = [entry for entry in block.entries if entry.profile == profile]
            if chosen:
                subsets[(key, profile)] = chosen
    return subsets


def host_for(key: str, profile: str) -> str:
    """Return the site hostname for one policy key and site profile."""
    return API_HOSTS[key] if profile == "api" else HOSTS[key]


def send_block(web_port: int, subsets: dict[tuple[str, str], list[Entry]]
               ) -> dict[str, list[dict[str, object]]]:
    """Send every profile subset of one block in parallel and collect the wire records."""
    sent: dict[str, list[dict[str, object]]] = {key: [] for key in POLICY_KEYS}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pair: pool.submit(send_entries, web_port, host_for(*pair), entries)
                   for pair, entries in subsets.items()}
        for (key, _), future in futures.items():
            sent[key].extend(future.result())
    return sent


def send_plan(client: Client, stack: Stack,
              blocks: list[Block]) -> dict[str, list[dict[str, object]]]:
    """Send every planned block to all four applications and return wire records."""
    web_port = stack.port("app", 8080)
    sites = _declaration_sites(client)
    sent: dict[str, list[dict[str, object]]] = {key: [] for key in POLICY_KEYS}
    applied: list[dict[str, object]] = []
    for block in blocks:
        if block.declarations != applied:
            apply_declarations(client, sites, block.declarations)
            applied = block.declarations
        for key, values in send_block(web_port, split_block(block)).items():
            sent[key].extend(values)
    if applied:
        apply_declarations(client, sites, [])
    return sent


def _warm_reply(port: int, host: str) -> tuple[int, str]:
    """Send one attack canary request to one policy host."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        connection.request("GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", headers={
            "Host": host, "User-Agent": "Aegis-update-warm/1.0"})
        response = connection.getresponse()
        response.read()
        return response.status, response.getheader("X-Request-ID") or ""
    finally:
        connection.close()


def _warm_replies(port: int) -> dict[str, tuple[int, str]]:
    """Send the readiness canary to every policy host."""
    return {key: _warm_reply(port, HOSTS[key]) for key in POLICY_KEYS}


def _reply_ready(events: dict[str, dict], reply: tuple[int, str]) -> bool:
    """Return whether one canary reply was refused by a compiled policy engine."""
    status, request_id = reply
    if status not in (400, 403, 413) or not request_id or request_id not in events:
        return False
    triggers = events[request_id].get("rule_triggered") or []
    return not any("compiling" in str(rule) or "inspection_incomplete" in str(rule)
                   for rule in triggers)


def warm_policies(stack: Stack, timeout: int = 120) -> None:
    """Send one attack canary per policy until its policy and engine are ready."""
    web_port = stack.port("app", 8080)
    for _ in range(max(1, int(timeout / 0.6))):
        replies = _warm_replies(web_port)
        time.sleep(0.6)
        events = parse_events(stack)
        if all(_reply_ready(events, reply) for reply in replies.values()):
            return
    raise RuntimeError("policies and signature engines did not become ready")


def parse_events(stack: Stack) -> dict[str, dict]:
    """Read the application's structured stdout events keyed by request id."""
    events: dict[str, dict] = {}
    for line in stack.logs("app").splitlines():
        text = line.strip()
        if not text.startswith("{"):
            continue
        try:
            event = json.loads(text)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("request_id"):
            events[str(event["request_id"])] = event
    return events


def wait_events(stack: Stack, wanted: set[str]) -> dict[str, dict]:
    """Wait until every sent request has a recorded application event."""
    def probe() -> dict[str, dict]:
        events = parse_events(stack)
        missing = wanted - set(events)
        assert not missing, f"{len(missing)} requests have no application event"
        return events

    return rx.eventually(probe, seconds=120)


def recorder_records(stack: Stack) -> list[dict]:
    """Parse the recorder proxy's JSON log lines."""
    records: list[dict] = []
    for line in stack.logs("recorder").splitlines():
        text = line.strip()
        if not text.startswith("{"):
            continue
        try:
            record = json.loads(text)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("gotestwaf_test"):
            records.append(record)
    return records


def gotestwaf_sent_for(stack: Stack, policy: str) -> list[dict[str, object]]:
    """Run GoTestWAF against one policy host and return its captured requests."""
    before = len(recorder_records(stack))
    report_name = f"gotestwaf-{policy}"
    args = [
        f"--url=http://{HOSTS[policy]}:8080", f"--graphqlURL=http://{HOSTS[policy]}:8080/graphql",
        "--workers=1", "--addDebugHeader", "--randomDelay=1", "--sendDelay=0",
        "--skipWAFIdentification", "--noEmailReport", "--includePayloads=true",
        f"--blockStatusCodes={BLOCK_STATUS_CODES}", "--wafName=Aegis-WAF",
        "--reportFormat=json", "--reportPath=/reports", f"--reportName={report_name}",
        "--logLevel=info",
    ]
    stack.dc("run", "--rm", "--no-deps", "gotestwaf", *args, timeout=1800)
    records = recorder_records(stack)[before:]
    lost = [record for record in records if record.get("error") or not record.get("request_id")]
    if lost:
        raise RuntimeError(f"GoTestWAF recorder could not forward {len(lost)} requests: {lost[:2]}")
    report_path = stack.reports_dir / f"{report_name}.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    problem = detection_comparison.gotestwaf_capture_problem(len(records), report)
    if problem:
        raise RuntimeError(problem)
    sent: list[dict[str, object]] = []
    seen: dict[str, int] = {}
    for record in records:
        name = f"gotestwaf/{record['gotestwaf_test']}"
        seen[name] = seen.get(name, 0) + 1
        if seen[name] > 1:
            name = f"{name}#{seen[name]}"
        sent.append({"name": name, "request_id": str(record["request_id"]),
                     "status": int(record.get("status") or 0)})
    return sent


def policy_views(client: Client, ids: dict[str, dict]) -> dict[str, dict]:
    """Return every tracked policy's current read view."""
    policies = client.get("/api/policies")
    if not isinstance(policies, list):
        raise RuntimeError("policy list is not a list")
    views: dict[str, dict] = {}
    for key in POLICY_KEYS:
        policy_id = int(ids[key]["id"])
        match = next((policy for policy in policies
                      if isinstance(policy, dict) and int(policy.get("id") or 0) == policy_id), None)
        if match is None:
            raise RuntimeError(f"policy {policy_id} is missing")
        views[key] = match
    return views


def policy_states(client: Client, ids: dict[str, dict]) -> dict[str, dict[str, object]]:
    """Capture every tracked policy's stored rule set and metadata."""
    views = policy_views(client, ids)
    states: dict[str, dict[str, object]] = {}
    for key, view in views.items():
        state = policy_summary(view)
        state["labels"] = policy_rule_labels(view)
        states[key] = state
    return states


def feed_states(client: Client) -> list[dict[str, object]]:
    """Return the rule-feed rows recorded in the installation."""
    feeds = client.get("/api/rule-feeds")
    if not isinstance(feeds, list):
        return []
    return [{"id": row.get("id"), "url": row.get("url"), "error": row.get("error"),
             "notice": row.get("notice"), "last_attempt": row.get("last_attempt"),
             "last_success": row.get("last_success"),
             "catalogue_revision": row.get("catalogue_revision")}
            for row in feeds if isinstance(row, dict)]


@dataclass(frozen=True)
class FeedWait:
    """Pre-upgrade state and feed mode for waiting on the post-upgrade sync."""

    before: dict[str, dict]
    before_feeds: list[dict]
    mode: str


@dataclass(frozen=True)
class ComparisonOptions:
    """Inputs for one installation-update protection comparison."""

    previous_image: str
    candidate_image: str
    out_dir: Path
    feed_mode: str = "blocked"
    profile: str = "full"
    seed: int = DEFAULT_SEED
    feed_dir: Path | None = None
    feed_cert: Path | None = None
    feed_ca: Path | None = None
    feed_key: Path | None = None
    use_gotestwaf: bool = True


@dataclass(frozen=True)
class SideContext:
    """Installation and request plan for one side of the comparison."""

    stack: Stack
    client: Client
    ids: dict[str, dict]
    blocks: list[Block]
    entries: dict[str, Entry]
    options: ComparisonOptions
    out_dir: Path


def _feed_changed(states: dict[str, dict[str, object]], initial: dict[str, object]) -> bool:
    """Return whether any tracked policy rule count changed after the update."""
    return any(states[key]["rule_count"] != initial[key] for key in POLICY_KEYS)


def _feed_succeeded(feeds: list[dict], attempts: dict) -> bool:
    """Return whether any feed recorded a new successful sync."""
    return any(feed.get("last_success") and attempts.get(feed.get("id"), (None, None))[1]
               != feed.get("last_success") for feed in feeds)


def _feed_attempted(feeds: list[dict], attempts: dict) -> bool:
    """Return whether any feed recorded a new sync attempt."""
    return any(feed.get("last_attempt") and attempts.get(feed.get("id"), (None, None))[0]
               != feed.get("last_attempt") for feed in feeds)


def _feed_local_wait(states: dict[str, dict[str, object]], feeds: list[dict],
                     initial: dict[str, object], attempts: dict,
                     succeeded_since: float) -> tuple[bool, float]:
    """Return whether local-feed policy narrowing settled, plus the success timer."""
    if _feed_changed(states, initial):
        return True, succeeded_since
    now = time.monotonic()
    if not _feed_succeeded(feeds, attempts):
        return False, 0.0
    if succeeded_since <= 0.0:
        return False, now
    return now - succeeded_since >= 8.0, succeeded_since


def wait_feed(client: Client, ids: dict[str, dict], expectation: FeedWait,
              timeout: int = 150) -> tuple[dict[str, dict[str, object]], list[dict]]:
    """Wait for the post-upgrade feed behaviour and return the new state."""
    initial = {key: expectation.before[key]["rule_count"] for key in POLICY_KEYS}
    attempts = {feed.get("id"): (feed.get("last_attempt"), feed.get("last_success"))
                for feed in expectation.before_feeds}
    succeeded_since = 0.0
    for _ in range(max(1, timeout // 2)):
        states = policy_states(client, ids)
        feeds = feed_states(client)
        if expectation.mode == "local":
            done, succeeded_since = _feed_local_wait(states, feeds, initial, attempts,
                                                     succeeded_since)
            if done:
                return states, feeds
        elif _feed_attempted(feeds, attempts):
            time.sleep(2)
            return policy_states(client, ids), feed_states(client)
        time.sleep(2)
    return policy_states(client, ids), feed_states(client)


def build_snapshots(stack: Stack, client: Client, ids: dict[str, dict],
                    entries: dict[str, Entry],
                    sent: dict[str, list[dict[str, object]]]) -> dict[str, dict[str, dict]]:
    """Wait for events and build one decision record per request and policy."""
    wanted = {str(item["request_id"]) for values in sent.values() for item in values}
    events = wait_events(stack, wanted)
    views = policy_views(client, ids)
    snapshots: dict[str, dict[str, dict]] = {}
    for key in POLICY_KEYS:
        records: dict[str, dict] = {}
        for item in sent[key]:
            record = detection_comparison.build_record(
                events.get(str(item["request_id"])), None, int(item["status"]))
            entry = entries.get(str(item["name"]))
            record["set"] = entry.set_name if entry else "gotestwaf"
            record["kind"] = entry.kind if entry else "attack"
            records[str(item["name"])] = record
        snapshots[key] = {"policy": policy_summary(views[key]), "requests": records}
    return snapshots


def _blocked(record: dict) -> bool:
    """Return whether one decision record refused the request."""
    return record.get("decision") == "blocked"


def _row_outcome(name: str, old_record: dict, new_record: dict,
                 labels: dict[str, str]) -> dict[str, object]:
    """Compare one request's decision before and after the update."""
    was_blocked = _blocked(old_record)
    is_blocked = _blocked(new_record)
    outcome: dict[str, object] = {
        "name": name, "was": was_blocked, "is": is_blocked,
        "ordinary": old_record.get("set") == "legit",
        "lost": None, "gained": not was_blocked and is_blocked,
    }
    if was_blocked and not is_blocked:
        old_rules = set(old_record.get("matched_rules") or [])
        new_rules = set(new_record.get("matched_rules") or [])
        missing = sorted(old_rules - new_rules)
        outcome["lost"] = {
            "name": name, "set": old_record.get("set"),
            "kind": old_record.get("kind") or new_record.get("kind") or "attack",
            "before": old_record.get("decision"), "after": new_record.get("decision"),
            "missing_rules": missing,
            "missing_rule_names": [labels.get(rule, rule) for rule in missing],
        }
    return outcome


def _row_outcomes(old: dict[str, dict], new: dict[str, dict],
                  labels: dict[str, str]) -> list[dict[str, object]]:
    """Compare every request name recorded on both sides."""
    return [_row_outcome(name, old[name], new[name], labels)
            for name in sorted(set(old) & set(new))]


def _ordinary_summary(outcomes: list[dict[str, object]]) -> dict[str, int]:
    """Count refused ordinary requests before and after the update."""
    ordinary = [outcome for outcome in outcomes if outcome["ordinary"]]
    return {"total": len(ordinary),
            "refused_before": sum(int(bool(outcome["was"])) for outcome in ordinary),
            "refused_after": sum(int(bool(outcome["is"])) for outcome in ordinary)}


def _trigger_keys(labels: dict[str, str], entry: str) -> list[str]:
    """Return the matched-rule triggers that name one community entry."""
    return [key for key, value in labels.items() if value == entry]


def _community_sample_summary(old: dict[str, dict], new: dict[str, dict],
                              labels_before: dict[str, str],
                              labels_after: dict[str, str]) -> dict[str, object]:
    """Count community rule samples whose own rule matched before and after."""
    names = sorted(name for name in set(old) & set(new) if name.startswith("community-rule/"))
    matched_before = 0
    matched_after = 0
    lost: list[dict[str, object]] = []
    for name in names:
        entry = name.split("/", 1)[1]
        before_rules = set(old[name].get("matched_rules") or [])
        after_rules = set(new[name].get("matched_rules") or [])
        was = any(key in before_rules for key in _trigger_keys(labels_before, entry))
        is_refused = any(key in after_rules for key in _trigger_keys(labels_after, entry))
        matched_before += int(was)
        matched_after += int(is_refused)
        if was and not is_refused:
            lost.append({"name": name, "entry": entry})
    return {"total": len(names), "matched_before": matched_before,
            "matched_after": matched_after, "lost": lost}


def compare_requests(before: dict[str, Any], after: dict[str, Any],
                     labels_before: dict[str, str],
                     labels_after: dict[str, str] | None = None) -> dict[str, Any]:
    """Compare one policy's decisions before and after the update."""
    old = before.get("requests") or {}
    new = after.get("requests") or {}
    outcomes = _row_outcomes(old, new, labels_before)
    lost = [outcome["lost"] for outcome in outcomes if outcome["lost"]]
    samples = _community_sample_summary(old, new, labels_before,
                                        labels_after if labels_after is not None else labels_before)
    return {
        "total": len(outcomes),
        "missing_names": sorted(set(old) - set(new)),
        "added_names": sorted(set(new) - set(old)),
        "refused_before": sum(int(bool(outcome["was"])) for outcome in outcomes),
        "refused_after": sum(int(bool(outcome["is"])) for outcome in outcomes),
        "lost_refusals": lost, "lost_count": len(lost),
        "gained_refusals": sum(int(bool(outcome["gained"])) for outcome in outcomes),
        "ordinary": _ordinary_summary(outcomes),
        "community_samples": samples,
    }


def lost_by_kind(lost: list[dict[str, object]]) -> dict[str, int]:
    """Count lost refusals by request kind."""
    counts = {"attack": 0, "benign": 0, "ordinary": 0}
    for item in lost:
        kind = str(item.get("kind") or "attack")
        counts[kind if kind in counts else "attack"] += 1
    return counts


def render_markdown(result: dict[str, Any]) -> str:
    """Render the per-transition, per-policy result table."""
    lines = ["# Updated installation protection comparison", ""]
    lines.append(f"Previous: `{result['previous_image']}`")
    lines.append(f"Candidate: `{result['candidate_image']}`")
    lines.append(f"Feed mode: `{result['feed_mode']}`, profile `{result['profile']}`, "
                 f"seed {result['seed']}, GoTestWAF {'yes' if result['gotestwaf'] else 'no'}")
    if result.get("left_out"):
        lines.append("")
        lines.append("Left out on both builds: " + ", ".join(
            f"{item.get('part')} ({item.get('reason')})" for item in result["left_out"]))
    lines += ["", "| Policy | Rules before -> after | Selection before -> after | "
              "Refused before | Refused after | Lost (attack / benign / ordinary) | "
              "Ordinary refused before -> after | Ordinary requests | "
              "Community samples refused before -> after |",
              "| --- | ---: | --- | ---: | ---: | --- | --- | ---: | ---: |"]
    for key in POLICY_KEYS:
        policy = result["policies"][key]
        cmp_ = policy["comparison"]
        counts = lost_by_kind(cmp_["lost_refusals"])
        selection = f"{policy['before'].get('selection') or 'none'} -> " \
                    f"{policy['after'].get('selection') or 'none'}"
        samples = cmp_.get("community_samples") or {"total": 0, "matched_before": 0,
                                                    "matched_after": 0}
        lines.append(
            f"| {POLICY_TITLES[key]} | {policy['before']['rule_count']} -> "
            f"{policy['after']['rule_count']} | {selection} | {cmp_['refused_before']} | "
            f"{cmp_['refused_after']} | {cmp_['lost_count']} ({counts['attack']} / "
            f"{counts['benign']} / {counts['ordinary']}) | "
            f"{cmp_['ordinary']['refused_before']} -> {cmp_['ordinary']['refused_after']} | "
            f"{cmp_['ordinary']['total']} | "
            f"{samples['matched_before']} -> {samples['matched_after']} of {samples['total']} |")
    return "\n".join(lines) + "\n"


def write_snapshots(out_dir: Path, side: str, snapshots: dict[str, dict[str, dict]]) -> None:
    """Store every policy's decision snapshot for one side."""
    for key in POLICY_KEYS:
        path = out_dir / f"{side}-{key}.json"
        path.write_text(json.dumps(snapshots[key], indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")


DESCRIPTION = "Check that an updated installation refuses everything it refused before."
EPILOG = (
    "Examples:\n"
    "  %(prog)s --previous-image ghcr.io/x/previous --candidate-image ghcr.io/x/candidate "
    "--out /tmp/update-protection\n"
    "  %(prog)s --previous-image ghcr.io/x/previous --candidate-image ghcr.io/x/candidate "
    "--feed-mode local --feed-dir DIR --feed-cert PEM --feed-key PEM --out /tmp/update-protection\n"
    "  %(prog)s --previous-image ghcr.io/x/previous --candidate-image ghcr.io/x/candidate "
    "--profile small --skip-gotestwaf --out /tmp/update-protection\n"
    "Exit status: 0 comparison complete and every check passed, 1 request names differ or a "
    "check failed, 2 usage or setup error."
)


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Argument parser whose usage errors print the complete help."""

    def error(self, message: str) -> NoReturn:
        """Print the error, then the full help, and exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def _add_gotestwaf(stack: Stack, sent: dict[str, list[dict[str, object]]], side: str) -> None:
    """Run GoTestWAF against every policy and append its requests to the wire records."""
    for key in POLICY_KEYS:
        print(f"GoTestWAF {key}: {side}", flush=True)
        sent[key].extend(gotestwaf_sent_for(stack, key))


def _side_snapshots(context: SideContext, side: str) -> dict[str, dict[str, dict]]:
    """Warm the policies, send the plan, capture events and store the snapshots."""
    warm_policies(context.stack)
    sent = send_plan(context.client, context.stack, context.blocks)
    if context.options.use_gotestwaf:
        _add_gotestwaf(context.stack, sent, side)
    snapshots = build_snapshots(context.stack, context.client, context.ids,
                                context.entries, sent)
    write_snapshots(context.out_dir, side, snapshots)
    return snapshots


def _build_policies(before_state: dict[str, dict[str, object]],
                    after_state: dict[str, dict[str, object]],
                    before_snapshots: dict[str, dict[str, dict]],
                    after_snapshots: dict[str, dict[str, dict]]) -> dict[str, Any]:
    """Compare every tracked policy and return the per-policy result records."""
    policies: dict[str, Any] = {}
    for key in POLICY_KEYS:
        comparison = compare_requests(before_snapshots[key], after_snapshots[key],
                                      before_state[key].get("labels") or {},
                                      after_state[key].get("labels") or {})
        policies[key] = {"before": before_state[key], "after": after_state[key],
                         "comparison": comparison}
    return policies


def run_transition(options: ComparisonOptions, capabilities: dict) -> dict[str, Any]:
    """Run one upgrade transition and return its result record."""
    out_dir = options.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    feed_ca = options.feed_ca or options.feed_cert
    project = "aegis-update-" + secrets.token_hex(4)
    temp = Path(tempfile.mkdtemp(prefix="aegis-update-"))
    stack = Stack(project, temp, options.previous_image, options.feed_mode, options.feed_dir,
                  options.feed_cert, feed_ca, options.feed_key,
                  gotestwaf=options.use_gotestwaf)
    blocks, left_out = build_plan(capabilities, options.profile, options.seed)
    entries = entry_index(blocks)
    print(f"plan: {len(entries)} requests per policy, {len(blocks)} declaration blocks", flush=True)
    try:
        stack.write_fixture()
        stack.up()
        client, _, ids = setup_install(stack)
        client = Client(stack)
        client.login("update-admin", stack.password)
        before_state = policy_states(client, ids)
        before_context = SideContext(stack, client, ids, blocks, entries, options, out_dir)
        before_snapshots = _side_snapshots(before_context, "before")
        before_feeds = feed_states(client)
        stack.upgrade(options.candidate_image)
        client = Client(stack)
        wait_ready(client)
        client.login("update-admin", stack.password)
        expectation = FeedWait(before_state, before_feeds, options.feed_mode)
        after_state, after_feeds = wait_feed(client, ids, expectation)
        time.sleep(3)
        after_context = SideContext(stack, client, ids, blocks, entries, options, out_dir)
        after_snapshots = _side_snapshots(after_context, "after")
        policies = _build_policies(before_state, after_state, before_snapshots, after_snapshots)
        return {
            "previous_image": options.previous_image, "candidate_image": options.candidate_image,
            "feed_mode": options.feed_mode, "profile": options.profile, "seed": options.seed,
            "gotestwaf": options.use_gotestwaf, "left_out": left_out,
            "policies": policies, "feeds_after": after_feeds,
        }
    finally:
        stack.close()
        shutil.rmtree(temp, ignore_errors=True)


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=DESCRIPTION, epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--previous-image", required=True,
                        help="published v1.0 image digest or tag to start")
    parser.add_argument("--candidate-image", required=True,
                        help="candidate image digest or tag to update to")
    parser.add_argument("--feed-mode", choices=("blocked", "local", "official"), default="blocked",
                        help="official feed host visibility during the update (default: blocked)")
    parser.add_argument("--feed-dir", default="", help="directory holding the local release fixture files")
    parser.add_argument("--feed-cert", default="", help="PEM certificate chain for the local feed server")
    parser.add_argument("--feed-ca", default="", help="PEM root certificate trusted for the local feed")
    parser.add_argument("--feed-key", default="", help="PEM private key for the local feed server")
    parser.add_argument("--out", required=True, help="directory for snapshots, reports and probe data")
    parser.add_argument("--profile", choices=("full", "small"), default="full",
                        help="request plan size (default: full)")
    parser.add_argument("--seed", type=positive_int, default=DEFAULT_SEED,
                        help="seed for the deterministic generated request plan")
    parser.add_argument("--skip-gotestwaf", action="store_true",
                        help="skip the GoTestWAF recorded attack set")
    return parser


def validate_args(args: argparse.Namespace, parser: FullHelpArgumentParser) -> None:
    """Refuse missing local-feed inputs."""
    if args.feed_mode != "local":
        return
    if not (args.feed_dir and args.feed_cert and args.feed_key):
        parser.error("--feed-mode local needs --feed-dir, --feed-cert and --feed-key")
    for value in (args.feed_dir, args.feed_cert, args.feed_key, args.feed_ca or args.feed_cert):
        if not Path(value).exists():
            parser.error(f"feed fixture path does not exist: {value}")


def capabilities_for(images: list[str], out_dir: Path) -> dict:
    """Probe each image once and return one shared capability document."""
    documents = []
    for image in images:
        print(f"probing capabilities of {image}", flush=True)
        documents.append(image_capabilities.probe_image(image))
    merged = image_capabilities.merge_capabilities(documents)
    image_capabilities.write_capabilities(out_dir / "capabilities.json", merged)
    return merged


def _pinned_identity(summary: dict[str, Any]) -> tuple[object, list[int]]:
    """Return the update mode and sorted rule ids stored on one policy view."""
    return (summary.get("update_mode"),
            sorted(int(rule_id) for rule_id in summary.get("rule_ids") or []))


def _policy_summary(key: str, policy: dict[str, Any]) -> dict[str, object]:
    """Return one policy's report entry and check flags for the summary."""
    comparison = policy["comparison"]
    before = policy["before"]
    after = policy["after"]
    attacks = [item for item in comparison["lost_refusals"] if item.get("kind") == "attack"]
    pinned = key in ("all", "own")
    samples = comparison.get("community_samples") or {
        "total": 0, "matched_before": 0, "matched_after": 0, "lost": []}
    entry = {
        "rules_before": before["rule_count"],
        "rules_after": after["rule_count"],
        "selection_before": before.get("selection"),
        "selection_after": after.get("selection"),
        "refused_before": comparison["refused_before"],
        "refused_after": comparison["refused_after"],
        "lost_count": comparison["lost_count"],
        "lost_attacks": len(attacks),
        "ordinary_refused_before": comparison["ordinary"]["refused_before"],
        "ordinary_refused_after": comparison["ordinary"]["refused_after"],
        "ordinary_total": comparison["ordinary"]["total"],
        "community_samples_matched_before": samples["matched_before"],
        "community_samples_matched_after": samples["matched_after"],
        "community_samples_total": samples["total"],
    }
    return {
        "entry": entry,
        "complete": not (comparison["missing_names"] or comparison["added_names"]),
        "attack_names": [str(item.get("name") or "") for item in attacks],
        "pinned_count_changed": pinned and before["rule_count"] != after["rule_count"],
        "pinned_set_changed": pinned and _pinned_identity(before) != _pinned_identity(after),
        "follow_ok": key not in ("basic", "follow") or after.get("selection") == "all",
        "samples_checked": key in ("basic", "follow", "all"),
        "samples_complete": samples["total"] > 0
        and samples["matched_before"] == samples["total"]
        and samples["matched_after"] == samples["total"],
        "samples_report": {"total": samples["total"],
                           "matched_before": samples["matched_before"],
                           "matched_after": samples["matched_after"],
                           "lost_count": len(samples.get("lost") or [])},
    }


def protection_summary(result: dict[str, Any]) -> dict[str, object]:
    """Return the check assertions and per-policy numbers for one result."""
    policies: dict[str, object] = {}
    samples_report: dict[str, object] = {}
    complete = True
    lost_attack_names: list[str] = []
    pinned_count_ok = True
    pinned_set_ok = True
    follow_ok = True
    samples_kept = True
    for key in POLICY_KEYS:
        summary = _policy_summary(key, result["policies"][key])
        policies[key] = summary["entry"]
        samples_report[key] = summary["samples_report"]
        complete = complete and bool(summary["complete"])
        lost_attack_names.extend(summary["attack_names"])
        pinned_count_ok = pinned_count_ok and not summary["pinned_count_changed"]
        pinned_set_ok = pinned_set_ok and not summary["pinned_set_changed"]
        follow_ok = follow_ok and bool(summary["follow_ok"])
        if summary["samples_checked"]:
            samples_kept = samples_kept and bool(summary["samples_complete"])
    return {
        "complete": complete,
        "lost_attack_names": sorted(set(lost_attack_names)),
        "pinned_count_unchanged": pinned_count_ok,
        "pinned_unchanged": pinned_count_ok and pinned_set_ok,
        "follow_selection_kept": follow_ok,
        "community_samples_kept": samples_kept,
        "community_samples": samples_report,
        "policies": policies,
    }

def run_comparison(options: ComparisonOptions) -> dict:
    """Probe both images, run one transition and write its reports."""
    options.out_dir.mkdir(parents=True, exist_ok=True)
    capabilities = capabilities_for([options.previous_image, options.candidate_image],
                                    options.out_dir)
    result = run_transition(options, capabilities)
    (options.out_dir / "update-protection.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (options.out_dir / "update-protection.md").write_text(render_markdown(result),
                                                          encoding="utf-8")
    return result


def _cli_options(args: argparse.Namespace) -> ComparisonOptions:
    """Convert parsed CLI arguments into the comparison options."""
    return ComparisonOptions(
        previous_image=args.previous_image, candidate_image=args.candidate_image,
        out_dir=Path(args.out), feed_mode=args.feed_mode, profile=args.profile, seed=args.seed,
        feed_dir=Path(args.feed_dir) if args.feed_dir else None,
        feed_cert=Path(args.feed_cert) if args.feed_cert else None,
        feed_ca=Path(args.feed_ca) if args.feed_ca else None,
        feed_key=Path(args.feed_key) if args.feed_key else None,
        use_gotestwaf=not args.skip_gotestwaf)


def main(argv: list[str] | None = None) -> int:
    """Run the protection check and write its reports; returns the exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    validate_args(args, parser)
    try:
        result = run_comparison(_cli_options(args))
    except (AssertionError, RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"FAILED: {error}", file=sys.stderr, flush=True)
        return 2
    print(render_markdown(result), flush=True)
    summary = protection_summary(result)
    passed = (summary["complete"] and summary["pinned_unchanged"]
              and summary["follow_selection_kept"] and summary["community_samples_kept"])
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
