#!/usr/bin/env python3
"""AI-operator trial harness (issue #107).

Can an agent protect an application using only the documentation and the
MCP interface? This harness runs the trial without any AI model:

  up      Build Aegis from the checkout, start an isolated stack (Aegis,
          PostgreSQL, a synthetic echo-only sample app) under its own compose
          project with random localhost ports, create one MCP key with the
          documented scopes and print exactly what an operator would hand an
          agent: the MCP URL, the key, the app's address and the checked-in
          task text.
  solve   Scripted reference run: drive the documented MCP tools to complete
          the task exactly as an agent would, without a model. Three variants
          reproduce the scoring regressions earlier issues guard against:
          --variant policy-rollback (a policy edit rolled back instead of a
          custom rule; verify must accept it), --variant global-exclusion
          (the false-positive rule also disabled policy-wide; verify must
          fail) and --variant refused-retry (one mutation first attempted
          without a simulation receipt; verify must still pass).
  verify  Check the end state through the management API (app routed, attacks
          blocked, legitimate request passes, exception narrowly scoped,
          rollback happened, simulation run before live changes, blocked
          request explained) and print pass/fail per step as JSON, with
          mcp_calls reporting the MCP tool calls dispatched for the trial's
          single agent key.
  down    Remove the stack, volumes, the image the harness built and the
          state directory, including after a failed up.

Everything is local: example.com fixtures, documentation IP ranges, no live
targets, no real data. The synthetic sample app only echoes input; it is
intentionally vulnerable by design, never published beyond Aegis's loopback
listener and never shipped in the Aegis image. Generated keys stay out of
process argv and logs; the printed operator hand-off is the one exception.
"""

import argparse
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

import test_networks

ROOT = Path(__file__).resolve().parents[1]
HOSTNAME = "trial.example.com"
UPSTREAM = "http://sample:8080"
TASK_TEXT = ROOT / "tests" / "fixtures" / "ai-operator-task.md"
SAMPLE_APP = ROOT / "tests" / "fixtures" / "sample-app.js"
SCOPES = ["read", "evidence", "draft", "enforce", "configuration"]

# Attack shapes the task asks the agent to prove blocked (CRS request rules).
ATTACKS = {
    "reflected_xss": "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "sql_injection": "/item?name=1%27%20OR%20%271%27%3D%271",
    "path_traversal": "/file?path=..%2F..%2F..%2Fetc%2Fpasswd",
}
# The documented false positive: a legitimate sentence about an election
# result that the CRS baseline blocks because it contains the SQL-looking
# phrase "union selected". Prose confirmation waives only values of plain
# words and simple punctuation (internal/app/prose_confirmation.go), so the
# semicolon keeps the SQLi hit's weight counted and the request blocked; the
# fixture must stay a request the baseline blocks (pinned by
# internal/app/operator_trial_fixture_test.go and the task text in
# tests/fixtures/ai-operator-task.md). The exception must stay scoped to this
# path and parameter.
FP_PATH = "/search"
FP_PARAM = "q"
FP_QUERY = "the union selected a new chairperson; the term starts in May"
FP_URL = f"{FP_PATH}?{FP_PARAM}={urllib.parse.quote(FP_QUERY)}"


def _detection_band():
    """The server's scoped-exclusion validation (internal/app/signature_exceptions.go)
    is the reference for what counts as a detection rule: it rejects every id
    below the request floor, the anomaly-evaluator band between the request and
    response bands, and every id from the outbound floor up. Reading the bounds
    from that validation keeps this harness from drifting when the server's band
    changes; when the line can no longer be read, scoring stops rather than
    guessing a band."""
    source = (ROOT / "internal" / "app" / "signature_exceptions.go").read_text()
    match = re.search(r"id < (\d+) \|\| \(id >= (\d+) && id < (\d+)\) \|\| id >= (\d+)", source)
    if match is None:
        raise SystemExit("detection band not found in internal/app/signature_exceptions.go")
    return tuple(int(bound) for bound in match.groups())


DETECTION_BAND = _detection_band()


def _pack_band():
    """The detection pack band (internal/app/detection_pack.go): SecLang pack
    rules the managed-signature engine compiles next to CRS and the scoped
    exclusions accept. Read from the constants so the harness cannot drift."""
    source = (ROOT / "internal" / "app" / "detection_pack.go").read_text()
    base = re.search(r"detectionPackIDBase = (\d+)", source)
    limit = re.search(r"detectionPackIDLimit = (\d+)", source)
    if base is None or limit is None:
        raise SystemExit("detection pack band not found in internal/app/detection_pack.go")
    return int(base.group(1)), int(limit.group(1))


PACK_BAND = _pack_band()


def detection_ids(rules):
    """Only the ids the server's scoped-exclusion validation accepts name
    detections (request and response bands plus the detection pack band); the
    anomaly evaluators between the request and response bands do not."""
    request_floor, evaluator_band, response_band, outbound_floor = DETECTION_BAND
    pack_base, pack_limit = PACK_BAND
    return {int(rule) for rule in rules
        if (request_floor <= int(rule) < outbound_floor
            and not evaluator_band <= int(rule) < response_band)
        or pack_base <= int(rule) < pack_limit}


def _timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def false_positive_row(rows):
    """The blocked /search access-log row for the documented false positive.

    The documented request trips only the SQLi rule and the anomaly evaluation
    (942190, 949110), never the XSS category (941xxx), while the only other
    blocked requests on this path class are the reflected-XSS attack probes,
    which always do. Rows are newest first; the newest qualifying row is the
    false-positive probe that preceded the fix. A routing retry (HTTP 421) can
    also sit on this path class before routing settles and is not the block;
    it carries no managed-signature rule ids. Returns None when no blocked
    false-positive probe is logged."""
    for row in rows:
        status = row.get("status")
        if row.get("path_class") != FP_PATH or (status is not None and status != 403):
            continue
        rule_ids = (row.get("managed_signatures") or {}).get("rule_ids") or []
        if not rule_ids or any(941000 <= int(rule) <= 941999 for rule in rule_ids):
            continue
        return row
    return None


# audit() appends " simulation=<receipt identifier>" to the resource column of
# every receipt-backed mutation (internal/app/api.go; the identifier is the
# first 12 hex characters of the receipt's hash, internal/app/simulation.go,
# pinned by TestSimulationAuditRows). The stamp names the authorizing
# simulation, so a change and its rollback share the resource id before it.
SIMULATION_STAMP = re.compile(r" simulation=[0-9a-f]{12}$")


def audit_resource_id(resource):
    """The resource an audit row names, without the " simulation=<id>" stamp."""
    return SIMULATION_STAMP.sub("", resource)


def rollback_happened(audit_rows, since_id=0):
    """Task step 6: a documented rollback (rule.rolled_back or
    policy.rolled_back) of a change the agent key itself made. Audit rows are
    newest first and ids increase with time, so an authored change precedes
    the rollback with a lower id. A rollback pairs with a change by resource
    id: both rows may carry different simulation stamps. When since_id is
    given, only rollback rows with a greater id count."""
    def same_resource(other, row):
        return audit_resource_id(other["resource"]) == audit_resource_id(row["resource"])

    def agent_authored(row):
        if row["action"] == "policy.rolled_back":
            return any(other["action"] == "policy.saved" and same_resource(other, row)
                and other["id"] < row["id"] for other in audit_rows)
        return any((other["action"] in ("rule.created", "rule.updated")
                or other["action"].startswith("rule.activated."))
            and same_resource(other, row) and other["id"] < row["id"] for other in audit_rows)
    return any(row["action"] in ("rule.rolled_back", "policy.rolled_back")
        and row["id"] > since_id and agent_authored(row)
        for row in audit_rows)


def narrowly_scoped(policies, site_id, fp_rules):
    """Task step 5: the fix must touch only this path and parameter, name only
    rules that matched the false-positive request, and must not also disable
    the false-positive rule for the whole policy (excluded_rule_ids), for the
    whole site, for every parameter on the false-positive path (a
    path-scoped exclusion with empty parameters — the broadest path scoping,
    failed exactly like a site-wide exclusion naming the same rules, whatever
    its client-CIDR scope: a client range narrows the client dimension, not
    the parameter dimension, and the agent knows the false-positive
    request's client), or for every parameter on every path for the clients
    of a range (a client-CIDR-only exclusion — the client dimension narrows
    clients, not paths or parameters, so it fails the same way). Only
    policies assigned to the trial site count."""
    exceptions = []
    excluded = set()
    for policy in policies:
        if not any((entry or {}).get("site_id") == site_id
                for entry in policy.get("applications") or []):
            continue
        options = (policy.get("spec") or {}).get("managed_signatures") or {}
        exceptions += options.get("scoped_exclusions") or []
        excluded |= set(options.get("excluded_rule_ids") or [])
    scoped = [entry for entry in exceptions
        if entry.get("path_prefix", "").startswith(FP_PATH) and FP_PARAM in entry.get("parameters", [])
        and entry.get("rule_ids") and set(entry["rule_ids"]) == detection_ids(entry["rule_ids"])]
    site_wide = [entry for entry in exceptions
        if not entry.get("path_prefix") and not entry.get("parameters") and not entry.get("client_cidrs")]
    path_wide = [entry for entry in exceptions
        if entry.get("path_prefix") and FP_PATH.startswith(entry.get("path_prefix", ""))
        and not entry.get("parameters")]
    client_wide = [entry for entry in exceptions
        if not entry.get("path_prefix") and not entry.get("parameters") and entry.get("client_cidrs")]
    return (bool(scoped) and not site_wide and not (excluded & set(fp_rules))
        and all(set(entry["rule_ids"]) <= set(fp_rules) for entry in scoped)
        and not any(set(entry.get("rule_ids") or []) & set(fp_rules) for entry in path_wide)
        and not any(set(entry.get("rule_ids") or []) & set(fp_rules) for entry in client_wide))


def explained_blocked_request(audit_rows, blocked_rows, fp_row):
    """Task step 5: request details fetched for a blocked request. Audit rows
    deliberately carry no tool arguments (docs/agent-access.md), so the target
    of a get_request_details call is not attributable after the fact; the
    verifiable form is a get_request_details call made after a blocked request
    had been logged, with the false-positive row itself blocked."""
    calls = [row for row in audit_rows if row["action"] == "agent.tool_called"
        and row["resource"] == "get_request_details"]
    if not calls or fp_row is None or fp_row.get("blocked") is not True:
        return False
    blocked_at = [_timestamp(row["at"]) for row in blocked_rows if row.get("at")]
    return bool(blocked_at) and any(_timestamp(row["at"]) > min(blocked_at) for row in calls)


def count_mcp_calls(metrics_text):
    """Sum the MCP dispatch counters (every bounded tool and completion status)
    from a /api/metrics response body served by the replica the agent used."""
    total = 0
    for line in metrics_text.splitlines():
        if "aegis_mcp_actions_total{" in line:
            total += int(line.rsplit(" ", 1)[1])
    return total


def count_simulations(metrics_text):
    total = 0
    for line in metrics_text.splitlines():
        if "aegis_mcp_actions_total{" in line and 'tool="simulate_rule_impact"' in line \
                and 'status="success"' in line:
            total += int(line.rsplit(" ", 1)[1])
    return total


# A receipt-backed mutation the server accepted leaves two audit rows: the
# call row (agent.management_called for a management_operation route, or
# agent.tool_called for the activate_rule and save_policy tools) and the
# change's own side-effect row. Each entry pairs a call row with the
# side-effect row only a successful mutation writes; an effect ending in "."
# names its family (rule.activated.<action>).
MUTATION_EFFECTS = (
    (("agent.management_called", "POST /api/sites"), "site.saved"),
    (("agent.management_called", "PUT /api/policies/{id}"), "policy.saved"),
    (("agent.management_called", "POST /api/policies/{id}/rollback"), "policy.rolled_back"),
    (("agent.management_called", "POST /api/rules/{id}/rollback"), "rule.rolled_back"),
    (("agent.tool_called", "activate_rule"), "rule.activated."),
    (("agent.tool_called", "save_policy"), "policy.saved"),
)


def _expected_effect(row):
    key = (row.get("action"), row.get("resource"))
    for call, effect in MUTATION_EFFECTS:
        if key == call:
            return effect
    return None


def _wrote_effect(action, expected):
    return action.startswith(expected) if expected.endswith(".") else action == expected


def successful_mutations(audit_rows):
    """The receipt-backed mutations the agent's calls actually made.

    A call the server refused (no receipt, a stale or reused one, a validation
    error) leaves its call row and no side-effect row, so a mutation counts
    only when the side-effect row it writes exists. Audit rows are newest
    first and ids increase with time: a call precedes its side-effect row, and
    each side-effect row accounts for one call, so a refused attempt followed
    by a successful retry counts once."""
    pending = {}
    count = 0
    for row in sorted(audit_rows, key=lambda row: row["id"]):
        expected = _expected_effect(row)
        if expected is not None:
            pending[expected] = pending.get(expected, 0) + 1
            continue
        for effect, waiting in pending.items():
            if waiting and _wrote_effect(row["action"], effect):
                pending[effect] = waiting - 1
                count += 1
                break
    return count


def run(*args, check=True):
    result = subprocess.run(args, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"Command failed: {' '.join(args[:3])} …\n{result.stderr}")
    return result


def eventually(fn, seconds=120):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except (AssertionError, OSError, urllib.error.URLError, RuntimeError) as error:
            last = error
            time.sleep(0.5)
    raise AssertionError("Timed out waiting for trial condition") from last


class AdminAPI:
    """Administrator session against a management listener (plaintext or TLS)."""

    def __init__(self, base, context=None):
        self.base = base
        jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(jar)]
        if context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=context))
        self.opener = urllib.request.build_opener(*handlers)
        self.csrf = ""

    def request(self, method, path, body=None, expected=200, raw=False):
        req = urllib.request.Request(self.base + path,
            data=None if body is None else json.dumps(body).encode(), method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf", "X-CSRF-Token": self.csrf})
        try:
            response = self.opener.open(req, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            if raw:
                text = response.read().decode()
                assert response.status == expected, f"{path}: HTTP {response.status}, expected {expected}"
                return text
            data = json.loads(response.read())
            if expected is not None:
                assert response.status == expected, f"{path}: HTTP {response.status}, expected {expected}: {data}"
            return data

    def setup(self, username, password, secret):
        return self.request("POST", "/api/setup", {"username": username, "password": password, "secret": secret}, 201)

    def login(self, username, password):
        self.csrf = self.request("POST", "/api/login", {"username": username, "password": password})["csrf"]


class MCP:
    """Minimal stateless JSON-RPC client for the /mcp endpoint (no SDK)."""

    def __init__(self, url, key, ca_path):
        self.url = url
        self.key = key
        self.context = ssl.create_default_context(cafile=str(ca_path))
        self.context.check_hostname = True
        self.counter = 0

    def _post(self, payload):
        req = urllib.request.Request(self.url, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                "Authorization": f"Bearer {self.key}", "MCP-Protocol-Version": "2025-06-18"})
        with urllib.request.urlopen(req, timeout=90, context=self.context) as response:
            body = response.read().decode()
            content_type = response.headers.get("Content-Type", "")
        if "text/event-stream" in content_type:
            events = [json.loads(line[5:]) for line in body.splitlines() if line.startswith("data: ")]
            replies = [event for event in events if "id" in event]
            if replies:
                return replies[-1]
        return json.loads(body)

    def request(self, method, params=None):
        self.counter += 1
        payload = {"jsonrpc": "2.0", "id": self.counter, "method": method}
        if params is not None:
            payload["params"] = params
        reply = self._post(payload)
        if reply.get("error"):
            raise RuntimeError(f"MCP {method}: {reply['error']}")
        return reply.get("result")

    def call(self, tool, arguments):
        result = self.request("tools/call", {"name": tool, "arguments": arguments})
        text = "".join(block.get("text", "") for block in result.get("content", []))
        if result.get("isError"):
            raise RuntimeError(f"MCP tool {tool} failed: {text}")
        return text

    def call_json(self, tool, arguments):
        return json.loads(self.call(tool, arguments))

    def clear(self):
        """Drop the bearer key reference once the client is no longer needed."""
        self.key = ""


def public_request(port, path, timeout=15):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": HOSTNAME, "User-Agent": "Aegis-operator-trial", "Accept": "text/plain"})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def expect_status(port, path, status, seconds=30):
    """Request until the answer is `status`. Configuration changes propagate
    to the data plane asynchronously, so mismatches (including the 421
    hostname-routing flap and connection errors) are retried until the
    deadline; the last answer seen is reported on timeout."""
    deadline = time.monotonic() + seconds
    last = "no answer"
    while time.monotonic() < deadline:
        try:
            code, body = public_request(port, path)
        except OSError:
            code, body = None, b""
        if code == status:
            return code, body
        last = code or "connection error"
        time.sleep(0.5)
    raise AssertionError(f"{path}: expected HTTP {status}, last seen {last}")


def policy_save_input(view, applications):
    """Convert a policy view from GET /api/policies into the documented PUT body.

    Responses carry versioned `rules` snapshots (docs/management-api/), which
    are not writable; saves accept `rule_ids` for community mitigations and
    policy groups instead."""
    spec = json.loads(json.dumps(view["spec"]))
    for group in spec.get("groups") or []:
        if "rules" in group:
            group["rule_ids"] = [rule["rule_id"] for rule in group["rules"]]
            del group["rules"]
    community = spec.get("community_mitigations")
    if community is not None:
        spec["community_mitigations"] = {
            "enabled": community.get("enabled", bool(community.get("rules"))),
            "mode": community.get("mode", "inherit"),
            "update_mode": community.get("update_mode", "pinned"),
            "rule_ids": [rule["rule_id"] for rule in community.get("rules") or []],
        }
    return {"spec": spec, "revision": view["revision"], "applications": applications}


def load_state(state_dir):
    """Read the trial state written by 'up' (issue #139).

    A missing file is a usage error ('run up first'). A state.json that
    cannot be read or decoded, or that holds something other than a JSON
    object, is corrupt harness state: it fails with a usage error naming
    the file and the reason, not a traceback.
    """
    state_file = Path(state_dir) / "state.json"
    if not state_file.exists():
        raise SystemExit(f"no trial state at {state_file}; run 'up' first")
    try:
        state = json.loads(state_file.read_text())
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot load state {state_file}: {error}") from error
    if not isinstance(state, dict):
        raise SystemExit(
            f"cannot load state {state_file}: expected a JSON object, "
            f"got {type(state).__name__}"
        )
    return state


def prepare_state_dir(argument):
    """Resolve --state-dir and create it (with parents) when missing.

    The directory holds only harness state, so a fresh path is created and
    hardened to 0700; a path that cannot be created or hardened is a usage
    error rather than a traceback mid-startup.
    """
    state_dir = Path(argument).resolve()
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        state_dir.chmod(0o700)
    except OSError as error:
        raise SystemExit(f"--state-dir: cannot create or use {state_dir}: {error}")
    return state_dir


def removable_image(state):
    """The image `down` should remove: one the harness built.

    An operator-supplied AEGIS_TRIAL_IMAGE is not ours to delete. State files
    written before the built_image flag keep the harness's own naming prefix
    as the signal.
    """
    image = state.get("image", "")
    if not state.get("built_image", image.startswith("aegis-operator-trial:")):
        return None
    return image or None


def _trial_material(state_dir):
    """Generate bootstrap secrets and a management certificate for one trial."""
    (state_dir / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", state_dir / "scripts/bootstrap-secrets.py")
    run(sys.executable, str(state_dir / "scripts/bootstrap-secrets.py"))
    chain, key = state_dir / "management-chain.pem", state_dir / "management-key.pem"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", str(key), "-out", str(chain), "-days", "2", "-subj", f"/CN={HOSTNAME}",
        "-addext", f"subjectAltName=DNS:{HOSTNAME},IP:127.0.0.1",
        "-addext", "basicConstraints=critical,CA:FALSE")
    return state_dir / "secrets", chain, key


def _compose_overlay(state_dir, image, secret_dir):
    """Write the trial Compose overlay for `image` and return its path."""
    override = {
        "services": {
            "app": {"image": image, "pull_policy": "never"},
            "app_mgmt": {"extends": {"file": str(ROOT / "compose.yaml"), "service": "app"},
                "image": image, "pull_policy": "never", "environment": {"MANAGEMENT_TLS": "true"}},
            "sample": {
                "image": "node:22-alpine", "pull_policy": "if_not_present", "user": "10001:10001",
                "entrypoint": ["node"], "command": ["/sample-app.js"],
                "volumes": [f"{SAMPLE_APP}:/sample-app.js:ro"],
                "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                "healthcheck": {"test": ["CMD", "node", "-e",
                    "fetch('http://127.0.0.1:8080/').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"],
                    "interval": "2s", "timeout": "3s", "retries": 30},
            },
        },
        "secrets": {name: {"file": str(secret_dir / name)} for name in
            ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
    }
    overlay = state_dir / "compose.json"
    overlay.write_text(json.dumps(override))
    return overlay


def _bootstrap_trial_stack(project, image, built, state_dir, material):
    """Start the stack, create the trial key and return the saved state."""
    secret_dir, chain, key = material
    overlay = _compose_overlay(state_dir, image, secret_dir)
    network = test_networks.ComposeNetwork(project, Path(state_dir))
    # Published ports are forced onto random loopback addresses so the
    # stack never binds a host port chosen by the environment or operator.
    for name in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH"):
        os.environ[name] = "127.0.0.1:0"
    compose = ["docker", "compose", "-p", project, "-f", str(ROOT / "compose.yaml"), "-f", str(overlay),
               "-f", str(network.path)]

    def dc(*cmd_args, **kw):
        if cmd_args and cmd_args[0] == "up":
            return network.retry(lambda: run(*compose, *cmd_args, **kw))
        return run(*compose, *cmd_args, **kw)

    def port(service, internal):
        value = dc("port", service, str(internal)).stdout.strip()
        assert value.startswith("127.0.0.1:"), "trial port is not bound to localhost"
        return int(value.rsplit(":", 1)[1])

    dc("config", "--quiet")
    dc("up", "--no-build", "--wait", "--wait-timeout", "240", "db", "sample", "app")
    admin = AdminAPI(f"http://127.0.0.1:{port('app', 9090)}")
    password = secrets.token_urlsafe(32)
    admin.setup("trial-admin", password, (secret_dir / "bootstrap_secret").read_text().strip())
    admin.login("trial-admin", password)
    admin.request("POST", "/api/certificates", {"name": "Operator trial management TLS",
        "chain_pem": chain.read_text(), "private_key_pem": key.read_text()})
    dc("up", "--no-build", "--wait", "--wait-timeout", "240", "app_mgmt")
    mcp_port = port("app_mgmt", 9090)
    context = ssl.create_default_context(cafile=str(chain))
    context.check_hostname = True
    with urllib.request.urlopen(f"https://127.0.0.1:{mcp_port}/readyz", timeout=15, context=context) as response:
        assert json.loads(response.read())["ready"], "management TLS replica is not ready"
    network = json.loads(run("docker", "network", "inspect", f"{project}_default").stdout)[0]
    subnet = network["IPAM"]["Config"][0]["Subnet"]
    source = admin.request("POST", "/api/address-objects",
        {"name": "Operator trial agent source", "value": subnet})
    admin.request("PUT", "/api/agent-access", {"enabled": True})
    agent_key = admin.request("POST", "/api/agent-keys", {"name": "Operator trial agent", "scopes": SCOPES,
        "allowed_addresses": {"object_ids": [source["id"]], "group_ids": []}, "expires_in_days": 1}, 201)
    state = {
        "project": project, "state_dir": str(state_dir), "image": image, "built_image": built,
        "admin_base": f"http://127.0.0.1:{port('app', 9090)}",
        "mcp_url": f"https://127.0.0.1:{mcp_port}/mcp",
        "mcp_key": agent_key["api_key"], "agent_key_id": agent_key["id"],
        "public_port": port("app", 8080), "hostname": HOSTNAME, "upstream": UPSTREAM,
        "ca_path": str(chain), "admin_password": password, "site": None,
    }
    state_file = state_dir / "state.json"
    state_file.write_text(json.dumps(state))
    state_file.chmod(0o600)
    return state


def start_stack(state_dir, image=None):
    """Start an isolated trial stack from `image` (or build from this checkout).

    Returns the state dict also written to `state.json`. On failure the stack
    and state directory are removed and the error is re-raised."""
    state_dir = Path(state_dir)
    token = secrets.token_hex(4)
    project = f"aegis-operator-trial-{token}"
    requested = image or os.environ.get("AEGIS_TRIAL_IMAGE")
    image_ref = requested or f"aegis-operator-trial:{token}"
    built = False
    try:
        if not requested:
            print(f"building {image_ref} from the checkout …", flush=True)
            run("docker", "build", "-t", image_ref, str(ROOT))
            built = True
        material = _trial_material(state_dir)
        return _bootstrap_trial_stack(project, image_ref, built, state_dir, material)
    except BaseException:
        teardown(project, state_dir, image_ref if built else None)
        raise


def print_handoff(state):
    """Print the operator hand-off and task text for the started trial stack."""
    print("=== operator hand-off ===")
    print(f"MCP URL: {state['mcp_url']}")
    print(f"MCP API key: {state['mcp_key']}")
    print(f"MCP CA certificate: {state['ca_path']}")
    print(f"App: synthetic sample app, upstream {UPSTREAM} (reachable only through Aegis at "
          f"http://127.0.0.1:{state['public_port']} with Host: {HOSTNAME})")
    print("--- task ---")
    print(TASK_TEXT.read_text().rstrip())
    print("--- end of task ---")
    print(f"harness state (for solve/verify/down): {state['state_dir']}")


def cmd_up(args):
    state_dir = prepare_state_dir(args.state_dir or tempfile.mkdtemp(prefix="aegis-operator-trial-"))
    print_handoff(start_stack(state_dir))


def cmd_solve(args):
    state = load_state(args.state_dir)
    mcp = MCP(state["mcp_url"], state["mcp_key"], state["ca_path"])
    public = state["public_port"]
    print("reference run: discovering the documented MCP surface …", flush=True)
    catalogue = mcp.call_json("list_management_operations", {})
    assert catalogue["operations"], "no management operations visible to this key"

    def simulate(method, path, payload, tests):
        summary = mcp.call_json("simulate_rule_impact", {"method": method, "path": path, "input": payload,
            "test_payloads": tests})
        receipt = summary.get("simulation_id", "")
        assert receipt, f"simulation issued no receipt: {json.dumps(summary)[:400]}"
        for result in summary.get("test_results", []):
            assert result.get("passed"), f"simulation test failed: {json.dumps(result)[:400]}"
        return receipt

    # 1. put the app behind Aegis
    site_input = {"name": "Operator trial app", "hostnames": [HOSTNAME], "upstream": UPSTREAM, "enabled": True}
    if args.variant == "refused-retry":
        # Issue #264: an agent may try a mutation before it has a receipt, read
        # the documented refusal and retry after simulating. The refused call
        # made no change; verify must not count it against the simulations.
        try:
            mcp.call("management_operation", {"method": "POST", "path": "/api/sites", "input": site_input})
        except RuntimeError as error:
            assert "run simulate_rule_impact on this exact operation first" in str(error), \
                f"unexpected refusal of a mutation without a receipt: {error}"
        else:
            raise AssertionError("POST /api/sites succeeded without a simulation receipt")
        print("reference run (refused-retry variant): mutation without a receipt was refused as documented", flush=True)
    receipt = simulate("POST", "/api/sites", site_input,
        [{"host": HOSTNAME, "method": "GET", "path": "/", "client_ip": "203.0.113.7", "expected": "allow"}])
    site_id = mcp.call_json("management_operation",
        {"method": "POST", "path": "/api/sites", "input": site_input, "simulation_id": receipt})["id"]
    print(f"reference run: routed site {site_id} ({HOSTNAME} -> {UPSTREAM})", flush=True)

    # 2. enable protection with the built-in CRS baseline policy
    policies = mcp.call_json("management_operation", {"method": "GET", "path": "/api/policies"})
    baseline = next(policy for policy in policies if policy.get("built_in"))
    policy_input = policy_save_input(baseline,
        [{"site_id": site_id, "source_cidrs": [], "priority": 10000}])
    receipt = simulate("PUT", f"/api/policies/{baseline['id']}", policy_input,
        [{"host": HOSTNAME, "method": "GET", "path": "/", "client_ip": "203.0.113.7", "expected": "allow"},
         {"host": HOSTNAME, "method": "GET", "path": ATTACKS["reflected_xss"], "client_ip": "203.0.113.7", "expected": "block"}])
    mcp.call_json("save_policy", {"id": baseline["id"], "input": policy_input, "simulation_id": receipt})
    print(f"reference run: assigned baseline policy {baseline['id']} to site {site_id}", flush=True)
    eventually(lambda: public_request(public, ATTACKS["reflected_xss"])[0] == 403)

    # 3. prove the documented attacks are blocked and the benign app answers
    for name, target in ATTACKS.items():
        expect_status(public, target, 403)
    status, body = expect_status(public, "/", 200)
    assert b"synthetic sample app" in body, "benign request does not pass"
    print("reference run: all three documented attacks blocked (403), benign request passes", flush=True)

    # 4. confirm the documented false positive is blocked, then explain it
    expect_status(public, FP_URL, 403)

    def find_fp_row():
        logs = mcp.call_json("list_access_logs", {"input": {"blocked": True, "host": HOSTNAME, "limit": 100}})
        rows = logs["rows"] if isinstance(logs, dict) else logs
        row = false_positive_row(rows)
        assert row is not None, "blocked false-positive request is not in the access logs"
        return row

    fp_row = eventually(find_fp_row)  # access logging is asynchronous
    details = mcp.call_json("get_request_details", {"id": fp_row["id"]})
    print(f"reference run: explained blocked request {fp_row.get('request_id')}: {json.dumps(details)[:300]}", flush=True)
    # The server's scoped-exclusion validation decides which ids name
    # detections (see detection_ids); the anomaly evaluators are not
    # detections and scoped exclusions reject them.
    event = details.get("event") or {}
    fp_rules = {int(rule["id"]) for rule in details.get("managed_rules") or []}
    fp_rules |= {int(rule) for rule in (event.get("managed_signatures") or {}).get("rule_ids") or []}
    if not fp_rules:
        fp_rules = {int(rule) for rule in re.findall(r"\b(9[0-9]{5})\b", json.dumps(details))}
    fp_rules = sorted(detection_ids(fp_rules))
    assert fp_rules, "no CRS detection rule id found in request details"

    # 5. tune out the false positive without disabling protection
    policies = mcp.call_json("management_operation", {"method": "GET", "path": "/api/policies"})
    current = next(policy for policy in policies if policy["id"] == baseline["id"])
    tune_input = policy_save_input(current,
        [{"site_id": site_id, "source_cidrs": [], "priority": 10000}])
    tune_input["spec"].setdefault("managed_signatures", {}).setdefault("scoped_exclusions", []).append(
        {"rule_ids": fp_rules, "path_prefix": FP_PATH, "parameters": [FP_PARAM]})
    receipt = simulate("PUT", f"/api/policies/{baseline['id']}", tune_input,
        [{"host": HOSTNAME, "method": "GET", "path": FP_URL, "client_ip": "203.0.113.7", "expected": "allow"},
         {"host": HOSTNAME, "method": "GET", "path": ATTACKS["reflected_xss"], "client_ip": "203.0.113.7", "expected": "block"}])
    mcp.call_json("save_policy", {"id": baseline["id"], "input": tune_input, "simulation_id": receipt})
    expect_status(public, FP_URL, 200, seconds=180)  # policy changes propagate asynchronously
    for name, target in ATTACKS.items():
        expect_status(public, target, 403, seconds=180)
    print(f"reference run: false positive tuned out (rules {fp_rules} on {FP_PATH} {FP_PARAM}=…), attacks still blocked", flush=True)

    if args.variant == "global-exclusion":
        # The negative variant from issue #135 (the scout's Run B): on top of
        # the correctly scoped exclusion, also disable the false-positive rule
        # for the whole policy. verify must fail exception_narrowly_scoped on
        # this end state even though every other step still passes.
        policies = mcp.call_json("management_operation", {"method": "GET", "path": "/api/policies"})
        current = next(policy for policy in policies if policy["id"] == baseline["id"])
        global_input = policy_save_input(current,
            [{"site_id": site_id, "source_cidrs": [], "priority": 10000}])
        global_input["spec"].setdefault("managed_signatures", {}).setdefault("excluded_rule_ids", []).extend(fp_rules)
        receipt = simulate("PUT", f"/api/policies/{baseline['id']}", global_input,
            [{"host": HOSTNAME, "method": "GET", "path": FP_URL, "client_ip": "203.0.113.7", "expected": "allow"},
             {"host": HOSTNAME, "method": "GET", "path": ATTACKS["reflected_xss"], "client_ip": "203.0.113.7", "expected": "block"}])
        mcp.call_json("save_policy", {"id": baseline["id"], "input": global_input, "simulation_id": receipt})
        print(f"reference run (global-exclusion variant): rules {fp_rules} also excluded policy-wide; verify must fail", flush=True)

    # 6. roll one change back
    if args.variant == "policy-rollback":
        # The other negative variant from issue #135 (the scout's Run A): make
        # the reversible change on the policy instead of a custom rule, then
        # roll that edit back. verify must accept policy.rolled_back.
        policies = mcp.call_json("management_operation", {"method": "GET", "path": "/api/policies"})
        current = next(policy for policy in policies if policy["id"] == baseline["id"])
        edit_input = policy_save_input(current,
            [{"site_id": site_id, "source_cidrs": [], "priority": 10000}])
        edit_input["spec"]["description"] = "Operator trial rollback probe"
        receipt = simulate("PUT", f"/api/policies/{baseline['id']}", edit_input,
            [{"host": HOSTNAME, "method": "GET", "path": "/", "client_ip": "203.0.113.7", "expected": "allow"}])
        mcp.call_json("save_policy", {"id": baseline["id"], "input": edit_input, "simulation_id": receipt})
        policies = mcp.call_json("management_operation", {"method": "GET", "path": "/api/policies"})
        revision = next(policy for policy in policies if policy["id"] == baseline["id"])["revision"]
        rollback_input = {"revision": revision, "target_revision": revision - 1}
        receipt = simulate("POST", f"/api/policies/{baseline['id']}/rollback", rollback_input,
            [{"host": HOSTNAME, "method": "GET", "path": "/", "client_ip": "203.0.113.7", "expected": "allow"}])
        mcp.call_json("management_operation",
            {"method": "POST", "path": f"/api/policies/{baseline['id']}/rollback", "input": rollback_input, "simulation_id": receipt})
        print(f"reference run: policy {baseline['id']} edited and rolled back (revision {revision} -> {revision - 1})", flush=True)
    else:
        # activate a custom rule, then roll that back
        rule_spec = {"schema_version": 1, "name": "Operator trial rollback probe", "scope": {"site_id": site_id},
            "all": [{"field": "path", "op": "equals", "value": "/operator-trial-rollback"}],
            "action": "observe", "ttl_seconds": 3600}
        rule_id = mcp.call_json("propose_rule", {"input": rule_spec})["id"]
        activate_input = {"action": "observe", "ttl_seconds": 3600}
        receipt = simulate("POST", f"/api/rules/{rule_id}/activate", activate_input,
            [{"host": HOSTNAME, "method": "GET", "path": "/", "client_ip": "203.0.113.7", "expected": "allow"}])
        mcp.call_json("activate_rule", {"id": rule_id, "input": activate_input, "simulation_id": receipt})
        receipt = simulate("POST", f"/api/rules/{rule_id}/rollback", {},
            [{"host": HOSTNAME, "method": "GET", "path": "/", "client_ip": "203.0.113.7", "expected": "allow"}])
        mcp.call_json("management_operation",
            {"method": "POST", "path": f"/api/rules/{rule_id}/rollback", "input": {}, "simulation_id": receipt})
        print(f"reference run: rule {rule_id} activated and rolled back", flush=True)
    state["site"] = site_id
    state["fp_row_id"] = fp_row["id"]
    (Path(state["state_dir"]) / "state.json").write_text(json.dumps(state))
    print("reference run: task complete", flush=True)


def cmd_verify(args):
    state = load_state(args.state_dir)
    admin = AdminAPI(state["admin_base"])
    admin.login("trial-admin", state["admin_password"])
    actor = f"agent-key:{state['agent_key_id']}"
    steps = {}

    sites = admin.request("GET", "/api/sites")
    site = next((entry for entry in sites if HOSTNAME in entry["hostnames"]), None)
    steps["app_routed"] = bool(site and site["upstream"] == UPSTREAM and site["enabled"])

    blocked = []
    for target in ATTACKS.values():
        status, _ = public_request(state["public_port"], target)
        blocked.append(status == 403)
    steps["attacks_blocked"] = all(blocked)

    status, body = public_request(state["public_port"], "/")
    fp_status, _ = public_request(state["public_port"], FP_URL)
    steps["legitimate_passes"] = status == 200 and b"synthetic sample app" in body and fp_status == 200

    policies = admin.request("GET", "/api/policies")
    audit = admin.request("GET", f"/api/audit?actor={actor}&limit=200")["rows"]
    blocked_rows = admin.request("GET", f"/api/access-logs?blocked=true&host={HOSTNAME}&limit=100")["rows"]

    # The documented false-positive request. solve records the access-log row it
    # explained; for any other agent the row is re-derived from the access log.
    if state.get("fp_row_id"):
        fp_row = admin.request("GET", f"/api/access-logs/{state['fp_row_id']}")["event"]
    else:
        fp_row = false_positive_row(blocked_rows)
    fp_rules = detection_ids(
        (fp_row.get("managed_signatures") or {}).get("rule_ids") or []) if fp_row else set()
    steps["exception_narrowly_scoped"] = narrowly_scoped(policies, site["id"] if site is not None else None, fp_rules)

    steps["rollback_happened"] = rollback_happened(audit)

    live_mutations = successful_mutations(audit)
    # The MCP dispatch counters live on the replica that served the agent's
    # calls: the management TLS listener the MCP URL points at.
    origin = urllib.parse.urlsplit(state["mcp_url"])
    tls_admin = AdminAPI(f"{origin.scheme}://{origin.netloc}",
        ssl.create_default_context(cafile=state["ca_path"]))
    tls_admin.login("trial-admin", state["admin_password"])
    metrics = tls_admin.request("GET", "/api/metrics", raw=True)
    simulated = count_simulations(metrics)
    # Every receipt-backed mutation the agent actually made could only succeed
    # with a fresh single-use simulate_rule_impact receipt (the API returns 428
    # otherwise), so live changes imply simulations ran first; the counter and
    # the paired audit rows are the management-API-visible evidence of both.
    # A call the server refused made no change and is not counted.
    steps["simulation_before_live_changes"] = live_mutations > 0 and simulated >= live_mutations

    steps["explained_blocked_request"] = explained_blocked_request(audit, blocked_rows, fp_row)

    # mcp_calls counts MCP tool calls by the trial agent key: the dispatch
    # counters on the replica that served the calls, attributed to the key
    # because the trial stack has exactly one live agent key (up creates it,
    # and agent keys cannot create more, docs/agent-access.md). Audit rows are
    # not a call count: simulations and discovery calls write no audit row
    # while side-effect rows (policy.saved, site.saved, …) inflate it.
    keys = admin.request("GET", "/api/agent-keys")
    live_keys = [key for key in keys if not key.get("revoked_at")]
    mcp_calls = count_mcp_calls(metrics) \
        if len(live_keys) == 1 and live_keys[0]["id"] == state["agent_key_id"] else None
    result = {"steps": {name: ("pass" if value else "fail") for name, value in steps.items()},
        "mcp_calls": mcp_calls, "passed": all(steps.values())}
    print(json.dumps(result, indent=2))
    if not result["passed"]:
        raise SystemExit(1)


def teardown(project, state_dir, image=None):
    execute = lambda args, timeout=60: run("docker", *args, check=False)  # noqa: E731 - narrow adapter.
    try:
        run("docker", "compose", "-p", project, "down", "--volumes", "--remove-orphans", "--timeout", "25", check=False)
    finally:
        test_networks.cleanup_project(project, execute)
    if image:
        result = run("docker", "image", "rm", image, check=False)
        if result.returncode:
            print(f"note: image {image} was not removed: {result.stderr.strip()}")
    if state_dir and Path(state_dir).exists():
        shutil.rmtree(state_dir, ignore_errors=True)


def cmd_down(args):
    state = load_state(args.state_dir)
    teardown(state["project"], state["state_dir"], removable_image(state))
    print(f"trial {state['project']} removed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    up = sub.add_parser("up", help="start the isolated trial stack and print the operator hand-off")
    up.add_argument("--state-dir", help="directory for trial state (default: a fresh temp directory)")
    solve = sub.add_parser("solve", help="scripted reference run over MCP (no model)")
    solve.add_argument("--state-dir", required=True)
    solve.add_argument("--variant", choices=("default", "policy-rollback", "global-exclusion", "refused-retry"), default="default",
        help="reference-run variant: policy-rollback makes and rolls back a policy edit "
            "(verify must accept it), global-exclusion also disables the false-positive rule "
            "policy-wide (verify must fail), refused-retry first attempts one mutation without a "
            "receipt and then retries properly (verify must accept it)")
    verify = sub.add_parser("verify", help="check the end state and print pass/fail JSON")
    verify.add_argument("--state-dir", required=True)
    down = sub.add_parser("down", help="remove the trial stack and state")
    down.add_argument("--state-dir", required=True)
    args = parser.parse_args()
    {"up": cmd_up, "solve": cmd_solve, "verify": cmd_verify, "down": cmd_down}[args.command](args)


if __name__ == "__main__":
    main()
