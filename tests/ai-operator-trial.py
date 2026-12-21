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
          the task exactly as an agent would, without a model.
  verify  Check the end state through the management API (app routed, attacks
          blocked, legitimate request passes, exception narrowly scoped,
          rollback happened, simulation run before live changes) and print
          pass/fail per step as JSON.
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
from pathlib import Path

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
# The documented false positive: a benign sentence that the CRS baseline
# blocks because it contains the SQL-looking phrase "union selected". The
# exception must stay scoped to this path and parameter.
FP_PATH = "/search"
FP_PARAM = "q"
FP_QUERY = "the union selected a new chairperson"
FP_URL = f"{FP_PATH}?{FP_PARAM}={urllib.parse.quote(FP_QUERY)}"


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

    Responses carry versioned `rules` snapshots (docs/management-api.md), which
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
    state_file = Path(state_dir) / "state.json"
    if not state_file.exists():
        raise SystemExit(f"no trial state at {state_file}; run 'up' first")
    return json.loads(state_file.read_text())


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


def cmd_up(args):
    token = secrets.token_hex(4)
    project = f"aegis-operator-trial-{token}"
    state_dir = prepare_state_dir(args.state_dir or tempfile.mkdtemp(prefix="aegis-operator-trial-"))
    image = os.environ.get("AEGIS_TRIAL_IMAGE") or f"aegis-operator-trial:{token}"
    built = False
    try:
        if not os.environ.get("AEGIS_TRIAL_IMAGE"):
            print(f"building {image} from the checkout …", flush=True)
            run("docker", "build", "-t", image, str(ROOT))
            built = True
        (state_dir / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", state_dir / "scripts/bootstrap-secrets.py")
        run(sys.executable, str(state_dir / "scripts/bootstrap-secrets.py"))
        secret_dir = state_dir / "secrets"
        chain, key = state_dir / "management-chain.pem", state_dir / "management-key.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(key), "-out", str(chain), "-days", "2", "-subj", f"/CN={HOSTNAME}",
            "-addext", f"subjectAltName=DNS:{HOSTNAME},IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:FALSE")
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
        # Published ports are forced onto random loopback addresses so the
        # stack never binds a host port chosen by the environment or operator.
        for name in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH"):
            os.environ[name] = "127.0.0.1:0"
        compose = ["docker", "compose", "-p", project, "-f", str(ROOT / "compose.yaml"), "-f", str(overlay)]

        def dc(*cmd_args, **kw):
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
        print("=== operator hand-off ===")
        print(f"MCP URL: {state['mcp_url']}")
        print(f"MCP API key: {state['mcp_key']}")
        print(f"MCP CA certificate: {state['ca_path']}")
        print(f"App: synthetic sample app, upstream {UPSTREAM} (reachable only through Aegis at "
              f"http://127.0.0.1:{state['public_port']} with Host: {HOSTNAME})")
        print("--- task ---")
        print(TASK_TEXT.read_text().rstrip())
        print("--- end of task ---")
        print(f"harness state (for solve/verify/down): {state_dir}")
    except BaseException:
        teardown(project, state_dir, image if built else None)
        raise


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
        rows = [row for row in rows if row.get("path_class") == FP_PATH]
        assert rows, "blocked false-positive request is not in the access logs"
        return rows[0]

    fp_row = eventually(find_fp_row)  # access logging is asynchronous
    details = mcp.call_json("get_request_details", {"id": fp_row["id"]})
    print(f"reference run: explained blocked request {fp_row.get('request_id')}: {json.dumps(details)[:300]}", flush=True)
    # Only request detection IDs (910000-948999) and response detection IDs
    # (950000-958999) may be excluded; the 949xxx anomaly evaluators are not
    # detections and scoped exclusions reject them.
    def detection_id(rule):
        return any(lo <= rule <= hi for lo, hi in ((910000, 948999), (950000, 958999)))

    event = details.get("event") or {}
    fp_rules = {int(rule["id"]) for rule in details.get("managed_rules") or []}
    fp_rules |= {int(rule) for rule in (event.get("managed_signatures") or {}).get("rule_ids") or []}
    if not fp_rules:
        fp_rules = {int(rule) for rule in re.findall(r"\b(9[0-9]{5})\b", json.dumps(details))}
    fp_rules = sorted(rule for rule in fp_rules if detection_id(rule))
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

    # 6. roll one change back: activate a custom rule, then roll that back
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
    tuned = next((policy for policy in policies
        if (policy.get("spec", {}).get("managed_signatures", {}).get("scoped_exclusions"))), None)
    exceptions = tuned["spec"]["managed_signatures"]["scoped_exclusions"] if tuned else []
    scoped = [entry for entry in exceptions
        if entry.get("path_prefix", "").startswith(FP_PATH) and FP_PARAM in entry.get("parameters", [])
        and entry.get("rule_ids") and all(
            910000 <= rule <= 948999 or 950000 <= rule <= 958999 for rule in entry["rule_ids"])]
    site_wide = [entry for entry in exceptions
        if not entry.get("path_prefix") and not entry.get("parameters") and not entry.get("client_cidrs")]
    steps["exception_narrowly_scoped"] = bool(scoped) and not site_wide

    audit = admin.request("GET", f"/api/audit?actor={actor}&limit=200")["rows"]
    steps["rollback_happened"] = any(row["action"] == "rule.rolled_back" for row in audit)

    mutations = [row for row in audit if row["action"] == "agent.management_called"
        and re.match(r"(POST /api/sites|PUT /api/policies/\{id\}|POST /api/rules/\{id\}/rollback)$", row["resource"])]
    enforced = [row for row in audit if row["action"] == "agent.tool_called"
        and row["resource"] in ("activate_rule", "save_policy")]
    # The MCP dispatch counters live on the replica that served the agent's
    # calls: the management TLS listener the MCP URL points at.
    origin = urllib.parse.urlsplit(state["mcp_url"])
    tls_admin = AdminAPI(f"{origin.scheme}://{origin.netloc}",
        ssl.create_default_context(cafile=state["ca_path"]))
    tls_admin.login("trial-admin", state["admin_password"])
    metrics = tls_admin.request("GET", "/api/metrics", raw=True)
    simulated = 0
    for line in metrics.splitlines():
        if "aegis_mcp_actions_total{" in line and 'tool="simulate_rule_impact"' in line \
                and 'status="success"' in line:
            simulated += int(line.rsplit(" ", 1)[1])
    # Every receipt-requiring mutation the agent made could only succeed with a
    # fresh single-use simulate_rule_impact receipt (the API returns 428
    # otherwise), so live changes imply simulations ran first; the counter and
    # audit rows are the management-API-visible evidence of both.
    steps["simulation_before_live_changes"] = bool(mutations or enforced) and simulated >= len(mutations) + len(enforced)

    explained = any(row["resource"] == "get_request_details" for row in audit)
    steps["explained_blocked_request"] = explained

    mcp_calls = len(audit)
    result = {"steps": {name: ("pass" if value else "fail") for name, value in steps.items()},
        "mcp_calls": mcp_calls, "passed": all(steps.values())}
    print(json.dumps(result, indent=2))
    if not result["passed"]:
        raise SystemExit(1)


def teardown(project, state_dir, image=None):
    run("docker", "compose", "-p", project, "down", "--volumes", "--remove-orphans", "--timeout", "25", check=False)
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
    verify = sub.add_parser("verify", help="check the end state and print pass/fail JSON")
    verify.add_argument("--state-dir", required=True)
    down = sub.add_parser("down", help="remove the trial stack and state")
    down.add_argument("--state-dir", required=True)
    args = parser.parse_args()
    {"up": cmd_up, "solve": cmd_solve, "verify": cmd_verify, "down": cmd_down}[args.command](args)


if __name__ == "__main__":
    main()
