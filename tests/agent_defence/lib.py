"""Shared helpers for the agent defence drills (issue #413).

The drills boot an isolated Compose stack (Aegis, PostgreSQL and the
synthetic echo sample application), drive it through MCP only, and record
every tool call with its wall time and result size. Fixtures use example.com
names and documentation IP ranges; every request stays inside the throwaway
stack. Stack boot reuses the AI-operator trial harness classes so the MCP
transport and administrator client have one implementation.
"""

import http.client
import importlib.util
import json
import os
import secrets
import shutil
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import test_networks

DEPENDENCIES = ["test_networks"]
ROOT = Path(__file__).resolve().parents[2]
TRIAL_PATH = ROOT / "tests" / "ai-operator-trial.py"
DOCUMENTATION_SUBNETS = test_networks.DOCUMENTATION_SUBNETS
CLIENT_SCRIPT = """\
const fs = require("fs");
const http = require("http");
const os = require("os");
const requests = JSON.parse(fs.readFileSync("/data/requests.json", "utf8"));
function localIP() {
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries) {
      if (entry.family === "IPv4" && !entry.internal) return entry.address;
    }
  }
  return "";
}
function send(req) {
  return new Promise((resolve) => {
    const r = http.request({
      host: "app", port: 8080, method: req.method || "GET", path: req.path,
      headers: Object.assign({Host: req.host, "User-Agent": "Aegis-defence-drill"},
        req.headers || {}),
    }, (res) => {
      let bytes = 0;
      res.on("data", (chunk) => { bytes += chunk.length; });
      res.on("end", () => resolve({status: res.statusCode, bytes}));
    });
    r.on("error", (error) => resolve({status: 0, error: String(error).slice(0, 120)}));
    if (req.body) r.write(req.body);
    r.end();
  });
}
(async () => {
  const results = [];
  for (const req of requests) results.push(await send(req));
  process.stdout.write(JSON.stringify({client_ip: localIP(), results}) + "\\n");
})();
"""
@lru_cache(maxsize=1)
def trial():
    """Load the existing AI-operator trial harness as a module (cached)."""
    spec = importlib.util.spec_from_file_location("ai_operator_trial", TRIAL_PATH)
    if spec is None or spec.loader is None:
        raise DrillError(f"cannot load {TRIAL_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DrillError(RuntimeError):
    """A drill step failed or a precondition did not hold."""


def host_command(*args):
    """Run a host command and fail loudly on a non-zero exit."""
    return trial().run(*args)


def try_host_command(*args):
    """Run a host command and return its CompletedProcess without raising."""
    return trial().run(*args, check=False)


def _execute_docker(arguments, timeout=60):
    """Run one Docker command through the trial harness runner."""
    return try_host_command("docker", *arguments)


def used_subnets():
    """Subnets already claimed by Docker networks, e.g. other lanes' stacks."""
    try:
        return test_networks.used_docker_subnets(_execute_docker)
    except (DrillError, ValueError, OSError):
        return set()


def _documentation_candidates():
    """Unused /24, /25 and /26 slices inside the three documentation ranges."""
    candidates = []
    for base in DOCUMENTATION_SUBNETS:
        prefix = ".".join(base.split(".")[:3])
        candidates += [f"{prefix}.0/24", f"{prefix}.0/25", f"{prefix}.128/25",
            f"{prefix}.0/26", f"{prefix}.64/26", f"{prefix}.128/26", f"{prefix}.192/26"]
    return candidates


def candidate_subnets():
    """Unused /24, /25 and /26 slices inside the three documentation ranges."""
    return test_networks.available_subnets(_documentation_candidates(), used_subnets())


def choose_subnet():
    """Pick and return an unused documentation-range subnet for the stack."""
    try:
        return test_networks.pick_subnet(
            candidates=_documentation_candidates(), used=used_subnets())
    except RuntimeError as error:
        raise DrillError("no unused documentation-range subnet is available for the drill stack") from error


class Stack:
    """One isolated Compose stack: Aegis, PostgreSQL and the sample app."""

    def __init__(self, state):
        self.state = state

    @classmethod
    def boot(cls, state_dir, image):
        """Build the overlay, start the stack and mint the trial operator key."""
        state_dir = Path(state_dir).resolve()
        state_dir.mkdir(parents=True, exist_ok=True)
        state_dir.chmod(0o700)
        token = secrets.token_hex(4)
        project = f"aegis-defence-drill-{token}"
        subnet = choose_subnet()
        try:
            state = cls._boot_into(state_dir, project, image, subnet)
        except BaseException:
            cls._teardown_project(project, state_dir)
            raise
        return cls(state)

    @classmethod
    def _material(cls, state_dir, harness):
        (state_dir / "scripts").mkdir(exist_ok=True)
        shutil.copyfile(ROOT / "scripts" / "bootstrap-secrets.py",
            state_dir / "scripts" / "bootstrap-secrets.py")
        harness.run(sys.executable, str(state_dir / "scripts" / "bootstrap-secrets.py"))
        secret_dir = state_dir / "secrets"
        chain, key = state_dir / "management-chain.pem", state_dir / "management-key.pem"
        harness.run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", str(key), "-out", str(chain), "-days", "2",
            "-subj", f"/CN={harness.HOSTNAME}",
            "-addext", f"subjectAltName=DNS:{harness.HOSTNAME},IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:FALSE")
        return secret_dir, chain, key

    @classmethod
    def _overlay_document(cls, image, subnet, secret_dir, harness):
        return {
            "services": {
                "app": {"image": image, "pull_policy": "never"},
                "app_mgmt": {"extends": {"file": str(ROOT / "compose.yaml"), "service": "app"},
                    "image": image, "pull_policy": "never",
                    "environment": {"MANAGEMENT_TLS": "true"}},
                "sample": {
                    "image": "node:22-alpine", "pull_policy": "if_not_present",
                    "user": "10001:10001", "entrypoint": ["node"], "command": ["/sample-app.js"],
                    "volumes": [f"{harness.SAMPLE_APP}:/sample-app.js:ro"],
                    "read_only": True, "cap_drop": ["ALL"],
                    "security_opt": ["no-new-privileges:true"],
                    "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                    "healthcheck": {"test": ["CMD", "node", "-e",
                        "fetch('http://127.0.0.1:8080/').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"],
                        "interval": "2s", "timeout": "3s", "retries": 30},
                },
            },
            "secrets": {name: {"file": str(secret_dir / name)} for name in
                ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
        }

    @staticmethod
    def _bootstrap_admin(dc, port, secret_dir, chain, key):
        harness = trial()
        dc("up", "--no-build", "--wait", "--wait-timeout", "240", "db", "sample", "app")
        admin = harness.AdminAPI(f"http://127.0.0.1:{port('app', 9090)}")
        password = secrets.token_urlsafe(32)
        admin.setup("drill-admin", password, (secret_dir / "bootstrap_secret").read_text().strip())
        admin.login("drill-admin", password)
        admin.request("POST", "/api/certificates", {"name": "Defence drill management TLS",
            "chain_pem": chain.read_text(), "private_key_pem": key.read_text()})
        dc("up", "--no-build", "--wait", "--wait-timeout", "240", "app_mgmt")
        return admin, password

    @staticmethod
    def _agent_key(harness, admin, subnet):
        source = admin.request("POST", "/api/address-objects",
            {"name": "Defence drill operator source", "value": subnet})
        admin.request("PUT", "/api/agent-access", {"enabled": True})
        return admin.request("POST", "/api/agent-keys",
            {"name": "Defence drill operator", "scopes": harness.SCOPES,
             "allowed_addresses": {"object_ids": [source["id"]], "group_ids": []},
             "expires_in_days": 1}, 201)

    @classmethod
    def _boot_into(cls, state_dir, project, image, subnet):
        harness = trial()
        secret_dir, chain, key = cls._material(state_dir, harness)
        overlay = state_dir / "compose.json"
        overlay.write_text(json.dumps(cls._overlay_document(image, subnet, secret_dir, harness)))
        network_override = test_networks.ComposeNetwork(
            project, state_dir, subnet=subnet, candidates=_documentation_candidates())
        for name in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH"):
            os.environ[name] = "127.0.0.1:0"
        compose = ["docker", "compose", "-p", project, "-f", str(ROOT / "compose.yaml"),
            "-f", str(overlay), "-f", str(network_override.path)]

        def dc(*cmd_args, **kw):
            if cmd_args and cmd_args[0] == "up":
                return network_override.retry(lambda: harness.run(*compose, *cmd_args, **kw))
            return harness.run(*compose, *cmd_args, **kw)

        def port(service, internal):
            value = dc("port", service, str(internal)).stdout.strip()
            if not value.startswith("127.0.0.1:"):
                raise DrillError("drill port is not bound to localhost")
            return int(value.rsplit(":", 1)[1])

        dc("config", "--quiet")
        admin, password = cls._bootstrap_admin(dc, port, secret_dir, chain, key)
        mcp_port = port("app_mgmt", 9090)
        context = ssl.create_default_context(cafile=str(chain))
        context.check_hostname = True
        with urllib.request.urlopen(f"https://127.0.0.1:{mcp_port}/readyz", timeout=15,
                context=context) as response:
            if response.getcode() != 200:
                raise DrillError(f"management TLS readiness returned {response.getcode()}")
            ready = json.loads(response.read())["ready"]
        if not ready:
            raise DrillError("management TLS replica is not ready")
        network = json.loads(harness.run("docker", "network", "inspect",
            f"{project}_default").stdout)[0]
        actual_subnet = network["IPAM"]["Config"][0]["Subnet"]
        agent_key = cls._agent_key(harness, admin, actual_subnet)
        state = {
            "project": project, "state_dir": str(state_dir), "image": image,
            "admin_base": f"http://127.0.0.1:{port('app', 9090)}",
            "mcp_url": f"https://127.0.0.1:{mcp_port}/mcp",
            "mcp_key": agent_key["api_key"], "agent_key_id": agent_key["id"],
            "public_port": port("app", 8080), "hostname": harness.HOSTNAME,
            "upstream": harness.UPSTREAM, "ca_path": str(chain),
            "admin_password": password, "admin_user": "drill-admin",
            "network": f"{project}_default", "subnet": actual_subnet,
            "network_override": str(network_override.path),
        }
        state_file = state_dir / "state.json"
        state_file.write_text(json.dumps(state))
        state_file.chmod(0o600)
        return state

    @classmethod
    def load(cls, state_dir):
        """Load an existing drill stack state directory."""
        state_file = Path(state_dir).resolve() / "state.json"
        if not state_file.exists():
            raise DrillError(f"no drill state at {state_file}; boot a stack first")
        return cls(json.loads(state_file.read_text()))

    @staticmethod
    def _teardown_project(project, state_dir):
        try:
            try_host_command("docker", "compose", "-p", project, "down", "--volumes",
                "--remove-orphans", "--timeout", "25")
        finally:
            test_networks.cleanup_project(project, _execute_docker)
            if state_dir and Path(state_dir).exists():
                shutil.rmtree(state_dir, ignore_errors=True)

    def teardown(self, keep_state_dir=""):
        """Stop and remove this stack's containers, networks, volumes and state."""
        project = self.state["project"]
        listed = try_host_command("docker", "ps", "-aq", "--filter", f"name={project}")
        ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
        if ids:
            try_host_command("docker", "rm", "-f", *ids)
        try:
            try_host_command("docker", "compose", "-p", project, "down", "--volumes",
                "--remove-orphans", "--timeout", "25")
        finally:
            test_networks.cleanup_project(project, _execute_docker)
            if self.state["state_dir"] != str(keep_state_dir or ""):
                shutil.rmtree(self.state["state_dir"], ignore_errors=True)


class Session:
    """Agent-side MCP session with a recorded step ledger."""

    def __init__(self, stack):
        harness = trial()
        self.stack = stack
        self.state = stack.state
        self.mcp = harness.MCP(stack.state["mcp_url"], stack.state["mcp_key"],
            stack.state["ca_path"])
        self.admin = harness.AdminAPI(stack.state["admin_base"])
        self.admin.login(stack.state["admin_user"], stack.state["admin_password"])
        self.steps = []
        self.frictions = []
        self.guesses = []
        self.observations = {}
        self.timeline = {}
        self.marked_at = {}
        self.started = time.monotonic()

    def call(self, tool, args=None):
        """Call one MCP tool and raise on an error result."""
        ok, value = self.try_call(tool, args)
        if not ok:
            raise DrillError(f"{tool} failed: {str(value)[:300]}")
        return value

    def try_call(self, tool, args=None):
        """Call one MCP tool, recording its time and result bytes."""
        started = time.monotonic()
        ok = True
        try:
            text = self.mcp.call(tool, args or {})
        except RuntimeError as error:
            text = str(error)
            ok = False
        entry = {"seq": len(self.steps) + 1, "tool": tool,
            "ms": round((time.monotonic() - started) * 1000), "bytes": len(text.encode())}
        if not ok:
            entry["ok"] = False
            entry["error"] = text[:300]
        self.steps.append(entry)
        if not ok:
            return False, text
        try:
            return True, json.loads(text)
        except ValueError:
            return True, text

    def op(self, method, path, body=None, sim=None):
        """Call management_operation and raise on an error result."""
        ok, value = self.try_op(method, path, body, sim)
        if not ok:
            raise DrillError(f"{method} {path} failed: {str(value)[:300]}")
        return value

    def try_op(self, method, path, body=None, sim=None):
        """Call management_operation, returning (ok, parsed-or-error-text)."""
        args = {"method": method, "path": path}
        if body is not None:
            args["input"] = body
        if sim:
            args["simulation_id"] = sim
        return self.try_call("management_operation", args)

    def simulate(self, method, path, body, tests):
        """Run simulate_rule_impact and return its parsed result or error dict."""
        ok, value = self.try_call("simulate_rule_impact", {"method": method, "path": path,
            "input": body, "test_payloads": tests})
        if ok and isinstance(value, dict):
            return value
        return {"error": value if not ok else "unexpected simulation response"}

    def friction(self, gap, detail):
        """Record one friction point against a gap slug."""
        self.frictions.append({"gap": gap, "detail": detail})

    def guess(self, detail):
        """Record a decision the agent could not prove from tool results."""
        self.guesses.append(detail)

    def observe(self, key, value):
        """Store one measured observation."""
        self.observations[key] = value

    def mark(self, name):
        """Record a monotonic timestamp and its UTC wall time for a named moment."""
        self.timeline[name] = time.monotonic()
        self.marked_at[name] = datetime.now(timezone.utc).isoformat()

    def window_from(self, name):
        """RFC3339 start timestamp of a recorded mark, for access-log filters."""
        return self.marked_at.get(name, "")

    def since(self, name, base="start"):
        """Seconds from `base` (default: session start) to a recorded mark."""
        return round(self.timeline[name] - self.timeline.get(base, self.started), 2)

    def failure_count(self):
        return sum(1 for step in self.steps if step.get("ok") is False)

    def failed_calls(self):
        return [{"tool": step["tool"], "error": step.get("error", "")}
            for step in self.steps if step.get("ok") is False]

    def reset_measurement(self):
        """Start the measured part after setup: keep the stack, clear the ledger."""
        self.steps = []
        self.frictions = []
        self.guesses = []
        self.observations = {}
        self.timeline = {}
        self.marked_at = {}
        self.started = time.monotonic()


class ContainerClient:
    """A long-lived helper container on the stack network (a distinct client peer)."""

    def __init__(self, stack, label, host=None):
        self.stack = stack
        self.label = label
        self.name = f"{stack.state['project']}-{label}"
        self.dir = Path(stack.state["state_dir"]) / "clients" / label
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "client.js").write_text(CLIENT_SCRIPT)
        host_command("docker", "run", "-d", "--name", self.name,
            "--label", f"com.docker.compose.project={stack.state['project']}",
            "--network", stack.state["network"], "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{self.dir}:/data:ro", "--entrypoint", "sleep", "node:22-alpine", "3600")
        inspected = host_command("docker", "inspect", "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", self.name)
        self.ip = inspected.stdout.strip()
        if not self.ip:
            self.close()
            raise DrillError(f"client container {label} has no network address")
        self.host = host or stack.state["hostname"]

    def send(self, requests):
        """Send a request list from this client's peer address."""
        payload = [dict(request, host=request.get("host", self.host)) for request in requests]
        (self.dir / "requests.json").write_text(json.dumps(payload))
        result = host_command("docker", "exec", self.name, "node", "/data/client.js")
        parsed = parse_client_output(result.stdout)
        if parsed.get("client_ip") != self.ip:
            raise DrillError(f"client {self.label} reported {parsed.get('client_ip')}, expected {self.ip}")
        return parsed["results"]

    def close(self):
        """Force-remove this helper container."""
        try_host_command("docker", "rm", "-f", self.name)


def http_request(port, method, path, host, body=None):
    """Send one request to the stack's published listener from the host."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, path, body=body,
            headers={"Host": host, "User-Agent": "Aegis-defence-drill"})
        response = conn.getresponse()
        data = response.read()
        return response.status, data[:160]
    finally:
        conn.close()


def wait_until(check, seconds=30, interval=1.0):
    """Call check until it returns a truthy value or the deadline passes."""
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            last = check()
            if last:
                return last
        except (DrillError, OSError, RuntimeError):
            last = None
        time.sleep(interval)
    return last


def wait_site_ready(session, host, seconds=25):
    """Wait for the snapshot to route `host` before the drill sends traffic."""
    ready = wait_until(lambda: http_request(session.state["public_port"], "GET", "/", host)[0] == 200,
        seconds=seconds, interval=0.5)
    if not ready:
        raise DrillError(f"application {host} did not become routable in {seconds}s")


def access_rows(session, params):
    """Read one access-log page through the MCP tool."""
    result = session.call("list_access_logs", {"input": params})
    return result.get("rows", []) if isinstance(result, dict) else result


def wait_access_rows(session, params, predicate, seconds=20):
    """Poll the access log until predicate(rows) is truthy; returns last rows."""
    def check():
        rows = access_rows(session, params)
        return rows if predicate(rows) else None

    rows = wait_until(check, seconds=seconds, interval=1.0)
    return rows or access_rows(session, params)


def baseline_policy(policies):
    """Return the bundled baseline policy view."""
    return next(policy for policy in policies if policy.get("built_in"))


def full_policies(session):
    """Read the complete policy list (detail full) through MCP."""
    return session.call("list_policies", {"input": {"detail": "full"}})


def full_rules(session):
    """Read the complete rule list (detail full) through MCP."""
    return session.call("list_rules", {"input": {"detail": "full"}})


def policy_body(base, assignments, name=None, community="keep", mode=None):
    """Build a complete policy POST body from a policy view."""
    converted = trial().policy_save_input(base, assignments)
    spec = converted["spec"]
    if community == "drop":
        spec.pop("community_mitigations", None)
    if name:
        spec["name"] = name
    if mode:
        spec["mode"] = mode
    return {"spec": spec, "applications": converted["applications"]}


def admin_sites(admin, definitions):
    """Create sites through the administrator API (setup, not an agent step)."""
    created = []
    for definition in definitions:
        site = admin.request("POST", "/api/sites", {"name": definition["name"],
            "hostnames": [definition["host"]],
            "upstream": definition.get("upstream", "http://sample:8080"), "enabled": True},
            expected=None)
        if not isinstance(site, dict) or "id" not in site:
            raise DrillError(f"admin site create failed: {str(site)[:200]}")
        created.append(site)
    return created


def admin_create_policy(admin, body):
    """Create a policy through the administrator API (setup, not an agent step)."""
    created = admin.request("POST", "/api/policies", body, expected=None)
    if not isinstance(created, dict) or "id" not in created:
        raise DrillError(f"admin policy create failed: {str(created)[:200]}")
    return created["id"]


def admin_replace_policy(admin, view, body):
    """Replace a policy through the administrator API (setup only)."""
    payload = dict(body, revision=view["revision"])
    admin.request("PUT", f"/api/policies/{view['id']}", payload, expected=None)


def admin_policy(admin, policy_id):
    """Read one policy view through the administrator API."""
    return next(p for p in admin.request("GET", "/api/policies") if p["id"] == policy_id)


def admin_site(admin, host):
    """Read one site view through the administrator API."""
    return next(s for s in admin.request("GET", "/api/sites") if host in s["hostnames"])


def setup_baseline_sites(session, definitions):
    """Setup: create sites and assign the baseline policy to all of them."""
    sites = admin_sites(session.admin, definitions)
    base = baseline_policy(session.admin.request("GET", "/api/policies"))
    assignments = [{"site_id": site["id"], "source_cidrs": [], "priority": 10000}
        for site in sites]
    admin_replace_policy(session.admin, base, policy_body(base, assignments))
    return sites, base


def group_rows(rows):
    """Group access rows by (rule ids, peer, path class) for the agent's read."""
    groups = {}
    for row in rows:
        managed = (row.get("managed_signatures") or {}).get("rule_ids") or []
        rules = {int(result["rule_id"]) for result in row.get("rule_results") or []
            if isinstance(result, dict) and result.get("rule_id")}
        rules |= {int(rule) for rule in managed}
        key = (tuple(sorted(rules)), row.get("peer", ""), row.get("path_class", ""))
        groups[key] = groups.get(key, 0) + 1
    return [{"rule_ids": list(key[0]), "peer": key[1], "path_class": key[2], "count": count}
        for key, count in sorted(groups.items(), key=lambda item: (-item[1], item[0]))]


def rule_ids_in(rows):
    """Every matched rule id present on access rows."""
    ids = set()
    for row in rows:
        for result in row.get("rule_results") or []:
            if isinstance(result, dict) and result.get("rule_id"):
                ids.add(int(result["rule_id"]))
    return sorted(ids)


def distinct_peers(rows):
    """Sorted distinct peer addresses present on access rows."""
    return sorted({row.get("peer", "") for row in rows if row.get("peer")})


def parse_client_output(text):
    """Parse the helper container's JSON output line."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise DrillError("helper client printed no output")
    parsed = json.loads(lines[-1])
    if "client_ip" not in parsed or "results" not in parsed:
        raise DrillError("helper client output is missing client_ip or results")
    return parsed


def summarize(results):
    """Build the cross-scenario summary rows printed and saved by the CLI."""
    rows = []
    for result in results:
        rows.append({"scenario": result["scenario"],
            "time_to_notice_s": result.get("time_to_notice_s"),
            "time_to_mitigation_s": result.get("time_to_mitigation_s"),
            "tool_calls": result.get("tool_calls"),
            "mcp_bytes": result.get("mcp_bytes"),
            "failed_calls": len(result.get("failed_calls") or []),
            "frictions": len(result.get("frictions") or []),
            "outcome": result.get("outcome", "")})
    return rows


def format_summary(rows):
    """Render summary rows as a compact Markdown table."""
    def cell(value):
        return "-" if value is None else str(value)

    lines = ["| Scenario | Notice (s) | Mitigation (s) | Calls | MCP bytes | Frustrations | Outcome |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- |"]
    for row in rows:
        lines.append(f"| {row['scenario']} | {cell(row['time_to_notice_s'])} | "
            f"{cell(row['time_to_mitigation_s'])} | {cell(row['tool_calls'])} | "
            f"{cell(row['mcp_bytes'])} | {cell(row['frictions'])} | {row['outcome']} |")
    return "\n".join(lines)


def finish(session, scenario, title, outcome):
    """Build one scenario's saved result from a finished session."""
    timeline = session.timeline
    attack = timeline.get("attack_started")
    notice = timeline.get("noticed")
    mitigation = timeline.get("mitigation_confirmed")
    return {"scenario": scenario, "title": title, "outcome": outcome,
        "duration_s": round(time.monotonic() - session.started, 2),
        "time_to_notice_s": round(notice - attack, 2)
            if notice is not None and attack is not None else None,
        "time_to_mitigation_s": round(mitigation - attack, 2)
            if mitigation is not None and attack is not None else None,
        "tool_calls": len(session.steps), "mcp_bytes": sum(s["bytes"] for s in session.steps),
        "steps": session.steps, "failed_calls": session.failed_calls(),
        "frictions": session.frictions, "guesses": session.guesses,
        "observations": session.observations,
        "timing": {name: round(value - session.started, 2)
            for name, value in session.timeline.items()}}
