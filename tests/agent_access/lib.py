"""Shared helpers for the MCP-only agent management workflow suite (#1391).

The suite reuses the operator trial harness (`tests/ai-operator-trial.py`)
and the agent defence drill helpers (`tests/agent_defence/lib.py`): the
isolated Compose stack, the MCP client, the administrator API and the
example.com / documentation-range fixtures. It adds constrained-key fixtures
(application scope, tighten-only, caps) and records per-scenario evidence:
documented goal, key permissions, MCP calls, readback, expected and observed
outcome, gaps and the command that reproduces the run.
"""

import json
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

from agent_defence import lib as drill  # noqa: E402  (path set above)

DrillError = drill.DrillError
Stack = drill.Stack
DOCUMENTATION_SUBNETS = drill.DOCUMENTATION_SUBNETS


def trial():
    """The operator trial module (cached by the drill library)."""
    return drill.trial()


def refusal_fields(text):
    """Parse the structured refusal object out of an MCP error text.

    A refusal result is a JSON object with `error`, `code`, `field` and
    `hint`; a plain scope denial is a sentence without a JSON object. The
    trial client prefixes the tool text with "MCP tool <name> failed: ", so
    decoding starts at the first brace.
    """
    start = text.find("{")
    if start == -1:
        return {"error": str(text)}
    try:
        body = json.loads(text[start:])
    except ValueError:
        return {"error": str(text)}
    if isinstance(body, dict) and body.get("error"):
        return body
    return {"error": str(text), "body": body}


def key_body(label, scopes, source_object, application_scope=None, tighten_only=False, caps=None):
    """Build one `POST /api/agent-keys` payload for a constrained fixture key."""
    body = {"name": label, "scopes": scopes, "expires_in_days": 1,
        "allowed_addresses": {"object_ids": [source_object], "group_ids": []}}
    if application_scope is not None:
        body["application_scope"] = application_scope
    if tighten_only:
        body["tighten_only"] = True
    if caps:
        body["caps"] = caps
    return body


def key_permissions(record):
    """The recorded permission description of one fixture key (never its secret)."""
    return {"label": record["label"], "scopes": list(record["scopes"]),
        "application_scope": record["application_scope"],
        "tighten_only": bool(record["tighten_only"]),
        "caps": dict(record["caps"])}


def managed_rule_ids(row):
    """Every matched detection rule id recorded on one access row."""
    ids = set()
    for rule in (row.get("managed_signatures") or {}).get("rule_ids") or []:
        ids.add(int(rule))
    for result in row.get("rule_results") or []:
        if isinstance(result, dict) and result.get("rule_id"):
            ids.add(int(result["rule_id"]))
    return sorted(ids)


def custom_rule_ids(row):
    """Matched custom-rule ids recorded on one access row."""
    return sorted({int(result["rule_id"]) for result in row.get("rule_results") or []
        if isinstance(result, dict) and result.get("rule_id")})


class AgentSession(drill.Session):
    """One MCP-only agent client bound to a fixture key, with a step ledger."""

    def __init__(self, stack, api_key, label):
        super().__init__(stack)
        self.label = label
        self.state = stack.state
        self.mcp = trial().MCP(stack.state["mcp_url"], api_key, stack.state["ca_path"])

    def refuse(self, tool, args=None):
        """Call one tool expected to be refused; return (refused, fields)."""
        ok, value = self.try_call(tool, args)
        if ok:
            return False, {"error": "call was accepted"}
        return True, refusal_fields(value)


class Context:
    """One scenario's fixture, keys, sessions and recorded evidence."""

    def __init__(self, stack):
        self.stack = stack
        self.state = stack.state
        self.admin = drill.Session(stack).admin
        self.sessions = []
        self.keys = []
        self.fixtures = []
        self.observed = {}
        self.readback = {}
        self.checks = []
        self.gaps = []
        self.source_object = self._source_object()

    def _source_object(self):
        objects = self.admin.request("GET", "/api/address-objects")
        for obj in objects:
            if obj.get("value") == self.state["subnet"]:
                return obj["id"]
        created = self.admin.request("POST", "/api/address-objects",
            {"name": "Agent workflow agent source", "value": self.state["subnet"]})
        if not isinstance(created, dict) or "id" not in created:
            raise DrillError(f"could not create the agent source address object: {str(created)[:200]}")
        return created["id"]

    def fixture(self, note):
        """Record one fixture action performed outside the agent run."""
        self.fixtures.append(note)

    def baseline_view(self):
        """The built-in baseline policy view from GET /api/policies."""
        return drill.baseline_policy(self.admin.request("GET", "/api/policies"))

    def create_site(self, name, host, policy_id=0):
        """Fixture: create one application through the administrator API."""
        site = self.admin.request("POST", "/api/sites",
            {"name": name, "hostnames": [host], "upstream": trial().UPSTREAM,
             "enabled": True, "initial_policy_id": policy_id}, expected=None)
        if not isinstance(site, dict) or "id" not in site:
            raise DrillError(f"administrator site create failed: {str(site)[:200]}")
        self.fixture(f"administrator created application {name!r} for {host} through the management API")
        return site

    def create_policy(self, name, site_ids, mode=None):
        """Fixture: create a custom policy for the given applications."""
        base = self.baseline_view()
        assignments = [{"site_id": site_id, "source_cidrs": [], "priority": 10000}
            for site_id in site_ids]
        body = drill.policy_body(base, assignments, name=name, community="drop", mode=mode)
        policy_id = drill.admin_create_policy(self.admin, body)
        self.fixture(f"administrator created policy {name!r} assigned to applications {list(site_ids)}")
        return policy_id

    def grant_key(self, label, scopes, application_scope=None, tighten_only=False, caps=None):
        """Fixture: create one constrained key and open an MCP session for it."""
        body = key_body(label, scopes, self.source_object, application_scope,
            tighten_only, caps)
        created = self.admin.request("POST", "/api/agent-keys", body, 201)
        if not isinstance(created, dict) or not created.get("api_key"):
            raise DrillError(f"agent key creation failed for {label}")
        self.keys.append({"label": label, "scopes": list(scopes),
            "application_scope": "workspace-wide" if application_scope is None else list(application_scope),
            "tighten_only": bool(tighten_only), "caps": dict(caps or {})})
        self.fixture(f"administrator created key {label!r} with scopes {list(scopes)}"
            + ("" if application_scope is None else f", application_scope {list(application_scope)}")
            + (", tighten_only" if tighten_only else "")
            + (f", caps {caps}" if caps else ""))
        session = AgentSession(self.stack, created["api_key"], label)
        self.sessions.append(session)
        return session

    def expect(self, name, ok, detail=""):
        """Record one expected-outcome check with the observed evidence."""
        self.checks.append({"name": name, "pass": bool(ok), "detail": str(detail)[:400]})
        return bool(ok)

    def expect_refusal(self, name, session, tool, args, contains=None, code=None):
        """Call a tool expected to be refused and check the refusal shape."""
        refused, fields = session.refuse(tool, args)
        text = json.dumps(fields, sort_keys=True)
        ok = refused
        if contains:
            ok = ok and any(fragment in text for fragment in contains)
        if code:
            ok = ok and fields.get("code") == code
        self.observed[name] = {"refused": refused, "code": fields.get("code"),
            "field": fields.get("field"), "error": str(fields.get("error", ""))[:240]}
        self.expect(name, ok, fields)
        return fields

    def observe(self, key, value):
        self.observed[key] = value

    def readback_value(self, key, value):
        self.readback[key] = value

    def gap(self, slug, detail):
        self.gaps.append({"gap": slug, "detail": detail})

    def steps(self):
        """Every MCP call across this scenario's sessions, in session order."""
        merged = []
        for session in self.sessions:
            for step in session.steps:
                merged.append(dict(step, session=session.label))
        return merged


def wait_ready(state, host, seconds=25):
    """Wait until the public listener routes host to the sample application."""
    ready = drill.wait_until(
        lambda: drill.http_request(state["public_port"], "GET", "/", host)[0] == 200,
        seconds=seconds, interval=0.5)
    if not ready:
        raise DrillError(f"application {host} did not become routable in {seconds}s")


def audit_rows(ctx, action):
    """Read one action-filtered audit page through the administrator API."""
    return ctx.admin.request("GET", f"/api/audit?action={action}&limit=20")


def build_record(module, ctx):
    """Build one scenario's saved result from the finished context."""
    steps = ctx.steps()
    missing = [name for name in module.EXPECTED if not any(c["name"] == name for c in ctx.checks)]
    if missing:
        raise DrillError(f"scenario {module.NAME} did not record expected checks: {missing}")
    failed = [check["name"] for check in ctx.checks if not check["pass"]]
    return {
        "scenario": module.NAME,
        "title": module.TITLE,
        "documented_goal": module.GOAL,
        "documented_reference": module.REFERENCE,
        "key_permissions": [key_permissions(key) for key in ctx.keys],
        "fixture_dependencies": ctx.fixtures,
        "deterministic": True,
        "model_dependent": False,
        "expected": list(module.EXPECTED),
        "observed": ctx.observed,
        "readback": ctx.readback,
        "checks": ctx.checks,
        "gaps": ctx.gaps,
        "steps": steps,
        "tool_calls": len(steps),
        "mcp_bytes": sum(step["bytes"] for step in steps),
        "reproduce": f"python3 tests/agent-access-workflows.py --scenario {module.NAME} --image <image>",
        "outcome": "pass" if not failed else "failed: expectations not met: " + ", ".join(failed),
    }


def failed_result(module, error, ctx=None):
    """Build a failed result for a scenario that raised before finishing."""
    steps = ctx.steps() if ctx is not None else []
    return {
        "scenario": module.NAME, "title": module.TITLE,
        "documented_goal": module.GOAL, "documented_reference": module.REFERENCE,
        "key_permissions": [key_permissions(key) for key in ctx.keys] if ctx is not None else [],
        "fixture_dependencies": ctx.fixtures if ctx is not None else [],
        "deterministic": True, "model_dependent": False,
        "expected": list(module.EXPECTED),
        "observed": ctx.observed if ctx is not None else {},
        "readback": ctx.readback if ctx is not None else {},
        "checks": ctx.checks if ctx is not None else [],
        "gaps": ctx.gaps if ctx is not None else [],
        "steps": steps, "tool_calls": len(steps),
        "mcp_bytes": sum(step["bytes"] for step in steps),
        "reproduce": f"python3 tests/agent-access-workflows.py --scenario {module.NAME} --image <image>",
        "outcome": f"failed: {error}",
    }


def summarize(results):
    """Compact summary rows for the printed table and summary files."""
    rows = []
    for result in results:
        checks = result.get("checks") or []
        rows.append({
            "scenario": result["scenario"],
            "key_permissions": [key["label"] for key in result.get("key_permissions") or []],
            "checks_passed": sum(1 for check in checks if check.get("pass")),
            "checks_total": len(checks),
            "tool_calls": result.get("tool_calls", 0),
            "mcp_bytes": result.get("mcp_bytes", 0),
            "gaps": len(result.get("gaps") or []),
            "outcome": result.get("outcome", ""),
        })
    return rows


def format_summary(rows):
    """Render the summary rows as a compact Markdown table."""
    lines = ["| Scenario | Key | Checks | Calls | MCP bytes | Gaps | Outcome |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- |"]
    for row in rows:
        lines.append(f"| {row['scenario']} | {', '.join(row['key_permissions']) or '-'} | "
            f"{row['checks_passed']}/{row['checks_total']} | {row['tool_calls']} | "
            f"{row['mcp_bytes']} | {row['gaps']} | {row['outcome']} |")
    return "\n".join(lines)
