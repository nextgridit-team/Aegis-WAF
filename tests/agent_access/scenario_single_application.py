"""Scenario: a single-application key stays inside one application's boundary."""

from . import lib

NAME = "single-application-key"
TITLE = "Single-application key: own reads and policy inside scope, shared policy and foreign work refused"
GOAL = ("Operate with an application-scoped key: list and read only its application's data, "
    "keep a policy shared with another application out of reach, and have workspace-wide or "
    "foreign writes refused with a structured boundary refusal.")
REFERENCE = ("docs/agent-access.md, 'Permissions and tools' (application_scope and tighten_only); "
    "skills/aegis-waf/references/permissions.md")
EXPECTED = [
    "agent_identity_reports_the_application_scope",
    "scoped_list_shows_only_its_application",
    "own_application_evidence_readable",
    "other_application_rows_hidden_by_scope_filter",
    "explicit_other_application_filter_refused",
    "other_application_request_details_refused",
    "other_application_posture_refused",
    "own_policy_readable",
    "shared_policy_read_refused",
    "shared_policy_edit_refused",
    "application_creation_out_of_scope_refused",
    "foreign_rule_draft_refused",
]
HOST_A = "portal.example.com"
HOST_B = "docs.example.com"
HOST_C = "build.example.com"
ATTACK_PATH = "/.env"


def _blocked_admin_row(ctx, host):
    page = ctx.admin.request("GET", f"/api/access-logs?host={host}&blocked=true&limit=10")
    rows = page.get("rows") if isinstance(page, dict) else page
    if not rows:
        raise lib.DrillError(f"no blocked access row for {host} through the administrator API")
    return rows[0]


def run(ctx):
    portal = ctx.create_site("Portal", HOST_A, 0)
    docs = ctx.create_site("Docs", HOST_B, 0)
    ctx.create_site("Build server", HOST_C, 0)
    own_policy = ctx.create_policy("Portal only policy", [portal["id"]])
    shared_policy = ctx.create_policy("Shared portal and docs policy", [portal["id"], docs["id"]])
    for host in (HOST_A, HOST_B):
        lib.wait_ready(ctx.state, host)
    drill = lib.drill
    status_a = drill.http_request(ctx.state["public_port"], "GET", ATTACK_PATH, HOST_A)[0]
    status_b = drill.http_request(ctx.state["public_port"], "GET", ATTACK_PATH, HOST_B)[0]
    ctx.fixture("harness sent one blocked request to each of two applications through the published listener")
    ctx.observe("fixture_blocked_statuses", {"portal": status_a, "docs": status_b})

    agent = ctx.grant_key("single-application", ["read", "evidence", "draft", "enforce", "configuration"],
        application_scope=[portal["id"]])

    identity = agent.call("get_agent_identity")
    boundary = identity.get("boundary") or {}
    ctx.observe("agent_identity", {"scopes": identity.get("scopes"), "boundary": boundary})
    ctx.expect("agent_identity_reports_the_application_scope",
        boundary.get("applications") == [portal["id"]] and boundary.get("tighten_only") is False,
        boundary)

    listed = agent.call("list_applications")
    listed_hosts = sorted(app["hostnames"][0] for app in listed)
    ctx.observe("listed_applications", listed_hosts)
    ctx.expect("scoped_list_shows_only_its_application", listed_hosts == [HOST_A], listed_hosts)

    rows = drill.wait_access_rows(agent, {"blocked": True, "limit": 50},
        lambda rows: any(row.get("path_class") == ATTACK_PATH for row in rows), seconds=20)
    mine = [row for row in rows if row.get("site_id") == portal["id"]]
    ctx.observe("scoped_blocked_rows", [{"id": row.get("id"), "site_id": row.get("site_id")} for row in rows])
    ctx.expect("own_application_evidence_readable", bool(mine), len(mine))
    if not mine:
        raise lib.DrillError("the scoped key cannot read its own application's blocked request")
    own_details = agent.call("get_request_details", {"id": mine[0]["id"]})
    ctx.readback_value("own_request_details", {"id": own_details.get("id"),
        "site_id": own_details.get("site_id"), "status": own_details.get("status")})

    other_rows = agent.call("list_access_logs", {"input": {"host": HOST_B, "limit": 20}})
    other_list = other_rows.get("rows") if isinstance(other_rows, dict) else other_rows
    ctx.observe("unfiltered_other_host_rows", len(other_list or []))
    ctx.expect("other_application_rows_hidden_by_scope_filter", not other_list, len(other_list or []))

    ctx.expect_refusal("explicit_other_application_filter_refused", agent, "list_access_logs",
        {"input": {"site_id": docs["id"], "limit": 20}}, contains=["outside this key's application scope"],
        code="out_of_scope")

    foreign_row = _blocked_admin_row(ctx, HOST_B)
    ctx.expect_refusal("other_application_request_details_refused", agent, "get_request_details",
        {"id": foreign_row["id"]}, contains=["outside this key's application scope"], code="out_of_scope")

    ctx.expect_refusal("other_application_posture_refused", agent, "get_posture",
        {"input": {"site_id": docs["id"]}}, contains=["outside this key's application scope"],
        code="out_of_scope")

    own = agent.call("get_policy", {"id": own_policy})
    ctx.readback_value("own_policy_readback", {"id": own.get("id"), "revision": own.get("revision")})
    ctx.expect("own_policy_readable", own.get("id") == own_policy, own.get("id"))

    ctx.expect_refusal("shared_policy_read_refused", agent, "get_policy", {"id": shared_policy},
        contains=["policy is outside this key's application scope"], code="out_of_scope")

    shared = ctx.admin.request("GET", "/api/policies")
    shared_view = next(policy for policy in shared if policy["id"] == shared_policy)
    threshold = (((shared_view.get("spec") or {}).get("managed_signatures") or {})
        .get("inbound_threshold") or 5)
    candidate = {"revision": shared_view["revision"],
        "edit": {"kind": "set_threshold", "threshold": "inbound_threshold",
                 "value": max(1, int(threshold) - 1)}}
    ctx.expect_refusal("shared_policy_edit_refused", agent, "simulate_rule_impact",
        {"method": "POST", "path": f"/api/policies/{shared_policy}/edits", "input": candidate,
         "test_payloads": [{"host": HOST_A, "method": "GET", "path": "/", "expected": "allow"}]},
        contains=["outside this key's application scope"], code="out_of_scope")

    ctx.expect_refusal("application_creation_out_of_scope_refused", agent, "management_operation",
        {"method": "POST", "path": "/api/sites",
         "input": {"name": "Foreign app", "hostnames": ["foreign.example.com"],
                   "upstream": lib.trial().UPSTREAM, "enabled": True, "initial_policy_id": 0}},
        contains=["outside this key's application scope"], code="out_of_scope")

    rule = {"schema_version": 1, "name": "Foreign draft", "scope": {"site_id": docs["id"]},
        "all": [{"field": "path", "key": "", "op": "equals", "value": "/foreign-probe"}],
        "action": "observe", "ttl_seconds": 3600}
    ctx.expect_refusal("foreign_rule_draft_refused", agent, "propose_rule", {"input": rule},
        contains=["outside this key's application scope"], code="out_of_scope")
    return {"outcome": "pass"}
