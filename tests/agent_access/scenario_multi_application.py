"""Scenario: a multi-application key operates across both of its applications only."""

from . import lib

NAME = "multi-application-key"
TITLE = "Multi-application key: both in-scope applications usable, a third and its policy refused"
GOAL = ("Operate with a key scoped to two applications: read both applications' evidence and "
    "posture, edit the policy that serves only those two, and have a third application, its "
    "policy and its data refused with a structured boundary refusal.")
REFERENCE = ("docs/agent-access.md, 'Permissions and tools' (application_scope); "
    "skills/aegis-waf/references/playbooks.md, 'Tune a false positive'")
EXPECTED = [
    "agent_identity_reports_both_applications",
    "scoped_list_shows_both_applications",
    "evidence_readable_for_both_applications",
    "multi_scope_read_needs_site_id",
    "third_application_evidence_refused",
    "posture_readable_for_both_applications",
    "third_application_posture_refused",
    "shared_policy_readable_when_fully_in_scope",
    "outside_policy_read_refused",
    "multi_application_edit_simulates_and_applies",
    "multi_application_edit_changes_only_the_target_policy",
    "outside_application_write_refused",
]
HOST_A = "portal.example.com"
HOST_B = "docs.example.com"
HOST_C = "build.example.com"
ATTACK_PATH = "/.env"


def run(ctx):
    portal = ctx.create_site("Portal", HOST_A, 0)
    docs = ctx.create_site("Docs", HOST_B, 0)
    build = ctx.create_site("Build server", HOST_C, 0)
    in_scope_policy = ctx.create_policy("Portal and docs policy", [portal["id"], docs["id"]])
    outside_policy = ctx.create_policy("Build server policy", [build["id"]])
    for host in (HOST_A, HOST_B, HOST_C):
        lib.wait_ready(ctx.state, host)
    drill = lib.drill
    statuses = {host: drill.http_request(ctx.state["public_port"], "GET", ATTACK_PATH, host)[0]
        for host in (HOST_A, HOST_B, HOST_C)}
    ctx.observe("fixture_blocked_statuses", statuses)
    ctx.fixture("harness sent one blocked request to each of three applications through the "
        "published listener")

    agent = ctx.grant_key("multi-application", ["read", "evidence", "enforce", "configuration"],
        application_scope=[portal["id"], docs["id"]])

    identity = agent.call("get_agent_identity")
    boundary = identity.get("boundary") or {}
    ctx.observe("agent_identity", {"scopes": identity.get("scopes"), "boundary": boundary})
    ctx.expect("agent_identity_reports_both_applications",
        sorted(boundary.get("applications") or []) == sorted([portal["id"], docs["id"]]), boundary)

    listed = agent.call("list_applications")
    listed_hosts = sorted(app["hostnames"][0] for app in listed)
    ctx.observe("listed_applications", listed_hosts)
    ctx.expect("scoped_list_shows_both_applications", listed_hosts == sorted([HOST_A, HOST_B]),
        listed_hosts)

    readable = {}
    for name, site_id in (("portal", portal["id"]), ("docs", docs["id"])):
        rows = drill.wait_access_rows(agent, {"site_id": site_id, "blocked": True, "limit": 20},
            lambda rows: any(row.get("path_class") == ATTACK_PATH for row in rows), seconds=20)
        readable[name] = len([row for row in rows if row.get("path_class") == ATTACK_PATH])
    ctx.observe("blocked_rows_by_site", readable)
    ctx.expect("evidence_readable_for_both_applications", all(readable.values()), readable)

    fields = ctx.expect_refusal("multi_scope_read_needs_site_id", agent, "list_access_logs",
        {"input": {"host": HOST_A, "limit": 20}},
        contains=["name one application with site_id"], code="out_of_scope")
    ctx.gap("multi_scope_evidence_read_needs_site_id",
        "a key scoped to two applications cannot filter access logs by host or read them together: "
        "list_access_logs without site_id was refused ('name one application with site_id; this key "
        "is scoped to several'), so the agent resolves the application id with list_applications "
        "and reads each application with its own site_id filter; the refusal names input.site_id "
        "and the hint, so the recovery is clear (observed code "
        + str(fields.get("code")) + ")")
    ctx.expect_refusal("third_application_evidence_refused", agent, "list_access_logs",
        {"input": {"site_id": build["id"], "limit": 20}}, contains=["outside this key's application scope"],
        code="out_of_scope")

    for site_id, name in ((portal["id"], "portal"), (docs["id"], "docs")):
        posture = agent.call("get_posture", {"input": {"site_id": site_id}})
        ctx.readback_value(f"posture_{name}", {"site_id": posture.get("site_id"),
            "policy": posture.get("policy")})
        ctx.expect("posture_readable_for_both_applications",
            posture.get("site_id") == site_id, posture.get("site_id"))
    ctx.expect_refusal("third_application_posture_refused", agent, "get_posture",
        {"input": {"site_id": build["id"]}}, contains=["outside this key's application scope"],
        code="out_of_scope")

    policy = agent.call("get_policy", {"id": in_scope_policy})
    stored_threshold = (((policy.get("spec") or {}).get("managed_signatures") or {})
        .get("inbound_threshold") or 5)
    ctx.readback_value("in_scope_policy_before", {"id": policy.get("id"),
        "revision": policy.get("revision"), "inbound_threshold": stored_threshold})
    ctx.expect("shared_policy_readable_when_fully_in_scope",
        policy.get("id") == in_scope_policy, policy.get("id"))
    ctx.expect_refusal("outside_policy_read_refused", agent, "get_policy", {"id": outside_policy},
        contains=["policy is outside this key's application scope"], code="out_of_scope")

    new_threshold = max(1, int(stored_threshold) - 1)
    outside_before = next(row for row in ctx.admin.request("GET", "/api/policies")
        if row["id"] == outside_policy).get("revision")
    candidate = {"revision": policy["revision"],
        "edit": {"kind": "set_threshold", "threshold": "inbound_threshold", "value": new_threshold}}
    tests = [
        {"name": "ordinary request to the first application", "host": HOST_A, "method": "GET",
            "path": "/", "client_ip": "198.51.100.51", "expected": "allow"},
        {"name": "ordinary request to the second application", "host": HOST_B, "method": "GET",
            "path": "/", "client_ip": "198.51.100.52", "expected": "allow"},
    ]
    path = f"/api/policies/{in_scope_policy}/edits"
    simulation = agent.call("simulate_rule_impact",
        {"method": "POST", "path": path, "input": candidate, "test_payloads": tests})
    ctx.observe("edit_simulation", {"simulation_id_issued": bool(simulation.get("simulation_id")),
        "test_results": [{"name": item.get("name"), "outcome": item.get("outcome"),
            "passed": item.get("passed")} for item in simulation.get("test_results") or []]})
    if not simulation.get("simulation_id"):
        raise lib.DrillError(f"multi-application edit simulation refused: {str(simulation)[:300]}")
    edited = agent.call("edit_policy", {"id": in_scope_policy, "input": candidate,
        "simulation_id": simulation["simulation_id"]})
    after = agent.call("get_policy", {"id": in_scope_policy})
    after_threshold = (((after.get("spec") or {}).get("managed_signatures") or {})
        .get("inbound_threshold"))
    ctx.readback_value("in_scope_policy_after", {"revision": after.get("revision"),
        "inbound_threshold": after_threshold, "changed": "/".join(edited.get("changed") or [])})
    ctx.expect("multi_application_edit_simulates_and_applies",
        edited.get("revision") == policy["revision"] + 1 and after_threshold == new_threshold,
        {"response": edited, "threshold": after_threshold})

    policies = ctx.admin.request("GET", "/api/policies")
    outside = next(row for row in policies if row["id"] == outside_policy)
    ctx.observe("outside_policy_revision", {"before": outside_before, "after": outside.get("revision")})
    ctx.expect("multi_application_edit_changes_only_the_target_policy",
        after.get("revision") == edited.get("revision")
        and outside.get("revision") == outside_before,
        {"in_scope": after.get("revision"), "outside_before": outside_before,
         "outside_after": outside.get("revision")})

    ctx.expect_refusal("outside_application_write_refused", agent, "management_operation",
        {"method": "PUT", "path": f"/api/sites/{build['id']}",
         "input": {"name": "Build server", "hostnames": [HOST_C],
                   "upstream": lib.trial().UPSTREAM, "enabled": True}},
        contains=["outside this key's application scope"], code="out_of_scope")
    return {"outcome": "pass"}
