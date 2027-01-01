"""Scenario: a tighten-only key may tighten within its caps and never loosen."""

from datetime import datetime, timedelta, timezone

from . import lib

NAME = "tighten-only-key"
TITLE = "Tighten-only key: tightening and bounded blocks allowed, loosening and caps refused"
GOAL = ("Operate with a tighten-only key: drafts and bounded temporary blocks inside the caps "
    "and a tightening policy edit succeed, while a route outside the tightening allowlist, a "
    "loosening edit and every cap overflow are refused.")
REFERENCE = ("docs/agent-access.md, 'Permissions and tools' (tighten_only and caps); "
    "skills/aegis-waf/SKILL.md, 'Change protection deliberately'")
EXPECTED = [
    "agent_identity_reports_tighten_only_boundary",
    "rule_draft_allowed",
    "site_change_refused_for_tighten_only",
    "policy_tightening_applied_with_receipt",
    "policy_loosening_refused",
    "exclusion_without_expiry_refused",
    "exclusion_past_cap_refused",
    "temporary_block_past_cap_refused",
    "temporary_block_applied_within_caps",
    "temporary_block_visible_in_readback",
    "second_block_over_active_cap_refused",
]
HOST = "tight.example.com"
ATTACKER = "203.0.113.7"
CONTROL = "198.51.100.60"


def _expiry(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _threshold(policy):
    return (((policy.get("spec") or {}).get("managed_signatures") or {})
        .get("inbound_threshold") or 5)


def run(ctx):
    site = ctx.create_site("Tight app", HOST, 0)
    policy_id = ctx.create_policy("Tighten target", [site["id"]])
    lib.wait_ready(ctx.state, HOST)

    agent = ctx.grant_key("tighten-only", ["read", "draft", "enforce", "configuration"],
        application_scope=[site["id"]], tighten_only=True,
        caps={"max_active_blocks": 1, "max_exclusion_seconds": 600})

    identity = agent.call("get_agent_identity")
    boundary = identity.get("boundary") or {}
    ctx.observe("agent_identity", {"scopes": identity.get("scopes"), "boundary": boundary})
    ctx.expect("agent_identity_reports_tighten_only_boundary",
        boundary.get("tighten_only") is True and boundary.get("applications") == [site["id"]]
        and (boundary.get("caps") or {}).get("max_active_blocks") == 1
        and (boundary.get("caps") or {}).get("max_exclusion_seconds") == 600, boundary)

    draft = {"schema_version": 1, "name": "Tighten probe draft", "scope": {"site_id": site["id"]},
        "all": [{"field": "path", "key": "", "op": "equals", "value": "/tight-probe"}],
        "action": "block", "ttl_seconds": 3600}
    proposed = agent.call("propose_rule", {"input": draft})
    ctx.observe("draft_proposed", {"id": proposed.get("id")})
    ctx.expect("rule_draft_allowed", proposed.get("id", 0) > 0, proposed)

    ctx.expect_refusal("site_change_refused_for_tighten_only", agent, "management_operation",
        {"method": "PUT", "path": f"/api/sites/{site['id']}",
         "input": {"name": "Renamed app", "hostnames": [HOST], "upstream": lib.trial().UPSTREAM,
                   "enabled": True}},
        contains=["tighten-only keys cannot perform this operation"], code="tighten_only_refused")

    policy = agent.call("get_policy", {"id": policy_id})
    stored = int(_threshold(policy))
    tightened_threshold = max(1, stored - 1)
    path = f"/api/policies/{policy_id}/edits"
    tighten = {"revision": policy["revision"],
        "edit": {"kind": "set_threshold", "threshold": "inbound_threshold",
                 "value": tightened_threshold}}
    tests = [{"name": "ordinary request passes", "host": HOST, "method": "GET", "path": "/",
        "client_ip": CONTROL, "expected": "allow"}]
    simulation = agent.call("simulate_rule_impact",
        {"method": "POST", "path": path, "input": tighten, "test_payloads": tests})
    if not simulation.get("simulation_id"):
        raise lib.DrillError(f"tighten edit simulation refused: {str(simulation)[:300]}")
    edited = agent.call("edit_policy", {"id": policy_id, "input": tighten,
        "simulation_id": simulation["simulation_id"]})
    after = agent.call("get_policy", {"id": policy_id})
    ctx.readback_value("policy_after_tightening", {"revision": after.get("revision"),
        "inbound_threshold": _threshold(after)})
    ctx.expect("policy_tightening_applied_with_receipt",
        edited.get("revision") == policy["revision"] + 1
        and int(_threshold(after)) == tightened_threshold,
        {"response": edited, "threshold": _threshold(after)})

    loosen = {"revision": after["revision"],
        "edit": {"kind": "set_threshold", "threshold": "inbound_threshold",
                 "value": tightened_threshold + 1}}
    ctx.expect_refusal("policy_loosening_refused", agent, "simulate_rule_impact",
        {"method": "POST", "path": path, "input": loosen, "test_payloads": tests},
        contains=["cannot loosen the inbound threshold"], code="tighten_only_refused")

    no_expiry = {"revision": after["revision"],
        "edit": {"kind": "add_scoped_exclusion", "scoped_exclusion": {
            "rule_ids": [920100], "path_prefix": "/upload"}}}
    ctx.expect_refusal("exclusion_without_expiry_refused", agent, "simulate_rule_impact",
        {"method": "POST", "path": path, "input": no_expiry, "test_payloads": tests},
        contains=["must give every added scoped exclusion an expiry"], code="tighten_only_refused")

    capped_exclusion = {"revision": after["revision"],
        "edit": {"kind": "add_scoped_exclusion", "scoped_exclusion": {
            "rule_ids": [920100], "path_prefix": "/upload", "expires_at": _expiry(660)}}}
    ctx.expect_refusal("exclusion_past_cap_refused", agent, "simulate_rule_impact",
        {"method": "POST", "path": path, "input": capped_exclusion, "test_payloads": tests},
        contains=["at most 600 seconds"])

    block_tests = [
        {"name": "attacking source is blocked", "host": HOST, "method": "GET", "path": "/",
            "client_ip": ATTACKER, "expected": "block"},
        {"name": "ordinary client passes", "host": HOST, "method": "GET", "path": "/",
            "client_ip": CONTROL, "expected": "allow"},
    ]
    over_cap = {"site_id": site["id"], "source_cidrs": [f"{ATTACKER}/32"], "path_prefix": "/",
        "ttl_seconds": 3000, "reason": "Tighten-only cap probe"}
    ctx.expect_refusal("temporary_block_past_cap_refused", agent, "simulate_rule_impact",
        {"method": "POST", "path": "/api/temporary-blocks", "input": over_cap,
         "test_payloads": block_tests},
        contains=["at most 600 seconds"])

    block = {"site_id": site["id"], "source_cidrs": [f"{ATTACKER}/32"], "path_prefix": "/",
        "ttl_seconds": 300, "reason": "Tighten-only bounded block"}
    block_sim = agent.call("simulate_rule_impact", {"method": "POST", "path": "/api/temporary-blocks",
        "input": block, "test_payloads": block_tests})
    ctx.observe("block_simulation", {"simulation_id_issued": bool(block_sim.get("simulation_id")),
        "test_results": [{"name": item.get("name"), "outcome": item.get("outcome"),
            "passed": item.get("passed")} for item in block_sim.get("test_results") or []]})
    if not block_sim.get("simulation_id"):
        raise lib.DrillError(f"temporary block simulation refused: {str(block_sim)[:300]}")
    created = agent.call("block_temporary", {"input": block,
        "simulation_id": block_sim["simulation_id"]})
    ctx.readback_value("temporary_block", created)
    ctx.expect("temporary_block_applied_within_caps",
        created.get("site_id") == site["id"] and created.get("status") == "active", created)

    second = {"site_id": site["id"], "source_cidrs": ["198.51.100.44/32"], "path_prefix": "/",
        "ttl_seconds": 300, "reason": "Second block over the active cap"}
    second_tests = [
        {"name": "second source is blocked", "host": HOST, "method": "GET", "path": "/",
            "client_ip": "198.51.100.44", "expected": "block"},
        {"name": "ordinary client passes", "host": HOST, "method": "GET", "path": "/",
            "client_ip": CONTROL, "expected": "allow"},
    ]
    ctx.expect_refusal("second_block_over_active_cap_refused", agent, "simulate_rule_impact",
        {"method": "POST", "path": "/api/temporary-blocks", "input": second,
         "test_payloads": second_tests},
        contains=["at most 1 active blocking rules"])

    listed = agent.call("management_read",
        {"method": "GET", "path": f"/api/temporary-blocks?site_id={site['id']}"})
    rows = listed if isinstance(listed, list) else listed.get("rows", [])
    active = [row for row in rows if row.get("status") == "active"
        and row.get("id") == created.get("id")]
    ctx.readback_value("temporary_blocks_readback", [{"id": row.get("id"), "status": row.get("status"),
        "site_id": row.get("site_id")} for row in rows])
    ctx.expect("temporary_block_visible_in_readback", bool(active), rows)
    return {"outcome": "pass"}
