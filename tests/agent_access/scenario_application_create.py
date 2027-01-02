"""Scenario: create an application through MCP with a workspace-wide configuration key."""

from . import lib

NAME = "application-create"
TITLE = "Create an application over MCP with a workspace-wide configuration key"
GOAL = ("Add an application: choose an existing policy, simulate the host mutation with "
    "representative tests, create the application with that receipt and verify the application "
    "readback and routing.")
REFERENCE = ("skills/aegis-waf/references/playbooks.md, 'Add an application and certificate' "
    "(read through get_agent_skill file references/playbooks.md)")
EXPECTED = [
    "policy_discovered_for_the_new_application",
    "simulation_passes_for_the_new_host",
    "application_created_with_the_receipt",
    "readback_lists_the_new_application",
    "new_application_routes_and_blocks_attacks",
    "create_without_receipt_refused",
]
HOST = "agent-app.example.com"
CLIENT = "198.51.100.31"


def run(ctx):
    ctx.fixture("administrator enabled agent access with a source address object through the "
        "management API (console-only bootstrap)")
    agent = ctx.grant_key("workspace-wide configuration", ["read", "configuration"])

    policies = agent.call("list_policies")
    baseline = next(policy for policy in policies if policy.get("built_in"))
    ctx.observe("policies_seen", [{"id": policy["id"], "name": policy.get("name"),
        "mode": policy.get("mode")} for policy in policies])
    ctx.expect("policy_discovered_for_the_new_application",
        baseline.get("id", 0) > 0 and baseline.get("mode") == "block", baseline)
    before = agent.call("list_applications")
    ctx.observe("applications_before", [app.get("hostnames") for app in before])

    body = {"name": "Agent created app", "hostnames": [HOST], "upstream": lib.trial().UPSTREAM,
        "enabled": True, "initial_policy_id": baseline["id"]}
    tests = [
        {"name": "ordinary request to the new application", "host": HOST, "method": "GET",
            "path": "/", "client_ip": CLIENT, "expected": "allow"},
        {"name": "environment file probe blocked by the baseline", "host": HOST, "method": "GET",
            "path": "/.env", "client_ip": CLIENT, "expected": "block"},
    ]
    simulation = agent.call("simulate_rule_impact",
        {"method": "POST", "path": "/api/sites", "input": body, "test_payloads": tests})
    ctx.observe("create_simulation", {
        "simulation_id_issued": bool(simulation.get("simulation_id")),
        "newly_blocked": simulation.get("newly_blocked"),
        "unknown": simulation.get("unknown"),
        "test_results": [{"name": item.get("name"), "outcome": item.get("outcome"),
            "passed": item.get("passed")} for item in simulation.get("test_results") or []]})
    ctx.expect("simulation_passes_for_the_new_host",
        bool(simulation.get("simulation_id")) and all(
            item.get("passed") for item in simulation.get("test_results") or []),
        simulation.get("receipt_withheld") or simulation.get("test_results"))
    if not simulation.get("simulation_id"):
        raise lib.DrillError(f"site create simulation refused: {str(simulation)[:300]}")

    created = agent.op("POST", "/api/sites", body, simulation["simulation_id"])
    ctx.observe("create_response", {"id": created.get("id"), "name": created.get("name"),
        "hostnames": created.get("hostnames")})
    ctx.expect("application_created_with_the_receipt",
        isinstance(created, dict) and created.get("id", 0) > 0
        and created.get("hostnames") == [HOST], created)

    listed = agent.call("list_applications")
    row = next((app for app in listed if app.get("id") == created["id"]), None)
    ctx.readback_value("application_readback", row)
    assignments = (row or {}).get("policies") or []
    ctx.expect("readback_lists_the_new_application",
        row is not None and HOST in (row.get("hostnames") or [])
        and any(entry.get("id") == baseline["id"] for entry in assignments),
        {"row": row, "assignments": assignments})

    routed = lib.drill.wait_until(
        lambda: lib.drill.http_request(ctx.state["public_port"], "GET", "/", HOST)[0] == 200,
        seconds=30, interval=0.5)
    attack = lib.drill.wait_until(
        lambda: lib.drill.http_request(ctx.state["public_port"], "GET", "/.env", HOST)[0] == 403,
        seconds=30, interval=0.5)
    ctx.observe("new_application_statuses", {"ordinary": 200 if routed else None,
        "attack": 403 if attack else None})
    ctx.expect("new_application_routes_and_blocks_attacks", bool(routed) and bool(attack),
        {"ordinary": bool(routed), "attack": bool(attack)})

    missing_receipt = agent.refuse("management_operation",
        {"method": "POST", "path": "/api/sites", "input": dict(body, hostnames=["second.example.com"])})
    ctx.observe("create_without_receipt", {"refused": missing_receipt[0],
        "code": missing_receipt[1].get("code"), "error": str(missing_receipt[1].get("error", ""))[:200]})
    ctx.expect("create_without_receipt_refused",
        missing_receipt[0] and missing_receipt[1].get("code") == "receipt_required", missing_receipt[1])
    return {"outcome": "pass"}
