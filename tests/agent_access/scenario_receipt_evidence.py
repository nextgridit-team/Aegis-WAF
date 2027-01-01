"""Scenario: refused receipts and missing evidence stay explicit over MCP."""

from . import lib

NAME = "receipt-and-evidence-boundary"
TITLE = "Simulation failure, missing receipt and missing evidence stay explicit"
GOAL = ("Handle failed simulations and missing evidence: a failed test assertion withholds the "
    "receipt and the same mutation is refused without one, a missing evidence scope is denied, "
    "a missing request record is refused, and an offline explanation names its unknowns.")
REFERENCE = ("skills/aegis-waf/SKILL.md, 'Investigate evidence carefully' and 'Change protection "
    "deliberately'; docs/agent-access.md, 'Required simulation before live protection changes'")
EXPECTED = [
    "simulation_failure_withholds_the_receipt",
    "mutation_without_a_receipt_refused",
    "policy_unchanged_after_the_refusal",
    "missing_request_record_refused",
    "evidence_tool_withheld_without_scope",
    "no_retained_samples_reported",
    "explain_request_names_unknown_facts",
]
HOST = "portal.example.com"
CLIENT = "198.51.100.23"
ATTACK_PATH = "/.env"
MISSING_ID = 2147483000


def run(ctx):
    lib.drill.setup_baseline_sites(ctx, [{"name": "Portal", "host": HOST}])
    lib.wait_ready(ctx.state, HOST)
    status = lib.drill.http_request(ctx.state["public_port"], "GET", ATTACK_PATH, HOST)[0]
    ctx.fixture("administrator created the application on the built-in baseline policy and enabled "
        "agent access with a source address object through the management API (console-only bootstrap)")
    ctx.fixture(f"harness sent one blocked request ({ATTACK_PATH}) through the published listener")
    ctx.observe("fixture_blocked_status", status)

    receipt_agent = ctx.grant_key("workspace-wide enforce", ["read", "evidence", "enforce"])
    read_only = ctx.grant_key("read only", ["read"])

    baseline = next(policy for policy in receipt_agent.call("list_policies") if policy.get("built_in"))
    policy_id = baseline["id"]
    revision = baseline["revision"]
    policy = receipt_agent.call("get_policy", {"id": policy_id})
    threshold = (((policy.get("spec") or {}).get("managed_signatures") or {})
        .get("inbound_threshold") or 5)
    candidate = {"revision": revision,
        "edit": {"kind": "set_threshold", "threshold": "inbound_threshold",
                 "value": max(1, int(threshold) - 1)}}
    path = f"/api/policies/{policy_id}/edits"
    failing_tests = [
        {"name": "ordinary request asserted to block (deliberately failing assertion)",
            "host": HOST, "method": "GET", "path": "/", "client_ip": CLIENT, "expected": "block"},
    ]
    simulation = receipt_agent.call("simulate_rule_impact",
        {"method": "POST", "path": path, "input": candidate, "test_payloads": failing_tests})
    withheld = simulation.get("receipt_withheld") or {}
    ctx.observe("failed_simulation", {"simulation_id_issued": bool(simulation.get("simulation_id")),
        "receipt_withheld": withheld,
        "test_results": [{"name": item.get("name"), "outcome": item.get("outcome"),
            "expected": item.get("expected"), "passed": item.get("passed")}
            for item in simulation.get("test_results") or []]})
    ctx.expect("simulation_failure_withholds_the_receipt",
        not simulation.get("simulation_id") and withheld.get("code") == "failed_tests"
        and withheld.get("failed_test_indexes") == [0], withheld)

    fields = ctx.expect_refusal("mutation_without_a_receipt_refused", receipt_agent,
        "management_operation", {"method": "POST", "path": path, "input": candidate},
        contains=["simulate_rule_impact"], code="receipt_required")

    after = receipt_agent.call("get_policy", {"id": policy_id})
    ctx.readback_value("policy_after_refusal", {"revision": after.get("revision"),
        "inbound_threshold": (((after.get("spec") or {}).get("managed_signatures") or {})
            .get("inbound_threshold"))})
    ctx.expect("policy_unchanged_after_the_refusal",
        after.get("revision") == revision
        and int((((after.get("spec") or {}).get("managed_signatures") or {})
            .get("inbound_threshold")) or 0) == int(threshold),
        {"revision": after.get("revision"), "expected_revision": revision, "refusal": fields})

    ctx.expect_refusal("missing_request_record_refused", receipt_agent, "get_request_details",
        {"id": MISSING_ID}, contains=["not found"])

    ctx.expect_refusal("evidence_tool_withheld_without_scope", read_only, "list_access_logs",
        {"input": {"limit": 5}}, contains=["unknown tool", "list_access_logs"])

    samples = receipt_agent.call("list_evidence")
    rows = samples.get("rows") if isinstance(samples, dict) else samples
    ctx.observe("retained_samples", len(rows or []))
    ctx.expect("no_retained_samples_reported", isinstance(rows, list) and len(rows) == 0,
        rows if not isinstance(rows, list) else len(rows))

    recorded = lib.drill.wait_access_rows(receipt_agent, {"host": HOST, "blocked": True, "limit": 20},
        lambda rows: any(row.get("path_class") == ATTACK_PATH for row in rows), seconds=20)
    row = next(item for item in recorded if item.get("path_class") == ATTACK_PATH)
    explanation = receipt_agent.call("explain_request", {"input": {"id": row["id"]}})
    unknowns = explanation.get("unknowns")
    parts = sorted(part.get("part", "") for part in unknowns or [] if isinstance(part, dict))
    ctx.observe("recorded_request_explanation", {"decision": explanation.get("decision"),
        "layer": explanation.get("layer"), "rule_ids": explanation.get("rule_ids"),
        "unknowns": parts})
    if explanation.get("decision") != "block":
        ctx.gap("explanation_without_captured_evidence",
            "explain_request on the recorded blocked request answered decision="
            f"{explanation.get('decision')!r} with unknowns {parts} because the raw request was "
            "not captured; the agent confirmed the block from the recorded row's matched rules "
            "and did not treat the allow answer as proof")
    ctx.expect("explain_request_names_unknown_facts",
        isinstance(unknowns, list) and len(unknowns) >= 1
        and (explanation.get("decision") == "block" or "managed_signatures" in parts),
        {"decision": explanation.get("decision"), "unknown_parts": parts})
    return {"outcome": "pass"}
