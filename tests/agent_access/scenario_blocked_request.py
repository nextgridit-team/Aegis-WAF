"""Scenario: investigate a blocked request over MCP with a workspace-wide read/evidence key."""

from . import lib

NAME = "blocked-request"
TITLE = "Investigate a blocked request through MCP with a workspace-wide read and evidence key"
GOAL = ("Investigate a flagged request: read the live summary, find the blocked request, open "
    "its details and explain the decision with the matched rule ids, keeping unknown offline "
    "facts explicit.")
REFERENCE = ("skills/aegis-waf/references/playbooks.md, 'Investigate a flagged or allowed request' "
    "(read through get_agent_skill file references/playbooks.md)")
EXPECTED = [
    "workspace_wide_reads_see_every_application",
    "summary_reports_the_blocked_request",
    "blocked_row_matches_the_request",
    "request_details_name_the_matched_rule",
    "explain_request_reports_the_recorded_decision",
    "explain_request_names_unknown_facts",
    "investigation_made_no_change",
]
HOST = "portal.example.com"
SECOND_HOST = "docs.example.com"
ATTACK_PATH = "/.env"
CLIENT = "198.51.100.23"


def run(ctx):
    lib.drill.setup_baseline_sites(ctx, [
        {"name": "Portal", "host": HOST}, {"name": "Docs", "host": SECOND_HOST}])
    before_revision = lib.drill.baseline_policy(ctx.admin.request("GET", "/api/policies"))["revision"]
    for host in (HOST, SECOND_HOST):
        lib.wait_ready(ctx.state, host)
    status, _ = lib.drill.http_request(ctx.state["public_port"], "GET", ATTACK_PATH, HOST)
    benign, _ = lib.drill.http_request(ctx.state["public_port"], "GET", "/", HOST)
    ctx.fixture("administrator created two applications on the built-in baseline policy and enabled "
        "agent access with a source address object through the management API (console-only bootstrap)")
    ctx.fixture(f"harness sent one blocked request ({ATTACK_PATH}) and one ordinary request to {HOST} "
        "through the stack's published listener")
    ctx.observe("fixture_traffic_statuses", {"attack": status, "ordinary": benign})

    agent = ctx.grant_key("workspace-wide read and evidence", ["read", "evidence"])

    applications = agent.call("list_applications")
    listed = sorted(app["hostnames"][0] for app in applications)
    ctx.observe("listed_applications", listed)
    ctx.expect("workspace_wide_reads_see_every_application",
        listed == sorted([HOST, SECOND_HOST]), listed)

    rows = lib.drill.wait_access_rows(agent,
        {"host": HOST, "blocked": True, "limit": 50},
        lambda rows: any(row.get("path_class") == ATTACK_PATH for row in rows), seconds=20)
    blocked = [row for row in rows if row.get("path_class") == ATTACK_PATH]
    if not blocked:
        raise lib.DrillError("the blocked request is not in the access log")
    row = blocked[0]
    summary = agent.call("get_attack_summary", {"input": {"minutes": 15}})
    blocked_total = (summary.get("totals") or {}).get("blocked")
    ctx.observe("summary_status", (summary.get("status") or {}).get("state"))
    ctx.observe("summary_totals", summary.get("totals"))
    ctx.expect("summary_reports_the_blocked_request",
        isinstance(blocked_total, int) and blocked_total >= 1, blocked_total)
    managed = (row.get("managed_signatures") or {}).get("rule_ids") or []
    ctx.observe("blocked_row", {"id": row.get("id"), "status": row.get("status"),
        "path_class": row.get("path_class"), "blocked": row.get("blocked"),
        "managed_rule_ids": managed})
    ctx.expect("blocked_row_matches_the_request",
        row.get("blocked") is True and row.get("status") == 403 and row.get("path_class") == ATTACK_PATH,
        row.get("status"))

    details = agent.call("get_request_details", {"id": row["id"]})
    event = details.get("event") or {}
    detail_rules = lib.managed_rule_ids(event) or sorted(
        int(entry["id"]) for entry in details.get("managed_rules") or [] if entry.get("id"))
    ctx.readback_value("request_details", {"event_id": event.get("id"),
        "status": event.get("status"), "site_id": event.get("site_id"),
        "method": event.get("method"), "path_class": event.get("path_class"),
        "managed_rule_ids": detail_rules, "managed_metadata": details.get("managed_metadata"),
        "evidence_state": details.get("evidence_state")})
    ctx.expect("request_details_name_the_matched_rule",
        bool(detail_rules) and set(managed) <= set(detail_rules),
        {"recorded": managed, "details": detail_rules,
         "evidence_state": details.get("evidence_state")})

    explanation = agent.call("explain_request", {"input": {"id": row["id"]}})
    decision = explanation.get("decision")
    layer = explanation.get("layer")
    rule_ids = sorted(int(rule) for rule in explanation.get("rule_ids") or [])
    unknowns = explanation.get("unknowns")
    ctx.observe("explain_request", {"decision": decision, "layer": layer, "rule_ids": rule_ids,
        "score": explanation.get("score"), "threshold": explanation.get("threshold"),
        "recorded_request_id": explanation.get("recorded_request_id"), "unknowns": unknowns})
    unknown_parts = sorted(part.get("part", "") for part in unknowns or [] if isinstance(part, dict))
    ctx.expect("explain_request_names_unknown_facts",
        isinstance(unknowns, list) and len(unknowns) >= 1, unknowns)
    if decision == "block":
        ctx.expect("explain_request_reports_the_recorded_decision",
            bool(rule_ids) and set(managed) <= set(rule_ids),
            {"decision": decision, "layer": layer, "rule_ids": rule_ids})
    else:
        ctx.gap("explanation_without_captured_evidence",
            "explain_request on the recorded blocked request answered decision="
            f"{decision!r} with unknowns {unknown_parts} because the raw request was not captured "
            "(evidence_state " + str(details.get("evidence_state")) + "); the agent can confirm "
            "the block only from the recorded row's matched rules, and must not treat the allow "
            "answer as proof, as the playbook already requires")
        ctx.expect("explain_request_reports_the_recorded_decision",
            decision in ("allow", "unroutable") and "managed_signatures" in unknown_parts,
            {"decision": decision, "unknown_parts": unknown_parts})

    policies = agent.call("list_policies")
    after_revision = next(policy["revision"] for policy in policies if policy.get("built_in"))
    ctx.observe("policies_seen", [policy["id"] for policy in policies])
    ctx.observe("baseline_revision", {"before": before_revision, "after": after_revision})
    ctx.expect("investigation_made_no_change", before_revision == after_revision,
        {"before": before_revision, "after": after_revision})
    return {"outcome": "pass"}
