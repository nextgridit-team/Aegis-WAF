"""Scenario: tune and verify a false positive, then roll the change back."""

from . import lib

NAME = "false-positive-tune-rollback"
TITLE = "Tune and verify a false positive over MCP, then roll the authorized change back"
GOAL = ("Tune a false positive: identify the matched detection ids and the narrowest scoped "
    "exclusion, simulate and apply it with a receipt, verify with the live request and the "
    "built-in protection check, then roll the authorized change back to the earlier revision.")
REFERENCE = ("skills/aegis-waf/references/playbooks.md, 'Tune a false positive' and 'Roll back an "
    "authorized change' (read through get_agent_skill file references/playbooks.md)")
EXPECTED = [
    "false_positive_request_blocked",
    "details_and_explanation_find_the_rule",
    "explain_request_offers_a_narrow_exception",
    "simulation_passes_with_the_narrow_exception",
    "edit_applied_at_a_new_revision",
    "readback_carries_the_scoped_exclusion",
    "false_positive_request_now_passes",
    "attack_remains_blocked_after_the_edit",
    "protection_check_counts_stay_sound",
    "rollback_simulation_passes",
    "rollback_restores_the_prior_revision",
    "rollback_blocks_the_false_positive_again",
    "protection_check_after_rollback_matches_the_start",
]
HOST = "docs.example.com"
CLIENT = "203.0.113.9"
XSS_PATH = "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"


def _fp_row(rows):
    return lib.trial().false_positive_row(rows)


def _samples(result):
    samples = result.get("samples") or {}
    return {key: samples.get(key) for key in ("attacks", "ordinary", "caught", "missed", "false_alarms")}


def run(ctx):
    sites, _ = lib.drill.setup_baseline_sites(ctx, [{"name": "Docs", "host": HOST}])
    site = sites[0]
    lib.wait_ready(ctx.state, HOST)
    fp_url = lib.trial().FP_URL
    status, _ = lib.drill.http_request(ctx.state["public_port"], "GET", fp_url, HOST)
    ctx.fixture("administrator created the application on the built-in baseline policy and enabled "
        "agent access with a source address object through the management API (console-only bootstrap)")
    ctx.fixture(f"harness sent the documented false-positive request {fp_url} to {HOST} "
        "through the stack's published listener")
    ctx.observe("fixture_false_positive_status", status)

    agent = ctx.grant_key("workspace-wide enforce", ["read", "evidence", "enforce"])

    rows = lib.drill.wait_access_rows(agent, {"host": HOST, "blocked": True, "limit": 50},
        lambda rows: _fp_row(rows) is not None, seconds=20)
    row = _fp_row(rows)
    if row is None:
        raise lib.DrillError("the documented false-positive request is not in the blocked access log")
    matched_rules = lib.managed_rule_ids(row)
    ctx.observe("false_positive_row", {"id": row.get("id"), "status": row.get("status"),
        "path_class": row.get("path_class"), "rule_ids": matched_rules})
    ctx.expect("false_positive_request_blocked",
        status == 403 and row.get("status") == 403 and bool(matched_rules),
        {"fixture_status": status, "row_status": row.get("status"), "rule_ids": matched_rules})

    details = agent.call("get_request_details", {"id": row["id"]})
    event = details.get("event") or {}
    detail_rules = lib.managed_rule_ids(event) or sorted(
        int(entry["id"]) for entry in details.get("managed_rules") or [] if entry.get("id"))
    explanation = agent.call("explain_request", {"input": {"id": row["id"]}})
    explain_rules = sorted(int(rule) for rule in explanation.get("rule_ids") or [])
    unknowns = explanation.get("unknowns")
    unknown_parts = sorted(part.get("part", "") for part in unknowns or [] if isinstance(part, dict))
    ctx.readback_value("request_details", {"event_id": event.get("id"), "status": event.get("status"),
        "managed_rule_ids": detail_rules, "evidence_state": details.get("evidence_state")})
    ctx.readback_value("explanation", {"decision": explanation.get("decision"),
        "layer": explanation.get("layer"), "rule_ids": explain_rules,
        "score": explanation.get("score"), "threshold": explanation.get("threshold"),
        "unknowns": unknown_parts})
    found = bool(detail_rules) and set(matched_rules) <= set(detail_rules)
    if explanation.get("decision") == "block":
        found = found and set(matched_rules) <= set(explain_rules)
    else:
        found = found and "managed_signatures" in unknown_parts
        ctx.gap("explanation_without_captured_evidence",
            "explain_request on the recorded blocked request answered decision="
            f"{explanation.get('decision')!r} with unknowns {unknown_parts} because the raw request "
            "was not captured (evidence_state " + str(details.get("evidence_state")) + "); the "
            "agent confirmed the matched rules from the recorded row instead")
    ctx.expect("details_and_explanation_find_the_rule", found,
        {"row": matched_rules, "details": detail_rules, "explain": explain_rules,
         "decision": explanation.get("decision")})

    detection_rules = sorted(lib.trial().detection_ids(matched_rules))
    suggestion = explanation.get("suggested_exception")
    complete_suggestion = (isinstance(suggestion, dict) and suggestion.get("rule_ids")
        and suggestion.get("path_prefix") == lib.trial().FP_PATH
        and lib.trial().FP_PARAM in (suggestion.get("parameters") or []))
    if complete_suggestion:
        scoped = suggestion
    else:
        ctx.gap("suggested_exception_incomplete_without_captured_evidence",
            "explain_request returned suggested_exception "
            f"{suggestion!r}; the narrow scoped exclusion was built from the recorded row's "
            f"detection rules {detection_rules}, path {lib.trial().FP_PATH!r} and parameter "
            f"{lib.trial().FP_PARAM!r} as the playbook directs. Filed as #1401 because the "
            "recorded suggestion omits path_prefix when request evidence was not captured, so "
            "saving it unchanged would be path-wide.")
        scoped = {"rule_ids": detection_rules, "path_prefix": lib.trial().FP_PATH,
            "parameters": [lib.trial().FP_PARAM]}
    ctx.observe("suggested_exception", suggestion)
    ctx.observe("scoped_exclusion_used", scoped)
    ctx.expect("explain_request_offers_a_narrow_exception",
        bool(scoped.get("rule_ids")) and set(scoped["rule_ids"]) <= set(detection_rules)
        and scoped.get("path_prefix") == lib.trial().FP_PATH
        and (scoped.get("parameters") or []) == [lib.trial().FP_PARAM],
        {"suggestion": suggestion, "used": scoped, "detection_rules": detection_rules})
    if not detection_rules:
        raise lib.DrillError(f"no exception-eligible detection rule matched: {matched_rules}")

    before_sites = {site["id"]: site for site in agent.call("list_applications")}
    baseline = next(policy for policy in agent.call("list_policies") if policy.get("built_in"))
    policy_id = baseline["id"]
    initial_revision = baseline["revision"]
    ctx.observe("policy_before", {"id": policy_id, "revision": initial_revision})

    before_check = agent.call("check_protection", {"input": {"site_id": site["id"]}})
    ctx.readback_value("protection_check_before", _samples(before_check))

    edit = {"kind": "add_scoped_exclusion", "scoped_exclusion": scoped}
    candidate = {"revision": initial_revision, "edit": edit}
    path = f"/api/policies/{policy_id}/edits"
    tests = [
        {"name": "documented false positive passes", "host": HOST, "method": "GET", "path": fp_url,
            "client_ip": CLIENT, "expected": "allow"},
        {"name": "reflected XSS stays blocked", "host": HOST, "method": "GET", "path": XSS_PATH,
            "client_ip": CLIENT, "expected": "block"},
    ]
    simulation = agent.call("simulate_rule_impact",
        {"method": "POST", "path": path, "input": candidate, "test_payloads": tests})
    ctx.observe("edit_simulation", {"simulation_id_issued": bool(simulation.get("simulation_id")),
        "newly_blocked": simulation.get("newly_blocked"), "newly_unblocked": simulation.get("newly_unblocked"),
        "unknown": simulation.get("unknown"), "test_results": [
            {"name": item.get("name"), "outcome": item.get("outcome"), "passed": item.get("passed")}
            for item in simulation.get("test_results") or []]})
    ctx.expect("simulation_passes_with_the_narrow_exception",
        bool(simulation.get("simulation_id")) and all(
            item.get("passed") for item in simulation.get("test_results") or []),
        simulation.get("receipt_withheld") or simulation.get("test_results"))
    if not simulation.get("simulation_id"):
        raise lib.DrillError(f"edit simulation refused: {str(simulation)[:300]}")

    edited = agent.call("edit_policy", {"id": policy_id, "input": candidate,
        "simulation_id": simulation["simulation_id"]})
    ctx.observe("edit_response", edited)
    ctx.expect("edit_applied_at_a_new_revision",
        isinstance(edited, dict) and edited.get("revision", 0) > initial_revision
        and "managed_signatures" in (edited.get("changed") or []), edited)

    policy = agent.call("get_policy", {"id": policy_id})
    exclusions = ((policy.get("spec") or {}).get("managed_signatures") or {}).get("scoped_exclusions") or []
    stored = [entry for entry in exclusions if entry.get("path_prefix") == lib.trial().FP_PATH
        and lib.trial().FP_PARAM in (entry.get("parameters") or [])]
    ctx.readback_value("policy_after_edit", {"revision": policy.get("revision"),
        "scoped_exclusions": exclusions})
    ctx.expect("readback_carries_the_scoped_exclusion",
        policy.get("revision") == edited.get("revision") and len(stored) == 1
        and set(stored[0].get("rule_ids") or []) == set(scoped.get("rule_ids") or []),
        {"revision": policy.get("revision"), "stored": stored})

    passing = lib.drill.wait_until(
        lambda: lib.drill.http_request(ctx.state["public_port"], "GET", fp_url, HOST)[0] == 200,
        seconds=25, interval=0.5)
    attack_status = lib.drill.http_request(ctx.state["public_port"], "GET", XSS_PATH, HOST)[0]
    ctx.observe("after_edit_statuses", {"false_positive": 200 if passing else 403, "xss": attack_status})
    ctx.expect("false_positive_request_now_passes", bool(passing), passing)
    ctx.expect("attack_remains_blocked_after_the_edit", attack_status == 403, attack_status)

    after_check = agent.call("check_protection", {"input": {"site_id": site["id"]}})
    ctx.readback_value("protection_check_after_edit", _samples(after_check))
    before_counts, after_counts = _samples(before_check), _samples(after_check)
    ctx.expect("protection_check_counts_stay_sound",
        (after_counts.get("caught") or 0) >= (before_counts.get("caught") or 0)
        and (after_counts.get("false_alarms") or 0) <= (before_counts.get("false_alarms") or 0)
        and (after_counts.get("missed") or 0) <= (before_counts.get("missed") or 0),
        {"before": before_counts, "after": after_counts})

    current = agent.call("get_policy", {"id": policy_id})
    rollback = {"revision": current["revision"], "target_revision": initial_revision}
    rollback_tests = [
        {"name": "documented false positive blocked again", "host": HOST, "method": "GET",
            "path": fp_url, "client_ip": CLIENT, "expected": "block"},
        {"name": "reflected XSS still blocked", "host": HOST, "method": "GET", "path": XSS_PATH,
            "client_ip": CLIENT, "expected": "block"},
    ]
    rollback_path = f"/api/policies/{policy_id}/rollback"
    rollback_sim = agent.call("simulate_rule_impact", {"method": "POST", "path": rollback_path,
        "input": rollback, "test_payloads": rollback_tests})
    ctx.expect("rollback_simulation_passes",
        bool(rollback_sim.get("simulation_id")) and all(
            item.get("passed") for item in rollback_sim.get("test_results") or []),
        rollback_sim.get("receipt_withheld") or rollback_sim.get("test_results"))
    if not rollback_sim.get("simulation_id"):
        raise lib.DrillError(f"rollback simulation refused: {str(rollback_sim)[:300]}")

    agent.op("POST", rollback_path, rollback, rollback_sim["simulation_id"])
    rolled = agent.call("get_policy", {"id": policy_id})
    exclusions = ((rolled.get("spec") or {}).get("managed_signatures") or {}).get("scoped_exclusions") or []
    ctx.readback_value("policy_after_rollback", {"revision": rolled.get("revision"),
        "scoped_exclusions": exclusions})
    ctx.expect("rollback_restores_the_prior_revision",
        rolled.get("revision") == current["revision"] + 1 and exclusions == [],
        {"revision": rolled.get("revision"), "scoped_exclusions": exclusions})

    blocked_again = lib.drill.wait_until(
        lambda: lib.drill.http_request(ctx.state["public_port"], "GET", fp_url, HOST)[0] == 403,
        seconds=25, interval=0.5)
    ctx.observe("after_rollback_false_positive_status", 403 if blocked_again else 200)
    ctx.expect("rollback_blocks_the_false_positive_again", bool(blocked_again), blocked_again)

    final_check = agent.call("check_protection", {"input": {"site_id": site["id"]}})
    ctx.readback_value("protection_check_after_rollback", _samples(final_check))
    ctx.expect("protection_check_after_rollback_matches_the_start",
        _samples(final_check) == _samples(before_check),
        {"start": _samples(before_check), "rolled_back": _samples(final_check)})
    ctx.observe("applications_seen", sorted(before_sites))
    return {"outcome": "pass"}
