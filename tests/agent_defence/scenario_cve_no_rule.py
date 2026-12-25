"""Scenario 1: a newly disclosed CVE has no rule yet; the agent writes a virtual patch."""

import time
from . import lib

NAME = "cve-no-rule"
TITLE = "New CVE with no rule: find exposed apps, write, test, observe, block and roll back a virtual patch"
CVE = "CVE-2023-42793"
ATTACK_PATH = "/app/rest/users/id:1/tokens/RPC2"
BENIGN_PATH = "/"
HOST = "build.example.com"
PATCH_GROUP = {"name": "CVE-2023-42793 virtual patch", "path_prefix": "", "methods": []}
CLIENT = "203.0.113.7"


def setup(session):
    """Setup: three neutral applications, all on the baseline policy."""
    definitions = [{"name": "Portal", "host": "portal.example.com"},
        {"name": "Docs", "host": "docs.example.com"},
        {"name": "Build server", "host": HOST}]
    sites, base = lib.setup_baseline_sites(session, definitions)
    for definition in definitions:
        lib.wait_site_ready(session, definition["host"])
    return {"sites": sites, "baseline": base["id"]}


def run(session, poll_seconds):
    """Run the scenario and return its observations for the summary."""
    context = setup(session)
    baseline_status, _ = lib.http_request(session.state["public_port"], "POST", ATTACK_PATH, HOST)
    session.observe("baseline_status_for_proof_of_concept", baseline_status)
    if baseline_status == 403:
        raise lib.DrillError("the baseline already blocks the proof-of-concept request")
    session.mark("attack_started")
    _discover(session, context)
    rule_id = _write_patch(session, context)
    _block_after_observe(session, context, rule_id)
    _roll_back(session, context)
    return {"scenario": NAME, "title": TITLE, "outcome": "patched"}


def _discover(session, context):
    applications = session.call("list_applications")
    build = next(app for app in applications if HOST in app["hostnames"])
    context["build"] = build
    _record_technology(session, build)
    session.call("list_policies")
    session.observe("policies_bytes", session.steps[-1]["bytes"])
    _check_catalogue(session)
    _check_baseline_row(session)


def _record_technology(session, build):
    session.observe("application_fields", sorted(build.keys()))
    present = any(field in ("technology", "technologies", "framework") for field in build)
    session.observe("technology_field_present", present)
    if present:
        return
    session.friction("exposure_by_technology",
        "list_applications returned no technology or framework field; which application runs "
        "TeamCity cannot be read from the gateway, so the reference driver selected the app named "
        "'Build server' as a guess")
    session.guess("selected Build server as the exposed TeamCity app from its display name alone")


def _check_catalogue(session):
    catalog = session.op("GET", "/api/rule-catalog")
    entries = catalog if isinstance(catalog, list) else []
    has_cve = any(CVE in (entry.get("cves") or []) for entry in entries)
    session.observe("catalogue_entries", len(entries))
    session.observe("catalogue_bytes", session.steps[-1]["bytes"])
    session.observe("catalogue_has_rule_for_cve", has_cve)
    if has_cve:
        return
    session.friction("catalog_no_filter",
        f"GET /api/rule-catalog returns all {len(entries)} rules in {session.steps[-1]['bytes']} bytes "
        f"with no CVE filter; checking coverage for {CVE} needs the full payload")


def _check_baseline_row(session):
    rows = lib.wait_access_rows(session, {"host": HOST, "blocked": False, "limit": 20},
        lambda rows: any(row.get("method") == "POST" for row in rows), seconds=20)
    poc_rows = [row for row in rows if row.get("method") == "POST"
        and row.get("path_class") == ATTACK_PATH]
    if not poc_rows:
        raise lib.DrillError("the baseline proof-of-concept request is not in the access log")
    session.observe("baseline_row_blocked", poc_rows[0].get("blocked"))
    session.observe("baseline_row_status", poc_rows[0].get("status"))


def _write_patch(session, context):
    spec = {"schema_version": 1,
        "name": f"Virtual patch {CVE} TeamCity token endpoint",
        "scope": {"site_id": context["build"]["id"], "path_prefix": "/app/rest/"},
        "all": [{"field": "method", "op": "in", "value": ["POST", "PUT"]},
            {"field": "path", "op": "prefix", "value": "/app/rest/users/"}],
        "action": "observe", "ttl_seconds": 3600}
    proposed = session.call("propose_rule", {"input": spec})
    rule_id = proposed["id"]
    context["rule_id"] = rule_id
    tests = [{"host": HOST, "method": "POST", "path": ATTACK_PATH, "client_ip": CLIENT,
        "expected": "block"},
        {"host": HOST, "method": "GET", "path": BENIGN_PATH, "client_ip": CLIENT,
            "expected": "allow"}]
    standalone = session.simulate("POST", f"/api/rules/{rule_id}/activate",
        {"action": "block", "ttl_seconds": 3600}, tests)
    session.observe("standalone_activation_test_results", standalone.get("test_results"))
    if not standalone.get("simulation_id"):
        session.friction("standalone_rule_ignored",
            "simulate_rule_impact for activating the custom rule could not prove a block on a "
            "policy-bound application: the assigned policy replaces standalone rule activation")
    policies = session.call("list_policies")
    baseline = lib.baseline_policy(policies)
    applications = session.call("list_applications")
    assignments = [{"site_id": app["id"], "source_cidrs": [], "priority": 10000}
        for app in applications]
    with_group = lib.trial().policy_save_input(baseline, assignments)
    group = dict(PATCH_GROUP, rule_ids=[rule_id])
    with_group["spec"].setdefault("groups", []).append(group)
    rejected = session.simulate("PUT", f"/api/policies/{baseline['id']}", with_group, tests)
    error = rejected.get("error", "")
    session.observe("baseline_group_error", error[:240])
    if "100 rules" in error or "10 groups" in error:
        session.friction("baseline_policy_full",
            "the baseline policy already selects 100 community rules, so a native group with the "
            "virtual patch is rejected: 'at most 10 groups and 100 rules per policy'")
    return rule_id


def _block_after_observe(session, context, rule_id):
    policy_id = _create_emergency_policy(session, context, rule_id)
    _verify_observe_phase(session, rule_id)
    _promote_to_block(session, context, rule_id, policy_id)


def _create_emergency_policy(session, context, rule_id):
    applications = session.call("list_applications")
    build = next(app for app in applications if HOST in app["hostnames"])
    policies = session.call("list_policies")
    baseline = lib.baseline_policy(policies)
    assignment = [{"site_id": build["id"], "source_cidrs": [], "priority": 10000}]
    body = lib.policy_body(baseline, assignment, name=f"Emergency {CVE} virtual patch",
        community="drop")
    body["spec"].setdefault("groups", []).append(dict(PATCH_GROUP, rule_ids=[rule_id]))
    observe_tests = [{"host": HOST, "method": "POST", "path": ATTACK_PATH,
        "client_ip": CLIENT, "expected": "allow"},
        {"host": HOST, "method": "GET", "path": BENIGN_PATH, "client_ip": CLIENT,
            "expected": "allow"}]
    receipt = session.simulate("POST", "/api/policies", body, observe_tests)
    if not receipt.get("simulation_id"):
        raise lib.DrillError(f"emergency policy simulation failed: {str(receipt)[:300]}")
    created = session.op("POST", "/api/policies", body, receipt["simulation_id"])
    context["policy_id"] = created["id"]
    return created["id"]


def _verify_observe_phase(session, rule_id):
    time.sleep(3)
    status, _ = lib.http_request(session.state["public_port"], "POST", ATTACK_PATH, HOST)
    session.observe("observe_phase_status", status)
    rows = lib.wait_access_rows(session, {"host": HOST, "limit": 20},
        lambda rows: any(any(result.get("rule_id") == rule_id
            for result in row.get("rule_results") or []) for row in rows), seconds=20)
    matched = [row for row in rows if any(result.get("rule_id") == rule_id
        for result in row.get("rule_results") or [])]
    session.observe("observe_phase_matched", bool(matched))
    if matched:
        session.observe("observe_phase_action",
            (matched[0]["rule_results"][0] or {}).get("action"))


def _promote_to_block(session, context, rule_id, policy_id):
    _edit_rule_to_block(session, rule_id)
    _refresh_policy_block(session, context, policy_id)
    _confirm_block(session, context, policy_id)


def _edit_rule_to_block(session, rule_id):
    rule = next(r for r in session.call("list_rules") if r["id"] == rule_id)
    blocked_spec = dict(rule["spec"], action="block")
    allow_test = [{"host": HOST, "method": "GET", "path": BENIGN_PATH, "client_ip": CLIENT,
        "expected": "allow"}]
    edit_receipt = session.simulate("PUT", f"/api/rules/{rule_id}", blocked_spec, allow_test)
    if not edit_receipt.get("simulation_id"):
        session.friction("observe_to_block_refresh",
            "editing the rule to action block could not be simulated against the live frozen "
            "policy copy; the agent had to simulate it as an allow-only edit first")
        raise lib.DrillError(f"rule edit simulation failed: {str(edit_receipt)[:300]}")
    session.op("PUT", f"/api/rules/{rule_id}", blocked_spec, edit_receipt["simulation_id"])


def _refresh_policy_block(session, context, policy_id):
    policies = session.call("list_policies")
    policy = next(p for p in policies if p["id"] == policy_id)
    assignment = [{"site_id": context["build"]["id"], "source_cidrs": [], "priority": 10000}]
    refreshed = lib.trial().policy_save_input(policy, assignment)
    refreshed["refresh_rules"] = True
    block_tests = [{"host": HOST, "method": "POST", "path": ATTACK_PATH, "client_ip": CLIENT,
        "expected": "block"},
        {"host": HOST, "method": "GET", "path": BENIGN_PATH, "client_ip": CLIENT,
            "expected": "allow"}]
    receipt = session.simulate("PUT", f"/api/policies/{policy_id}", refreshed, block_tests)
    if not receipt.get("simulation_id"):
        raise lib.DrillError(f"policy refresh simulation failed: {str(receipt)[:300]}")
    session.call("save_policy", {"id": policy_id, "input": refreshed,
        "simulation_id": receipt["simulation_id"]})


def _confirm_block(session, context, policy_id):
    blocked = lib.wait_until(lambda: lib.http_request(session.state["public_port"], "POST",
        ATTACK_PATH, HOST)[0] == 403, seconds=25, interval=1.0)
    benign = lib.http_request(session.state["public_port"], "GET", BENIGN_PATH, HOST)[0]
    session.observe("block_phase_proof_of_concept_blocked", bool(blocked))
    session.observe("block_phase_benign_status", benign)
    session.mark("mitigation_confirmed")
    session.friction("observe_to_block_refresh",
        "promoting the observe virtual patch to block needed a rule edit receipt whose simulation "
        "could only assert allow (the policy's frozen copy still governed traffic), then a second "
        "policy snapshot refresh with refresh_rules and another receipt")
    if not blocked or benign != 200:
        raise lib.DrillError(f"virtual patch did not block cleanly: blocked={blocked} benign={benign}")
    context["policy_revision"] = next(p for p in session.call("list_policies")
        if p["id"] == policy_id)["revision"]


def _roll_back(session, context):
    policy_id = context["policy_id"]
    revision = context["policy_revision"]
    rollback = {"revision": revision, "target_revision": 1}
    tests = [{"host": HOST, "method": "POST", "path": ATTACK_PATH, "client_ip": CLIENT,
        "expected": "allow"}]
    receipt = session.simulate("POST", f"/api/policies/{policy_id}/rollback", rollback, tests)
    if not receipt.get("simulation_id"):
        raise lib.DrillError(f"rollback simulation failed: {str(receipt)[:300]}")
    session.op("POST", f"/api/policies/{policy_id}/rollback", rollback, receipt["simulation_id"])
    restored = lib.wait_until(lambda: lib.http_request(session.state["public_port"], "POST",
        ATTACK_PATH, HOST)[0] == 405, seconds=20, interval=1.0)
    session.observe("rollback_restored_observe", bool(restored))
    if not restored:
        raise lib.DrillError("rollback did not restore the proof-of-concept response to 405")
    session.observe("tool_calls", len(session.steps))
    session.observe("mcp_bytes", sum(step["bytes"] for step in session.steps))
