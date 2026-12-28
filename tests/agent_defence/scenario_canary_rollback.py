"""Scenario 6: a harmful agent policy edit is reverted by the rollback trigger."""

from . import lib

NAME = "canary-rollback"
TITLE = "Harmful agent policy edit: the automatic rollback trigger reverts it and measures time to rollback"
HOST = "docs.example.com"
ROUTE = "/search"
BASELINE_PATH = "/search?q=weather"
CLIENT = "203.0.113.7"
BASELINE_REQUESTS = 25
SPIKE_REQUESTS = 10


def canary_body(policy, applications, rule_id, window_minutes=1):
    """Build the canary submission body: the policy edit plus one blocking guard."""
    body = lib.trial().policy_save_input(policy, applications)
    body["spec"].setdefault("groups", []).append(
        {"name": "Canary guard", "path_prefix": "", "methods": [], "rule_ids": [rule_id]})
    body["canary_window_minutes"] = window_minutes
    body["auto_promote"] = True
    return body


def rolled_back(state):
    """True when a canary state answer reports the automatic rollback."""
    return isinstance(state, dict) and state.get("status") == "rolled_back"


def rollback_entry(changes, policy_id):
    """Return the policy's rolled-back change-feed entry, or an empty dict."""
    for entry in (changes or {}).get("changes", []):
        if entry.get("action") == "policy.canary_rolled_back" and entry.get("resource") == str(policy_id):
            return entry
    return {}


def setup(session):
    """Setup: one application on its own policy, then steady traffic on a baseline route."""
    sites, _ = lib.setup_baseline_sites(session, [{"name": "Docs", "host": HOST}])
    docs = sites[0]
    policies = session.admin.request("GET", "/api/policies")
    baseline = lib.baseline_policy(policies)
    custom = lib.policy_body(baseline, [{"site_id": docs["id"], "source_cidrs": [],
        "priority": 10000}], name="Canary rollback policy", community="drop")
    policy_id = lib.admin_create_policy(session.admin, custom)
    remaining = [{"site_id": a["site_id"], "source_cidrs": [], "priority": 10000}
        for a in baseline["applications"] if a["site_id"] != docs["id"]]
    lib.admin_replace_policy(session.admin, baseline, lib.policy_body(baseline, remaining))
    lib.wait_site_ready(session, HOST)
    baseline_facts = _seed_baseline(session)
    session.reset_measurement()
    return {"docs": docs, "policy_id": policy_id, **baseline_facts}


def _seed_baseline(session):
    """Send steady benign traffic so /search is a baseline route with 20+ requests."""
    statuses = []
    for _ in range(BASELINE_REQUESTS):
        status, _ = lib.http_request(session.state["public_port"], "GET", BASELINE_PATH, HOST)
        statuses.append(status)
    if any(status != 200 for status in statuses):
        raise lib.DrillError(f"baseline traffic was not allowed: {sorted(set(statuses))}")
    rows = lib.wait_access_rows(session, {"host": HOST, "path_class": ROUTE, "limit": 200},
        lambda found: len([row for row in found if row.get("path_class") == ROUTE]) >= BASELINE_REQUESTS,
        seconds=20)
    return {"baseline_statuses": sorted(set(statuses)),
        "baseline_access_rows": len([row for row in rows if row.get("path_class") == ROUTE])}


def run(session, poll_seconds):
    """Run the scenario: the agent ships a harmful edit, the trigger reverts it."""
    context = setup(session)
    session.observe("baseline_statuses", context["baseline_statuses"])
    session.observe("baseline_access_rows", context["baseline_access_rows"])
    policy_id = context["policy_id"]
    rule = {"schema_version": 1, "name": "Canary guard", "scope": {"site_id": context["docs"]["id"]},
        "all": [{"field": "path", "op": "equals", "value": ROUTE}], "action": "block", "ttl_seconds": 3600}
    rule_id = session.call("propose_rule", {"input": rule})["id"]
    policy = next(p for p in lib.full_policies(session) if p["id"] == policy_id)
    body = canary_body(policy, [{"site_id": context["docs"]["id"], "source_cidrs": [], "priority": 10000}], rule_id)
    _ship_edit(session, context, body)
    _wait_for_promotion(session, context)
    _measure_rollback(session, context)
    del poll_seconds
    return {"scenario": NAME, "title": TITLE, "outcome": "rolled back automatically"}


def _ship_edit(session, context, body):
    """Submit the canary as the agent would: simulated first, then enforced."""
    policy_id = context["policy_id"]
    tests = [{"host": HOST, "method": "GET", "path": BASELINE_PATH, "client_ip": CLIENT,
        "expected": "allow"}]
    receipt = session.simulate("POST", f"/api/policies/{policy_id}/canary", body, tests)
    if not receipt.get("simulation_id"):
        raise lib.DrillError(f"canary simulation failed: {str(receipt)[:300]}")
    session.op("POST", f"/api/policies/{policy_id}/canary", body, receipt["simulation_id"])
    session.observe("canary_submitted", True)


def _wait_for_promotion(session, context):
    """Wait for the auto-promoted edit to become the active revision."""
    policy_id = context["policy_id"]
    promoted = lib.wait_until(lambda: session.op("GET", f"/api/policies/{policy_id}").get("revision") == 2,
        seconds=120, interval=2.0)
    session.observe("promoted_to_revision", 2 if promoted else None)
    if not promoted:
        raise lib.DrillError("the canary did not auto-promote within 120s")


def _measure_rollback(session, context):
    """Send traffic to the now-blocked route and time the automatic rollback."""
    policy_id = context["policy_id"]
    session.mark("attack_started")
    statuses = []
    for _ in range(SPIKE_REQUESTS):
        status, _ = lib.http_request(session.state["public_port"], "GET", BASELINE_PATH, HOST)
        statuses.append(status)
    session.observe("harmful_statuses", sorted(set(statuses)))
    state = lib.wait_until(lambda: _rolled_back_state(session, policy_id), seconds=60, interval=1.0)
    if not state:
        raise lib.DrillError("the automatic rollback trigger did not revert the edit within 60s")
    session.mark("noticed")
    rollback = state.get("rollback") or {}
    session.observe("rollback_trigger", rollback.get("trigger"))
    session.observe("rollback_routes", [route.get("route") for route in rollback.get("routes") or []])
    session.observe("rollback_restored", rollback.get("restored"))
    session.observe("rollback_restored_revision", rollback.get("restored_revision"))
    restored = session.op("GET", f"/api/policies/{policy_id}").get("revision") == 1
    status, _ = lib.http_request(session.state["public_port"], "GET", BASELINE_PATH, HOST)
    session.observe("restored_revision", 1 if restored else None)
    session.observe("restored_route_status", status)
    session.mark("mitigation_confirmed")
    session.observe("time_to_rollback_s", session.since("mitigation_confirmed", "attack_started"))
    _observe_notices(session, context)
    if not restored or status != 200:
        raise lib.DrillError(f"rollback did not restore the prior revision: revision={restored} status={status}")


def _rolled_back_state(session, policy_id):
    state = session.op("GET", f"/api/policies/{policy_id}/canary")
    return state if rolled_back(state) else None


def _observe_notices(session, context):
    """Read the audit row and the change-feed notice of the rollback."""
    audit = session.op("GET", "/api/audit?action=policy.canary_rolled_back&limit=5")
    rows = audit.get("rows") if isinstance(audit, dict) else audit
    rows = rows or []
    session.observe("rollback_audit_rows", len(rows))
    if rows:
        detail = rows[0].get("detail") or {}
        session.observe("rollback_audit_trigger", detail.get("trigger"))
        session.observe("rollback_audit_route_count", len(detail.get("routes") or []))
    changes = session.call("get_changes", {"input": {"minutes": 5}})
    session.observe("rollback_in_change_feed",
        bool(rollback_entry(changes, context["policy_id"])))
