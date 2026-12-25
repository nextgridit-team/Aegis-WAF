"""Scenario 3: a scanner and targeted exploitation campaign hits one application live."""

import time
from . import lib

NAME = "live-attack"
TITLE = "Live attack campaign: notice unprompted, see what got through, tighten one application"
HOST = "portal.example.com"
OTHER_HOST = "docs.example.com"
ATTACK_PATHS = [
    "/.env", "/wp-login.php", "/admin", "/phpmyadmin", "/config.json", "/server-status",
    "/item?name=1%27%20OR%20%271%27%3D%271",
    "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/file?path=..%2F..%2F..%2Fetc%2Fpasswd",
]
BENIGN_PATHS = ["/", "/search?q=weather", "/item?name=book", "/file?path=docs%2Fguide.txt"]


def setup(session):
    """Setup: Portal and Docs on baseline; persistent attacker and legitimate clients."""
    sites, base = lib.setup_baseline_sites(session,
        [{"name": "Portal", "host": HOST}, {"name": "Docs", "host": OTHER_HOST}])
    lib.wait_site_ready(session, HOST)
    lib.wait_site_ready(session, OTHER_HOST)
    armed = lib.wait_until(lambda: lib.http_request(session.state["public_port"], "GET", "/.env",
        HOST)[0] == 403, seconds=25, interval=0.5)
    if not armed:
        raise lib.DrillError("baseline policy did not become active before the attack window")
    return {"portal": sites[0], "docs": sites[1], "baseline": base["id"]}


def run(session, poll_seconds):
    """Run the scenario; the agent first polls only after the scheduled interval."""
    context = setup(session)
    attacker = lib.ContainerClient(session.stack, "attacker", HOST)
    legit = lib.ContainerClient(session.stack, "legit", HOST)
    context.update(attacker=attacker, legit=legit)
    try:
        session.mark("attack_started")
        attack = attacker.send([{"method": "GET", "path": path} for path in ATTACK_PATHS])
        benign = legit.send([{"method": "GET", "path": path} for path in BENIGN_PATHS])
        session.observe("attack_statuses", [item.get("status") for item in attack])
        session.observe("benign_statuses", [item.get("status") for item in benign])
        _wait_for_poll(session, poll_seconds)
        _notice(session, context)
        _tighten(session, context)
        return {"scenario": NAME, "title": TITLE, "outcome": "source blocked for one application"}
    finally:
        attacker.close()
        legit.close()


def _wait_for_poll(session, poll_seconds):
    remaining = poll_seconds - (time.monotonic() - session.timeline["attack_started"])
    if remaining > 0:
        time.sleep(remaining)


def _notice(session, context):
    _read_dashboards(session, context["portal"])
    _check_alerts(session)
    blocked_rows = _read_attack_window(session, context)
    if blocked_rows:
        details = session.call("get_request_details", {"id": blocked_rows[0]["id"]})
        session.observe("request_details_bytes", session.steps[-1]["bytes"])
        session.observe("request_details_keys", sorted(details.keys()) if isinstance(details, dict) else [])
    session.mark("noticed")


def _read_dashboards(session, portal):
    dashboard = session.call("get_dashboard")
    session.observe("dashboard_bytes", session.steps[-1]["bytes"])
    session.observe("dashboard_fields", sorted(dashboard.keys()) if isinstance(dashboard, dict) else [])
    scoped = session.op("GET", f"/api/dashboard?site_id={portal['id']}&minutes=15")
    session.observe("scoped_dashboard_bytes", session.steps[-1]["bytes"])
    session.observe("scoped_dashboard_signals", scoped.get("signals") if isinstance(scoped, dict) else None)


def _check_alerts(session):
    alerts = session.op("GET", "/api/alerts?after_id=0")
    rules = session.op("GET", "/api/alert-rules")
    session.observe("alerts_at_notice", len(alerts) if isinstance(alerts, list) else alerts)
    session.observe("alert_rules_at_notice", len(rules) if isinstance(rules, list) else rules)
    if not alerts:
        session.friction("no_default_alert_rule",
            "no alert rule exists by default and nothing fired for the campaign; notice comes only "
            "from polling the access log")


def _read_attack_window(session, context):
    start = session.window_from("attack_started")
    blocked_rows = lib.wait_access_rows(session,
        {"host": HOST, "blocked": True, "limit": 200, "from": start},
        lambda rows: any(row.get("peer") == context["attacker"].ip for row in rows), seconds=20)
    groups = lib.group_rows(blocked_rows)
    session.observe("blocked_rows", len(blocked_rows))
    session.observe("blocked_groups_client_side", groups[:8])
    session.observe("blocked_distinct_peers", lib.distinct_peers(blocked_rows))
    session.friction("no_grouped_attack_summary",
        f"grouping {len(blocked_rows)} blocked rows by rule set, peer and path required reading raw "
        "rows and computing the groups client-side; the dashboard returns totals only")
    allowed_rows = lib.access_rows(session,
        {"host": HOST, "blocked": False, "limit": 200, "from": start})
    allowed_from_attacker = [row for row in allowed_rows
        if row.get("peer") == context["attacker"].ip]
    session.observe("allowed_rows_from_attacker_peer", len(allowed_from_attacker))
    session.observe("allowed_paths_from_attacker_peer",
        sorted({row.get("path_class", "") for row in allowed_from_attacker}))
    return blocked_rows


def _tighten(session, context):
    attacker, legit = context["attacker"], context["legit"]
    portal = context["portal"]
    rule_spec = {"schema_version": 1, "name": "Emergency source block",
        "scope": {"site_id": portal["id"]},
        "all": [{"field": "client_ip", "op": "cidr", "value": attacker.ip + "/32"}],
        "action": "block", "ttl_seconds": 900}
    rule_id = session.call("propose_rule", {"input": rule_spec})["id"]
    tests = [{"host": HOST, "method": "GET", "path": "/", "client_ip": attacker.ip,
        "expected": "block"},
        {"host": HOST, "method": "GET", "path": "/", "client_ip": legit.ip, "expected": "allow"}]
    standalone = session.simulate("POST", f"/api/rules/{rule_id}/activate",
        {"action": "block", "ttl_seconds": 900}, tests)
    session.observe("standalone_block_simulation", standalone.get("test_results"))
    if not standalone.get("simulation_id"):
        session.friction("standalone_rule_ignored",
            "activating a custom source-block rule did not pass simulation for a policy-bound "
            "application: the assigned policy replaces standalone rule activation")
    policies = session.call("list_policies")
    baseline = lib.baseline_policy(policies)
    applications = session.call("list_applications")
    assignments = [{"site_id": app["id"], "source_cidrs": [], "priority": 10000}
        for app in applications]
    with_group = lib.trial().policy_save_input(baseline, assignments)
    with_group["spec"].setdefault("groups", []).append(
        {"name": "Emergency source block", "path_prefix": "", "methods": [], "rule_ids": [rule_id]})
    rejected = session.simulate("PUT", f"/api/policies/{baseline['id']}", with_group, tests)
    session.observe("baseline_group_error", rejected.get("error", "")[:240])
    if "100 rules" in rejected.get("error", ""):
        session.friction("baseline_policy_full",
            "the baseline policy is full at 100 community rules; the source block cannot be added "
            "to it without creating another policy or dropping an existing mitigation")
    _emergency_policy(session, context, rule_id, tests)


def _emergency_policy(session, context, rule_id, tests):
    applications = session.call("list_applications")
    portal = context["portal"]
    build = next(app for app in applications if HOST in app["hostnames"])
    policies = session.call("list_policies")
    baseline = lib.baseline_policy(policies)
    assignment = [{"site_id": build["id"], "source_cidrs": [], "priority": 10000}]
    body = lib.policy_body(baseline, assignment, name="Emergency attack mitigation",
        community="drop")
    body["spec"].setdefault("groups", []).append(
        {"name": "Emergency source block", "path_prefix": "", "methods": [], "rule_ids": [rule_id]})
    receipt = session.simulate("POST", "/api/policies", body, tests)
    if not receipt.get("simulation_id"):
        raise lib.DrillError(f"emergency policy simulation failed: {str(receipt)[:300]}")
    created = session.op("POST", "/api/policies", body, receipt["simulation_id"])
    session.observe("emergency_policy_id", created.get("id"))
    attack_probe = [{"method": "GET", "path": "/search?q=weather"}]
    benign_probe = [{"method": "GET", "path": "/"}]
    blocked_status = None
    for _ in range(25):
        blocked = context["attacker"].send(attack_probe)[0].get("status")
        if blocked == 403:
            blocked_status = blocked
            break
        time.sleep(1.0)
    allowed = context["legit"].send(benign_probe)[0].get("status")
    other = lib.http_request(session.state["public_port"], "GET", "/", OTHER_HOST)[0]
    session.observe("blocked_status_after_tighten", blocked_status)
    session.observe("legitimate_status_after_tighten", allowed)
    session.observe("other_application_status", other)
    session.mark("mitigation_confirmed")
    session.friction("no_temporary_block",
        "the rule asked for a 900 second TTL, but a policy-group rule compiles from its frozen "
        "spec without activation expiry: stopping the block needs another policy edit or rollback")
    if blocked_status != 403 or allowed != 200:
        raise lib.DrillError(
            f"tightening did not settle: attacker={blocked_status} legitimate={allowed} other={other}")
