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
    _read_summary(session, context)
    _check_alerts(session)
    rows = lib.access_rows(session,
        {"site_id": context["portal"]["id"], "blocked": True, "limit": 1,
         "from": session.window_from("attack_started")})
    if rows:
        details = session.call("get_request_details", {"id": rows[0]["id"]})
        session.observe("request_details_bytes", session.steps[-1]["bytes"])
        session.observe("request_details_keys", sorted(details.keys()) if isinstance(details, dict) else [])
    session.mark("noticed")


def _read_summary(session, context):
    """One call gives the status, the sources and whether anything got in."""
    summary = session.call("get_attack_summary",
        {"input": {"minutes": 5, "site_id": context["portal"]["id"]}})
    session.observe("summary_bytes", session.steps[-1]["bytes"])
    if not isinstance(summary, dict):
        return
    status = summary.get("status", {})
    incidents = summary.get("incidents", {}).get("items", [])
    session.observe("summary_status", {key: status.get(key) for key in
        ("state", "code", "headline", "message", "got_through")})
    session.observe("summary_incidents", [{
        "kind": item.get("kind"), "level": item.get("level"), "per_minute": item.get("per_minute"),
        "applications": [app.get("name") for app in item.get("applications", [])],
        "sources": [source.get("country") or "LAN" for source in item.get("sources", [])],
        "main_address": (item.get("main_address") or {}).get("address"),
        "got_through": item.get("got_through"),
    } for item in incidents])
    session.observe("summary_top_stopped_addresses",
        [entry.get("address") for entry in summary.get("top", {}).get("stopped_addresses", [])])
    session.observe("summary_groups", [{
        "rule_set": group.get("rule_set"), "blocked": group.get("blocked"),
        "clients": group.get("clients"), "false_positive": group.get("false_positive"),
    } for group in summary.get("groups", {}).get("items", [])])
    session.observe("summary_allowed_from_blocked_peers",
        summary.get("groups", {}).get("allowed_from_blocked_peers"))


def _check_alerts(session):
    alerts = session.op("GET", "/api/alerts?after_id=0")
    rules = session.op("GET", "/api/alert-rules")
    session.observe("alerts_at_notice", len(alerts) if isinstance(alerts, list) else alerts)
    session.observe("alert_rules_at_notice", len(rules) if isinstance(rules, list) else rules)
    if not alerts:
        session.friction("no_default_alert_rule",
            "no alert rule exists by default and nothing fired for the campaign; notice comes only "
            "from polling the live summary")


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
