"""Scenario 5: an attack runs with no polling agent; does anything notice or wake an agent?"""

import time
from . import lib

NAME = "unattended"
TITLE = "Unattended overnight: no polling agent, does anything wake it or keep the evidence?"
HOST = "portal.example.com"
ATTACK_PATHS = ["/item?name=1%27%20OR%20%271%27%3D%271",
    "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/file?path=..%2F..%2F..%2Fetc%2Fpasswd",
    "/.env", "/wp-login.php"]


def setup(session):
    """Setup: one application on the baseline policy, no alert rules or destinations."""
    sites, _ = lib.setup_baseline_sites(session, [{"name": "Portal", "host": HOST}])
    lib.wait_site_ready(session, HOST)
    armed = lib.wait_until(lambda: lib.http_request(session.state["public_port"], "GET", "/.env",
        HOST)[0] == 403, seconds=25, interval=0.5)
    if not armed:
        raise lib.DrillError("baseline policy did not become active before the attack window")
    return {"portal": sites[0]}


def run(session, poll_seconds):
    """Run the attack while no agent acts, then check what exists when it wakes."""
    context = setup(session)
    attacker = lib.ContainerClient(session.stack, "attacker", HOST)
    context["attacker"] = attacker
    try:
        session.mark("attack_started")
        first = attacker.send([{"method": "GET", "path": path} for path in ATTACK_PATHS])
        session.observe("attack_statuses", [item.get("status") for item in first])
        _wait_without_agent(session, poll_seconds)
        _check_wake_state(session, context)
        _measure_manual_inbox_rule(session, context)
        return {"scenario": NAME, "title": TITLE, "outcome": "no wake path by default"}
    finally:
        attacker.close()


def _wait_without_agent(session, poll_seconds):
    remaining = poll_seconds - (time.monotonic() - session.timeline["attack_started"])
    if remaining > 0:
        time.sleep(remaining)


def _check_wake_state(session, context):
    alerts = session.op("GET", "/api/alerts?after_id=0")
    rules = session.op("GET", "/api/alert-rules")
    channels = session.op("GET", "/api/notification-channels")
    deliveries = session.op("GET", "/api/alert-deliveries")
    session.observe("alerts_after_attack_window", len(alerts) if isinstance(alerts, list) else alerts)
    session.observe("alert_rules_default", len(rules) if isinstance(rules, list) else rules)
    session.observe("notification_channels_default",
        len(channels) if isinstance(channels, list) else channels)
    session.observe("alert_deliveries_default",
        len(deliveries) if isinstance(deliveries, list) else deliveries)
    if not alerts and not rules:
        session.friction("no_default_alert_rule",
            "no trigger rule exists by default: the attack ran with zero alerts, zero deliveries "
            "and nothing to wake an agent")
    settings = session.op("GET", "/api/log-settings")
    retention = settings.get("retention_hours") if isinstance(settings, dict) else None
    session.observe("default_traffic_retention_hours", retention)
    session.observe("retention_deletion_waited", False)
    if retention is not None and retention <= 6:
        session.friction("evidence_retention_short",
            f"the default traffic-log window is {retention} hours, so an attack that runs overnight "
            "leaves no access rows by morning unless the operator exported them or raised retention")
    session.observe("woken_by", None)


def _measure_manual_inbox_rule(session, context):
    applications = session.call("list_applications")
    portal = next(app for app in applications if HOST in app["hostnames"])
    rule_id = _create_inbox_rule(session, portal)
    started = time.monotonic()
    session.timeline["manual_rule_created"] = started
    context["attacker"].send([{"method": "GET", "path": ATTACK_PATHS[1]}])
    alerts = _wait_for_inbox_alert(session, started)
    _record_alert_result(session, alerts, started)
    _record_delivery_and_push(session)
    if rule_id:
        session.op("DELETE", f"/api/alert-rules/{rule_id}")


def _create_inbox_rule(session, portal):
    rule_body = {"name": "Drill blocked volume", "enabled": True, "kind": "blocked_volume",
        "site_id": portal["id"], "threshold": 1, "window_minutes": 5,
        "cooldown_minutes": 5, "channel_ids": []}
    created = session.op("POST", "/api/alert-rules", rule_body)
    rule_id = created.get("id") if isinstance(created, dict) else None
    session.observe("manual_alert_rule_id", rule_id)
    return rule_id


def _wait_for_inbox_alert(session, started):
    alerts = []
    while time.monotonic() - started < 25:
        result = session.op("GET", "/api/alerts?after_id=0")
        alerts = result if isinstance(result, list) else (result or {}).get("rows") or []
        if alerts:
            break
        time.sleep(1.0)
    return alerts


def _record_alert_result(session, alerts, started):
    session.observe("alert_delay_after_manual_rule_s", round(time.monotonic() - started, 1))
    session.observe("alert_rows_after_manual_rule", len(alerts))
    if alerts:
        session.observe("alert_fields", sorted(alerts[0].keys()))
        session.observe("alert_kind", alerts[0].get("kind"))


def _record_delivery_and_push(session):
    deliveries = session.op("GET", "/api/alert-deliveries")
    session.observe("deliveries_after_manual_rule",
        len(deliveries) if isinstance(deliveries, list) else deliveries)
    session.friction("no_push_notification",
        "even with an inbox alert rule the alert was only readable by polling GET /api/alerts; "
        "there was no destination and MCP does not push, so an agent that is not running is not woken")
