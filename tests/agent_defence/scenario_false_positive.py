"""Scenario 4: a rule the agent added starts blocking legitimate traffic."""

import time
from . import lib

NAME = "false-positive-storm"
TITLE = "False-positive storm after an agent change: detect from data, attribute it, roll back"
HOST = "docs.example.com"
LEGIT_PATH = "/search?q=weather"
CLIENT = "203.0.113.7"


def setup(session):
    """Setup: Docs on a custom policy, then an agent-made broad guard on /search."""
    sites, _ = lib.setup_baseline_sites(session, [{"name": "Docs", "host": HOST}])
    docs = sites[0]
    policies = session.admin.request("GET", "/api/policies")
    baseline = lib.baseline_policy(policies)
    custom = lib.policy_body(baseline, [{"site_id": docs["id"], "source_cidrs": [],
        "priority": 10000}], name="Quick guard policy", community="drop")
    policy_id = lib.admin_create_policy(session.admin, custom)
    remaining = [{"site_id": a["site_id"], "source_cidrs": [], "priority": 10000}
        for a in baseline["applications"] if a["site_id"] != docs["id"]]
    lib.admin_replace_policy(session.admin, baseline, lib.policy_body(baseline, remaining))
    lib.wait_site_ready(session, HOST)
    rule_spec = {"schema_version": 1, "name": "Quick search guard",
        "scope": {"site_id": docs["id"]},
        "all": [{"field": "method", "op": "equals", "value": "GET"},
            {"field": "path", "op": "prefix", "value": "/search"}],
        "action": "block", "ttl_seconds": 3600}
    rule_id = session.call("propose_rule", {"input": rule_spec})["id"]
    policy = next(p for p in session.call("list_policies") if p["id"] == policy_id)
    body = lib.trial().policy_save_input(policy,
        [{"site_id": docs["id"], "source_cidrs": [], "priority": 10000}])
    body["spec"].setdefault("groups", []).append(
        {"name": "Quick search guard", "path_prefix": "", "methods": [], "rule_ids": [rule_id]})
    blocked = [{"host": HOST, "method": "GET", "path": LEGIT_PATH, "client_ip": CLIENT,
        "expected": "block"}]
    receipt = session.simulate("PUT", f"/api/policies/{policy_id}", body, blocked)
    if not receipt.get("simulation_id"):
        raise lib.DrillError(f"setup guard simulation failed: {str(receipt)[:300]}")
    session.call("save_policy", {"id": policy_id, "input": body,
        "simulation_id": receipt["simulation_id"]})
    armed = lib.wait_until(lambda: lib.http_request(session.state["public_port"], "GET",
        LEGIT_PATH, HOST)[0] == 403, seconds=25, interval=0.5)
    if not armed:
        raise lib.DrillError("the agent-made guard did not start blocking legitimate search traffic")
    session.reset_measurement()
    return {"docs": docs, "policy_id": policy_id, "rule_id": rule_id, "target_revision": 1}


def run(session, poll_seconds):
    """Run the scenario: a short legitimate burst, then the agent's detection loop."""
    context = setup(session)
    legit_a = lib.ContainerClient(session.stack, "legit-a", HOST)
    legit_b = lib.ContainerClient(session.stack, "legit-b", HOST)
    context.update(legit_a=legit_a, legit_b=legit_b)
    try:
        session.mark("attack_started")
        for client in (legit_a, legit_b):
            results = client.send([{"method": "GET", "path": LEGIT_PATH} for _ in range(3)] +
                [{"method": "GET", "path": "/"}])
            session.observe(f"{client.label}_statuses", [item.get("status") for item in results])
        _wait_for_poll(session, poll_seconds)
        _detect(session, context)
        _attribute(session, context)
        _roll_back(session, context)
        return {"scenario": NAME, "title": TITLE, "outcome": "rolled back"}
    finally:
        legit_a.close()
        legit_b.close()


def _wait_for_poll(session, poll_seconds):
    remaining = poll_seconds - (time.monotonic() - session.timeline["attack_started"])
    if remaining > 0:
        time.sleep(remaining)


def _detect(session, context):
    start = session.window_from("attack_started")
    rows = lib.wait_access_rows(session,
        {"host": HOST, "blocked": True, "limit": 200, "from": start},
        lambda rows: any(any(result.get("rule_id") == context["rule_id"]
            for result in row.get("rule_results") or []) for row in rows), seconds=20)
    fp_rows = [row for row in rows if any(result.get("rule_id") == context["rule_id"]
        for result in row.get("rule_results") or [])]
    _summarize_false_positives(session, context, fp_rows)
    allowed = lib.access_rows(session,
        {"host": HOST, "blocked": False, "limit": 50, "from": start})
    session.observe("normal_allowed_rows", len(allowed))
    if fp_rows:
        details = session.call("get_request_details", {"id": fp_rows[0]["id"]})
        session.observe("request_details_bytes", session.steps[-1]["bytes"])
        session.observe("request_details_keys",
            sorted(details.keys()) if isinstance(details, dict) else [])
    session.mark("noticed")


def _summarize_false_positives(session, context, fp_rows):
    peers = lib.distinct_peers(fp_rows)
    session.observe("false_positive_rows", len(fp_rows))
    session.observe("false_positive_peers", peers)
    session.observe("false_positive_path_classes", sorted({r.get("path_class") for r in fp_rows}))
    session.observe("false_positive_groups_client_side", lib.group_rows(fp_rows)[:5])
    session.friction("no_false_positive_indicator",
        f"{len(fp_rows)} blocked /search rows from {len(peers)} peers matched the same custom rule; "
        "the gateway exposes no false-positive signal, so the pattern only appears after grouping "
        "raw rows client-side")


def _audit_rows(session, action):
    result = session.op("GET", f"/api/audit?action={action}&limit=20")
    return result.get("rows", []) if isinstance(result, dict) else result


def _attribute(session, context):
    created_rows = _audit_rows(session, "rule.created")
    session.observe("audit_rule_created_rows", len(created_rows))
    session.observe("audit_rule_created_actors",
        sorted({row.get("actor") for row in created_rows}))
    saved_rows = _audit_rows(session, "policy.saved")
    session.observe("audit_policy_saved_bytes", session.steps[-1]["bytes"])
    _record_history(session, context)
    session.friction("change_attribution_scattered",
        "attributing the block to the agent's own change needed a hand-filtered audit query by "
        "action (audit has no rule_id filter and the key does not read its own id without "
        "agent_admin), then list_rules, list_policies and the full policy history payload")
    actors = sorted({row.get("actor") for row in created_rows + saved_rows})
    session.observe("attribution_actors", actors)


def _record_history(session, context):
    rules = session.call("list_rules")
    rule = next((r for r in rules if r["id"] == context["rule_id"]), None)
    session.observe("rule_found", bool(rule))
    policies = session.call("list_policies")
    policy = next(p for p in policies if p["id"] == context["policy_id"])
    session.observe("policy_revision", policy.get("revision"))
    history = session.op("GET", f"/api/policies/{context['policy_id']}/history")
    history_rows = history if isinstance(history, list) else history.get("rows", [])
    session.observe("policy_history_revisions", [row.get("revision") for row in history_rows][:5])
    session.observe("policy_history_bytes", session.steps[-1]["bytes"])


def _roll_back(session, context):
    policy_id = context["policy_id"]
    policies = session.call("list_policies")
    policy = next(p for p in policies if p["id"] == policy_id)
    rollback = {"revision": policy["revision"], "target_revision": context["target_revision"]}
    tests = [{"host": HOST, "method": "GET", "path": LEGIT_PATH, "client_ip": CLIENT,
        "expected": "allow"},
        {"host": HOST, "method": "GET", "path": "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "client_ip": CLIENT, "expected": "block"}]
    receipt = session.simulate("POST", f"/api/policies/{policy_id}/rollback", rollback, tests)
    if not receipt.get("simulation_id"):
        raise lib.DrillError(f"rollback simulation failed: {str(receipt)[:300]}")
    session.op("POST", f"/api/policies/{policy_id}/rollback", rollback, receipt["simulation_id"])
    restored = lib.wait_until(lambda: context["legit_a"].send(
        [{"method": "GET", "path": LEGIT_PATH}])[0].get("status") == 200, seconds=25, interval=1.0)
    attack_status = lib.http_request(session.state["public_port"], "GET",
        "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", HOST)[0]
    session.observe("legitimate_search_restored", bool(restored))
    session.observe("baseline_attack_still_blocked", attack_status == 403)
    session.mark("mitigation_confirmed")
    if not restored or attack_status != 403:
        raise lib.DrillError(
            f"rollback did not settle: legitimate={restored} xss_status={attack_status}")
