"""Scenario 2: the feed ships a community rule for a new CVE; enable it for affected apps only."""

from . import lib

NAME = "cve-feed-rule"
TITLE = "New CVE with a community rule: find the rule, check feed freshness, enable it for one application"
CVE = "CVE-2026-63077"
ATTACK_PATH = "/app/agents/v1/register"
BENIGN_PATH = "/"
HOST = "build.example.com"
OTHER_HOST = "docs.example.com"
CLIENT = "203.0.113.7"


def setup(session):
    """Setup: two apps on custom policies without community rules."""
    sites = lib.admin_sites(session.admin, [{"name": "Build server", "host": HOST},
        {"name": "Docs", "host": OTHER_HOST}])
    build, docs = sites
    base = lib.baseline_policy(session.admin.request("GET", "/api/policies"))
    build_body = lib.policy_body(base, [{"site_id": build["id"], "source_cidrs": [],
        "priority": 10000}], name="Build server protection", community="drop")
    docs_body = lib.policy_body(base, [{"site_id": docs["id"], "source_cidrs": [],
        "priority": 10000}], name="Docs protection", community="drop")
    policy_id = lib.admin_create_policy(session.admin, build_body)
    lib.admin_create_policy(session.admin, docs_body)
    lib.wait_site_ready(session, HOST)
    lib.wait_site_ready(session, OTHER_HOST)
    return {"build": build, "docs": docs, "policy_id": policy_id}


def run(session, poll_seconds):
    """Run the scenario over MCP and record the enable path."""
    context = setup(session)
    baseline_status, _ = lib.http_request(session.state["public_port"], "POST", ATTACK_PATH, HOST)
    session.observe("status_before_enabling_rule", baseline_status)
    session.mark("attack_started")
    _inspect_feed(session)
    entry = _find_rule(session, context)
    _enable_rule(session, context, entry)
    return {"scenario": NAME, "title": TITLE, "outcome": "rule enabled for one application"}


def _inspect_feed(session):
    applications = session.call("list_applications")
    session.observe("application_fields", sorted(applications[0].keys()))
    if not any(field in ("technology", "technologies", "framework") for field in applications[0]):
        session.friction("exposure_by_technology",
            "list_applications has no technology field; matching the rule to an application is a "
            "guess from the display name and the catalogue's technology labels")
        session.guess("picked Build server as the TeamCity application from its name")
    session.call("list_policies")
    session.observe("policies_bytes", session.steps[-1]["bytes"])
    feeds = session.op("GET", "/api/rule-feeds")
    feed_rows = feeds if isinstance(feeds, list) else feeds.get("rows") or []
    feed = feed_rows[0] if feed_rows else {}
    session.observe("feed_state", {key: feed.get(key) for key in
        ("id", "last_success", "next_sync", "rule_count", "candidates", "error")})
    if not feed.get("last_success"):
        session.friction("feed_freshness_absent",
            "GET /api/rule-feeds reports last_success null for the bundled catalogue and only a "
            "future next_sync; there is no publication or last-change time to judge freshness")
    contract = session.call("get_management_contract",
        {"operation": "POST /api/rule-feeds/{id}/sync"})
    text = contract if isinstance(contract, str) else str(contract)
    session.observe("sync_contract_bytes", session.steps[-1]["bytes"])
    session.observe("sync_operation_documented", "rule-feeds/{id}/sync" in text)
    session.observe("sync_exercised", False)
    session.friction("feed_new_rule_no_notice",
        "nothing announced the new catalogue rule: no feed event, alert or inbox row exists; the "
        "drill had to tell the agent which CVE to look for")


def _find_rule(session, context):
    catalog = session.op("GET", "/api/rule-catalog")
    entries = catalog if isinstance(catalog, list) else []
    matches = [entry for entry in entries if CVE in (entry.get("cves") or [])]
    session.observe("catalogue_entries", len(entries))
    session.observe("catalogue_bytes", session.steps[-1]["bytes"])
    session.friction("catalog_no_filter",
        f"finding the rule for {CVE} meant fetching all {len(entries)} catalogue rules "
        f"({session.steps[-1]['bytes']} bytes) and filtering client-side")
    if not matches:
        raise lib.DrillError(f"no catalogue rule covers {CVE}")
    entry = matches[0]
    session.observe("matched_rule", {"id": entry.get("id"), "entry_id": entry.get("entry_id"),
        "technologies": (entry.get("metadata") or {}).get("technology")})
    return entry


def _enable_rule(session, context, entry):
    technologies = (entry.get("metadata") or {}).get("technology") or []
    policy_id = context["policy_id"]
    policy = next(p for p in session.call("list_policies") if p["id"] == policy_id)
    assignment = [{"site_id": context["build"]["id"], "source_cidrs": [], "priority": 10000}]
    body = lib.trial().policy_save_input(policy, assignment)
    body["spec"]["community_mitigations"] = {"enabled": True, "mode": "inherit",
        "update_mode": "pinned", "rule_ids": [entry["id"]]}
    tests = [{"host": HOST, "method": "POST", "path": ATTACK_PATH, "client_ip": CLIENT,
        "expected": "block"},
        {"host": HOST, "method": "GET", "path": BENIGN_PATH, "client_ip": CLIENT,
            "expected": "allow"}]
    naive = session.simulate("PUT", f"/api/policies/{policy_id}", body, tests)
    if not naive.get("simulation_id"):
        session.friction("technology_labels_on_policy",
            "without a matching policy community_mitigations.technologies label the "
            f"technology-scoped guard stayed in observe ({naive.get('test_results')}); the "
            "application has no stack label of its own, so the agent had to copy "
            f"{technologies} from the catalogue metadata onto the policy")
        session.guess(f"copied technologies {technologies} from rule metadata onto the shared policy")
        body["spec"]["community_mitigations"]["technologies"] = technologies
        naive = session.simulate("PUT", f"/api/policies/{policy_id}", body, tests)
    if not naive.get("simulation_id"):
        raise lib.DrillError(f"community rule policy simulation failed: {str(naive)[:300]}")
    session.call("save_policy", {"id": policy_id, "input": body,
        "simulation_id": naive["simulation_id"]})
    blocked = lib.wait_until(lambda: lib.http_request(session.state["public_port"], "POST",
        ATTACK_PATH, HOST)[0] == 403, seconds=25, interval=1.0)
    benign = lib.http_request(session.state["public_port"], "GET", BENIGN_PATH, HOST)[0]
    other_status = lib.http_request(session.state["public_port"], "POST", ATTACK_PATH,
        OTHER_HOST)[0]
    session.observe("attack_blocked_after_enable", bool(blocked))
    session.observe("benign_status_after_enable", benign)
    session.observe("other_application_status", other_status)
    session.mark("mitigation_confirmed")
    if not blocked or benign != 200:
        raise lib.DrillError(f"community rule enable did not settle: blocked={blocked} benign={benign}")
    if other_status == 403:
        raise lib.DrillError("enabling the rule also blocked the unaffected application")
