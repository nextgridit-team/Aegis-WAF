/* aegis-browser-suite: {"name": "spacing"} */
/* Dashboard spacing suite (issue #464): production bundle, stubbed management API.

   Renders every page at 1440 and 390 px in light and dark and asserts the shared
   page, card and section layouts keep blocks at least 12 px apart, neighbouring
   buttons at least 8 px apart, charts fill their card and a collapsed details
   panel leaves no laid-out content behind.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave NODE_PATH=tests/node_modules \
          node tests/dashboard-spacing-ui.cjs
*/
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");

const repo = path.join(__dirname, "..");
const now = "2026-12-22T15:04:00Z";
const policySpec = {
  name: "External traffic baseline",
  description: "Shared protection for public applications",
  mode: "block",
  flood_enabled: true, bot_enabled: true, block_empty_user_agent: false,
  requests_per_second: 20, burst: 60, site_requests_per_second: 200, site_burst: 600,
  endpoint_rates: [{ path_pattern: "/login", requests_per_second: 5, burst: 9 }],
  bot_challenge: { enabled: true, score_threshold: 65, clearance_minutes: 30, risk_requests_per_second: 30, risk_burst: 90 },
  managed_signatures: {
    set_id: "crs-fixture", mode: "block", paranoia_level: 2, inbound_threshold: 7, outbound_threshold: 6,
    body_limit_bytes: 65600, body_limit_action: "process_partial", argument_limit: 1000,
    response_mode: "off", response_body_limit_bytes: 50000, response_body_limit_action: "process_partial",
    excluded_rule_ids: [], application_presets: [], detection_pack: true,
    scoped_exclusions: [{ rule_ids: [942100], path_prefix: "/search", parameters: ["q"] }],
  },
  network_access: {
    block_addresses: { object_ids: [], group_ids: [] },
    allow_addresses: { object_ids: [1], group_ids: [] },
    block_cidrs: ["198.51.100.0/24"], allow_cidrs: [], allow_scope: "geo",
    geo_mode: "off", geo_strategy: "block_selected", countries: [], unknown_country: "allow",
  },
  community_mitigations: { enabled: true, mode: "block", update_mode: "follow_official", rules: [] },
  groups: [{ name: "Legacy export guard", path_prefix: "/legacy", methods: ["GET", "POST"], rules: [] }],
};
const policy = {
  id: 7, revision: 12, spec: policySpec,
  applications: [
    { site_id: 2, source_cidrs: [], priority: 10000 },
    { site_id: 3, source_cidrs: [], priority: 10000 },
    { site_id: 4, source_cidrs: [], priority: 10000 },
  ],
};
const sitePolicySummary = { id: 7, name: "External traffic baseline", mode: "block", revision: 12, priority: 10000, source_cidrs: [] };
const protection = {
  mode: "block", requests_per_second: 20, burst: 60, site_requests_per_second: 200, site_burst: 600,
  bot_mode: "observe", bot_challenge: { enabled: true, score_threshold: 65, clearance_minutes: 30, risk_requests_per_second: 30, risk_burst: 90 },
};
const defaultSettings = {
  mode: "off", requests_per_second: 20, burst: 60, site_requests_per_second: 1000, site_burst: 2000,
  bot_mode: "off", block_empty_user_agent: false, trusted_proxies: [], flood_exempt_cidrs: [], bot_exempt_cidrs: [],
  client_ip_header: "x-forwarded-for",
};
const sites = [
  { id: 2, name: "Portal", hostnames: ["portal.example.com"], upstream: "http://10.0.0.10:8080", enabled: true, redirect_https: true, preserve_host: true, protection, policies: [sitePolicySummary], headers: { response_set: {}, response_remove: [], request_set: {} } },
  { id: 3, name: "Admin", hostnames: ["admin.example.com"], upstream: "http://10.0.0.11:8080", enabled: true, redirect_https: true, preserve_host: false, protection, policies: [sitePolicySummary], headers: { response_set: {}, response_remove: [], request_set: {} } },
  { id: 4, name: "Payments API", hostnames: ["api.example.com"], upstream: "http://10.0.0.12:8080", enabled: true, redirect_https: true, preserve_host: true, protection, policies: [sitePolicySummary], headers: { response_set: {}, response_remove: [], request_set: {} } },
];
const accessRow = (id, over = {}) => ({
  id, at: now, site_id: 2, method: "GET", status: 200, duration_ms: 12,
  peer: "198.51.100.7", blocked: false, request_id: "req-" + id,
  path: "/index.html", rule_results: [], signals: [], ...over,
});
const blockedRow = accessRow(31, {
  method: "POST", status: 403, blocked: true, path: "/search",
  peer: "203.0.113.44", duration_ms: 6, policy_id: 7, policy_name: "External traffic baseline", policy_revision: 12,
  country: "BR", region_name: "São Paulo", request_id: "req-31",
  response_source: "waf", client_fingerprint: "fp-2a91", client_objects: ["Office VPN"],
  signals: ["managed_signature"],
  managed_signatures: { set_id: "crs-fixture", version: "4.30.0", mode: "block", rule_ids: [942100, 942320], matched_count: 2, inspection: "complete" },
  bot: { decision: "challenge", score: 82, threshold: 65, reasons: ["missing_accept_header", "html_headless"] },
  network_access: { decision: "allow", mode: "policy", geo_checked: false },
  rule_results: [
    { rule_id: "crs:942100", message: "SQL Injection Attack Detected via libinjection", action: "block", result: "matched" },
  ],
});
const detail = {
  event: { ...blockedRow, protection_exemptions: [] },
  custom_rules: [
    { rule_id: 44, name: "Block /legacy/export", action: "block", result: "not_matched", group: "Legacy export guard", definition_source: "current_library", definition: { match: { path: "/legacy/export" } } },
  ],
  managed_rules: [
    { id: 942100, name: "SQL Injection Attack Detected via libinjection", category: "SQLi", severity: "critical", phase: 2, paranoia_level: 1, tags: ["paranoia-level-1", "language-sql"], has_message: true },
    { id: 942320, name: "Detects MySQL SQL benchmark and sleep injection attempts", category: "SQLi", severity: "critical", phase: 2, paranoia_level: 2, tags: ["paranoia-level-2"], has_message: true },
    { id: 911100, name: "Request content type is not allowed by policy", category: "configure", severity: "warning", phase: 1, tags: [], has_message: false },
  ],
  application: { name: "Portal", current_hostnames: ["portal.example.com"] },
  managed_metadata: "available",
  evidence: {
    content_type: "application/x-www-form-urlencoded", body_length: 34,
    facts: {
      "form:q": { state: "captured", values: ["' OR 1=1--"] },
      "query:debug": { state: "captured", values: ["1"] },
      "user-agent": { state: "captured", values: ["python-requests/2.32"] },
    },
  },
  evidence_state: "captured",
  evidence_expires_at: "2026-12-29T15:04:00Z",
  policy_snapshot: null,
};
const auditRows = {
  rows: [
    { id: 90, at: "2026-12-22T14:58:10Z", actor: "agent-key:3", action: "policy.saved", resource: "policy:7 revision 12" },
    { id: 89, at: "2026-12-22T14:58:09Z", actor: "agent-key:3", action: "rule.activated", resource: "rule:44 (Block /legacy/export)" },
    { id: 88, at: "2026-12-22T14:57:55Z", actor: "agent-key:3", action: "management.simulation", resource: "policy:7 draft" },
    { id: 87, at: "2026-12-22T13:12:00Z", actor: "operator", action: "policy.saved", resource: "policy:7 revision 11" },
    { id: 86, at: "2026-12-22T12:40:00Z", actor: "operator", action: "site.created", resource: "site:4 Payments API" },
  ],
  next_cursor: "",
};

const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/me": { username: "operator", csrf: "fixture" },
  "/api/status": { database_available: true, configuration_version: 41, management_plaintext_non_loopback: false },
  "/api/sites": sites,
  "/api/certificates": [], "/api/acme/accounts": [], "/api/acme/jobs": [], "/api/dns/credentials": [],
  "/api/cloudflare": {
    configured: false,
    account_id: "",
    account_name: "",
    token_status: "",
    token_expires_on: null,
    verified_at: null,
    revision: 0,
    application_ids: [],
    applications: [],
    required_permissions: [],
    create_token_url: "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_settings%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=Aegis",
  },
  "/api/address-objects": [
    { id: 1, name: "Office VPN", value: "192.0.2.0/24" },
    { id: 2, name: "Remote team", value: "203.0.113.0/24" },
  ],
  "/api/address-groups": [{ id: 1, name: "Trusted internal", object_ids: [1, 2] }],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/jobs": [], "/api/rules": [], "/api/saved-searches": [], "/api/kb/articles": [],
  "/api/identity-providers": [], "/api/application-presets": [
    { id: "wordpress", name: "WordPress", description: "Block-editor saves and posts", exclusions: [] },
  ],
  "/api/notification-channels": [],
  "/api/alerts": [], "/api/alert-rules": [], "/api/alert-deliveries": [],
  "/api/alert-setup": { default_rule_offer: false, default_rule: { name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 4, window_minutes: 5, cooldown_minutes: 15, channel_ids: [] } },
  "/api/rule-feeds": [], "/api/signature-sets": [
    { id: "crs-fixture", name: "OWASP CRS", version: "4.30.0", rule_count: 627, digest: "a".repeat(64) },
  ],
  "/api/signature-sets/crs-fixture/rules": { rules: Array.from({ length: 30 }, (_, i) => ({ id: 942100 + i, name: `Fixture detector ${i}`, category: "SQLi", scope: "request", selectable: true, tags: [], severity: "CRITICAL", phase: 2, paranoia_level: 1, source: "fixture.conf" })) },
  "/api/rule-catalog": [
    { id: 101, official: true, revision: 1, spec: { name: "Official guard" } },
    { id: 102, official: false, revision: 1, spec: { name: "Custom guard" } },
  ],
  "/api/policy-capacity": { memory_budget: 536870912, estimated_bytes: 314572800, distinct: 1, engines: 1, evictions: 2, recompiles: 1, community_rules: { limit: 2000, stored: 102, remaining: 1898, per_source_limit: 2000, sources: 1 }, configurations: [] },
  "/api/policies": [policy],
  "/api/policies/7": policy,
  // GET /api/policies/{id}/history returns each revision's full stored spec
  // in its default form; the history dialog reads spec.mode from every entry.
  "/api/policies/7/history": [
    { revision: 12, at: "2026-12-22T14:58:10Z", actor: "agent-key:3", spec: policySpec },
    { revision: 11, at: "2026-12-22T13:12:00Z", actor: "operator", spec: policySpec },
    { revision: 10, at: "2026-12-21T09:00:00Z", actor: "operator", spec: policySpec },
  ],
  "/api/emergency-rules": [
    { id: 1, site_id: 2, rule_id: 44, rule_name: "Virtual patch for CVE-2023-42793", rule_action: "block", reason: "Virtual patch while the CVE is unpatched", created_by: "agent-key:3", created_at: "2026-12-22T14:40:00Z", expires_at: "2026-12-22T15:10:00Z", permanent: false, status: "active", remaining_seconds: 300, warning: true },
    { id: 2, site_id: 3, rule_id: 46, rule_name: "Block scanner source", rule_action: "block", reason: "Live attack campaign", created_by: "operator", created_at: "2026-12-20T09:00:00Z", permanent: true, made_permanent_at: "2026-12-21T09:00:00Z", made_permanent_by: "operator", status: "permanent", remaining_seconds: 0, warning: false },
  ],
  "/api/temporary-blocks": [
    { id: 1, site_id: 2, source_cidrs: ["203.0.113.44"], path_prefix: "", reason: "Live attack from scanner", created_by: "operator", created_at: "2026-12-22T14:50:00Z", expires_at: "2026-12-22T15:19:00Z", status: "active", remaining_seconds: 900 },
    { id: 2, site_id: 4, source_cidrs: [], path_prefix: "/login", reason: "Credential stuffing wave", created_by: "agent-key:3", created_at: "2026-12-22T13:00:00Z", expires_at: "2026-12-22T13:30:00Z", cancelled_at: "2026-12-22T13:20:00Z", cancelled_by: "operator", status: "cancelled", remaining_seconds: 0 },
  ],
  "/api/agent-access": { enabled: true, mcp_url: "https://aegis.example.com/api/mcp" },
  "/api/agent-keys": [{ id: 3, name: "nudge", prefix: "ae_live_9f2c", scopes: ["investigate", "enforce"], allowed_addresses: { object_ids: [1], group_ids: [] }, expires_at: "2027-06-01T00:00:00Z", revoked_at: null }],
  "/api/ai/provider": { base_url: "https://api.example.com/v1", has_api_key: true },
  "/api/rate-state": { settings: { backend: "memory", address: "redis:6379", username: "", tls: false, timeout_ms: 120 }, revision: 6, loaded_revision: 6, has_password: false, backend_failures: 0 },
  "/api/log-settings": {
    retention_hours: 336, audit_retention_hours: 720, revision: 4,
    last_cleanup_at: "2026-12-22T14:40:00Z", last_export_at: "2026-12-22T15:03:00Z",
    cleanup_error: "", export_error: "",
    access_deleted: 4120, audit_deleted: 36, evidence_deleted: 18,
    pending_access_export: false, pending_audit_export: false,
    unexported_access_logs: 0, unexported_audit_events: 0,
    log_storage_bytes: 629145600, dropped_stdout_logs: 0, dropped_database_logs: 0,
  },
  "/api/protection-settings": sites.map((s, i) => ({ site_id: s.id, name: s.name, settings: i === sites.length - 1 ? defaultSettings : protection, default: i === sites.length - 1 })),
  "/api/traffic-settings": [],
  "/api/suggestions": [
    {
      id: 1, site_id: 2, site_name: "Portal", type: "block_at_firewall", severity: "warning", state: "open",
      title: "Block these addresses at your firewall",
      summary: "Aegis refuses requests from 2 addresses for Portal: 60 blocked requests since 2026-12-22 14:50 UTC.",
      action: "Add 203.0.113.7, 203.0.113.9 to the blocklist on your firewall or router until 2026-12-22 18:50 UTC. Aegis keeps refusing them meanwhile.",
      details: { addresses: ["203.0.113.7", "203.0.113.9"], ports: [80, 443], suggested_end_time: "2026-12-22T18:50:00Z", activity: "#activity?blocked=true&site_id=2" },
      evidence: { window_minutes: 15, blocked_requests: 60, addresses: 2, traffic_data_is_untrusted: true, request_examples: [{ untrusted: true, host: "portal.example.com", method: "POST", path_class: "/search", at: "2026-12-22T14:58:00Z" }] },
      first_seen: "2026-12-22T14:50:00Z", last_seen: "2026-12-22T14:59:00Z", opened_at: "2026-12-22T15:00:00Z", updated_at: "2026-12-22T15:00:00Z",
    },
    {
      id: 2, site_id: 2, site_name: "Portal", type: "tighten_limit", severity: "warning", state: "dismissed",
      title: "Tighten a limit in Aegis",
      summary: "Aegis refused 300 requests from 25 addresses for Portal since 2026-12-22 14:50 UTC while policy \"External traffic baseline\" has HTTP flood protection off.",
      action: "Simulate the prepared change to policy \"External traffic baseline\" first, then save it.",
      details: { kind: "http_flood", policy_id: 7, policy_name: "External traffic baseline", policy_revision: 12, simulate_tool: "simulate_rule_impact", change: { method: "PUT", path: "/api/policies/7", input: { revision: 12, spec: { name: "External traffic baseline" }, applications: [] } }, observed: { window_minutes: 15 }, activity: "#activity?blocked=true&site_id=2" },
      evidence: { window_minutes: 15, blocked_requests: 300, addresses: 25, traffic_data_is_untrusted: true },
      first_seen: "2026-12-22T14:50:00Z", last_seen: "2026-12-22T14:59:00Z", opened_at: "2026-12-22T15:00:00Z",
      state_at: "2026-12-22T15:10:00Z", state_by: "operator", state_reason: "Expected load test", updated_at: "2026-12-22T15:10:00Z",
    },
  ],
  "/api/endpoint-costs": {
    site_id: 2, hours: 1,
    endpoints: [
      { path_class: "/search", requests: 812, blocked: 96, forwarded: 716, total_p50_ms: 14, total_p95_ms: 88, added_p50_ms: 3, added_p95_ms: 9, top_rules: [{ rule_id: 942100, group: "SQLi", count: 96 }] },
      { path_class: "/v1/", requests: 4102, blocked: 0, forwarded: 4102, total_p50_ms: 21, total_p95_ms: 120, added_p50_ms: 2, added_p95_ms: 7, top_rules: [] },
    ],
  },
  "/api/dashboard": {
    minutes: 15, site_id: 0, connections: 34, inflight: 3, reporting_replicas: 2,
    geo_updated_at: now, dropped_logs: 0, at: now,
    totals: { requests: 18432, blocked: 96, flagged: 210, exempt: 4, errors: 12, rps: 20.4, clients: 2811, mean_duration_ms: 18 },
    series: Array.from({ length: 90 }, (_, i) => ({ at: new Date(Date.parse(now) - (89 - i) * 10000).toISOString(), requests: 180 + Math.round(40 * Math.sin(i / 7)), blocked: i % 9 === 0 ? 4 : 1 })),
    countries: [
      { country: "US", requests: 9200, blocked: 41 }, { country: "DE", requests: 4100, blocked: 12 }, { country: "BR", requests: 1900, blocked: 9 },
    ],
    statuses: [{ status: 200, requests: 18120 }, { status: 403, requests: 91 }, { status: 429, requests: 5 }, { status: 502, requests: 6 }],
    response_statuses: [
      { site_id: 2, site_name: "Portal", hostnames: ["portal.example.com"], response_source: "upstream", status: 200, requests: 8800 },
      { site_id: 2, site_name: "Portal", hostnames: ["portal.example.com"], response_source: "waf", status: 403, requests: 80 },
      { site_id: 4, site_name: "Payments API", hostnames: ["api.example.com"], response_source: "upstream", status: 200, requests: 4100 },
    ],
    signals: [{ signal: "flood", requests: 5 }, { signal: "bot", requests: 41 }],
    recent: [
      blockedRow,
      accessRow(32, { site_id: 4, peer: "192.0.2.9", path: "/v1/charge", country: "US" }),
      accessRow(33, { status: 429, blocked: true, path: "/login", peer: "203.0.113.9", signals: ["flood"], rule_results: [{ rule_id: "flood", message: "Client rate exceeded", action: "block" }] }),
      accessRow(34, { status: 502, path: "/api/export", country: "DE" }),
    ],
    systems: [
      { id: "aegis-1", cpu_percent: 22.5, cpu_cores: 8, memory_bytes: 512 * 1048576, memory_limit_bytes: 2 * 1073741824, source: "cgroup" },
      { id: "aegis-2", cpu_percent: 18.1, cpu_cores: 8, memory_bytes: 480 * 1048576, memory_limit_bytes: 2 * 1073741824, source: "cgroup" },
    ],
  },
  "/api/access-logs": { rows: [blockedRow, accessRow(32, { site_id: 4 })], next_cursor: "" },
  "/api/access-logs/31": detail,
  "/api/audit": auditRows,
  "/api/traffic-events": [],
  "/api/live-traffic": { events: [], application_totals: [], application_status: [] },
};


const ROUTES = [
  "dashboard",
  "alerts",
  "ai",
  "policies",
  "cloudflare",
  "address-objects",
  "application-access",
  "activity",
  "applications",
  "applications/2",
  "system",
  "account",
  "proposals",
  "suggestions",
  "signature-sets",
  "rule-feeds",
  "rules",
  "traffic",
  "certificates",
  "authorities",
];

// Measures stacked blocks inside the page root and the shared card containers.
function measurePage() {
  const problems = [];
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return null;
    const style = getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") return null;
    return rect;
  };
  const label = (el) =>
    el.tagName.toLowerCase() +
    (el.id ? "#" + el.id : "") +
    (typeof el.className === "string" && el.className
      ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".")
      : "");
  const stacked = ["block", "flex", "grid", "list-item", "fieldset"];
  const checkChildren = (parent, minGap, where) => {
    const kids = [...parent.children].filter(
      (child) =>
        visible(child) &&
        getComputedStyle(child).position !== "absolute" &&
        getComputedStyle(child).position !== "fixed",
    );
    for (let i = 0; i < kids.length - 1; i++) {
      const a = kids[i],
        b = kids[i + 1];
      const ra = a.getBoundingClientRect(),
        rb = b.getBoundingClientRect();
      const overlapX = Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left);
      if (overlapX <= 0) continue;
      const gap = rb.top - ra.bottom;
      const da = getComputedStyle(a).display,
        db = getComputedStyle(b).display;
      if (!stacked.includes(da) || !stacked.includes(db)) continue;
      // Contiguous dashboard rows are one list separated by rules.
      if (
        a.classList.contains("dashboard-row") &&
        b.classList.contains("dashboard-row")
      )
        continue;
      if (gap < minGap - 0.5)
        problems.push({
          where: `${where} (${label(parent)})`,
          kind: gap < 0 ? "overlap" : "gap",
          gap: Math.round(gap),
          a: label(a),
          b: label(b),
        });
    }
  };
  const view = document.querySelector("#view");
  if (!view) return [{ where: "page", kind: "missing", a: "#view", b: "", gap: 0 }];
  checkChildren(view, 12, "page");
  for (const sel of [
    ".dashboard-panel",
    ".application-panel",
    ".application-attention",
    ".info-panel",
    ".section",
    ".section-notice",
    ".empty-state",
    ".request-detail",
    ".stack",
  ])
    for (const el of view.querySelectorAll(sel)) checkChildren(el, 12, "card");
  // Neighbouring buttons keep 8 px: heading actions, row actions, view tabs,
  // form actions and table cells.
  for (const btn of view.querySelectorAll(
    "button, a.secondary, .heading-actions > *, .row-actions > *, nav.workspace-tabs a, .form-actions > *",
  )) {
    const rect = visible(btn);
    if (!rect) continue;
    let next = btn.nextElementSibling;
    while (next && !visible(next)) next = next.nextElementSibling;
    if (!next || !/^(BUTTON|A)$/.test(next.tagName)) continue;
    const nextRect = visible(next);
    if (Math.abs(nextRect.top - rect.top) > 20) continue;
    const gap = nextRect.left - rect.right;
    if (gap < 8 && gap > -60)
      problems.push({
        where: `buttons (${label(btn.parentElement)})`,
        kind: gap < 0 ? "button-overlap" : "button-gap",
        gap: Math.round(gap),
        a: label(btn),
        b: label(next),
      });
  }
  return problems;
}

// Dashboard-only geometry: chart width, collapsed details, controls and heading.
function measureDashboard() {
  const problems = [];
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    return rect.width && rect.height ? rect : null;
  };
  const chart = document.querySelector(".traffic-chart");
  const plot = document.querySelector(".chart-requests");
  const panel = chart && chart.closest(".dashboard-panel");
  if (!chart || !plot || !panel)
    problems.push({ what: "traffic chart missing" });
  else {
    const chartRect = chart.getBoundingClientRect();
    const plotRect = plot.getBoundingClientRect();
    const panelStyle = getComputedStyle(panel);
    const inner =
      panel.clientWidth -
      parseFloat(panelStyle.paddingLeft) -
      parseFloat(panelStyle.paddingRight);
    if (plotRect.width < chartRect.width - 1)
      problems.push({
        what: `chart leaves side bands: plot ${Math.round(plotRect.width)} of ${Math.round(chartRect.width)}`,
      });
    if (chartRect.width < inner - 1)
      problems.push({
        what: `chart narrower than card: ${Math.round(chartRect.width)} of ${Math.round(inner)}`,
      });
  }
  const details = document.querySelector("[data-replica-resources]");
  if (details && !details.open) {
    const summary = details.querySelector("summary");
    const collapsedHeight = details.getBoundingClientRect().height;
    const summaryHeight = summary.getBoundingClientRect().height;
    if (collapsedHeight > summaryHeight + 26)
      problems.push({
        what: `collapsed replica details keeps ${Math.round(collapsedHeight)} px height for a ${Math.round(summaryHeight)} px summary`,
      });
    for (const child of details.children) {
      if (child === summary) continue;
      const rect = child.getBoundingClientRect();
      if (rect.height > 0)
        problems.push({
          what: `collapsed replica details still lays out ${child.className || child.tagName} (${Math.round(rect.height)} px)`,
        });
    }
  }
  const checkbox = document.querySelector("#dashboard-hide-local");
  const label = checkbox && checkbox.closest(".check");
  if (checkbox && label) {
    const span = label.querySelector("span");
    const box = checkbox.getBoundingClientRect();
    const text = span.getBoundingClientRect();
    if (Math.abs(text.top - box.top) > 8 || text.left < box.right)
      problems.push({ what: "hide-local checkbox label sits under its checkbox" });
  }
  const chartHeading = document.querySelector(".chart-heading");
  const legend = document.querySelector(".chart-legend");
  if (chartHeading && legend) {
    const link = chartHeading.querySelector("a");
    const heading = chartHeading.querySelector("h2");
    if (link && heading) {
      const linkRect = link.getBoundingClientRect();
      const headingRect = heading.getBoundingClientRect();
      const legendRect = legend.getBoundingClientRect();
      const beside = Math.abs(linkRect.top - headingRect.top) <= 12;
      const adjacent = beside
        ? linkRect.left - headingRect.right >= -1 && linkRect.left - headingRect.right <= 16
        : Math.abs(linkRect.left - headingRect.left) <= 16;
      if (!adjacent)
        problems.push({ what: "Open live traffic link sits apart from the chart heading" });
      if (linkRect.left >= legendRect.left)
        problems.push({ what: "Open live traffic link sits at the far side of the chart heading" });
    }
  }
  return problems;
}

// Routed request-details geometry: detail blocks and their button spacing.
function measureRequestDetails() {
  const problems = [];
  const root = document.getElementById("view");
  if (!root || !root.querySelector(".request-detail"))
    return [{ what: "request page did not open" }];
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    if (!rect.width || !rect.height || style.display === "none") return null;
    return rect;
  };
  const label = (el) =>
    el.tagName.toLowerCase() + (el.className && typeof el.className === "string" ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".") : "");
  const stacked = ["block", "flex", "grid", "list-item", "fieldset"];
  for (const parent of root.querySelectorAll(".request-detail")) {
    const kids = [...parent.children].filter(visible);
    for (let i = 0; i < kids.length - 1; i++) {
      const a = kids[i],
        b = kids[i + 1];
      const ra = a.getBoundingClientRect(),
        rb = b.getBoundingClientRect();
      if (Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left) <= 0) continue;
      if (!stacked.includes(getComputedStyle(a).display) || !stacked.includes(getComputedStyle(b).display)) continue;
      const gap = rb.top - ra.bottom;
      if (gap < 11.5)
        problems.push({ what: `request details ${label(a)} -> ${label(b)} gap ${Math.round(gap)}` });
    }
  }
  for (const btn of root.querySelectorAll("button")) {
    const rect = visible(btn);
    if (!rect) continue;
    let next = btn.nextElementSibling;
    while (next && !visible(next)) next = next.nextElementSibling;
    if (!next || !/^(BUTTON|A)$/.test(next.tagName)) continue;
    const nextRect = visible(next);
    if (Math.abs(nextRect.top - rect.top) > 20) continue;
    const gap = nextRect.left - rect.right;
    if (gap < 8 && gap > -60)
      problems.push({ what: `dialog buttons touch: ${label(btn)} -> ${label(next)} gap ${Math.round(gap)}` });
  }
  return problems;
}

(async () => {
  const server = http.createServer((req, res) => {
    const file = path.join(
      repo,
      "internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]),
    );
    if (!fs.existsSync(file)) return res.writeHead(404).end();
    res.setHeader(
      "Content-Type",
      file.endsWith(".js")
        ? "application/javascript"
        : file.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.end(fs.readFileSync(file));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  const failures = [];
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
      reducedMotion: "reduce",
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message.slice(0, 200)));
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const p = "/api" + url.pathname.slice(4);
      let json = fixtures[p + (url.search || "")];
      if (json === undefined) json = fixtures[p];
      if (json === undefined) json = [];
      await route.fulfill({ json });
    });
    await page.goto(base + "/");
    await page.waitForTimeout(1200);
    for (const theme of ["light", "dark"]) {
      for (const viewport of [
        { width: 1440, height: 1000 },
        { width: 390, height: 844 },
      ]) {
        await page.setViewportSize(viewport);
        await page.evaluate((t) => {
          document.documentElement.dataset.theme = t;
        }, theme);
        for (const route of ROUTES) {
          await page.goto(base + "/#" + route);
          await page.waitForTimeout(700);
          if (route === "dashboard")
            await page
              .waitForSelector("#dashboard-data .traffic-chart", { timeout: 10000 })
              .catch(() => {});
          await page.evaluate((t) => {
            document.documentElement.dataset.theme = t;
          }, theme);
          const found = await page.evaluate(measurePage);
          for (const p of found)
            failures.push(
              `${route} ${viewport.width}px ${theme}: ${p.kind} ${p.gap}px ${p.a} -> ${p.b} in ${p.where}`,
            );
          if (route === "dashboard") {
            for (const p of await page.evaluate(measureDashboard))
              failures.push(`${route} ${viewport.width}px ${theme}: ${p.what}`);
          }
        }
        // Routed request details keep their blocks apart.
        await page.goto(base + "/#dashboard");
        await page.waitForTimeout(800);
        try {
          const detailsButton = page.locator('[data-action="request-details"]').first();
          await detailsButton.waitFor({ state: "visible", timeout: 10000 });
          await detailsButton.click({ timeout: 10000 });
          await page.locator("#view .request-detail").waitFor({ timeout: 10000 });
          await page.waitForTimeout(300);
          for (const p of await page.evaluate(measureRequestDetails))
            failures.push(`request-details ${viewport.width}px ${theme}: ${p.what}`);
          await page.locator("#view [data-request-back]").click({ timeout: 10000 });
          await page.waitForFunction(() => location.hash === "#dashboard", null, { timeout: 10000 });
        } catch (e) {
          failures.push(`request-details ${viewport.width}px ${theme}: could not open (${e.message.split("\n")[0]})`);
        }
      }
    }
    for (const e of errors) failures.push("page error: " + e);
    assert.deepEqual(failures, [], "dashboard spacing failures:\n" + failures.join("\n"));
    console.log("dashboard spacing suite passed");
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => {
  console.error(e.message || e);
  process.exit(1);
});
