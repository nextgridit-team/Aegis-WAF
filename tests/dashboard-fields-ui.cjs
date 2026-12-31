/* aegis-browser-suite: {"name": "fields"} */
/* Dashboard field layout suite (issue #465): production bundle, stubbed API.

   Every page and dialog renders each field through the shared component: a
   caption row with its help trigger beside the label, the control, and at
   most one short hint. Help triggers never cover a control, number controls
   stay short, text controls stop at 640 px, form actions close their form,
   the policy editor steps are left-aligned, the log-retention hours box
   appears only for Custom, and a disabled checkbox label keeps 4.5:1. No
   route scrolls sideways at 1440 or 390 px, and the policy capacity hint
   renders from the fields the API always sends.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave NODE_PATH=tests/node_modules \
          node tests/dashboard-fields-ui.cjs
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
  "/api/policy-capacity": {
    memory_budget: 1073741824, estimated_bytes: 268435456, distinct: 1,
    engines: 1, evictions: 0, recompiles: 0, configurations: [], sites: [],
    community_rules: { limit: 2000, stored: 102, remaining: 1898, per_source_limit: 2000, sources: 1 },
  },
  "/api/policies": [policy],
  "/api/policies/7": policy,
  "/api/policies/7/history": [
    { revision: 12, at: "2026-12-22T14:58:10Z", actor: "agent-key:3", summary: "Activate rule 44" },
    { revision: 11, at: "2026-12-22T13:12:00Z", actor: "operator", summary: "Tune exception for /search" },
    { revision: 10, at: "2026-12-21T09:00:00Z", actor: "operator", summary: "Initial baseline" },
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
  "signature-sets",
  "rule-feeds",
  "rules",
  "traffic",
  "certificates",
  "authorities",
];


const FIELD_ROUTES = ROUTES.filter((route) => route !== "dashboard");

function auditFields() {
  const problems = [];
  const overflow =
    document.documentElement.scrollWidth -
    document.documentElement.clientWidth;
  if (overflow > 0)
    problems.push(`page overflows horizontally by ${overflow} px`);
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height) return null;
    const s = getComputedStyle(el);
    if (s.display === "none" || s.visibility === "hidden") return null;
    if (
      el.checkVisibility &&
      !el.checkVisibility({ checkVisibilityCSS: true, contentVisibilityAuto: true })
    )
      return null;
    return r;
  };
  const label = (el) =>
    el.tagName.toLowerCase() +
    (el.id ? "#" + el.id : "") +
    (typeof el.className === "string" && el.className
      ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".")
      : "");
  const ids = {};
  for (const el of document.querySelectorAll("[id]"))
    (ids[el.id] = ids[el.id] || []).push(el);
  for (const [id, els] of Object.entries(ids))
    if (els.length > 1) problems.push(`duplicate id ${id} x${els.length}`);
  const controls = [
    ...document.querySelectorAll(
      "input:not([type=checkbox]):not([type=radio]):not([type=hidden]), select, textarea",
    ),
  ];
  let checked = 0;
  for (const control of controls) {
    if (!visible(control)) continue;
    if (control.closest(".policy-checkbox-picker, .policy-country-picker, .policy-method-picker")) continue;
    if (control.closest(".context-help-popover")) continue;
    checked += 1;
    const where =
      label(control) + "[" + (control.getAttribute("name") || "") + "]";
    const group = control.closest(".field-group");
    if (!group) {
      problems.push(`control outside the field component: ${where}`);
      continue;
    }
    if (control.parentElement !== group)
      problems.push(`control is not a direct field child: ${where}`);
    const head = group.querySelector(":scope > .field-head");
    const caption = head && head.querySelector(":scope > label.field");
    if (!head || !caption)
      problems.push(`field has no caption row: ${where}`);
    else if (caption.getAttribute("for") !== control.id)
      problems.push(
        `caption for=${caption.getAttribute("for")} does not name ${control.id} at ${where}`,
      );
    const hints = [...group.querySelectorAll(":scope > .field-hint")];
    if (hints.length > 1)
      problems.push(`field shows ${hints.length} hints: ${where}`);
    if (hints.length === 1 && hints[0].getBoundingClientRect().width > 641)
      problems.push(`hint wider than 640 px: ${where}`);
    const rect = control.getBoundingClientRect();
    const type = (control.type || control.tagName).toLowerCase();
    if (type === "number" && rect.width > 160.5)
      problems.push(`number field ${Math.round(rect.width)} px wide: ${where}`);
    else if (type !== "number" && rect.width > 640.5)
      problems.push(`text field ${Math.round(rect.width)} px wide: ${where}`);
  }
  for (const caption of document.querySelectorAll("label.field")) {
    if (visible(caption) && !caption.closest(".field-head"))
      problems.push(`field caption outside the component: ${caption.textContent.trim().slice(0, 40)}`);
  }
  for (const trigger of document.querySelectorAll(".context-help-trigger")) {
    if (trigger.closest(".context-help-popover")) continue;
    const box = visible(trigger);
    if (!box) continue;
    const aria = trigger.getAttribute("aria-label");
    if (trigger.closest("label"))
      problems.push(`help button sits inside a label: ${aria}`);
    for (const control of controls) {
      if (control.contains(trigger) || trigger.contains(control)) continue;
      if (trigger.closest("dialog") !== control.closest("dialog")) continue;
      const elseBox = visible(control);
      if (!elseBox) continue;
      const overlapX =
        Math.min(box.right, elseBox.right) - Math.max(box.left, elseBox.left);
      const overlapY =
        Math.min(box.bottom, elseBox.bottom) - Math.max(box.top, elseBox.top);
      if (overlapX > 0.5 && overlapY > 0.5)
        problems.push(
          `help button covers ${label(control)}[${control.getAttribute("name") || ""}]: ${aria}`,
        );
    }
    const head = trigger.closest(".field-head");
    if (head) {
      const caption = head.querySelector(":scope > label.field");
      if (caption) {
        const captionBox = caption.getBoundingClientRect();
        const gap = box.left - captionBox.right;
        const centre =
          Math.abs((box.top + box.bottom) / 2 - (captionBox.top + captionBox.bottom) / 2);
        if (gap < -1 || gap > 24 || centre > 8)
          problems.push(
            `help button is not beside its caption (gap ${Math.round(gap)}, dy ${Math.round(centre)}): ${aria}`,
          );
      }
    } else if (
      trigger.parentElement.classList.contains("context-help-field-host") &&
      !trigger.parentElement.classList.contains("context-help-check-host")
    ) {
      problems.push(`field help button still uses the old wrapper: ${aria}`);
    }
  }
  for (const form of document.querySelectorAll("form")) {
    if (!visible(form)) continue;
    const actions = form.querySelectorAll(":scope > .form-actions");
    if (actions.length > 1)
      problems.push(`form has ${actions.length} action bars: ${label(form)}`);
    if (actions.length === 1 && actions[0] !== form.lastElementChild)
      problems.push(
        `form actions are not the last block: ${label(form)} last=${label(form.lastElementChild)}`,
      );
    const submit = form.querySelector('button[type="submit"]');
    if (
      submit &&
      !(form.lastElementChild && form.lastElementChild.contains(submit))
    )
      problems.push(
        `submit control is not in the last form block: ${label(form)}`,
      );
  }
  return { checked, problems };
}

function navSteps() {
  const nav = document.querySelector(".policy-editor-nav");
  if (!nav) return null;
  return [...nav.querySelectorAll("button")].map((button) => {
    const box = button.getBoundingClientRect();
    const number = button.querySelector("span").getBoundingClientRect();
    const text = [...button.childNodes].find(
      (node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim(),
    );
    const range = document.createRange();
    range.selectNode(text);
    const rects = [...range.getClientRects()].map((r) => Math.round(r.left));
    return {
      buttonLeft: Math.round(box.left),
      numberLeft: Math.round(number.left),
      numberWidth: Math.round(number.width),
      textLeft: Math.round(number.right + 12),
      rectLefts: rects,
      justify: getComputedStyle(button).justifyContent,
      align: getComputedStyle(button).textAlign,
    };
  });
}

function checkboxColours(selector) {
  const control = document.querySelector(selector);
  const label = control && control.closest(".check");
  if (!label) return null;
  const parse = (value) => {
    const m = value.match(/rgba?\(([^)]+)\)/);
    if (!m) return null;
    const parts = m[1].split(",").map((n) => Number(n.trim()));
    return { r: parts[0], g: parts[1], b: parts[2], a: parts[3] ?? 1 };
  };
  let node = label;
  let background = null;
  while (node) {
    const colour = parse(getComputedStyle(node).backgroundColor);
    if (colour && colour.a === 1) {
      background = colour;
      break;
    }
    node = node.parentElement;
  }
  return { fg: parse(getComputedStyle(label).color), bg: background };
}

function luminance({ r, g, b }) {
  const channel = (value) => {
    const c = value / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

function contrast({ fg, bg }) {
  if (!fg || !bg) return 0;
  const one = luminance(fg);
  const two = luminance(bg);
  return (Math.max(one, two) + 0.05) / (Math.min(one, two) + 0.05);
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
    let savePayload = null;
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const p = "/api" + url.pathname.slice(4);
      if (p === "/api/log-settings" && request.method() === "PUT") {
        savePayload = request.postDataJSON();
        return route.fulfill({ json: fixtures["/api/log-settings"] });
      }
      let json = fixtures[p + (url.search || "")];
      if (json === undefined) json = fixtures[p];
      if (json === undefined) json = [];
      await route.fulfill({ json });
    });
    await page.goto(base + "/");
    await page.locator("#view .dashboard-panel").first().waitFor({ state: "attached", timeout: 15000 });
    await page.waitForTimeout(500);
    for (const theme of ["light", "dark"]) {
      for (const viewport of [
        { width: 1440, height: 1000 },
        { width: 390, height: 844 },
      ]) {
        await page.setViewportSize(viewport);
        for (const route of FIELD_ROUTES) {
          await page.goto(base + "/#" + route);
          await page.waitForTimeout(700);
          await page.evaluate((t) => {
            document.documentElement.dataset.theme = t;
          }, theme);
          const where = `${route} ${viewport.width}px ${theme}`;
          const result = await page.evaluate(auditFields);
          for (const problem of result.problems)
            failures.push(`${where}: ${problem}`);
        }
      }
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });
    // Dialogs use the same component.
    const dialogs = [
      ["applications", "Add application", "#site-form"],
      ["certificates", "Upload PEM", "#upload-form"],
      ["ai", "Create API key", "#agent-key-form"],
    ];
    for (const [route, buttonName, formId] of dialogs) {
      await page.goto(base + "/#" + route);
      await page.waitForTimeout(700);
      await page
        .getByRole("button", { name: buttonName, exact: true })
        .first()
        .click();
      await page.locator(formId).waitFor({ state: "visible" });
      await page.waitForTimeout(250);
      const result = await page.evaluate(auditFields);
      for (const problem of result.problems)
        failures.push(`dialog ${buttonName}: ${problem}`);
      await page.keyboard.press("Escape");
      await page.locator(formId).waitFor({ state: "hidden" });
      await page.waitForTimeout(250);
    }
    // The application dialog's disabled redirect checkbox keeps 4.5:1.
    await page.goto(base + "/#applications");
    await page.waitForTimeout(700);
    await page
      .getByRole("button", { name: "Add application", exact: true })
      .first()
      .click();
    await page.locator("#site-form").waitFor({ state: "visible" });
    for (const theme of ["light", "dark"]) {
      await page.evaluate((t) => {
        document.documentElement.dataset.theme = t;
      }, theme);
      const colours = await page.evaluate(
        checkboxColours,
        '#site-form input[name="redirect_https"]',
      );
      assert.ok(colours, "disabled redirect checkbox is rendered");
      assert.ok(
        contrast(colours) >= 4.5,
        `disabled checkbox label contrast ${contrast(colours).toFixed(2)}:1 in ${theme}`,
      );
    }
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });
    await page
      .locator("#site-form")
      .getByRole("button", { name: "Cancel", exact: true })
      .click();
    await page.waitForTimeout(300);
    // System log retention hides the hours box until Custom is chosen.
    await page.goto(base + "/#system");
    await page.locator("#log-settings-form").waitFor({ state: "visible" });
    await page.waitForTimeout(500);
    const form = page.locator("#log-settings-form");
    const traffic = form.getByLabel("Traffic log retention", { exact: true });
    const audit = form.getByLabel("Administrative audit retention", {
      exact: true,
    });
    const trafficHours = form.getByLabel("Retention hours", { exact: true });
    const auditHours = form.getByLabel("Audit retention hours", {
      exact: true,
    });
    // Filled fixture: traffic is custom (336 hours), audit is a preset.
    assert.equal(await traffic.inputValue(), "custom");
    assert.equal(await trafficHours.isVisible(), true);
    assert.equal(
      await trafficHours.evaluate((el) => !el.closest(".field-group").hidden),
      true,
    );
    assert.equal(await audit.inputValue(), "720");
    assert.equal(await auditHours.isVisible(), false);
    await traffic.selectOption("24");
    assert.equal(await trafficHours.isVisible(), false);
    assert.equal(await trafficHours.inputValue(), "24");
    assert.equal(
      await trafficHours.evaluate((el) => el.disabled),
      true,
      "hidden hours box is disabled",
    );
    await audit.selectOption("custom");
    assert.equal(await auditHours.isVisible(), true);
    await auditHours.fill("900");
    await traffic.selectOption("custom");
    await trafficHours.fill("49");
    assert.equal(await trafficHours.inputValue(), "49");
    savePayload = null;
    await form.getByRole("button", { name: "Save log retention", exact: true }).click();
    await page.waitForTimeout(500);
    assert.deepEqual(savePayload, {
      retention_hours: 49,
      audit_retention_hours: 900,
      revision: 4,
    });
    await traffic.selectOption("24");
    await form.getByRole("button", { name: "Save log retention", exact: true }).click();
    await page.waitForTimeout(500);
    assert.deepEqual(
      { retention_hours: savePayload.retention_hours, audit_retention_hours: savePayload.audit_retention_hours },
      { retention_hours: 24, audit_retention_hours: 720 },
      "a preset saves its own value while the hidden hours box stays disabled",
    );
    const actionsLast = await form.evaluate((el) => {
      const actions = el.querySelectorAll(":scope > .form-actions");
      return actions.length === 1 && actions[0] === el.lastElementChild;
    });
    assert.equal(actionsLast, true, "log retention actions close the form");
    // The policy editor steps are left-aligned with aligned numbers.
    await page.goto(base + "/#policies");
    await page.waitForTimeout(700);
    await page
      .getByRole("button", { name: "Create policy", exact: true })
      .click();
    await page.locator("#policy-form").waitFor({ state: "visible" });
    await page.waitForTimeout(600);
    const capacityText = await page
      .locator("#policy-form [data-policy-capacity]")
      .first()
      .textContent();
    assert.ok(
      capacityText && !/NaN|undefined/.test(capacityText),
      `capacity hint renders from the API fields: ${capacityText}`,
    );
    for (const viewport of [
      { width: 1440, height: 1000 },
      { width: 390, height: 844 },
    ]) {
      await page.setViewportSize(viewport);
      await page.waitForTimeout(250);
      const steps = await page.evaluate(navSteps);
      assert.ok(steps && steps.length > 1, "policy editor steps rendered");
      assert.equal(
        new Set(steps.map((step) => step.numberLeft - step.buttonLeft)).size,
        1,
        `step numbers share one left offset at ${viewport.width}px`,
      );
      assert.equal(
        new Set(steps.map((step) => step.numberWidth)).size,
        1,
        `step numbers share one width at ${viewport.width}px`,
      );
      for (const step of steps) {
        assert.notEqual(step.justify, "center");
        assert.notEqual(step.align, "center");
        assert.equal(
          step.rectLefts.every((left) => left === step.textLeft),
          true,
          `step name starts after its number at ${viewport.width}px: ${JSON.stringify(step)}`,
        );
      }
      const result = await page.evaluate(auditFields);
      for (const problem of result.problems)
        failures.push(`policy editor ${viewport.width}px: ${problem}`);
    }
    await page
      .locator("#policy-form")
      .getByRole("button", { name: "Cancel", exact: true })
      .click();
    await page.waitForFunction(() => location.hash === "#policies");
    // The setup page uses the same component.
    const authPage = await browser.newPage({
      viewport: { width: 1440, height: 900 },
      reducedMotion: "reduce",
    });
    await authPage.route("**/api/**", async (route) => {
      const pathname = new URL(route.request().url()).pathname;
      if (pathname === "/api/setup")
        return route.fulfill({ json: { setup_required: true } });
      await route.fulfill({ json: [] });
    });
    await authPage.goto(base + "/");
    await authPage.locator("#auth-form").waitFor({ state: "visible" });
    await authPage.waitForTimeout(300);
    const setupResult = await authPage.evaluate(auditFields);
    for (const problem of setupResult.problems)
      failures.push(`setup page: ${problem}`);
    assert.ok(setupResult.checked >= 3, "setup page fields audited");
    await authPage.close();
    for (const error of errors) failures.push("page error: " + error);
    assert.deepEqual(failures, [], "dashboard field layout failures:\n" + failures.join("\n"));
    console.log(
      "PASS: every page and dialog renders the shared field component; help buttons sit beside captions and never cover controls; number fields stay short and text stops at 640 px; form actions close their form; the log-retention hours box appears only for Custom; policy editor steps align; disabled checkbox labels keep 4.5:1; no route scrolls sideways at 1440 or 390 px; the capacity hint renders from the API fields.",
    );
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => {
  console.error(e.stack || e);
  process.exit(1);
});
