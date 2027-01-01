/* aegis-browser-suite: {"skip": "manual task-flow audit tool, not part of the CI browser suites"} */
/* Dashboard task-flow audit walker (issue #248, stage 1).
 *
 * Manual tool — NOT part of the CI browser suites (tests/browser_suites.py
 * runs the self-registering `*-ui.cjs` suites). Use it to re-record the six operator jobs end to end
 * against the built bundle with a stubbed management API:
 *
 *   make dashboard                        (so internal/app/assets is current)
 *   cd tests && NODE_PATH=$PWD/node_modules \
 *     BROWSER_EXECUTABLE=/opt/brave-bin/brave \
 *     WALK_OUT=/tmp/aegis-dashboard-walk node dashboard-walk.cjs
 *
 * Outputs under WALK_OUT (default /tmp/aegis-dashboard-walk):
 *   shots/NN-*.png   full-page screenshot of every step
 *   walk.json        per-page API calls, unknown endpoints, console errors
 *   focus-order.json first 22 Tab stops on the landing page
 *   job*.txt         innerText dumps of key dialogs/pages
 *
 * The fixtures encode the response shapes the dashboard expects; when a
 * management API shape changes, this walker is a fast way to find which page
 * breaks. All example data uses RFC 2606/5737 reserved names and addresses.
 */
const { chromium } = require("playwright");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const repo = path.join(__dirname, "..");
const OUT = process.env.WALK_OUT || "/tmp/aegis-dashboard-walk";
const SHOTS = path.join(OUT, "shots");
fs.mkdirSync(SHOTS, { recursive: true });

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
const protectionStatus = {
  state: "protected",
  reason: "Request inspection blocks attacks for every client.",
  scopes: [{ addresses: [], level: "protected", reason: "Request inspection blocks attacks for every client.", policies: [sitePolicySummary] }],
};
const sites = [
  { id: 2, name: "Portal", hostnames: ["portal.example.com"], upstream: "http://10.0.0.10:8080", enabled: true, certificate_id: 1, redirect_https: true, preserve_host: true, protection, policies: [sitePolicySummary], protection_status: protectionStatus, headers: { response_set: {}, response_remove: [], request_set: {} } },
  { id: 3, name: "Admin", hostnames: ["admin.example.com"], upstream: "http://10.0.0.11:8080", enabled: true, certificate_id: 1, redirect_https: true, preserve_host: false, protection, policies: [sitePolicySummary], protection_status: protectionStatus, headers: { response_set: {}, response_remove: [], request_set: {} } },
  { id: 4, name: "Payments API", hostnames: ["api.example.com"], upstream: "http://10.0.0.12:8080", enabled: true, certificate_id: 1, redirect_https: true, preserve_host: true, protection, policies: [sitePolicySummary], protection_status: protectionStatus, headers: { response_set: {}, response_remove: [], request_set: {} } },
];
const fixtureCertificate = {
  id: 1, name: "Fixture certificate", origin: "upload", domains: ["portal.example.com", "admin.example.com", "api.example.com"],
  issuer: "Fixture CA", not_before: "2020-01-01T00:00:00Z", not_after: "2099-01-01T00:00:00Z", validity: "valid", assigned_sites: [],
};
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
  "/api/login/sso": { enabled: false },
  "/api/setup": { setup_required: false },
  "/api/me": { username: "operator", csrf: "fixture" },
  "/api/status": { database_available: true, configuration_version: 41, management_plaintext_non_loopback: false },
  "/api/sites": sites,
  "/api/certificates": [fixtureCertificate], "/api/acme/accounts": [], "/api/acme/jobs": [], "/api/dns/credentials": [],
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
  "/api/alert-setup": { default_rule_offer: false, default_rule: { name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 4, window_minutes: 5, cooldown_minutes: 15, channel_ids: [] }, certificate_rules_offer: false, certificate_rules: [] },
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
  "/api/application-declarations/2": { revision: 1, declarations: [] },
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
      accessRow(35, { site_id: 3, peer: "198.51.100.21", path: "/admin", country: "US" }),
      accessRow(36, { peer: "198.51.100.22", path: "/search", country: "BR" }),
      accessRow(37, { site_id: 4, peer: "198.51.100.23", path: "/v1/charge", country: "DE" }),
      accessRow(38, { peer: "198.51.100.24", path: "/index.html", country: "US" }),
      accessRow(39, { peer: "198.51.100.25", status: 403, blocked: true, response_source: "waf", signals: ["bot_challenge_required"], bot: { decision: "challenge" } }),
      accessRow(40, { site_id: 3, peer: "198.51.100.26", status: 200, country: "US" }),
    ],
    protection_totals: { protected: 3, watching: 0, partial: 0, unprotected: 0, off: 0 },
    application_statuses: sites.map((s) => ({ site_id: s.id, name: s.name, protection_status: protectionStatus })),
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

const apiLog = {};
const unknown = new Set();
const consoleErrors = [];

(async () => {
  const server = http.createServer((req, res) => {
    const file = path.join(repo, "internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]));
    if (!fs.existsSync(file)) return res.writeHead(404).end();
    res.setHeader("Content-Type",
      file.endsWith(".js") ? "application/javascript" : file.endsWith(".css") ? "text/css" : "text/html");
    res.end(fs.readFileSync(file));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  let label = "boot";
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE || "/opt/brave-bin/brave",
      headless: true, args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, reducedMotion: "reduce" });
    page.on("pageerror", (e) => consoleErrors.push(label + " pageerror: " + e.message.slice(0, 200)));
    page.on("console", (m) => { if (m.type() === "error") consoleErrors.push(label + " console: " + m.text().slice(0, 200)); });
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const p = "/api" + url.pathname.slice(4);
      (apiLog[label] ||= []).push(p + (url.search || ""));
      let json = fixtures[p];
      if (json === undefined) { unknown.add(p); json = []; }
      await route.fulfill({ json });
    });
    const shot = (name) => page.screenshot({ path: path.join(SHOTS, name + ".png"), fullPage: true });
    const shotEl = async (sel, name) => {
      try { const el = page.locator(sel).first(); await el.waitFor({ timeout: 2500 }); await el.screenshot({ path: path.join(SHOTS, name + ".png") }); }
      catch (e) { fs.appendFileSync(path.join(OUT, "failures.log"), `shotEl ${name}: ${e.message.split("\n")[0]}\n`); }
    };
    const goto = async (hash, name) => {
      label = name || hash;
      await page.goto(base + "/#" + hash);
      await page.waitForTimeout(800);
    };
    const body = () => page.evaluate(() => document.body.innerText.slice(0, 4000));

    // Landing / job 6 health: health verdict first, shared panel rows, eight
    // recent rows and a link to the full list, short unselected cost hint.
    label = "dashboard";
    await page.goto(base + "/");
    await page.waitForTimeout(1500);
    await shot("01-landing-dashboard");
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.waitForTimeout(300);
    const overview = await page.evaluate(() => ({
      docHeight: document.documentElement.scrollHeight,
      health: document.querySelector(".health-verdict")?.getAttribute("data-health"),
      recentRows: document.querySelectorAll(".dashboard-recent tbody tr").length,
      recentLink: document.querySelector(".dashboard-recent a.text-button")?.getAttribute("href"),
      costPanel: [...document.querySelectorAll(".dashboard-panel h2")].some((h) => h.textContent === "Cost of protection"),
    }));
    await page.setViewportSize({ width: 1440, height: 1000 });

    // Focus order probe
    const focusSeq = [];
    await page.keyboard.press("Home");
    for (let i = 0; i < 22; i++) {
      await page.keyboard.press("Tab");
      focusSeq.push(await page.evaluate(() => {
        const el = document.activeElement;
        return el ? (el.getAttribute("aria-label") || el.textContent || el.tagName).trim().slice(0, 40) : "(none)";
      }));
    }

    // Job 2: why was this blocked
    label = "job2-dashboard";
    try { await page.getByText("SQL Injection Attack Detected").first().waitFor({ timeout: 4000 }); } catch {}
    await shot("02-dashboard-recent");
    try {
      await page.locator('[data-action="request-details"]').first().click({ timeout: 4000 });
      await page.locator(".request-detail").waitFor({ timeout: 4000 });
      await page.waitForTimeout(600);
      label = "job2-details";
      await shot("03-request-details");
      try { await page.locator("#view").first().screenshot({ path: path.join(SHOTS, "03b-request-dialog.png") }); } catch {}
      fs.writeFileSync(path.join(OUT, "job2-details.txt"), await page.evaluate(() => document.querySelector("#view")?.innerText.slice(0, 5000) || ""));
      // Job 3 entry: Draft exception from the match row
      try {
        await page.locator('[data-request-rule]').first().click({ timeout: 3000 });
        await page.waitForTimeout(900);
        label = "job3-seeded-exception";
        await shot("04-draft-exception-seeded");
        fs.writeFileSync(path.join(OUT, "job3-seed.txt"), await body());
      } catch (e) { fs.appendFileSync(path.join(OUT, "failures.log"), "job3 seed: " + e.message.split("\n")[0] + "\n"); }
    } catch (e) { fs.appendFileSync(path.join(OUT, "failures.log"), "job2 details: " + e.message.split("\n")[0] + "\n"); }

    // Job 2b: Activity investigation
    await goto("activity", "job2-activity");
    await shot("05-activity");

    // Job 1: add application
    await goto("applications", "job1-list");
    await shot("06-applications");
    try {
      await page.locator('[data-action="new-site"]').first().click({ timeout: 4000 });
      await page.waitForTimeout(700);
      label = "job1-form";
      await shot("07-add-application-form");
      fs.writeFileSync(path.join(OUT, "job1-form.txt"), await body());
      await page.keyboard.press("Escape");
      await page.waitForTimeout(300);
    } catch (e) { fs.appendFileSync(path.join(OUT, "failures.log"), "job1 form: " + e.message.split("\n")[0] + "\n"); }
    await goto("applications/2", "job1-detail");
    await shot("08-application-detail");
    fs.writeFileSync(path.join(OUT, "job1-detail.txt"), await body());

    // Job 3: policy editor, exceptions section
    await goto("policies", "job3-list");
    await shot("09-policies");
    try {
      await page.locator('[data-action="edit-policy"]').first().click({ timeout: 4000 });
      await page.locator("#policy-form").waitFor({ timeout: 4000 });
      await page.waitForTimeout(600);
      label = "job3-editor";
      await shot("10-policy-editor-full");
      await shotEl('fieldset:has-text("Access & location"), details:has-text("Access"), section:has-text("Access & location")', "11-policy-access-location");
      fs.writeFileSync(path.join(OUT, "job3-editor.txt"), await body());
    } catch (e) { fs.appendFileSync(path.join(OUT, "failures.log"), "job3 editor: " + e.message.split("\n")[0] + "\n"); }

    // Job 4: internal/VPN vs external — address objects + policy assignments
    await goto("address-objects", "job4-objects");
    await shot("12-address-objects");

    // Job 5: agent changes: audit + history + agent access
    await goto("activity/audit", "job5-audit");
    await shot("13-audit-agent-changes");
    await goto("policies", "job5-list");
    try {
      await page.locator('[aria-label="Protection policies"] [data-row-menu]').first().click({ timeout: 4000 });
      await page.locator('[data-action="policy-history"]').first().click({ timeout: 4000 });
      await page.waitForTimeout(700);
      label = "job5-history";
      await shot("14-policy-history");
      fs.writeFileSync(path.join(OUT, "job5-history.txt"), await body());
    } catch (e) { fs.appendFileSync(path.join(OUT, "failures.log"), "job5 history: " + e.message.split("\n")[0] + "\n"); }
    await goto("ai", "job5-agent-access");
    await shot("15-agent-access");
    fs.writeFileSync(path.join(OUT, "job5-agent-access.txt"), await body());

    // Job 6: system grouped into logging, shared counters, backup and monitoring.
    await goto("system", "job6-system");
    await shot("16-system");
    fs.writeFileSync(path.join(OUT, "job6-system.txt"), await body());
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.waitForTimeout(250);
    const overviewSystem = await page.evaluate(() => ({
      docHeight: document.documentElement.scrollHeight,
      statusGrid: document.querySelectorAll(".status-grid > div").length,
      groups: [...document.querySelectorAll("#view h2")].map((h) => h.textContent),
    }));
    await page.setViewportSize({ width: 1440, height: 1000 });

    // Themes + responsive + empty
    await goto("dashboard", "dark");
    try {
      await page.getByRole("button", { name: /dark mode|theme/i }).first().click({ timeout: 3000 });
      await page.waitForTimeout(500);
    } catch {}
    await shot("17-dashboard-dark");
    await page.setViewportSize({ width: 390, height: 844 });
    await goto("dashboard", "mobile");
    await shot("18-dashboard-mobile");
    await page.setViewportSize({ width: 1440, height: 1000 });
    // The fixture changes outside the app: reload after the hash move so the
    // page starts with an empty shared read store and reads the empty list.
    fixtures["/api/sites"] = [];
    await goto("applications", "empty");
    await page.reload();
    await page.waitForTimeout(800);
    await shot("19-applications-empty");

    fs.writeFileSync(path.join(OUT, "overview.json"), JSON.stringify({ dashboard: overview, system: overviewSystem }, null, 1));
    fs.writeFileSync(path.join(OUT, "focus-order.json"), JSON.stringify(focusSeq, null, 1));
    fs.writeFileSync(path.join(OUT, "walk.json"), JSON.stringify({
      apiCallsPerPage: Object.fromEntries(Object.entries(apiLog).map(([k, v]) => [k, { count: v.length, calls: v }])),
      unknownEndpoints: [...unknown],
      consoleErrors,
    }, null, 1));
    console.log("walker done. shots:", fs.readdirSync(SHOTS).length, "unknown:", [...unknown], "errors:", consoleErrors.length);
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => { console.error(e); process.exit(1); });
