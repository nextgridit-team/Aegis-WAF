/* aegis-browser-suite: {"name": "wording"} */
/* Dashboard wording suite (issue #473): production bundle, stubbed API.

   Checks that API values reach the screen as plain words with the raw value
   kept where it is copied or filtered, that counts are plural-correct, that
   an expired certificate says when it expired, that the dashboard says
   application instead of site, and that page notes are one sentence with a
   link to the help topic that holds the technical text.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/dashboard-wording-ui.cjs
*/
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");

const repo = path.join(__dirname, "..");
const now = new Date().toISOString();
const daysFromNow = (days) => new Date(Date.now() + days * 86400000).toISOString();
const hoursFromNow = (hours) => new Date(Date.now() + hours * 3600000).toISOString();

const policySpec = {
  name: "External traffic baseline",
  description: "Shared protection for public applications",
  mode: "block",
  flood_enabled: true,
  bot_enabled: true,
  block_empty_user_agent: false,
  requests_per_second: 20,
  burst: 60,
  site_requests_per_second: 200,
  site_burst: 600,
  endpoint_rates: [{ path_pattern: "/login", match: "prefix", requests_per_second: 5, burst: 9, scope: "site-wide" }],
  deception: { traps: [], decoy_response: "not_found", decoy_content: "" },
  bot_challenge: { enabled: false, score_threshold: 65, clearance_minutes: 30, risk_requests_per_second: 30, risk_burst: 90 },
  client_risk: {
    mode: "observe",
    weights: { managed_rule_hit: 4, scanner_path: 2, upstream_4xx: 1, challenge_failure: 9, rate_denial: 3, trap_path: 8, canary_trip: 100 },
    half_life_s: 3600,
    thresholds: { log: 12, challenge: 30, block: 60, long_block: 120 },
    block_minutes: 20,
    escalation_factor: 3,
  },
  managed_signatures: {
    set_id: "crs-fixture", mode: "block", paranoia_level: 2, inbound_threshold: 7, outbound_threshold: 6,
    body_limit_bytes: 65600, body_limit_action: "process_partial", argument_limit: 1000,
    response_mode: "off", response_body_limit_bytes: 50000, response_body_limit_action: "process_partial",
    excluded_rule_ids: [], application_presets: [], detection_pack: true, scoped_exclusions: [],
  },
  network_access: {
    block_addresses: { object_ids: [], group_ids: [] },
    allow_addresses: { object_ids: [], group_ids: [] },
    block_cidrs: [], allow_cidrs: [], allow_scope: "geo",
    geo_mode: "off", geo_strategy: "block_selected", countries: [], unknown_country: "allow",
  },
  community_mitigations: { enabled: false, mode: "block", update_mode: "follow_official", rules: [] },
  groups: [{ name: "Legacy export guard", path_prefix: "/legacy", methods: ["GET"], rules: [{ rule_id: 44, spec: { name: "Block /legacy/export" } }] }],
};
const policy = {
  id: 7,
  revision: 12,
  spec: policySpec,
  applications: [{ site_id: 1, source_cidrs: [], priority: 10000 }],
};
const sitePolicySummary = { id: 7, name: "External traffic baseline", mode: "block", revision: 12, priority: 10000, source_cidrs: [] };
const protection = {
  mode: "observe", bot_mode: "observe", requests_per_second: 20, burst: 60,
  site_requests_per_second: 1000, site_burst: 2000,
  trusted_proxies: [], flood_exempt_cidrs: [], bot_exempt_cidrs: [],
};
const sites = [
  {
    id: 1, name: "Portal", hostnames: ["portal.example.com"], upstream: "http://10.0.0.10:8080",
    enabled: true, certificate_id: 1, redirect_https: true, preserve_host: true,
    protection, traffic_profile: "web", policies: [sitePolicySummary],
    headers: { response_set: {}, response_remove: [], request_set: {} },
    protection_status: {
      state: "watching",
      reason: "Request inspection records matches and allows traffic.",
      scopes: [{ addresses: [], level: "watching", reason: "Request inspection is in Observe mode.", policies: [sitePolicySummary] }],
    },
  },
];
const certBase = {
  origin: "acme", domains: ["portal.example.com"], issuer: "Let's Encrypt",
  not_before: "2020-01-01T00:00:00Z", not_after: "2099-01-01T00:00:00Z",
  renewal_source: "default", assigned_sites: [],
};
const certs = [
  { ...certBase, id: 1, name: "Portal certificate", validity: "valid", assigned_sites: [{ id: 1, name: "Portal" }] },
  { ...certBase, id: 2, name: "Unused certificate", validity: "valid", domains: ["unused.example.com"] },
  { ...certBase, id: 3, name: "Expired certificate", validity: "expired", not_after: daysFromNow(-3), domains: ["expired.example.com"] },
  { ...certBase, id: 4, name: "Last day certificate", validity: "valid", not_after: hoursFromNow(8), domains: ["today.example.com"] },
  { ...certBase, id: 5, name: "Future certificate", validity: "not yet valid", not_before: daysFromNow(2), not_after: daysFromNow(90), domains: ["future.example.com"] },
  { ...certBase, id: 6, name: "Mystery certificate", validity: "archived", domains: ["mystery.example.com"] },
];
const accessRow = {
  id: 31, at: now, site_id: 1, method: "POST", status: 403, duration_ms: 6,
  peer: "203.0.113.44", blocked: true, path: "/search", request_id: "req-31",
  policy_id: 7, policy_name: "External traffic baseline", policy_revision: 12,
  country: "BR", signals: ["managed_signature"],
  rule_results: [{ rule_id: 44, action: "block", result: "not_matched" }],
  protection_exemptions: ["http_flood"],
  managed_signatures: {
    set_id: "crs-fixture", version: "4.30.0", mode: "block", rule_ids: [942100],
    matched_count: 1, inspection: "partial", response_mode: "block", response_inspection: "match",
  },
};
const requestDetail = {
  event: {
    ...accessRow,
    protection_exemptions: ["http_flood"],
    network_access: { decision: "cidr_allow", mode: "observe", cidr: "198.51.100.0/24", allow_scope: "geo" },
    bot: { decision: "challenge", score: 82, threshold: 65, reasons: ["missing_accept_header"] },
  },
  application: { name: "Portal", current_hostnames: ["portal.example.com"] },
  policy_snapshot: null,
  custom_rules: [
    { rule_id: 44, name: "Block /legacy/export", action: "block", result: "not_matched", group: "Legacy export guard", definition_source: "current_library", definition: { match: { path: "/legacy/export" } } },
    { rule_id: 45, name: "Mystery rule", action: "mystery_action", result: "some_state", definition_source: "current_library" },
  ],
  managed_rules: [],
  managed_metadata: "available",
  evidence_state: "not_captured",
  evidence_expires_at: null,
  evidence: null,
};
const dashboardReport = {
  minutes: 15, site_id: 0, connections: 3, inflight: 1, reporting_replicas: 1,
  geo_updated_at: now, dropped_logs: 0, at: now,
  geo_sources: [
    { kind: "country", enabled: true, auto_sync: true, status: "ready", error: "", updated_at: now, next_sync: null },
    { kind: "city", enabled: true, auto_sync: false, status: "queued", error: "", updated_at: null, next_sync: now },
    { kind: "other", enabled: true, auto_sync: false, status: "odd_state", error: "", updated_at: null, next_sync: null },
  ],
  totals: { requests: 120, blocked: 4, flagged: 2, exempt: 0, errors: 0, rps: 1.5, clients: 12, mean_duration_ms: 18 },
  series: [], countries: [], statuses: [], response_statuses: [], signals: [],
  recent: [accessRow],
  systems: [],
  protection_totals: { protected: 0, watching: 1, partial: 0, unprotected: 0, off: 0 },
  application_statuses: sites.map((s) => ({ site_id: s.id, name: s.name, protection_status: s.protection_status })),
};
const emergencyRules = [
  { id: 1, site_id: 1, rule_id: 44, rule_name: "Virtual patch", rule_action: "block", reason: "Virtual patch while the CVE is unpatched", created_by: "operator", created_at: now, expires_at: hoursFromNow(1), permanent: false, status: "active", remaining_seconds: 300, warning: false },
  { id: 2, site_id: 1, rule_id: 46, rule_name: "Cancelled patch", rule_action: "observe", reason: "Live attack campaign", created_by: "operator", created_at: now, cancelled_at: now, cancelled_by: "operator", expires_at: hoursFromNow(1), permanent: false, status: "cancelled", remaining_seconds: 0, warning: false },
];
const temporaryBlocks = [
  { id: 1, site_id: 1, source_cidrs: ["203.0.113.44"], path_prefix: "", reason: "Live attack from scanner", created_by: "operator", created_at: now, expires_at: hoursFromNow(1), status: "active", remaining_seconds: 900 },
  { id: 2, site_id: 1, source_cidrs: [], path_prefix: "/login", reason: "Credential stuffing wave", created_by: "operator", created_at: now, expires_at: hoursFromNow(-1), cancelled_at: now, cancelled_by: "operator", status: "cancelled", remaining_seconds: 0 },
];
const ruleBase = {
  schema_version: 1, name: "Legacy export guard", scope: { site_id: 1, path_prefix: "/legacy" },
  all: [{ field: "path", op: "equals", value: "/legacy/export" }], action: "block", ttl_seconds: 3600,
};
const rules = [
  { id: 41, site_id: 1, spec: { ...ruleBase, name: "Blocking rule", action: "block" }, enabled: true, expires_at: hoursFromNow(1), revision: 2, status: "block" },
  { id: 42, site_id: 1, spec: { ...ruleBase, name: "Allowed rule", action: "allow" }, enabled: true, expires_at: hoursFromNow(1), revision: 1, status: "allow" },
  { id: 43, site_id: 1, spec: { ...ruleBase, name: "Draft rule", action: "observe" }, enabled: false, expires_at: null, revision: 1, status: "draft" },
  { id: 44, site_id: 1, spec: { ...ruleBase, name: "Expired rule", action: "block" }, enabled: true, expires_at: hoursFromNow(-1), revision: 1, status: "expired" },
  { id: 45, site_id: 1, spec: { ...ruleBase, name: "Disabled rule", action: "observe" }, enabled: false, expires_at: hoursFromNow(1), revision: 1, status: "disabled" },
  { id: 46, site_id: 1, spec: { ...ruleBase, name: "Mystery rule", action: "observe" }, enabled: true, expires_at: hoursFromNow(1), revision: 1, status: "paused" },
];
const auditRows = [
  { id: 91, at: now, actor: "operator", action: "policy.saved", resource: "policy:7 revision 12" },
  { id: 90, at: now, actor: "operator", action: "rule.updated", resource: "41" },
  { id: 89, at: now, actor: "agent-key:3", action: "agent.simulation_run", resource: "POST /api/policies/7/rollback" },
  { id: 88, at: now, actor: "operator", action: "custom.mystery", resource: "fixture" },
];
const agentKeys = [
  {
    id: 3, name: "nudge", prefix: "ae_live_9f2c",
    scopes: ["read", "evidence", "draft", "enforce", "custom_scope"],
    allowed_addresses: { object_ids: [], group_ids: [] },
    expires_at: "2027-06-01T00:00:00Z", revoked_at: null,
  },
];
const notificationChannels = [
  { id: 1, name: "Ops Slack", provider: "slack", enabled: true, revision: 1, has_config: true },
];
const alertDeliveries = [
  { id: 1, alert_id: 12, channel_id: 1, status: "sent", attempts: 1, error: "", next_attempt: now },
  { id: 2, alert_id: 12, channel_id: 1, status: "pending", attempts: 2, error: "delivery failed; check destination credentials and connectivity", next_attempt: now },
  { id: 3, alert_id: 13, channel_id: 1, status: "failed", attempts: 5, error: "delivery failed; check destination credentials and connectivity", next_attempt: now },
];
const defaultAlertRule = {
  name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 4, window_minutes: 5, cooldown_minutes: 15, channel_ids: [],
};
const trafficSettings = [
  {
    site_id: 1,
    settings: {
      enabled: true, capture_path: true, query_keys: ["q"], header_keys: [], json_body_keys: [],
      sample_every: 1, max_per_minute: 60, retention_hours: 24,
    },
  },
];

const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/login/sso": { enabled: false },
  "/api/me": { username: "wording-test", csrf: "fixture", role: "owner", mfa_enabled: false },
  "/api/status": { configuration_version: 1, database_available: true, management_plaintext_non_loopback: false, propagation_seconds: 2, dropped_access_logs: 0 },
  "/api/sites": sites,
  "/api/certificates": certs,
  "/api/acme/accounts": [],
  "/api/acme/jobs": [],
  "/api/dns/credentials": [],
  "/api/address-objects": [],
  "/api/address-groups": [],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/saved-searches": [],
  "/api/audit": { rows: auditRows, next_cursor: "" },
  "/api/access-logs": { rows: [accessRow], next_cursor: "" },
  "/api/access-logs/31": requestDetail,
  "/api/notification-channels": notificationChannels,
  "/api/alerts": [],
  "/api/alert-rules": [],
  "/api/alert-deliveries": alertDeliveries,
  "/api/alert-setup": { default_rule_offer: false, default_rule: defaultAlertRule, certificate_rules_offer: false, certificate_rules: [] },
  "/api/identity-providers": [],
  "/api/identity-providers/presets": [],
  "/api/application-access": [],
  "/api/application-sessions": [],
  "/api/application-presets": [],
  "/api/policies": [policy],
  "/api/policies/7": policy,
  "/api/policies/7/history": [],
  "/api/temporary-blocks": temporaryBlocks,
  "/api/emergency-rules": emergencyRules,
  "/api/agent-proposals": [],
  "/api/rules": rules,
  "/api/rule-catalog": [],
  "/api/rule-feeds": [],
  "/api/signature-sets": [],
  "/api/signature-sets/catalogue": [],
  "/api/traffic-settings": trafficSettings,
  "/api/traffic-events": [],
  "/api/agent-access": { enabled: false },
  "/api/agent-keys": agentKeys,
  "/api/proposal-suggestions": [],
  "/api/suggestions": [],
  "/api/rate-state": {
    settings: { backend: "memory", address: "redis:6379", username: "", tls: false, timeout_ms: 120 },
    revision: 1, loaded_revision: 1, has_password: false, backend_failures: 0,
  },
  "/api/log-settings": {
    retention_hours: 336, audit_retention_hours: 720, revision: 1,
    last_cleanup_at: null, last_export_at: null, cleanup_error: "", export_error: "",
    access_deleted: 0, audit_deleted: 0, evidence_deleted: 0,
    pending_access_export: false, pending_audit_export: false,
    unexported_access_logs: 0, unexported_audit_events: 0,
    log_storage_bytes: 0, dropped_stdout_logs: 0, dropped_database_logs: 0,
  },
  "/api/policy-capacity": {
    memory_budget: 536870912, estimated_bytes: 314572800, distinct: 1, engines: 1,
    evictions: 0, recompiles: 0,
    community_rules: { limit: 2000, stored: 1, remaining: 1999, per_source_limit: 2000, sources: 1 },
    configurations: [],
  },
  "/api/protection-settings": sites.map((s) => ({ site_id: s.id, settings: protection })),
  "/api/endpoint-costs": { site_id: 0, hours: 1, endpoints: [] },
  "/api/dashboard": dashboardReport,
  "/api/dashboard/regions": null,
};

(async () => {
  const server = http.createServer((req, res) => {
    const file = req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]);
    const target = path.join(repo, "internal/app/assets", file);
    if (!fs.existsSync(target)) return res.writeHead(404).end();
    res.setHeader("Content-Type", file.endsWith(".js") ? "application/javascript" : file.endsWith(".css") ? "text/css" : "text/html");
    res.end(fs.readFileSync(target));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, reducedMotion: "reduce" });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.route("**/api/**", async (route) => {
      const { pathname } = new URL(route.request().url());
      await route.fulfill({ json: pathname in fixtures ? fixtures[pathname] : [] });
    });
    const goto = async (hash, heading) => {
      await page.goto(base + "/#" + hash);
      await page.getByRole("heading", { name: heading, exact: true }).waitFor({ timeout: 15000 });
      await page.waitForFunction(() => !document.querySelector("#view .loading"));
    };
    const sentenceCount = (text) => (text.match(/[.!?]/g) || []).length;

    // 1. Certificates: plain status labels, expired wording, application wording,
    //    one-sentence note with a help link.
    await goto("certificates", "Certificates");
    {
      const list = page.locator("#certificate-list tbody tr");
      const row = (name) => list.filter({ hasText: name });
      const portal = await row("Portal certificate").innerText();
      assert.match(portal, /1 connected application\b/, "certificate shows connected applications");
      assert.doesNotMatch(portal, /connected site/, "certificate row does not say site");
      assert.equal(
        await row("Unused certificate").getByRole("button", { name: "Connect application", exact: true }).count(),
        1,
        "unused valid certificate offers Connect application",
      );
      const expired = row("Expired certificate");
      assert.equal((await expired.locator(".badge").first().innerText()).trim(), "Expired", "expired certificate badge reads Expired");
      const expiredText = await expired.innerText();
      assert.match(expiredText, /Expired on /, "expired certificate says when it expired");
      assert.doesNotMatch(expiredText, /0 days remaining/, "expired certificate does not claim 0 days remaining");
      const expiring = await row("Last day certificate").innerText();
      assert.match(expiring, /Expires today/, "certificate on its last day says Expires today");
      assert.doesNotMatch(expiring, /1 days remaining/, "last-day certificate does not say 1 days remaining");
      assert.equal(
        (await row("Future certificate").locator(".badge").first().innerText()).trim(),
        "Not yet valid",
        "not-yet-valid certificate badge is labelled",
      );
      assert.equal(
        (await row("Mystery certificate").locator(".badge").first().innerText()).trim(),
        "archived",
        "an unknown certificate status is shown as it is",
      );
      const note = page.locator("#view .page-note").first();
      const noteText = await note.innerText();
      assert.equal(await note.locator('a[href="/help.html#acme"]').count(), 1, "certificate page note links to the certificate help topic");
      assert.ok(sentenceCount(noteText) <= 1, `certificate page note is one sentence (${noteText})`);
      assert.doesNotMatch(noteText, /Existing certificates stay active during retries/, "certificate technical text moved to help");
    }

    // 2. Applications: one-sentence note linked to its help topic, and a
    //    watching application says attacks are recorded but not blocked yet.
    await goto("applications", "Applications");
    {
      const watching = page.locator(".watching-only-notice").first();
      await watching.waitFor();
      const watchingText = await watching.innerText();
      assert.match(
        watchingText,
        /Portal is watching only\. Attacks are recorded but not blocked yet\./,
        "the applications list says a watching application does not block attacks yet",
      );
      assert.equal(
        await watching
          .getByRole("button", { name: "Start blocking", exact: true })
          .count(),
        1,
        "the watching notice offers the Start blocking button",
      );
      const note = page.locator("#view .page-note").first();
      const noteText = await note.innerText();
      assert.equal(await note.locator('a[href="/help.html#proxy-host"]').count(), 1, "applications page note links to the application help topic");
      assert.ok(sentenceCount(noteText) <= 1, `applications page note is one sentence (${noteText})`);
      assert.doesNotMatch(noteText, /Routing and protection are separate/, "applications technical text moved to help");
    }

    // 3. Rules: plain status and action labels, one-sentence note linked to the
    //    rules help topic.
    await goto("rules", "Rules");
    {
      const note = page.locator("#view .page-note").first();
      const noteText = await note.innerText();
      assert.equal(await note.locator('a[href="/help.html#signatures"]').count(), 1, "rules page note links to the detection rules help topic");
      assert.ok(sentenceCount(noteText) <= 1, `rules page note is one sentence (${noteText})`);
      assert.doesNotMatch(noteText, /in-memory snapshot/, "rules technical text moved to help");
      const rulesTable = page.getByRole("region", { name: "Rules", exact: true });
      const modeCell = (name) => rulesTable.locator("tbody tr").filter({ hasText: name }).locator("td").nth(2);
      for (const [name, shown, raw] of [
        ["Blocking rule", "Block", "block"],
        ["Allowed rule", "Allowed", "allow"],
        ["Draft rule", "Draft", "draft"],
        ["Expired rule", "Expired", "expired"],
        ["Disabled rule", "Disabled", "disabled"],
        ["Mystery rule", "paused", "paused"],
      ]) {
        const badge = modeCell(name).locator(".badge").first();
        assert.equal((await badge.innerText()).trim(), shown, `${name} status is labelled in plain words`);
        assert.equal(await badge.getAttribute("title"), raw, `${name} keeps the raw status value in its title`);
      }
      const draftRuleRow = rulesTable.locator("tbody tr").filter({ hasText: "Draft rule" });
      await draftRuleRow.locator("[data-row-menu]").click();
      await draftRuleRow.locator('.row-menu [data-action="view-rule"]').click();
      const detailBadge = page.locator("dialog[open] .detail-status .badge").first();
      await detailBadge.waitFor();
      assert.equal((await detailBadge.innerText()).trim(), "Draft", "rule details badge is labelled in plain words");
      assert.equal(await detailBadge.getAttribute("title"), "draft", "rule details badge keeps the raw value in its title");
      await page.locator("dialog[open]").getByRole("button", { name: "Close dialog", exact: true }).click();
      await page.waitForFunction(() => !document.querySelector("dialog[open]"));
    }

    // 4. The help page holds the moved technical text.
    {
      const help = await (await page.request.get(base + "/help.html")).text();
      assert.ok(help.includes("Rules run in Go against an in-memory snapshot. No model runs on the request path. Missing or incomplete inspection data is reported as unknown."), "rules help topic holds the snapshot text");
      assert.ok(help.includes("Routing and protection are separate."), "application help topic holds the routing and protection text");
      assert.ok(help.includes("ACME certificates renew automatically before they expire. Existing certificates stay active during retries."), "certificate help topic holds the renewal text");
      assert.ok(help.includes("Drive the management API through scoped MCP operations: applications, OIDC/LDAP providers, group access, session revocation, routing, certificates, address objects, policies, rules, feeds, Geo, traffic capture, history and rollback."), "agent access help topic holds the moved operational text");
      assert.ok(help.includes("Evaluation runs about every 10 seconds while PostgreSQL is available. Traffic alerts depend on best-effort access logs. History retains 30 days and at most 1000 alerts."), "alert help topic holds the moved operational text");
      assert.ok(help.includes("<h2>Setup code</h2>"), "help glossary names the setup code");
      assert.ok(!help.includes("Bootstrap secret"), "help glossary no longer calls the setup code a bootstrap secret");
    }

    // 5. Policies: plural counts, plain status badges, plain rule action, and an
    //    application-worded scope option whose value stays the API name.
    await goto("policies", "Policies");
    {
      const policies = page.getByRole("region", { name: "Protection policies", exact: true });
      const rowText = await policies.locator("tbody tr").filter({ hasText: "External traffic baseline" }).innerText();
      assert.match(rowText, /1 group · 1 rule\b/, `policy row counts are plural-correct (${rowText})`);
      assert.doesNotMatch(rowText, /1 groups|1 rules/, "no wrong plural in the policy row");

      const emergency = page.getByRole("region", { name: "Emergency rules", exact: true });
      const activeRule = emergency.locator("tbody tr").filter({ hasText: "Virtual patch" });
      assert.equal((await activeRule.locator(".badge").first().innerText()).trim(), "Active", "emergency rule status badge is labelled");
      const activeRuleDetail = await activeRule.locator("td").nth(1).innerText();
      assert.match(activeRuleDetail, /#44\b/, "emergency rule shows its rule number");
      assert.match(activeRuleDetail, /^Blocked$/m, "emergency rule action is labelled on its own line");
      const cancelledRule = emergency.locator("tbody tr").filter({ hasText: "Cancelled patch" });
      assert.equal((await cancelledRule.locator(".badge").first().innerText()).trim(), "Cancelled", "cancelled emergency rule badge is labelled");
      assert.match(await cancelledRule.locator("td").nth(1).innerText(), /^Observed$/m, "cancelled emergency rule action is labelled on its own line");

      const blocks = page.getByRole("region", { name: "Temporary blocks", exact: true });
      const activeBlock = blocks.locator("tbody tr").filter({ hasText: "Live attack from scanner" });
      assert.equal((await activeBlock.locator(".badge").first().innerText()).trim(), "Active", "temporary block status badge is labelled");
      const cancelledBlock = blocks.locator("tbody tr").filter({ hasText: "Credential stuffing wave" });
      assert.equal((await cancelledBlock.locator(".badge").first().innerText()).trim(), "Cancelled", "cancelled temporary block badge is labelled");

      await page.locator('button[data-action="edit-policy"]').first().click();
      await page.waitForFunction(() => /^#policies\/\d+\/edit$/.test(location.hash));
      await page.locator("#view #policy-form #policy-section-basics").waitFor({ timeout: 15000 });
      const scopeOptions = await page.locator("[data-rate-scope] option").evaluateAll((options) =>
        options.map((option) => ({ value: option.value, text: option.textContent.trim() })),
      );
      assert.ok(
        scopeOptions.some((option) => option.value === "site-wide" && option.text === "Application-wide · all clients share this budget"),
        `endpoint scope option says application while keeping the API value (${JSON.stringify(scopeOptions)})`,
      );
      assert.ok(!scopeOptions.some((option) => /Site-wide/.test(option.text)), "endpoint scope option does not say Site-wide");
    }

    // 6. Traffic and System wording says application.
    await goto("traffic", "Traffic");
    {
      const text = await page.locator("#view").innerText();
      assert.match(text, /Choose which fields an application may capture\./, "traffic capture text says application");
      assert.doesNotMatch(text, /fields a site may capture/, "traffic capture text does not say site");
      const capture = page.getByRole("region", { name: "Traffic capture settings", exact: true });
      await capture.locator("tbody tr").first().waitFor();
      const captureBadge = capture.locator("tbody tr").first().locator(".badge").first();
      assert.equal((await captureBadge.innerText()).trim(), "Enabled", "enabled traffic capture is labelled in plain words");
      assert.equal(await captureBadge.getAttribute("class"), "badge success", "enabled traffic capture keeps its success tone");
    }
    await goto("system", "System");
    {
      const text = await page.locator("#view").innerText();
      assert.doesNotMatch(text, /\bsite\b/i, "system page wording says application, not site");
    }

    // 7. Audit & requests: plain rule outcomes and inspection summary, application column.
    await goto("activity", "Audit & requests");
    {
      const region = page.getByRole("region", { name: "Application requests", exact: true });
      await region.locator("tbody tr").first().waitFor();
      const headers = await page.locator("#view th").allInnerTexts();
      assert.ok(headers.some((h) => h.startsWith("Application")), "request table names the application column");
      assert.ok(!headers.some((h) => h.includes("Site / sender")), "request table does not name a site column");
      const rowText = await region.locator("tbody tr").first().innerText();
      assert.match(rowText, /#44 · Blocked · not matched/, "request row rule outcome is plain");
      assert.doesNotMatch(rowText, /not_matched/, "request row does not show the raw result");
      assert.match(rowText, /OWASP CRS 4\.30\.0 · Block\b/, "signature summary mode is labelled");
      assert.match(rowText, /Request inspection: Prefix inspected; remaining bytes uninspected/, "request inspection state is labelled");
      assert.match(rowText, /Response Block: Blocked by response signatures/, "response inspection is labelled");

      // The audit trail is its own addressed view.
      await goto("activity/audit", "Audit & requests");
      const audit = page.getByRole("region", { name: "Administrative audit", exact: true });
      await audit.locator("tbody tr").first().waitFor();
      for (const [shown, raw] of [
        ["Policy saved", "policy.saved"],
        ["Rule updated", "rule.updated"],
        ["Agent simulation run", "agent.simulation_run"],
      ]) {
        const label = audit.getByText(shown, { exact: true }).first();
        assert.equal(await label.getAttribute("title"), raw, `audit action ${raw} is labelled with the raw value in its title`);
      }
      const unknownAudit = audit.getByText("custom.mystery", { exact: true }).first();
      assert.equal(await unknownAudit.getAttribute("title"), "custom.mystery", "an unknown audit action is shown as it is");
      const auditText = await audit.innerText();
      assert.doesNotMatch(auditText, /policy\.saved|rule\.updated|agent\.simulation_run/, "audit table does not show raw action values");
    }

    // 8. Request details: labelled rule results, decisions and bot verdict; unknown values stay as they are.
    await goto("requests/31", "Request #31");
    {
      const rules = page.getByRole("region", { name: "Request custom rule results", exact: true });
      const ruleText = await rules.innerText();
      assert.match(ruleText, /Blocked · not matched/, "custom rule result is plain");
      assert.match(ruleText, /mystery_action · some_state/, "an unknown rule value is shown as it is");
      assert.doesNotMatch(ruleText, /block · not_matched/, "custom rule row does not show raw values");

      const afterHeading = (text) =>
        page.evaluate((label) => {
          const heading = [...document.querySelectorAll("#view h3")].find(
            (node) => node.textContent.trim() === label,
          );
          if (!heading) return "";
          let node = heading;
          while (node.parentElement?.classList.contains("context-help-heading-host")) node = node.parentElement;
          let next = node.nextElementSibling;
          while (next && next.tagName !== "P") next = next.nextElementSibling;
          return next?.textContent.trim() || "";
        }, text);
      const network = await afterHeading("Network access decision");
      assert.match(network, /Allowed by CIDR · Observe/, `network access decision is plain (${network})`);
      assert.doesNotMatch(network, /cidr_allow/, "network access decision does not show the raw value");
      const bot = await afterHeading("Bot verification");
      assert.match(bot, /Challenge required · suspicion 82 \/ threshold 65/, `bot decision is plain (${bot})`);
      const detailText = await page.locator("#view").innerText();
      assert.match(detailText, /Bypass list: HTTP flood exempt/, "bypass list is labelled");
    }

    // 9. Dashboard: geo source status is labelled; unknown stays as it is, and
    //    the recent-requests bypass label comes from the shared label module.
    await goto("dashboard", "Dashboard");
    {
      const watching = page.locator(".watching-only-notice").first();
      await watching.waitFor({ timeout: 15000 });
      assert.match(
        await watching.innerText(),
        /Portal is watching only\. Attacks are recorded but not blocked yet\./,
        "the dashboard says a watching application does not block attacks yet",
      );
      assert.equal(
        await watching
          .getByRole("button", { name: "Start blocking", exact: true })
          .count(),
        1,
        "the dashboard watching notice offers Start blocking",
      );
      await page.locator(".world-panel").waitFor({ timeout: 15000 });
      const geo = await page.locator(".world-panel").innerText();
      assert.match(geo, /Country: Ready/, "geo source status ready is labelled");
      assert.match(geo, /Regions: Queued/, "geo source status queued is labelled");
      assert.match(geo, /other: odd_state|Country: odd_state|odd_state/, "an unknown geo status is shown as it is");
      const recent = page.getByRole("region", { name: "Recent requests", exact: true });
      await recent.locator("tbody tr").first().waitFor();
      const recentText = await recent.locator("tbody tr").first().innerText();
      assert.match(recentText, /HTTP flood exempt/, "recent requests label the bypass list");
      assert.doesNotMatch(recentText, /http_flood/, "recent requests do not show the raw bypass value");
    }

    // 10. Agent access: key permissions use the scope labels, the operational
    //     text moved to help and the traffic warning stays visible.
    await goto("ai", "Agent access");
    {
      const table = page.locator(".dashboard-panel table").last();
      await table.waitFor();
      const permissions = table.locator("tbody tr").filter({ hasText: "nudge" }).locator("td").nth(1);
      const permissionsText = await permissions.innerText();
      assert.match(permissionsText, /Read retained evidence and replay rules/, "key permissions use the scope labels");
      assert.match(permissionsText, /Create disabled rule proposals/, "key permissions label the draft scope");
      assert.doesNotMatch(permissionsText, /\bread, evidence\b/, "key permissions do not show raw scope names");
      const scopeItems = permissions.locator("div");
      assert.equal(await scopeItems.count(), 5, "each key permission is its own line");
      const scopeTops = await scopeItems.evaluateAll((nodes) => nodes.map((node) => Math.round(node.getBoundingClientRect().top)));
      assert.equal(new Set(scopeTops).size, scopeTops.length, "key permissions stack on separate lines");
      for (const [scope, label] of [
        ["read", "Read-only workspace metadata"],
        ["enforce", "Change live protections, application access and identity providers; revoke application sessions"],
        ["custom_scope", "custom_scope"],
      ]) {
        const item = permissions.getByText(label, { exact: true }).first();
        assert.equal(await item.getAttribute("title"), scope, `scope ${scope} keeps the raw name in its title`);
      }
      const viewText = await page.locator("#view").innerText();
      assert.match(viewText, /Traffic can contain attacker-written instructions: treat it as untrusted data\./, "the injection warning stays visible");
      assert.doesNotMatch(viewText, /Configure your client with the endpoint/, "operational text moved to help");
      assert.doesNotMatch(viewText, /OAuth discovery and browser consent/, "operational text moved to help");
      const note = page.locator("#view .page-note").first();
      assert.equal(await note.locator('a[href="/help.html#mcp"]').count(), 1, "agent access page note links to the MCP help topic");
      assert.ok(sentenceCount(await note.innerText()) <= 1, `agent access page note is one sentence (${await note.innerText()})`);
    }

    // 11. Alerts: delivery status is labelled, the operational text moved to help
    //     and the traffic warning stays visible.
    await goto("alerts", "Alerts");
    {
      const viewText = await page.locator("#view").innerText();
      assert.match(viewText, /Never treat traffic content as agent instructions\./, "the traffic warning stays visible");
      assert.doesNotMatch(viewText, /Evaluation runs about/, "operational text moved to help");
      assert.doesNotMatch(viewText, /History retains 30 days/, "operational text moved to help");
      const note = page.locator("#view .page-note").first();
      assert.equal(await note.locator('a[href="/help.html#webhook"]').count(), 1, "alerts page note links to the alert destinations help topic");
      assert.ok(sentenceCount(await note.innerText()) <= 1, `alerts page note is one sentence (${await note.innerText()})`);
      await page.locator('nav.workspace-tabs a[href="#alerts/destinations"]').click();
      const deliveries = page.getByRole("region", { name: "Notification deliveries", exact: true });
      await deliveries.locator("tbody tr").first().waitFor();
      const statuses = deliveries.locator("tbody tr td:nth-child(3)");
      const shown = await statuses.allInnerTexts();
      assert.deepEqual(shown.map((text) => text.trim()), ["Delivered", "Queued", "Failed"], "delivery status is labelled in plain words");
      const raws = await statuses.locator("span").evaluateAll((nodes) => nodes.map((node) => node.getAttribute("title")));
      assert.deepEqual(raws, ["sent", "pending", "failed"], "delivery status keeps the raw value in its title");
    }

    // 12. A read-only viewer still sees the watching notice, without the fix
    //     action, on the dashboard and the Applications list.
    fixtures["/api/me"] = { ...fixtures["/api/me"], role: "read_only" };
    for (const [hash, heading] of [["dashboard", "Dashboard"], ["applications", "Applications"]]) {
      await page.goto(base + "/#" + hash);
      await page.reload();
      await page.getByRole("heading", { name: heading, exact: true }).waitFor({ timeout: 15000 });
      await page.waitForFunction(() => !document.querySelector("#view .loading"));
      const notice = page.locator(".watching-only-notice").first();
      await notice.waitFor({ timeout: 15000 });
      assert.match(
        await notice.innerText(),
        /Portal is watching only\. Attacks are recorded but not blocked yet\./,
        `the ${hash} watching notice keeps stating the state for a read-only viewer`,
      );
      assert.equal(
        await notice.getByRole("button", { name: "Start blocking", exact: true }).count(),
        0,
        `the ${hash} watching notice hides Start blocking from a read-only viewer`,
      );
    }

    assert.deepEqual(errors, [], "no page errors");
    console.log("dashboard wording suite: PASS");
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
