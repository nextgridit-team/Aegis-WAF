/* Page header and view tab suite (issue #468): production bundle, stubbed management API.

   Renders every workspace page and asserts the shared page header (one title,
   one short description, one action area), that at most one main (primary)
   button is visible per view, that Refresh is the same small icon button in
   the header wherever a page has one, and that the Alerts views and the
   application page sections are addressed tabs.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave NODE_PATH=tests/node_modules \
          node tests/page-header-ui.cjs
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
  endpoint_rates: [],
  bot_challenge: { enabled: true, score_threshold: 65, clearance_minutes: 30, risk_requests_per_second: 30, risk_burst: 90 },
  managed_signatures: {
    set_id: "crs-fixture", mode: "block", paranoia_level: 2, inbound_threshold: 7, outbound_threshold: 6,
    body_limit_bytes: 65600, body_limit_action: "process_partial", argument_limit: 1000,
    response_mode: "off", response_body_limit_bytes: 50000, response_body_limit_action: "process_partial",
    excluded_rule_ids: [], application_presets: [], detection_pack: true, scoped_exclusions: [],
  },
  network_access: {
    block_addresses: { object_ids: [], group_ids: [] },
    allow_addresses: { object_ids: [1], group_ids: [] },
    block_cidrs: ["198.51.100.0/24"], allow_cidrs: [], allow_scope: "geo",
    geo_mode: "off", geo_strategy: "block_selected", countries: [], unknown_country: "allow",
  },
  community_mitigations: { enabled: true, mode: "block", update_mode: "follow_official", rules: [] },
  groups: [],
};
const policy = {
  id: 7, revision: 12, spec: policySpec,
  applications: [
    { site_id: 2, source_cidrs: [], priority: 10000 },
    { site_id: 3, source_cidrs: [], priority: 10000 },
  ],
};
const sitePolicySummary = { id: 7, name: "External traffic baseline", mode: "block", revision: 12, priority: 10000, source_cidrs: [] };
const protection = {
  mode: "block", requests_per_second: 20, burst: 60, site_requests_per_second: 200, site_burst: 600,
  bot_mode: "observe", bot_challenge: { enabled: true, score_threshold: 65, clearance_minutes: 30, risk_requests_per_second: 30, risk_burst: 90 },
};
const protectionStatus = { state: "protected", reason: "Every client scope enforces a blocking policy.", scopes: [{ addresses: [], level: "protected", policies: [{ id: 7, name: "External traffic baseline", revision: 12, mode: "block", priority: 10000 }] }] };
const sites = [
  { id: 2, name: "Portal", hostnames: ["portal.example.com"], upstream: "http://10.0.0.10:8080", enabled: true, redirect_https: true, preserve_host: true, protection, policies: [sitePolicySummary], protection_status: protectionStatus, headers: { response_set: {}, response_remove: [], request_set: {} } },
  { id: 3, name: "Admin", hostnames: ["admin.example.com"], upstream: "http://10.0.0.11:8080", enabled: true, redirect_https: true, preserve_host: false, protection, policies: [sitePolicySummary], protection_status: protectionStatus, headers: { response_set: {}, response_remove: [], request_set: {} } },
];
const accessRow = (id, over = {}) => ({
  id, at: now, site_id: 2, method: "GET", status: 200, duration_ms: 12,
  peer: "198.51.100.7", blocked: false, request_id: "req-" + id,
  path: "/index.html", rule_results: [], signals: [], ...over,
});
const alertRule = { id: 1, revision: 1, name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 10, window_minutes: 5, cooldown_minutes: 15, channel_ids: [1] };
const channel = { id: 1, name: "Fixture receiver", provider: "webhook", enabled: true, revision: 1, has_config: true };
const signatureSet = (id, name) => ({ id, name, version: "4.30.0", rule_count: 627, digest: "a".repeat(64) });

const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/me": { username: "operator", role: "owner", csrf: "fixture", mfa_enabled: false },
  "/api/status": { database_available: true, configuration_version: 41, management_plaintext_non_loopback: false },
  "/api/sites": sites,
  "/api/certificates": [], "/api/acme/accounts": [], "/api/acme/jobs": [], "/api/dns/credentials": [],
  "/api/address-objects": [
    { id: 1, name: "Office VPN", value: "192.0.2.0/24", description: "" },
    { id: 2, name: "Remote team", value: "203.0.113.0/24", description: "" },
  ],
  "/api/address-groups": [{ id: 1, name: "Trusted internal", description: "", object_ids: [1, 2] }],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/rules": [], "/api/saved-searches": [], "/api/kb/articles": [],
  "/api/identity-providers": [],
  "/api/application-presets": [{ id: "wordpress", name: "WordPress", description: "Block-editor saves and posts", exclusions: [] }],
  "/api/application-access": [],
  "/api/application-sessions": [],
  "/api/notification-channels": [channel],
  "/api/alerts": [],
  "/api/alert-rules": [alertRule],
  "/api/alert-deliveries": [],
  "/api/alert-setup": {
    default_rule_offer: false,
    default_rule: { name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 10, window_minutes: 5, cooldown_minutes: 15, channel_ids: [] },
    certificate_rules_offer: false,
    certificate_rules: [],
  },
  "/api/rule-feeds": [],
  "/api/signature-sets": [signatureSet("crs-fixture", "OWASP CRS")],
  "/api/signature-sets/catalogue": [
    { set: signatureSet("crs-fixture", "OWASP CRS"), loaded: true, engine_version: "v1.0" },
    { set: signatureSet("extra-set", "Extra set"), loaded: false, engine_version: "v1.0" },
    { set: signatureSet("other-set", "Other set"), loaded: false, engine_version: "v1.0" },
  ],
  "/api/policy-capacity": { memory_budget: 4294967296, estimated_bytes: 59752448, distinct: 1, engines: 1, evictions: 0, recompiles: 0, community_rules: { limit: 2000, stored: 0, remaining: 2000, per_source_limit: 2000, sources: 0 }, configurations: [] },
  "/api/policies": [policy],
  "/api/policies/7": policy,
  "/api/emergency-rules": [],
  "/api/temporary-blocks": [],
  "/api/agent-access": { enabled: true, endpoint: "/mcp" },
  "/api/agent-keys": [{ id: 3, name: "nudge", prefix: "ae_live_9f2c", scopes: ["investigate", "enforce"], allowed_addresses: { object_ids: [1], group_ids: [] }, expires_at: "2027-06-01T00:00:00Z", revoked_at: null }],
  "/api/rate-state": { settings: { backend: "memory", address: "redis:6379", username: "", tls: false, timeout_ms: 120 }, revision: 6, loaded_revision: 6, has_password: false, backend_failures: 0 },
  "/api/log-settings": {
    retention_hours: 336, audit_retention_hours: 720, revision: 4,
    last_cleanup_at: now, last_export_at: now, cleanup_error: "", export_error: "",
    access_deleted: 0, audit_deleted: 0, evidence_deleted: 0,
    pending_access_export: false, pending_audit_export: false,
    unexported_access_logs: 0, unexported_audit_events: 0,
    log_storage_bytes: 0, dropped_stdout_logs: 0, dropped_database_logs: 0,
  },
  "/api/protection-settings": sites.map((s) => ({ site_id: s.id, settings: protection })),
  "/api/traffic-settings": [],
  "/api/traffic-events": [],
  "/api/dashboard": {
    minutes: 15, site_id: 0, connections: 34, inflight: 3, reporting_replicas: 2,
    geo_updated_at: now, dropped_logs: 0, at: now,
    totals: { requests: 18432, blocked: 96, flagged: 210, exempt: 4, errors: 12, rps: 20.4, clients: 2811, mean_duration_ms: 18 },
    series: Array.from({ length: 90 }, (_, i) => ({ at: new Date(Date.parse(now) - (89 - i) * 10000).toISOString(), requests: 180, blocked: i % 9 === 0 ? 4 : 1 })),
    countries: [{ country: "US", requests: 9200, blocked: 41 }],
    statuses: [{ status: 200, requests: 18120 }, { status: 403, requests: 91 }],
    response_statuses: [{ site_id: 2, site_name: "Portal", hostnames: ["portal.example.com"], response_source: "upstream", status: 200, requests: 8800 }],
    signals: [{ signal: "flood", requests: 5 }],
    recent: [accessRow(31, { blocked: true, status: 403, signals: ["managed_signature"] })],
    systems: [{ id: "aegis-1", cpu_percent: 22.5, cpu_cores: 8, memory_bytes: 512 * 1048576, memory_limit_bytes: 2 * 1073741824, source: "cgroup" }],
  },
  "/api/access-logs": { rows: [accessRow(31, { blocked: true, status: 403 })], next_cursor: "" },
  "/api/audit": { rows: [{ id: 90, at: now, actor: "operator", action: "policy.saved", resource: "policy:7 revision 12" }], next_cursor: "" },
  "/api/live-traffic": { events: [], application_totals: [], application_status: [] },
  "/api/sessions": [{ id: 1, ip: "192.0.2.10", user_agent: "Fixture browser", created_at: now, last_seen_at: now, current: true }],
  // Routed detail pages (request details and the policy editor) render the
  // same shared page header.
  "/api/access-logs/51": {
    event: { ...accessRow(51, { blocked: true, status: 403 }), protection_exemptions: [], policy_id: 7, policy_name: "External traffic baseline", policy_revision: 12, country: "US" },
    custom_rules: [],
    managed_rules: [],
    application: { name: "Portal", current_hostnames: ["portal.example.com"] },
    managed_metadata: "available",
    evidence: null,
    evidence_state: "not_captured",
    evidence_expires_at: null,
    policy_snapshot: null,
  },
  "/api/administrators": [{ id: 1, username: "operator", role: "owner", mfa_enabled: false, application_scope: "all" }],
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
};

// Every workspace page, including every addressed tab view of Alerts and the
// application detail page.
const ROUTES = [
  "dashboard",
  "applications",
  "applications/2",
  "applications/2/declarations",
  "applications/2/protection",
  "applications/2/traffic",
  "application-access",
  "certificates",
  "authorities",
  "address-objects",
  "rules",
  "rule-feeds",
  "signature-sets",
  "policies",
  "traffic",
  "ai",
  "proposals",
  "activity",
  "activity/audit",
  "alerts",
  "alerts/rules",
  "alerts/destinations",
  "system",
  "account",
  "cloudflare",
  "requests/51",
  "policies/7/edit",
];
// Pages that carry the shared Refresh control.
const REFRESH_ROUTES = new Set([
  "alerts",
  "alerts/rules",
  "alerts/destinations",
  "application-access",
  "activity",
  "activity/audit",
  "applications",
  "applications/2",
  "applications/2/declarations",
  "applications/2/protection",
  "applications/2/traffic",
  "traffic",
]);

function inspectPage() {
  const view = document.querySelector("#view");
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.display !== "none" && style.visibility !== "hidden";
  };
  const text = (el) => (el.getAttribute("aria-label") || el.textContent || "").trim();
  const heading = view.querySelector(".page-heading");
  const actions = heading ? heading.querySelector(".heading-actions") : null;
  return {
    headings: view.querySelectorAll(".page-heading").length,
    title: heading?.querySelector("h1")?.textContent?.trim() || "",
    description: heading?.querySelector("p")?.textContent?.trim() || "",
    headerActions: actions
      ? [...actions.children].map((el) => ({
          tag: el.tagName,
          icon: el.classList.contains("icon-button"),
          primary: el.classList.contains("primary"),
          secondary: el.classList.contains("secondary"),
          label: text(el),
          first: el === actions.firstElementChild,
        }))
      : [],
    primaries: [...view.querySelectorAll(".primary")].filter(visible).map(text),
    refreshButtons: [...view.querySelectorAll("button")].filter((b) => text(b) === "Refresh" && visible(b)).map((b) => {
      const parent = b.parentElement;
      const header = b.closest(".page-heading");
      return {
        header: Boolean(header),
        firstAction: Boolean(header) && parent?.classList.contains("heading-actions") && parent.firstElementChild === b,
        iconButton: b.classList.contains("icon-button"),
      };
    }),
    tabs: [...view.querySelectorAll("nav.workspace-tabs a")].map((a) => ({
      href: a.getAttribute("href"),
      current: a.getAttribute("aria-current"),
      label: a.textContent.trim(),
    })),
    oldSectionNav: view.querySelectorAll(".application-sections, .tab-bar").length,
  };
}

// Narrow-viewport geometry of the view tab strip: where it sits and whether
// the tabs stay on one row.
function measureTabStrip() {
  const strip = document.querySelector("#view nav.workspace-tabs");
  if (!strip) return null;
  const links = [...strip.querySelectorAll("a")];
  return {
    top: Math.round(strip.getBoundingClientRect().top),
    rows: new Set(links.map((a) => Math.round(a.getBoundingClientRect().top)))
      .size,
  };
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
  const fail = (message) => failures.push(message);
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, reducedMotion: "reduce" });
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
    const open = async (hash) => {
      await page.goto(base + "/#" + hash);
      await page.locator("#view h1").waitFor({ timeout: 10000 });
      await page.waitForTimeout(350);
    };

    for (const route of ROUTES) {
      await open(route);
      const seen = await page.evaluate(inspectPage);
      const where = `#${route}`;
      if (seen.headings !== 1) fail(`${where}: ${seen.headings} page headers, expected one shared header`);
      if (!seen.title) fail(`${where}: header has no title`);
      if (!seen.description) fail(`${where}: header description is empty`);
      if (!seen.description || seen.description.length > 220)
        fail(`${where}: description should be one short line (${seen.description.length} characters)`);
      if (seen.oldSectionNav)
        fail(`${where}: old button or tab-bar navigation still rendered (${seen.oldSectionNav})`);
      if (seen.primaries.length > 1)
        fail(`${where}: ${seen.primaries.length} main buttons visible: ${seen.primaries.join(", ")}`);
      const headerPrimaries = seen.headerActions.filter((a) => a.primary);
      if (headerPrimaries.length > 1)
        fail(`${where}: ${headerPrimaries.length} main buttons in the page header`);
      for (const action of seen.headerActions) {
        if (action.primary || action.secondary || action.icon) continue;
        fail(`${where}: header action "${action.label}" is neither secondary nor the refresh icon`);
      }
      const refresh = seen.refreshButtons;
      if (REFRESH_ROUTES.has(route)) {
        if (refresh.length !== 1)
          fail(`${where}: expected one Refresh icon button, found ${refresh.length}`);
        else {
          if (!refresh[0].header || !refresh[0].firstAction)
            fail(`${where}: Refresh must be the first button in the page header actions`);
          if (!refresh[0].iconButton) fail(`${where}: Refresh must be a small icon button`);
          const first = seen.headerActions[0];
          if (!first || !first.icon || first.label !== "Refresh")
            fail(`${where}: the first header action is not the Refresh icon button`);
        }
      } else if (refresh.length) {
        fail(`${where}: has a Refresh control, but this page lists none in the suite`);
      }
      // Narrow viewport: the header and tabs must not push the page sideways.
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(120);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      if (overflow > 1) fail(`${where}: ${overflow}px horizontal overflow at 390px`);
      await page.setViewportSize({ width: 1440, height: 1000 });
    }

    // Alerts: each view is its own addressed tab.
    const alertTabs = [
      { route: "alerts", href: "#alerts", label: "Inbox", content: "Alert inbox", primary: null },
      { route: "alerts/rules", href: "#alerts/rules", label: "Trigger rules", content: "Trigger rules", primary: "Add alert rule" },
      { route: "alerts/destinations", href: "#alerts/destinations", label: "Destinations", content: "Notification destinations", primary: "Add destination" },
    ];
    const alertStrips = { 390: {}, 800: {} };
    for (const view of alertTabs) {
      await open(view.route);
      const seen = await page.evaluate(inspectPage);
      assert.equal(seen.tabs.length, 3, `${view.route}: three Alerts tabs`);
      assert.deepEqual(
        seen.tabs.map((t) => t.href),
        alertTabs.map((t) => t.href),
        `${view.route}: Alert tab addresses`,
      );
      for (const tab of seen.tabs) {
        const expected = alertTabs.find((t) => t.href === tab.href);
        assert.ok(
          tab.label.startsWith(expected.label),
          `${view.route}: tab ${tab.href} label ${tab.label}`,
        );
        assert.equal(
          tab.current,
          tab.href === view.href ? "page" : null,
          `${view.route}: ${tab.href} current marker`,
        );
      }
      const body = await page.locator("#view").innerText();
      assert.match(body, new RegExp(view.content), `${view.route}: renders ${view.content}`);
      assert.deepEqual(
        seen.primaries,
        view.primary ? [view.primary] : [],
        `${view.route}: single main action`,
      );
      // At 390 px and at a tablet width the tab strip keeps its place and its
      // tabs stay on one row, whichever header action the current view has.
      for (const width of [390, 800]) {
        await page.setViewportSize({ width, height: 844 });
        await page.waitForTimeout(120);
        const strip = await page.evaluate(measureTabStrip);
        assert.ok(strip, `${view.route}: has a tab strip`);
        assert.equal(strip.rows, 1, `${view.route}: tabs stay on one row at ${width}px`);
        alertStrips[width][view.route] = strip.top;
      }
      await page.setViewportSize({ width: 1440, height: 1000 });
    }
    for (const width of Object.keys(alertStrips)) {
      assert.equal(
        new Set(Object.values(alertStrips[width])).size,
        1,
        `Alerts tab strip moves between views at ${width}px: ${JSON.stringify(alertStrips[width])}`,
      );
    }
    // The Alerts tabs are real links: clicking one changes the address and view.
    await open("alerts");
    await page.getByRole("link", { name: /^Trigger rules$/ }).click();
    await page.getByRole("heading", { name: "Trigger rules", exact: true }).waitFor();
    assert.equal(await page.evaluate(() => location.hash), "#alerts/rules");

    // Audit & requests: Requests and the audit trail are addressed tabs, and
    // each address renders only its own view.
    const activityTabs = [
      { route: "activity", href: "#activity", label: "Requests", present: "#access-filters", absent: "#audit-filters" },
      { route: "activity/audit", href: "#activity/audit", label: "Audit trail", present: "#audit-filters", absent: "#access-filters" },
    ];
    for (const view of activityTabs) {
      await open(view.route);
      const seen = await page.evaluate(inspectPage);
      assert.deepEqual(
        seen.tabs.map((t) => t.href),
        activityTabs.map((t) => t.href),
        `${view.route}: activity tab addresses`,
      );
      assert.deepEqual(
        seen.tabs.map((t) => t.label),
        activityTabs.map((t) => t.label),
        `${view.route}: activity tab labels`,
      );
      for (const tab of seen.tabs)
        assert.equal(tab.current, tab.href === view.href ? "page" : null, `${view.route}: ${tab.href} current`);
      assert.equal(await page.locator(view.present).count(), 1, `${view.route}: ${view.present} shown`);
      assert.equal(await page.locator(view.absent).count(), 0, `${view.route}: ${view.absent} hidden`);
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(120);
      const strip = await page.evaluate(measureTabStrip);
      assert.ok(strip, `${view.route}: has a tab strip`);
      assert.equal(strip.rows, 1, `${view.route}: two tabs stay on one row at 390px`);
      await page.setViewportSize({ width: 1440, height: 1000 });
    }
    await open("activity");
    await page.getByRole("link", { name: "Audit trail", exact: true }).click();
    await page.locator("#audit-filters").waitFor();
    assert.equal(await page.evaluate(() => location.hash), "#activity/audit");

    // Application page: Connection, Field declarations, Protection and Recent
    // traffic are addressed tabs, and each address renders only its own view.
    const appTabs = [
      { route: "applications/2", href: "#applications/2", label: "Connection", present: "#application-routing", absent: ["#application-declarations", "#application-protection", "#application-traffic"] },
      { route: "applications/2/declarations", href: "#applications/2/declarations", label: "Field declarations", present: "#application-declarations", absent: ["#application-routing", "#application-protection", "#application-traffic"] },
      { route: "applications/2/protection", href: "#applications/2/protection", label: "Protection", present: "#application-protection", absent: ["#application-routing", "#application-declarations", "#application-traffic"] },
      { route: "applications/2/traffic", href: "#applications/2/traffic", label: "Recent traffic", present: "#application-traffic", absent: ["#application-routing", "#application-declarations", "#application-protection"] },
    ];
    for (const view of appTabs) {
      await open(view.route);
      const seen = await page.evaluate(inspectPage);
      assert.deepEqual(
        seen.tabs.map((t) => t.href),
        appTabs.map((t) => t.href),
        `${view.route}: application tab addresses`,
      );
      assert.deepEqual(
        seen.tabs.map((t) => t.label),
        appTabs.map((t) => t.label),
        `${view.route}: application tab labels`,
      );
      for (const tab of seen.tabs)
        assert.equal(tab.current, tab.href === view.href ? "page" : null, `${view.route}: ${tab.href} current`);
      assert.equal(await page.locator(view.present).count(), 1, `${view.route}: ${view.present} shown`);
      for (const absent of view.absent)
        assert.equal(await page.locator(absent).count(), 0, `${view.route}: ${absent} hidden`);
      assert.deepEqual(seen.primaries, ["Edit application"], `${view.route}: one main action`);
      // At 390 px the four tabs stay on one row instead of wrapping.
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(120);
      const strip = await page.evaluate(measureTabStrip);
      assert.ok(strip, `${view.route}: has a tab strip`);
      assert.equal(strip.rows, 1, `${view.route}: four tabs stay on one row at 390px`);
      await page.setViewportSize({ width: 1440, height: 1000 });
    }
    await open("applications/2");
    await page.getByRole("link", { name: "Protection", exact: true }).click();
    await page.locator("#application-protection").waitFor();
    assert.equal(await page.evaluate(() => location.hash), "#applications/2/protection");
    assert.equal(await page.locator("#application-routing").count(), 0);

    // No application page keeps two buttons for the same edit dialog.
    const applicationActions = await page.locator("#view .heading-actions > *").count();
    assert.ok(applicationActions <= 2, "header keeps only Refresh and Edit application");
    assert.equal(
      await page.locator('#view button[data-action="edit-site"]').count(),
      1,
      "one Edit application action on the detail page",
    );

    for (const e of errors) fail("page error: " + e);
    assert.deepEqual(failures, [], "page header failures:\n" + failures.join("\n"));
    console.log(
      "page header suite passed: shared header, one main action, shared Refresh icon and addressed tabs on every page.",
    );
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => {
  console.error(e.message || e);
  process.exit(1);
});
