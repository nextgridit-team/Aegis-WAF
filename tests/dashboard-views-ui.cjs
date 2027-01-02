/* aegis-browser-suite: {"name": "views"} */
/* Dashboard view consistency suite (issue #1038): production bundle, stubbed
   management API.

   Renders the dashboard, applications, application-access, activity and
   policies views and asserts shared view rules the design source sets:
   request tables keep their rows even at narrow widths while desktop keeps
   the detail lines, a view holds one primary action, saved-search name fields
   end overflowing values with an ellipsis, and a table header's help icon
   stays on the label's line.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave NODE_PATH=tests/node_modules \
          node tests/dashboard-views-ui.cjs
*/
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");

const repo = path.join(__dirname, "..");
const now = "2026-12-22T15:04:00Z";
const policySpec = {
  name: "External traffic baseline", description: "Shared protection", mode: "block",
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
const sites = [
  { id: 2, name: "Portal", hostnames: ["portal.example.com"], upstream: "http://10.0.0.10:8080", enabled: true, redirect_https: true, preserve_host: true, protection, policies: [sitePolicySummary], headers: { response_set: {}, response_remove: [], request_set: {} } },
  { id: 3, name: "Admin", hostnames: ["admin.example.com"], upstream: "http://10.0.0.11:8080", enabled: true, redirect_https: true, preserve_host: false, protection, policies: [sitePolicySummary], headers: { response_set: {}, response_remove: [], request_set: {} } },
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
  bot: { decision: "challenge", score: 82, threshold: 65, reasons: ["missing_accept_header"] },
  network_access: { decision: "allow", mode: "policy", geo_checked: false },
  rule_results: [
    { rule_id: "crs:942100", message: "SQL Injection Attack Detected via libinjection", action: "block", result: "matched" },
  ],
});
let sitesList = sites;
const savedSearches = [
  { id: 1, name: "Blocked requests on checkout page during the seasonal sale window", filters: { blocked: "true", site_id: "2" } },
];
const fixtures = () => ({
  "/api/login/sso": { enabled: false },
  "/api/setup": { setup_required: false },
  "/api/me": { username: "operator", csrf: "fixture", role: "operator" },
  "/api/status": { database_available: true, configuration_version: 41, management_plaintext_non_loopback: false },
  "/api/sites": sitesList,
  "/api/certificates": [], "/api/acme/accounts": [], "/api/acme/jobs": [], "/api/dns/credentials": [],
  "/api/address-objects": [{ id: 1, name: "Office VPN", value: "192.0.2.0/24" }],
  "/api/address-groups": [],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/jobs": [], "/api/rules": [], "/api/kb/articles": [],
  "/api/saved-searches": savedSearches,
  "/api/identity-providers": [],
  "/api/identity-providers/presets": [],
  "/api/application-access": [],
  "/api/application-sessions": [],
  "/api/application-presets": [],
  "/api/notification-channels": [], "/api/alerts": [], "/api/alert-rules": [], "/api/alert-deliveries": [],
  "/api/alert-setup": { default_rule_offer: false, default_rule: null },
  "/api/rule-feeds": [], "/api/signature-sets": [],
  "/api/rule-catalog": [],
  "/api/policy-capacity": { limit: 8, distinct: 1, remaining: 7, community_rules: { limit: 2000, stored: 102, remaining: 1898, per_source_limit: 2000, sources: 1 }, configurations: [] },
  "/api/policies": [policy],
  "/api/policies/7": policy,
  "/api/policies/7/history": [],
  "/api/emergency-rules": [
    { id: 1, site_id: 2, rule_id: 44, rule_name: "Virtual patch for CVE-2023-42793", rule_action: "block", reason: "Virtual patch while the CVE is unpatched", created_by: "agent-key:3", created_at: "2026-12-22T14:40:00Z", expires_at: "2026-12-22T15:10:00Z", permanent: false, status: "active", remaining_seconds: 300, warning: true },
    { id: 2, site_id: 3, rule_id: 46, rule_name: "Block scanner source", rule_action: "block", reason: "Live attack campaign", created_by: "operator", created_at: "2026-12-20T09:00:00Z", permanent: true, made_permanent_at: "2026-12-21T09:00:00Z", made_permanent_by: "operator", status: "permanent", remaining_seconds: 0, warning: false },
  ],
  "/api/temporary-blocks": [
    { id: 1, site_id: 2, source_cidrs: ["203.0.113.44"], path_prefix: "", reason: "Live attack from scanner", created_by: "operator", created_at: "2026-12-22T14:50:00Z", expires_at: "2026-12-22T15:19:00Z", status: "active", remaining_seconds: 900 },
    { id: 2, site_id: 4, source_cidrs: [], path_prefix: "/login", reason: "Credential stuffing wave", created_by: "agent-key:3", created_at: "2026-12-22T13:00:00Z", expires_at: "2026-12-22T13:30:00Z", cancelled_at: "2026-12-22T13:20:00Z", cancelled_by: "operator", status: "cancelled", remaining_seconds: 0 },
  ],
  "/api/agent-access": { enabled: true, mcp_url: "https://aegis.example.com/api/mcp" },
  "/api/agent-keys": [],
  "/api/ai/provider": { base_url: "https://api.example.com/v1", has_api_key: true },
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
  "/api/endpoint-costs": { site_id: 2, hours: 1, endpoints: [] },
  "/api/dashboard": {
    minutes: 15, site_id: 0, connections: 34, inflight: 3, reporting_replicas: 2,
    geo_updated_at: now, dropped_logs: 0, at: now,
    totals: { requests: 18432, blocked: 96, flagged: 210, exempt: 4, errors: 12, rps: 20.4, clients: 2811, mean_duration_ms: 18 },
    series: Array.from({ length: 90 }, (_, i) => ({ at: new Date(Date.parse(now) - (89 - i) * 10000).toISOString(), requests: 180, blocked: 1 })),
    countries: [{ country: "US", requests: 9200, blocked: 41 }],
    statuses: [{ status: 200, requests: 18120 }],
    response_statuses: [{ site_id: 2, site_name: "Portal", hostnames: ["portal.example.com"], response_source: "upstream", status: 200, requests: 8800 }],
    signals: [{ signal: "flood", requests: 5 }],
    recent: [
      blockedRow,
      accessRow(32, { site_id: 3, peer: "192.0.2.9", path: "/v1/charge", country: "US" }),
      accessRow(33, { status: 429, blocked: true, path: "/login", peer: "203.0.113.9", signals: ["flood"], rule_results: [{ rule_id: "flood", message: "Client rate exceeded", action: "block" }] }),
      accessRow(34, { status: 502, path: "/api/export", country: "DE" }),
    ],
    systems: [{ id: "aegis-1", cpu_percent: 22.5, cpu_cores: 8, memory_bytes: 512 * 1048576, memory_limit_bytes: 2 * 1073741824, source: "cgroup" }],
  },
  "/api/access-logs": { rows: [blockedRow, accessRow(32)], next_cursor: "" },
  "/api/access-logs/31": {
    event: { ...blockedRow, protection_exemptions: [] },
    custom_rules: [], managed_rules: [],
    application: { name: "Portal", current_hostnames: ["portal.example.com"] },
  },
  "/api/audit": { rows: [], next_cursor: "" },
  "/api/traffic-events": [],
  "/api/live-traffic": { events: [], application_totals: [], application_status: [] },
  "/api/attacker-group-actions": [],
  "/api/attackers": { minutes: 30, at: "2026-12-22T15:05:00Z", from: "2026-12-22T14:35:00Z", complete: true, incomplete_reasons: [], groups: [], groups_omitted: 0, addresses_considered: 0 },
});

(async () => {
  const server = http.createServer((req, res) => {
    const f = path.join(repo, "internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]));
    if (!fs.existsSync(f)) return res.writeHead(404).end();
    res.setHeader("Content-Type",
      f.endsWith(".js") ? "application/javascript" : f.endsWith(".css") ? "text/css" : "text/html");
    res.end(fs.readFileSync(f));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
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
    page.on("pageerror", (e) => errors.push(e.message));
    page.on("dialog", (dialog) => dialog.accept());
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const p = "/api" + url.pathname.slice(4);
      let json = fixtures()[p];
      if (json === undefined) json = [];
      await route.fulfill({ json });
    });
    const goto = async (hash) => {
      await page.goto(base + "/#" + hash);
      await page.waitForTimeout(900);
    };
    const waitFor = (locator, description) =>
      locator.first().waitFor().catch((e) => {
        throw new Error(`${description} never rendered: ${e.message.split("\n")[0]}`);
      });

    // 1. Request tables keep their rows even at narrow widths.
    await page.setViewportSize({ width: 390, height: 844 });
    await goto("dashboard");
    {
      const panel = page.locator("section.dashboard-panel").filter({ has: page.getByRole("heading", { name: "Recent requests" }) }).first();
      await waitFor(panel.locator("tbody tr"), "the recent requests table");
      await waitFor(panel.locator("tbody tr").nth(3), "four recent request rows");
      const rows = await panel.locator("tbody tr").evaluateAll((trs) =>
        trs.map((tr) => Math.round(tr.getBoundingClientRect().height)),
      );
      assert.equal(rows.length, 4, "four recent request rows render");
      const shortest = Math.min(...rows);
      const tallest = Math.max(...rows);
      assert.ok(
        tallest <= shortest * 1.6,
        `recent request rows stay even at 390 px (heights ${rows.join(", ")})`,
      );
      // The client identity stays in its cell; secondary detail lines across
      // the row move to the request details view.
      const clientIndex = await panel.locator("thead th").evaluateAll((ths) =>
        ths.findIndex((th) => th.textContent.trim() === "Client"),
      );
      assert.ok(clientIndex >= 0, "the recent requests table has a Client column");
      const client = await panel.locator("tbody tr").first().evaluate((tr, index) => {
        const cells = [...tr.querySelectorAll("td")];
        const clientCell = cells[index];
        // The table scrolls sideways at phone width; bring the client cell into
        // the visible window before measuring that its identity fits inside.
        clientCell?.scrollIntoView({ block: "nearest", inline: "nearest" });
        const details = [...tr.querySelectorAll("small.cell-detail")];
        return {
          identity:
            clientCell?.querySelector("strong")?.textContent ||
            (clientCell?.textContent || "").trim(),
          totalDetails: details.length,
          hiddenDetails: details.filter(
            (s) => getComputedStyle(s).display === "none",
          ).length,
          identityRight: (
            clientCell?.querySelector("strong") || clientCell
          )?.getBoundingClientRect().right,
          windowRight: tr.closest(".table-wrap")?.getBoundingClientRect().right,
        };
      }, clientIndex);
      assert.equal(client.identity, "Office VPN", "client identity stays visible at 390 px");
      assert.ok(client.totalDetails >= 2, `the fixture row carries detail lines (${client.totalDetails})`);
      assert.equal(
        client.hiddenDetails,
        client.totalDetails,
        "secondary cell detail lines yield at 390 px",
      );
      assert.ok(
        client.identityRight <= client.windowRight + 1,
        "the client identity stays inside the visible table window at 390 px",
      );
    }

    // 1b. Desktop keeps the detail lines in the same cells.
    await page.setViewportSize({ width: 1440, height: 1000 });
    await goto("dashboard");
    {
      const panel = page.locator("section.dashboard-panel").filter({ has: page.getByRole("heading", { name: "Recent requests" }) }).first();
      await waitFor(panel.locator("thead th").first(), "the recent requests table header");
      const details = await panel.locator("tbody tr").first().evaluate((tr) => {
        const all = [...tr.querySelectorAll("small.cell-detail")];
        return {
          total: all.length,
          shown: all.filter((s) => getComputedStyle(s).display !== "none").length,
        };
      });
      assert.ok(details.total >= 2, `the fixture row carries detail lines (${details.total})`);
      assert.equal(details.shown, details.total, "desktop keeps the cell detail lines");
    }

    // 2. A view holds one primary action.
    sitesList = [];
    await goto("applications");
    await page.reload();
    await waitFor(
      page.locator("#view .application-start"),
      "the first-application guide",
    );
    {
      const primaries = await page.locator("#view button.primary").evaluateAll((btns) =>
        btns.filter((b) => b.offsetParent !== null).map((b) => b.textContent.trim()),
      );
      assert.deepEqual(primaries, ["Add application"], "the empty applications view holds one primary action");
      assert.equal(
        await page.locator("#view .application-start button.primary").count(),
        0,
        "the first-application guide does not repeat the main button",
      );
    }

    // 2a. The empty dashboard shows the same guide with one main action
    //     instead of healthy figures and empty panels.
    await goto("dashboard");
    await page.reload();
    await waitFor(
      page.locator("#view .application-start"),
      "the dashboard first-application guide",
    );
    {
      await page
        .getByRole("heading", { name: "Add your first application", exact: true })
        .waitFor();
      const primaries = await page.locator("#view button.primary").evaluateAll((btns) =>
        btns.filter((b) => b.offsetParent !== null).map((b) => b.textContent.trim()),
      );
      assert.deepEqual(primaries, ["Add application"], "the empty dashboard view holds one primary action");
      assert.equal(
        await page.locator("#view .application-start button.primary").count(),
        1,
        "the dashboard guide carries the main Add application button",
      );
      assert.equal(
        await page.locator("#view [data-empty-state]").count(),
        0,
        "the empty dashboard shows the guide instead of the shared empty state",
      );
      const text = await page.locator("#view").innerText();
      assert.doesNotMatch(text, /Healthy|Nothing yet/, "the first dashboard omits the health verdict and empty boxes");
      assert.equal(await page.locator("#dashboard-site").count(), 0, "the empty dashboard hides application controls");
      for (const theme of ["light", "dark"]) {
        for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
          await page.setViewportSize(viewport);
          await page.evaluate((t) => localStorage.setItem("aegis-theme", t), theme);
          await page.goto(base + "/#dashboard");
          await page.reload();
          await waitFor(page.locator("#view .application-start"), "the dashboard first-application guide");
          const layout = await page.evaluate(() => {
            const card = document.querySelector("#view .application-start").getBoundingClientRect();
            const buttons = [...document.querySelectorAll("#view .application-start button")].map((b) =>
              b.getBoundingClientRect(),
            );
            return {
              theme: document.documentElement.dataset.theme || "light",
              overflow: document.documentElement.scrollWidth > innerWidth + 1,
              inside: card.left >= 0 && card.right <= innerWidth + 1,
              buttonsVisible: buttons.length >= 3 && buttons.every((b) => b.width >= 24 && b.height >= 24),
            };
          });
          assert.equal(layout.theme, theme, `first dashboard ${theme} ${viewport.width}px keeps its theme`);
          assert.equal(layout.overflow, false, `first dashboard ${theme} ${viewport.width}px has no sideways scrolling`);
          assert.equal(layout.inside, true, `first dashboard ${theme} ${viewport.width}px keeps the guide inside the viewport`);
          assert.equal(layout.buttonsVisible, true, `first dashboard ${theme} ${viewport.width}px keeps click targets at least 24 px`);
        }
      }
      await page.setViewportSize({ width: 1440, height: 1000 });
      await page.evaluate(() => localStorage.setItem("aegis-theme", "light"));
    }

    // 2b. The identity-provider empty state follows the same rule.
    sitesList = sites;
    await goto("application-access");
    {
      await page.getByRole("heading", { name: "Identity providers" }).first().waitFor();
      const primaries = await page.locator("#view button.primary").evaluateAll((btns) =>
        btns.filter((b) => b.offsetParent !== null).map((b) => b.textContent.trim()),
      );
      assert.deepEqual(primaries, ["Add identity provider"], "the empty identity-provider view holds one primary action");
    }

    // 3. Saved-search name fields end overflowing values with an ellipsis.
    await goto("activity");
    await page.getByRole("heading", { name: "Saved searches" }).waitFor();
    {
      const save = await page.locator("#saved-search-form input[name=name]").evaluate((input) => ({
        overflow: getComputedStyle(input).textOverflow,
        clips: input.clientWidth < 180 && input.placeholder.length > 24,
      }));
      assert.equal(save.overflow, "ellipsis", "the save form's name field ellipsizes overflowing values");
      // Rename sits in the saved search row's menu behind the three-dot button.
      await page
        .locator('[aria-label="Saved searches"] tbody tr')
        .first()
        .locator("[data-row-menu]")
        .click();
      await page.getByRole("menuitem", { name: "Rename", exact: true }).click();
      const rename = await page.locator("#saved-search-rename input[name=name]").evaluate((input) => ({
        overflow: getComputedStyle(input).textOverflow,
        clippedValue: input.scrollWidth > input.clientWidth,
      }));
      assert.equal(rename.overflow, "ellipsis", "the rename field ellipsizes overflowing values");
      assert.ok(rename.clippedValue, "the fixture name is longer than the rename field");
    }

    // 4. A table header's help icon stays on the label's line.
    await goto("policies");
    await page.waitForFunction(
      () => document.querySelectorAll("th .context-help-trigger").length >= 3,
      null,
      { timeout: 30000 },
    );
    {
      const headers = await page.locator("th").evaluateAll((ths) =>
        ths
          .map((th) => {
            const icon = th.querySelector(".context-help-trigger");
            if (!icon) return null;
            const textNode = [...th.childNodes].find(
              (n) => n.nodeType === Node.TEXT_NODE && n.textContent.trim(),
            );
            if (!textNode) return null;
            const range = document.createRange();
            range.selectNode(textNode);
            const line = range.getBoundingClientRect();
            const box = icon.getBoundingClientRect();
            return {
              label: textNode.textContent.trim(),
              lineCenter: line.top + line.height / 2,
              iconCenter: box.top + box.height / 2,
            };
          })
          .filter(Boolean),
      );
      assert.ok(headers.length >= 3, `policies page renders header help icons (found ${headers.length})`);
      for (const header of headers) {
        assert.ok(
          Math.abs(header.iconCenter - header.lineCenter) < 14,
          `the help icon for "${header.label}" stays on the label's line`,
        );
      }
    }

    assert.deepEqual(errors, []);
    console.log("dashboard views suite: PASS");
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
