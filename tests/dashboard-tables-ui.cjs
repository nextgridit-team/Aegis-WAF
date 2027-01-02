/* aegis-browser-suite: {"name": "tables"} */
/* Shared table component suite (issue #469): production bundle, stubbed API.

   Checks compact row heights and header sizes, right-aligned numeric and
   action columns, one visible row action with the rest in a menu, Delete in
   the menu asking first, request rows opening by click and keyboard, method
   and shortened path in request lists, and a visible scroll sign when a
   table overflows at phone width.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave NODE_PATH=tests/node_modules \
          node tests/dashboard-tables-ui.cjs
*/
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const repo = path.join(__dirname, "..");
const now = "2026-12-22T15:04:00Z";
const longPath =
  "/api/v2/organizations/example-organization/projects/a-very-long-resource-identifier/records/export";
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
  endpoint_rates: [],
  bot_challenge: {
    enabled: true,
    score_threshold: 65,
    clearance_minutes: 30,
    risk_requests_per_second: 30,
    risk_burst: 90,
  },
  managed_signatures: {
    set_id: "crs-fixture",
    mode: "block",
    paranoia_level: 2,
    inbound_threshold: 7,
    outbound_threshold: 6,
    body_limit_bytes: 65600,
    body_limit_action: "process_partial",
    argument_limit: 1000,
    response_mode: "off",
    response_body_limit_bytes: 50000,
    response_body_limit_action: "process_partial",
    excluded_rule_ids: [],
    application_presets: [],
    detection_pack: true,
    scoped_exclusions: [],
  },
  network_access: {
    block_addresses: { object_ids: [], group_ids: [] },
    allow_addresses: { object_ids: [], group_ids: [] },
    block_cidrs: [],
    allow_cidrs: [],
    allow_scope: "geo",
    geo_mode: "off",
    geo_strategy: "block_selected",
    countries: [],
    unknown_country: "allow",
  },
  community_mitigations: {
    enabled: false,
    mode: "observe",
    update_mode: "follow_official",
    rules: [],
  },
  groups: [],
};
const policy = {
  id: 7,
  revision: 12,
  spec: policySpec,
  applications: [{ site_id: 1, source_cidrs: [], priority: 10000 }],
};
const sitePolicySummary = {
  id: 7,
  name: "External traffic baseline",
  mode: "block",
  revision: 12,
  priority: 10000,
  source_cidrs: [],
};
const protection = {
  mode: "block",
  requests_per_second: 20,
  burst: 60,
  site_requests_per_second: 200,
  site_burst: 600,
  bot_mode: "observe",
  bot_challenge: {
    enabled: true,
    score_threshold: 65,
    clearance_minutes: 30,
    risk_requests_per_second: 30,
    risk_burst: 90,
  },
};
const sites = [
  {
    id: 1,
    name: "Portal",
    hostnames: ["portal.example.com"],
    upstream: "http://10.0.0.10:8080",
    enabled: true,
    redirect_https: true,
    preserve_host: true,
    protection,
    policies: [sitePolicySummary],
    headers: { response_set: {}, response_remove: [], request_set: {} },
  },
];
const shortRow = {
  id: 31,
  at: now,
  site_id: 1,
  method: "GET",
  path_class: "/api/health",
  status: 200,
  duration_ms: 12,
  peer: "198.51.100.7",
  country: "US",
  blocked: false,
  observed: false,
  signals: [],
  response_source: "upstream",
  rule_results: [],
};
const longRow = {
  ...shortRow,
  id: 32,
  method: "POST",
  path_class: longPath,
  status: 403,
  blocked: true,
  peer: "198.51.100.8",
  signals: ["flood"],
  response_source: "waf",
};
const detailFor = (row) => ({
  event: { ...row, protection_exemptions: [], policy_id: 0 },
  application: { name: "Portal", current_hostnames: ["portal.example.com"] },
  custom_rules: [],
  managed_rules: [],
  managed_metadata: "available",
  evidence_state: "not_captured",
  evidence_expires_at: null,
  evidence: null,
  policy_snapshot: null,
});
const report = {
  minutes: 15,
  site_id: 0,
  at: now,
  connections: 2,
  inflight: 0,
  reporting_replicas: 1,
  geo_updated_at: now,
  dropped_logs: 0,
  totals: {
    requests: 4,
    blocked: 1,
    flagged: 1,
    exempt: 0,
    errors: 0,
    rps: 0.4,
    clients: 2,
    mean_duration_ms: 18,
  },
  series: [],
  countries: [],
  statuses: [],
  response_statuses: [
    {
      site_id: 1,
      site_name: "Portal",
      hostnames: ["portal.example.com"],
      response_source: "upstream",
      status: 200,
      requests: 3,
    },
    {
      site_id: 1,
      site_name: "Portal",
      hostnames: ["portal.example.com"],
      response_source: "waf",
      status: 403,
      requests: 1,
    },
  ],
  signals: [],
  recent: [shortRow, longRow],
  systems: [],
};

const fixture = (p) => {
  if (p === "/api/setup") return { setup_required: false };
  if (p === "/api/me") return { username: "operator", csrf: "fixture" };
  if (p === "/api/status")
    return {
      database_available: true,
      configuration_version: 1,
      management_plaintext_non_loopback: false,
    };
  if (p === "/api/sites") return sites;
  if (p === "/api/certificates") return [];
  if (p === "/api/acme/accounts" || p === "/api/acme/jobs") return [];
  if (p === "/api/dns/credentials") return [];
  if (p === "/api/address-objects" || p === "/api/address-groups") return [];
  if (p === "/api/geolocation/local") return { public_ip: "", country: "", region: "" };
  if (p === "/api/jobs" || p === "/api/rules") return [];
  if (p === "/api/saved-searches" || p === "/api/kb/articles") return [];
  if (p === "/api/identity-providers" || p === "/api/application-presets") return [];
  if (p === "/api/notification-channels" || p === "/api/alerts") return [];
  if (p === "/api/alert-rules" || p === "/api/alert-deliveries") return [];
  if (p === "/api/alert-setup") return { default_rule_offer: false };
  if (p === "/api/rule-feeds") return [];
  if (p === "/api/signature-sets" || p === "/api/signature-sets/catalogue") return [];
  if (p === "/api/rule-catalog") return [];
  if (p === "/api/policy-capacity")
    return {
      limit: 8,
      distinct: 1,
      remaining: 7,
      community_rules: {
        limit: 2000,
        stored: 0,
        remaining: 2000,
        per_source_limit: 2000,
        sources: 0,
      },
      configurations: [],
    };
  if (p === "/api/policies") return [policy];
  if (p === "/api/policies/7") return policy;
  if (p === "/api/policies/7/history") return [];
  if (p === "/api/emergency-rules" || p === "/api/temporary-blocks") return [];
  if (p === "/api/protection-settings")
    return sites.map((s) => ({ site_id: s.id, settings: protection }));
  if (p === "/api/traffic-settings") return [];
  if (p === "/api/dashboard") return report;
  if (p === "/api/endpoint-costs") return { site_id: 1, hours: 1, endpoints: [] };
  if (p === "/api/access-logs")
    return { rows: [shortRow, longRow], next_cursor: "" };
  if (p === "/api/audit")
    return {
      rows: [
        {
          id: 90,
          at: now,
          actor: "operator",
          action: "policy.saved",
          resource: "policy:7 revision 12",
        },
      ],
      next_cursor: "",
    };
  if (p === "/api/live-traffic")
    return { events: [], application_totals: [], application_status: [] };
  if (p === "/api/traffic-events") return [];
  if (p === "/api/cloudflare")
    return {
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
    };
  return [];
};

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
    const deletes = [],
      duplicateWrites = [];
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const p = "/api" + url.pathname.slice(4);
      const detail = /^\/api\/access-logs\/(\d+)$/.exec(p);
      if (detail) {
        const row = [shortRow, longRow].find(
          (item) => item.id === Number(detail[1]),
        );
        return route.fulfill({ json: row ? detailFor(row) : {} });
      }
      if (request.method() === "POST" && p === "/api/policies/7/duplicate") {
        duplicateWrites.push(request.postDataJSON());
        return route.fulfill({
          json: {
            id: 8,
            revision: 1,
            name: "External traffic baseline (copy)",
            applications: [],
          },
        });
      }
      if (request.method() === "DELETE") deletes.push(p);
      return route.fulfill({ json: fixture(p) });
    });
    const go = async (hash) => {
      await page.goto(`${base}/#${hash}`);
      await page.waitForFunction(() => !!document.querySelector("#view h1"));
    };
    const heightOf = async (locator) => {
      for (let attempt = 0; attempt < 6; attempt++) {
        await locator.waitFor({ state: "visible" });
        try {
          const height = await locator.evaluate(
            (el) => el.getBoundingClientRect().height,
          );
          if (height > 0) return height;
        } catch {
          // A four-second dashboard repaint can detach the row mid-read.
        }
        await page.waitForTimeout(200);
      }
      throw new Error("row height could not be measured");
    };

    // Dashboard: compact single-line records, numeric alignment, method/path.
    await go("dashboard");
    await page
      .getByRole("region", { name: "Recent requests", exact: true })
      .waitFor();
    const dashboardRow = page.locator(
      'tr[data-action="request-details"][data-id="31"]',
    );
    await dashboardRow.waitFor();
    const rowHeight = await heightOf(dashboardRow);
    assert.ok(
      rowHeight >= 40 && rowHeight <= 48,
      `single-line request row height ${rowHeight} is between 40 and 48 px`,
    );
    const headerSizes = await page.evaluate(() =>
      [...document.querySelectorAll("#view .table-wrap th")].map((th) =>
        parseFloat(getComputedStyle(th).fontSize),
      ),
    );
    assert.ok(headerSizes.length > 0, "dashboard tables render headers");
    assert.ok(
      headerSizes.every((size) => size >= 12),
      `table headers are at least 12px: ${headerSizes.join(",")}`,
    );
    const numeric = await page.evaluate(() => {
      const table = document.querySelector(
        '[aria-label="Response status breakdown"]',
      );
      const th = table?.querySelector("th.num");
      const td = table?.querySelector("td.num");
      return {
        headers: [...(table?.querySelectorAll("th.num") || [])].map(
          (el) => getComputedStyle(el).textAlign,
        ),
        cells: [...(table?.querySelectorAll("td.num") || [])].map(
          (el) => getComputedStyle(el).textAlign,
        ),
      };
    });
    assert.ok(numeric.headers.length > 0 && numeric.cells.length > 0, "numeric columns exist");
    assert.ok(
      numeric.headers.every((value) => value === "right") &&
        numeric.cells.every((value) => value === "right"),
      `numeric header and cells are right-aligned: ${JSON.stringify(numeric)}`,
    );
    assert.match(await dashboardRow.innerText(), /GET/);
    assert.match(await dashboardRow.innerText(), /\/api\/health/);
    const longRowLocator = page.locator(
      'tr[data-action="request-details"][data-id="32"]',
    );
    const pathCell = longRowLocator.locator(".request-path");
    assert.match(await longRowLocator.innerText(), /POST/);
    assert.equal(await pathCell.getAttribute("title"), longPath);
    const pathStyle = await pathCell.evaluate((el) => ({
      overflow: getComputedStyle(el).overflow,
      ellipsis: getComputedStyle(el).textOverflow,
      clipped: el.scrollWidth > el.clientWidth,
    }));
    assert.equal(pathStyle.overflow, "hidden");
    assert.equal(pathStyle.ellipsis, "ellipsis");
    assert.equal(pathStyle.clipped, true, "a long path is shortened with an ellipsis");
    assert.equal(
      await page.locator('#view button[data-action="request-details"]').count(),
      0,
      "request rows do not repeat a View details button",
    );

    // Clicking anywhere on a request row opens it; the keyboard opens it too.
    await dashboardRow.locator("td").nth(1).click();
    await page.waitForFunction(() => location.hash === "#requests/31");
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #31", exact: true })
      .waitFor();
    await page.locator("#view [data-request-back]").click();
    await page.waitForFunction(() => location.hash === "#dashboard");
    await dashboardRow.waitFor();
    await dashboardRow.focus();
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => location.hash === "#requests/31");
    await page.locator("#view [data-request-back]").click();
    await page.waitForFunction(() => location.hash === "#dashboard");
    await dashboardRow.waitFor();
    await dashboardRow.focus();
    await page.keyboard.press(" ");
    await page.waitForFunction(() => location.hash === "#requests/31");
    await page.locator("#view [data-request-back]").click();
    await page.waitForFunction(() => location.hash === "#dashboard");

    // Policies: one visible action, the rest in a menu, Delete asks first.
    await go("policies");
    const policyRow = page
      .getByRole("region", { name: "Protection policies", exact: true })
      .locator("tbody tr")
      .first();
    await policyRow.waitFor();
    const visibleActions = await policyRow.evaluate((row) =>
      [...row.querySelectorAll(".table-actions .row-action-group > *")]
        .filter(
          (el) =>
            !el.matches(".row-menu-toggle") &&
            !el.matches(".row-menu") &&
            !el.closest(".row-menu"),
        )
        .map((el) => el.textContent.trim()),
    );
    assert.deepEqual(
      visibleActions,
      ["Edit"],
      "a row shows at most one visible action",
    );
    const deleteItem = policyRow.locator(
      '.row-menu [data-action="delete-policy"]',
    );
    assert.equal(
      await deleteItem.isVisible(),
      false,
      "Delete is in the menu, not visible on the row",
    );
    const alignment = await policyRow.evaluate((row) => ({
      cell: getComputedStyle(row.querySelector("td.table-actions")).textAlign,
      head: getComputedStyle(
        row.closest("table").querySelector("th.table-actions"),
      ).textAlign,
    }));
    assert.deepEqual(alignment, { cell: "right", head: "right" });
    await policyRow.locator("[data-row-menu]").click();
    assert.equal(await deleteItem.isVisible(), true, "the row menu opens");
    const menuLabels = await policyRow
      .locator(".row-menu .row-menu-item")
      .allInnerTexts();
    assert.deepEqual(menuLabels, ["Assign applications", "History", "Duplicate", "Delete"]);
    await deleteItem.click();
    const deleteDialog = page.getByRole("dialog", { name: "Delete policy" });
    await deleteDialog
      .getByRole("heading", { name: "Delete policy" })
      .waitFor();
    assert.match(
      await deleteDialog.innerText(),
      /External traffic baseline/,
      "Delete names the policy it removes",
    );
    assert.equal(
      await page.evaluate(() => document.activeElement?.textContent),
      "Cancel",
      "focus starts on the safe choice",
    );
    await page.keyboard.press("Escape");
    await deleteDialog.waitFor({ state: "detached" });
    assert.deepEqual(deletes, [], "a dismissed Delete sends no request");
    await page.waitForFunction(
      () =>
        document.activeElement?.getAttribute("data-action") ===
          "delete-policy" &&
        document.querySelector(".row-menu")?.hidden === false,
    );
    await page.keyboard.press("Escape");
    await page.waitForFunction(
      () => document.querySelector(".row-menu")?.hidden === true,
    );
    // Duplicate sends the current revision and keeps the page on the list.
    await policyRow.locator("[data-row-menu]").click();
    await policyRow.locator('.row-menu [data-action="duplicate-policy"]').click();
    await page.waitForFunction(
      () => document.querySelector("#toast, .notice")?.textContent?.includes("Policy duplicated"),
    );
    assert.deepEqual(duplicateWrites, [{ revision: 12 }]);

    // Activity: request rows show path on the default view; one-line audit
    // rows are compact on the audit trail view.
    await go("activity");
    const activityRow = page.locator(
      'tr[data-action="request-details"][data-id="32"]',
    );
    await activityRow.waitFor();
    assert.match(await activityRow.innerText(), /POST/);
    assert.equal(
      await activityRow.locator(".request-path").getAttribute("title"),
      longPath,
    );
    await go("activity/audit");
    await page
      .getByRole("region", { name: "Administrative audit", exact: true })
      .waitFor();
    const auditRow = page
      .getByRole("region", { name: "Administrative audit", exact: true })
      .locator("tbody tr")
      .first();
    const auditHeight = await heightOf(auditRow);
    assert.ok(
      auditHeight >= 40 && auditHeight <= 48,
      `single-line audit row height ${auditHeight} is between 40 and 48 px`,
    );

    // Application request list: method and path, rows open by click.
    await go("applications/1/traffic");
    await page.getByRole("heading", { name: "Recent traffic", exact: true }).waitFor();
    const appRow = page
      .locator('#application-traffic tr[data-action="request-details"]')
      .first();
    await appRow.waitFor();
    const appText = await appRow.innerText();
    assert.match(appText, /GET/);
    assert.match(appText, /\/api\/health/);
    const appHeight = await heightOf(appRow);
    assert.ok(
      appHeight >= 40 && appHeight <= 48,
      `application request row height ${appHeight} is between 40 and 48 px`,
    );
    await appRow.locator("td").nth(1).click();
    await page.waitForFunction(() => location.hash === "#requests/31");
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #31", exact: true })
      .waitFor();

    // Phone width: an overflowing table shows its scroll sign.
    await page.setViewportSize({ width: 390, height: 844 });
    await go("dashboard");
    await page
      .getByRole("region", { name: "Recent requests", exact: true })
      .waitFor();
    const phone = await page.evaluate(() => {
      const wrap = document.querySelector(
        '[aria-label="Recent requests"]',
      );
      const shell = wrap?.closest(".table-shell");
      const cue = shell?.querySelector(".table-scroll-cue");
      const style = cue ? getComputedStyle(cue) : null;
      const wrapBox = wrap?.getBoundingClientRect();
      const cueBox = cue?.getBoundingClientRect();
      const rows = wrap
        ? [...wrap.querySelectorAll("tbody tr")].map((row) =>
            row.getBoundingClientRect(),
          )
        : [];
      const overlaps = (a, b) =>
        a.left < b.right &&
        b.left < a.right &&
        a.top < b.bottom &&
        b.top < a.bottom;
      return {
        overflowing: !!wrap && wrap.scrollWidth > wrap.clientWidth + 1,
        cueShown: !!cue && style.display !== "none" && style.visibility !== "hidden",
        cueText: cue?.textContent || "",
        pageWidth: document.documentElement.scrollWidth,
        viewport: innerWidth,
        cueHitsRows:
          !!cueBox && rows.some((row) => overlaps(cueBox, row)),
        cueHitsWrap: !!cueBox && !!wrapBox && overlaps(cueBox, wrapBox),
        cueInViewport:
          !!cueBox &&
          cueBox.left >= 0 &&
          cueBox.right <= innerWidth + 1 &&
          cueBox.top >= 0,
      };
    });
    assert.equal(phone.overflowing, true, "the table overflows at phone width");
    assert.equal(phone.cueShown, true, "an overflowing table shows a scroll sign");
    assert.match(phone.cueText, /Scroll/i);
    assert.equal(phone.cueHitsRows, false, "the scroll sign covers no table row");
    assert.equal(phone.cueHitsWrap, false, "the scroll sign sits outside the table frame");
    assert.equal(phone.cueInViewport, true, "the scroll sign is fully in view");
    assert.ok(
      phone.pageWidth <= phone.viewport + 1,
      `the page itself does not scroll sideways (${phone.pageWidth} > ${phone.viewport})`,
    );
    assert.deepEqual(errors, []);
    console.log("dashboard tables suite passed");
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => {
  console.error(e.message || e);
  process.exit(1);
});
