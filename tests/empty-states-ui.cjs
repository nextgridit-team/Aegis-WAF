/* aegis-browser-suite: {"name": "empty-states", "timeout": 300} */
/* Empty lists suite (issue #471): production bundle, stubbed management API.

   Opens every list page with empty data and checks that each renders the one
   shared empty state (web/src/empty-state.ts) with "Nothing yet", that a
   filtered list says "No match for these filters" instead, and that an empty
   state never repeats the page's main button. Runs each view at 1440 px in the
   light theme and 390 px in the dark theme.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave NODE_PATH=tests/node_modules \
          node tests/empty-states-ui.cjs
*/
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");

const now = "2026-12-22T15:04:00Z";
const emptyDashboard = {
  minutes: 15,
  site_id: 0,
  at: now,
  connections: 0,
  inflight: 0,
  reporting_replicas: 0,
  geo_updated_at: null,
  dropped_logs: 0,
  totals: {
    requests: 0,
    blocked: 0,
    flagged: 0,
    exempt: 0,
    errors: 0,
    rps: 0,
    clients: 0,
    mean_duration_ms: 0,
  },
  series: [],
  countries: [],
  statuses: [],
  response_statuses: [],
  signals: [],
  recent: [],
  systems: [],
  protection_totals: { protected: 0, watching: 0, partial: 0, unprotected: 0, off: 0 },
};
const cloudflareView = {
  configured: true,
  account_id: "fixture-account",
  account_name: "Fixture account",
  token_status: "valid",
  token_expires_on: null,
  verified_at: now,
  revision: 1,
  application_ids: [],
  applications: [],
  required_permissions: [],
  create_token_url: "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_settings%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=Aegis",
};
const cloudflareReport = {
  ok: true,
  token_status: "valid",
  token_expires_on: null,
  account: { id: "fixture-account", name: "Fixture account" },
  permissions: [],
  applications: [],
  problems: [],
  create_token_url: "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_settings%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=Aegis",
};
let cloudflareTestReport = cloudflareReport;
const emptyRequestDetail = {
  event: {
    id: 1,
    at: now,
    site_id: 1,
    method: "GET",
    status: 403,
    duration_ms: 5,
    peer: "198.51.100.7",
    blocked: true,
    request_id: "empty-1",
    country: "US",
    signals: [],
    policy_id: 0,
    rule_results: [],
  },
  application: {
    name: "Empty fixture application",
    current_hostnames: ["empty.example.com"],
  },
  policy_snapshot: null,
  custom_rules: [],
  managed_rules: [],
  managed_metadata: "available",
  managed_pack_metadata: "available",
  evidence_state: "captured",
  evidence_expires_at: "2026-12-29T15:04:00Z",
  evidence: { facts: {}, content_type: "text/html", body_length: 0 },
};
const emptyRule = {
  id: 44,
  site_id: 1,
  enabled: false,
  expires_at: null,
  revision: 1,
  status: "draft",
  spec: {
    schema_version: 1,
    name: "Empty replay rule",
    scope: { site_id: 1 },
    all: [{ field: "path", op: "equals", value: "/private" }],
    action: "observe",
    ttl_seconds: 3600,
  },
};
const decidedProposal = {
  id: 6,
  key_id: 3,
  key_name: "Review agent",
  status: "rejected",
  method: "POST",
  path: "/api/rules/44/disable",
  operation: "POST /api/rules/{id}/disable",
  reason: "Early attempt before the campaign ended",
  diff: [],
  simulation: null,
  config_version: 10,
  created_at: "2026-12-25T09:00:00Z",
  expires_at: "2026-12-26T09:00:00Z",
  decided_at: "2026-12-25T10:00:00Z",
  decided_by: "operator",
  can_approve: false,
  can_reject: false,
};
const feedSources = [
  {
    id: 1,
    name: "Application source",
    url: "https://feeds.example.com/app.json",
    site_id: 1,
    last_attempt: null,
    last_success: null,
    next_sync: now,
    error: "",
    candidates: 1,
    pending: 0,
    rule_count: 1,
    rule_limit: 2000,
  },
  {
    id: 2,
    name: "Workspace catalogue",
    url: "https://feeds.example.com/catalogue.json",
    site_id: 0,
    last_attempt: now,
    last_success: now,
    next_sync: now,
    error: "",
    candidates: 1,
    pending: 0,
    rule_count: 1,
    rule_limit: 2000,
  },
];
const oneSite = {
  id: 1,
  name: "Empty fixture application",
  hostnames: ["empty.example.com"],
  upstream: "http://192.0.2.10:8080",
  enabled: true,
  certificate_id: null,
  redirect_https: true,
  preserve_host: true,
  protection: {
    mode: "observe",
    requests_per_second: 20,
    burst: 60,
    site_requests_per_second: 200,
    site_burst: 600,
    bot_mode: "observe",
    bot_challenge: { enabled: false, score_threshold: 65, clearance_minutes: 30, risk_requests_per_second: 30, risk_burst: 90 },
  },
  policies: [],
  protection_status: {
    state: "unprotected",
    reason: "No policy is assigned.",
    scopes: [],
  },
  headers: { response_set: {}, response_remove: [], request_set: {} },
};

const EMPTY_ROUTES = [
  {
    route: "dashboard",
    // Without an application the dashboard shows the same three-step
    // first-application guide and main action instead of empty panels.
    descriptions: [],
    guide: {
      heading: "Add your first application",
      text: [
        "YOUR FIRST APPLICATION",
        "Bring your domain, upstream address and certificate together, then review what your application receives.",
        "Prepare TLS",
        "Connect your application",
        "Verify and tune",
      ],
    },
  },
  {
    route: "applications",
    // The empty Applications page keeps main's three-step first-application
    // guide; the shared empty state is still used for "no match" filters.
    descriptions: [],
    guide: {
      heading: "Connect it. Choose protection. Verify traffic.",
      text: [
        "YOUR FIRST APPLICATION",
        "Bring your domain, upstream address and certificate together, then review what your application receives.",
        "Prepare TLS",
        "Connect your application",
        "Verify and tune",
      ],
    },
  },
  {
    route: "cloudflare",
    descriptions: ["Applications appear here once connected."],
  },
  {
    route: "traffic",
    descriptions: [
      "Applications appear here for per-application capture settings.",
      "Captured samples appear here after capture is enabled and requests arrive.",
    ],
  },
  {
    route: "activity",
    descriptions: [
      "Recorded requests appear here as traffic reaches your applications.",
      "Set request filters and save them under a name to reopen them later.",
    ],
  },
  {
    route: "activity/audit",
    descriptions: ["Administrative changes appear here as they are recorded."],
  },
  {
    route: "policies",
    descriptions: [
      "Policies you create appear here.",
      "Applications appear here with their assigned policies. Add an application before assigning a policy.",
      "Temporary blocks appear here while active or recently ended.",
      "Emergency rules appear here while active or recently ended.",
    ],
  },
  {
    route: "rules",
    descriptions: ["Rules you create or import appear here."],
  },
  {
    route: "rule-feeds",
    descriptions: ["Rule sources appear here once you add a manifest URL."],
  },
  {
    route: "signature-sets",
    descriptions: [
      "Signature sets available in this build appear here.",
      "Loaded signature sets appear here.",
    ],
  },
  {
    route: "address-objects",
    descriptions: [
      "Address objects you create appear here.",
      "Address groups collect related objects.",
    ],
  },
  {
    route: "application-access",
    descriptions: [
      "Identity providers you connect appear here.",
      "Applications appear here once connected. Add an application before assigning access.",
      "Active sign-in sessions appear here after a client signs in through an assigned provider.",
    ],
  },
  {
    route: "ai",
    descriptions: ["API keys you create appear here with their permissions and expiry."],
  },
  {
    route: "proposals",
    descriptions: ["Change proposals from agents appear here for review."],
  },
  {
    route: "suggestions",
    descriptions: [
      "Suggestions appear here when an attack needs action outside Aegis, such as at your firewall or provider.",
    ],
  },
  {
    route: "certificates",
    descriptions: ["Certificates you request or upload appear here with their status and renewal."],
  },
  {
    route: "authorities",
    descriptions: [
      "Certificate authority accounts appear here.",
      "Cloudflare DNS credentials appear here.",
    ],
  },
  {
    route: "alerts",
    descriptions: ["Alerts appear here when a trigger rule matches."],
  },
  {
    route: "alerts/rules",
    descriptions: ["Trigger rules decide when Aegis alerts you."],
  },
  {
    route: "alerts/destinations",
    descriptions: [
      "Destinations deliver alerts to your tools or team.",
      "Deliveries appear here after an alert is sent to a destination.",
    ],
  },
  {
    route: "account",
    descriptions: [
      "Signed-in browsers for your account appear here.",
      "Administrators for this workspace appear here.",
    ],
  },
  {
    route: "requests/1",
    descriptions: [
      "Custom rule results appear here when recorded rules match this request.",
      "Detection rule matches appear here when signatures inspect this request. An earlier decision may have skipped inspection.",
      "Retained request fields appear here when capture recorded values for this request.",
    ],
  },
  // Not a list page, but the walk opens every page without data.
  { route: "system", descriptions: [] },
];

(async () => {
  const server = http.createServer((req, res) => {
    const f = path.join(
      __dirname,
      "../internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]),
    );
    if (!fs.existsSync(f)) return res.writeHead(404).end();
    res.setHeader(
      "Content-Type",
      f.endsWith(".js")
        ? "application/javascript"
        : f.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.end(fs.readFileSync(f));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    let sites = [],
      rules = [],
      proposalFixtures = [],
      ruleFeeds = [],
      role = "owner";
    page.on("pageerror", (e) => errors.push(e.message));
    await page.route("**/api/**", async (route) => {
      const p = new URL(route.request().url()).pathname;
      let json = [];
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/login/sso") json = { enabled: false };
      if (p === "/api/me")
        json = { username: "operator", role, csrf: "fixture", mfa_enabled: false };
      if (p === "/api/status")
        json = {
          database_available: true,
          configuration_version: 1,
          management_plaintext_non_loopback: false,
          propagation_seconds: 2,
          dropped_access_logs: 0,
        };
      if (p === "/api/sites") json = sites;
      if (p === "/api/geolocation/local")
        json = { public_ip: "", country: "", region: "" };
      if (p === "/api/audit" || p === "/api/access-logs")
        json = { rows: [], next_cursor: "" };
      if (p === "/api/access-logs/1") json = emptyRequestDetail;
      if (p === "/api/rules") json = rules;
      if (p === "/api/rule-feeds") json = ruleFeeds;
      if (p === "/api/agent-proposals") json = proposalFixtures;
      if (p === "/api/alert-setup")
        json = {
          default_rule_offer: false,
          default_rule: {
            name: "Unusual blocked requests",
            enabled: true,
            kind: "blocked_volume",
            site_id: 0,
            threshold: 4,
            window_minutes: 5,
            cooldown_minutes: 15,
            channel_ids: [],
          },
          certificate_rules_offer: false,
          certificate_rules: [],
        };
      if (p === "/api/agent-access") json = { enabled: false, endpoint: "/mcp" };
      if (p === "/api/policy-capacity")
        json = {
          memory_budget: 536870912,
          estimated_bytes: 0,
          distinct: 0,
          engines: 0,
          evictions: 0,
          recompiles: 0,
          community_rules: {
            limit: 2000,
            stored: 0,
            remaining: 2000,
            per_source_limit: 2000,
            sources: 0,
          },
          configurations: [],
        };
      if (p === "/api/rate-state")
        json = {
          settings: {
            backend: "memory",
            address: "redis:6379",
            username: "",
            tls: false,
            timeout_ms: 120,
          },
          revision: 1,
          loaded_revision: 1,
          has_password: false,
          backend_failures: 0,
        };
      if (p === "/api/log-settings")
        json = {
          retention_hours: 336,
          audit_retention_hours: 720,
          revision: 1,
          last_cleanup_at: null,
          last_export_at: null,
          cleanup_error: "",
          export_error: "",
          access_deleted: 0,
          audit_deleted: 0,
          evidence_deleted: 0,
          pending_access_export: false,
          pending_audit_export: false,
          unexported_access_logs: 0,
          unexported_audit_events: 0,
          log_storage_bytes: 0,
          dropped_stdout_logs: 0,
          dropped_database_logs: 0,
        };
      if (p === "/api/dashboard") json = emptyDashboard;
      if (p === "/api/cloudflare") json = cloudflareView;
      if (p === "/api/cloudflare/test") json = cloudflareTestReport;
      await route.fulfill({ json });
    });

    const url = `http://127.0.0.1:${server.address().port}/`;
    const open = async (hash, width, theme) => {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 });
      await page.goto(url + "#" + hash);
      await page.evaluate((value) => localStorage.setItem("aegis-theme", value), theme);
      await page.reload();
      await page.locator("#view h1").first().waitFor({ timeout: 15000 });
    };

    for (const combo of [
      { width: 1440, theme: "light" },
      { width: 390, theme: "dark" },
    ]) {
      for (const entry of EMPTY_ROUTES) {
        await open(entry.route, combo.width, combo.theme);
        if (entry.guide) {
          const guide = page.locator("#view .application-start");
          await guide.waitFor({ timeout: 15000 });
          await guide
            .getByRole("heading", { name: entry.guide.heading, exact: true })
            .waitFor();
          const guideText = await guide.innerText();
          for (const value of entry.guide.text) {
            assert.ok(
              guideText.includes(value),
              `${entry.route} at ${combo.width}: first-application guide says ${value}`,
            );
          }
          for (const name of ["Request certificate", "Add application"]) {
            assert.ok(
              (await guide.getByRole("button", { name, exact: true }).count()) > 0,
              `${entry.route} at ${combo.width}: first-application guide keeps ${name}`,
            );
          }
          assert.equal(
            await page.locator("#view [data-empty-state]").count(),
            0,
            `${entry.route} at ${combo.width}: empty Applications page keeps the guide instead of the shared empty state`,
          );
        }
        if (entry.descriptions.length) {
          await page
            .locator("#view [data-empty-state]")
            .first()
            .waitFor({ timeout: 15000 });
          await page
            .waitForFunction(
              (expected) => {
                const text = [...document.querySelectorAll("#view [data-empty-state]")]
                  .filter((node) => node.getClientRects().length > 0)
                  .map((node) => node.innerText)
                  .join("\n");
                return expected.every((value) => text.includes(value));
              },
              entry.descriptions,
              { timeout: 15000 },
            )
            .catch(async (error) => {
              const text = await page.evaluate(() =>
                [...document.querySelectorAll("#view [data-empty-state]")]
                  .filter((node) => node.getClientRects().length > 0)
                  .map((node) => node.innerText)
                  .join(" | "),
              );
              throw new Error(
                `${entry.route} at ${combo.width} missing expected empty text: ${text} (${error.message})`,
              );
            });
        }
        const expectedHeadingSize = await page.evaluate(() =>
          getComputedStyle(document.documentElement)
            .getPropertyValue("--text-md")
            .trim(),
        );
        const states = await page.evaluate(() =>
          [...document.querySelectorAll("[data-empty-state]")]
            .filter((node) => node.getClientRects().length > 0)
            .map((node) => {
              const heading = node.querySelector("h2");
              return {
                kind: node.getAttribute("data-empty-kind"),
                title: heading?.textContent || "",
                headingSize: heading ? getComputedStyle(heading).fontSize : "",
                text: node.innerText,
                primaryButtons: node.querySelectorAll("button.primary").length,
              };
            }),
        );
        for (const state of states) {
          assert.equal(
            state.title,
            state.kind === "filtered" ? "No match for these filters" : "Nothing yet",
            `${entry.route} at ${combo.width}: shared empty-state heading`,
          );
          assert.equal(
            state.headingSize,
            expectedHeadingSize,
            `${entry.route} at ${combo.width} ${combo.theme}: empty-state heading keeps the shared text size`,
          );
          assert.equal(
            state.primaryButtons,
            0,
            `${entry.route} at ${combo.width}: an empty state never repeats the main button`,
          );
          assert.ok(
            state.text.length > state.title.length,
            `${entry.route} at ${combo.width}: empty state says what would appear here`,
          );
        }
        if (entry.descriptions.length) {
          assert.ok(
            states.length > 0,
            `${entry.route} at ${combo.width}: expected an empty state`,
          );
          const titles = new Set(states.map((state) => state.title));
          assert.deepEqual(
            [...titles],
            ["Nothing yet"],
            `${entry.route} at ${combo.width}: unfiltered empty lists say Nothing yet`,
          );
        }
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth > innerWidth + 1,
        );
        assert.equal(
          overflow,
          false,
          `${entry.route} at ${combo.width} ${combo.theme}: no horizontal overflow`,
        );
      }
    }

    // A filtered list says "No match for these filters" instead of "Nothing yet".
    await open("activity?blocked=true", 1440, "light");
    await page
      .locator("#view [data-empty-state][data-empty-kind='filtered']")
      .first()
      .waitFor({ timeout: 15000 });
    const filtered = await page.evaluate(() =>
      [...document.querySelectorAll("#view [data-empty-state]")].map((node) => ({
        kind: node.getAttribute("data-empty-kind"),
        title: node.querySelector("h2")?.textContent || "",
        text: node.innerText,
      })),
    );
    assert.ok(
      filtered.some(
        (state) =>
          state.kind === "filtered" &&
          state.title === "No match for these filters" &&
          state.text.includes("Adjust or clear the filters"),
      ),
      "a filtered activity list uses the filtered empty state",
    );
    // The audit trail is its own view; unfiltered it still says Nothing yet.
    await open("activity/audit", 1440, "light");
    await page
      .locator("#view [data-empty-state][data-empty-kind='empty']")
      .first()
      .waitFor({ timeout: 15000 });
    const auditEmpty = await page.evaluate(() =>
      [...document.querySelectorAll("#view [data-empty-state]")].map((node) => ({
        kind: node.getAttribute("data-empty-kind"),
        title: node.querySelector("h2")?.textContent || "",
        text: node.innerText,
      })),
    );
    assert.ok(
      auditEmpty.some(
        (state) => state.kind === "empty" && state.title === "Nothing yet",
      ),
      "the unfiltered audit trail says Nothing yet",
    );
    const nothingText = auditEmpty.find((state) => state.kind === "empty").text;
    const matchText = filtered.find((state) => state.kind === "filtered").text;
    assert.notEqual(
      matchText,
      nothingText,
      "Nothing yet and No match for these filters have different texts",
    );

    // A filtered applications list uses the same filtered wording.
    sites = [oneSite];
    await open("applications", 1440, "light");
    await page.locator("#application-list tbody tr").first().waitFor({ timeout: 15000 });
    await page.getByLabel("Find an application").fill("no such application");
    await page
      .locator(
        "#application-list [data-empty-state][data-empty-kind='filtered']",
      )
      .waitFor({ timeout: 15000 });
    await page
      .locator("#application-list [data-empty-state]")
      .getByRole("heading", { name: "No match for these filters", exact: true })
      .waitFor();
    sites = [];

    const assertSharedEmpty = async (scope, description, label) => {
      const state = scope
        .locator("[data-empty-state]")
        .filter({ hasText: description });
      await state.waitFor({ timeout: 15000 });
      assert.equal(
        await state
          .getByRole("heading", { name: "Nothing yet", exact: true })
          .count(),
        1,
        `${label}: shared empty state heading`,
      );
      assert.equal(
        await state.locator("button.primary").count(),
        0,
        `${label}: an empty state never repeats the main button`,
      );
      return state;
    };

    // Surfaces the empty-data page walk cannot reach without extra driving.
    // The dashboard panel exists only with at least one application, so the
    // per-replica resources empty state is checked with a minimal application.
    sites = [oneSite];
    await open("dashboard", 1440, "light");
    await page.locator("[data-replica-resources] summary").click();
    await assertSharedEmpty(
      page.locator("#view"),
      "Replica resource usage appears here once replicas report.",
      "dashboard per-replica resources",
    );
    sites = [];

    cloudflareTestReport = { ...cloudflareReport, ok: false };
    role = "read_only";
    await open("cloudflare", 1440, "light");
    await assertSharedEmpty(
      page.locator("#view"),
      "Selected applications appear here. Check access to choose which applications take part.",
      "cloudflare selected applications",
    );
    role = "owner";
    cloudflareTestReport = cloudflareReport;

    sites = [oneSite];
    await open("applications/1/protection", 1440, "light");
    const protection = page.locator("#application-protection-summary");
    await protection.waitFor();
    await assertSharedEmpty(
      protection,
      "Client scopes appear here once the gateway computes this application's protection status.",
      "application client scopes",
    );
    sites = [];

    rules = [emptyRule];
    await open("rules", 1440, "light");
    const ruleRow = page
      .locator('#view [aria-label="Rules"] tbody tr')
      .filter({ hasText: "Empty replay rule" });
    await ruleRow.locator("[data-row-menu]").click();
    await ruleRow.getByRole("menuitem", { name: "Test", exact: true }).click();
    const replayDialog = page.getByRole("dialog");
    await replayDialog
      .getByRole("heading", { name: "Test a rule against evidence", exact: true })
      .waitFor();
    await assertSharedEmpty(
      replayDialog,
      "Captured samples for this application appear here. Enable traffic capture, send requests through it, and try again.",
      "policy replay samples",
    );
    await replayDialog
      .getByRole("button", { name: "Close dialog", exact: true })
      .click();
    await replayDialog.waitFor({ state: "detached" });
    rules = [];

    proposalFixtures = [decidedProposal];
    await open("proposals", 1440, "light");
    await assertSharedEmpty(
      page.locator("#view"),
      "No proposals are waiting for a decision.",
      "proposals with only decided items",
    );
    await page
      .getByRole("region", { name: "Decided proposals", exact: true })
      .waitFor();
    proposalFixtures = [];

    sites = [oneSite];
    ruleFeeds = feedSources;
    await open("rule-feeds", 1440, "light");
    for (const [name, description] of [
      ["Application source", "No candidates available. Sync the source first."],
      ["Workspace catalogue", "No candidates available."],
    ]) {
      const sourceRow = page.locator("#view tr").filter({ hasText: name });
      await sourceRow.locator("[data-row-menu]").click();
      await sourceRow
        .getByRole("menuitem", { name: "Review", exact: true })
        .click();
      const feedDialog = page.getByRole("dialog");
      await feedDialog.getByRole("heading", { name, exact: true }).waitFor();
      await assertSharedEmpty(
        feedDialog,
        description,
        `feed review ${name}`,
      );
      await feedDialog.getByRole("button", { name: "Close", exact: true }).click();
      await feedDialog.waitFor({ state: "detached" });
    }
    ruleFeeds = [];
    sites = [];

    await open("policies/new", 1440, "light");
    const policyForm = page.locator("#policy-form");
    await policyForm.waitFor();
    await page
      .getByRole("navigation", { name: "Policy sections" })
      .getByRole("button", { name: "Targeted rules" })
      .click();
    await policyForm.locator("[name=community_enabled]").check();
    await assertSharedEmpty(
      policyForm,
      "No catalogue rules available. Configure or sync a source to add community mitigations.",
      "policy community catalogue",
    );

    assert.deepEqual(errors, []);
    console.log(
      "PASS: every list page renders the shared empty state with empty data, filtered lists use distinct text, converted list branches behind dialogs and drill-downs assert their empty states, and no empty state repeats the main button.",
    );
  } finally {
    if (browser) await browser.close();
    await new Promise((r) => server.close(r));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
