/* aegis-browser-suite: {"name": "dashboard-errors"} */
/* Dashboard error taxonomy and component states fixture: production bundle,
   stubbed management API. Simulates, per component, each failure class the
   stage-3 redesign separates: gateway unreachable (aborted route or 5xx), data
   unavailable (API refusal for one section) and internal display fault
   (malformed successful response). Asserts the inline error with Retry, that
   untouched sections keep working, that no raw exception text reaches the
   operator, and that the header agrees with the page-level fallback, which is
   reserved for gateway unreachability.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/dashboard-errors-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");

const report = {
  minutes: 15,
  site_id: 0,
  at: "2026-12-27T15:04:00Z",
  connections: 0,
  inflight: 0,
  reporting_replicas: 1,
  geo_updated_at: null,
  dropped_logs: 0,
  systems: [],
  series: [],
  countries: [],
  statuses: [],
  response_statuses: [],
  signals: [],
  recent: [],
  application_statuses: [],
  protection_totals: {
    protected: 1,
    watching: 0,
    partial: 0,
    unprotected: 0,
    off: 0,
  },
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
};

const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/login/sso": { enabled: false },
  "/api/me": {
    username: "operator",
    csrf: "fixture",
    role: "owner",
    mfa_enabled: false,
  },
  "/api/status": {
    database_available: true,
    configuration_version: 1,
    management_plaintext_non_loopback: false,
  },
  "/api/sites": [
    {
      id: 2,
      name: "Portal",
      hostnames: ["portal.example.com"],
      enabled: true,
      certificate_id: 1,
      protection_status: {
        state: "protected",
        reason: "Request inspection blocks attacks.",
        scopes: [],
      },
    },
  ],
  "/api/certificates": [],
  "/api/acme/accounts": [],
  "/api/acme/jobs": [],
  "/api/dns/credentials": [],
  "/api/address-objects": [],
  "/api/address-groups": [],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/dashboard": report,
  "/api/endpoint-costs": { site_id: 2, hours: 1, endpoints: [] },
  "/api/notification-channels": [
    {
      id: 1,
      name: "Ops webhook",
      provider: "webhook",
      enabled: true,
      revision: 1,
      has_config: true,
    },
  ],
  "/api/alert-rules": [],
  "/api/alerts": [
    {
      id: 1,
      rule_id: 1,
      at: "2026-12-27T14:58:00Z",
      kind: "blocked_volume",
      severity: "warning",
      site_id: 2,
      title: "Blocked volume on Portal",
      details: "",
      count: 12,
      window_start: "2026-12-27T14:50:00Z",
      window_end: "2026-12-27T14:55:00Z",
      acknowledged_at: null,
      acknowledged_by: "",
      cleared_at: null,
    },
  ],
  "/api/alert-deliveries": [
    {
      id: 1,
      alert_id: 1,
      channel_id: 1,
      status: "sent",
      attempts: 1,
      error: "",
      next_attempt: "2026-12-27T15:00:00Z",
    },
  ],
  "/api/alert-setup": {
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
  },
  "/api/rate-state": {
    settings: {
      backend: "memory",
      address: "",
      username: "",
      tls: false,
      timeout_ms: 120,
    },
    revision: 1,
    loaded_revision: 1,
    has_password: false,
    backend_failures: 0,
  },
  "/api/log-settings": {
    retention_hours: 24,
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
  },
  "/api/agent-access": { enabled: false, endpoint: "" },
  "/api/agent-keys": [],
  "/api/sessions": [],
  "/api/administrators": [],
  "/api/audit": { rows: [], next_cursor: "" },
  "/api/access-logs": { rows: [], next_cursor: "" },
  "/api/saved-searches": [],
  "/api/policies": [],
  "/api/rules": [],
  "/api/rule-feeds": [],
  "/api/signature-sets": [],
  "/api/signature-sets/catalogue": [],
  "/api/traffic-settings": [],
  "/api/traffic-events": [],
  "/api/identity-providers": [],
  "/api/identity-providers/presets": [],
  "/api/application-access": [],
  "/api/application-sessions": [],
  "/api/application-presets": [],
  "/api/agent-proposals": [],
  "/api/protection-settings": [],
};

const rawException =
  /Cannot read propert|TypeError|ReferenceError|Failed to fetch|NetworkError|is not a function|undefined \(reading/i;

(async () => {
  const server = http.createServer((req, res) => {
    const file =
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]);
    const target = path.join(__dirname, "../internal/app/assets", file);
    if (!fs.existsSync(target)) {
      res.writeHead(404).end();
      return;
    }
    res.setHeader(
      "Content-Type",
      file.endsWith(".js")
        ? "application/javascript"
        : file.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.end(fs.readFileSync(target));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    // pathname -> { mode: "abort" | "status" | "shape", status?, error?, body? }
    const faults = new Map();
    await page.route("**/api/**", async (route) => {
      const { pathname } = new URL(route.request().url());
      const fault = faults.get(pathname);
      if (fault) {
        if (fault.mode === "abort") return route.abort();
        if (fault.mode === "status")
          return route.fulfill({
            status: fault.status,
            json: {
              error: fault.error || "Refused",
              ...(fault.operator === true ? { operator_message: true } : {}),
            },
          });
        if (fault.mode === "shape") return route.fulfill({ json: fault.body });
      }
      await route.fulfill({ json: fixtures[pathname] ?? [] });
    });

    const open = async (hash) => {
      await page.goto("about:blank");
      await page.goto(base + "/" + hash);
    };
    const headerText = async () =>
      (await page.locator("#connection").innerText()).trim();
    const assertNoRawText = async (where) => {
      const text = await page.locator("body").innerText();
      assert.doesNotMatch(
        text,
        rawException,
        `${where}: raw exception text must not reach the operator`,
      );
    };
    const sectionError = (kind, label) =>
      page
        .locator(`[data-section-state="error"][data-failure-kind="${kind}"]`)
        .filter({ hasText: label });
    const noSectionError = async () => {
      await page.waitForFunction(
        () => document.querySelectorAll('[data-section-state="error"]').length === 0,
      );
    };

    // 1. Page-level fallback and header agreement.
    faults.set("/api/status", { mode: "abort" });
    await open("#dashboard");
    await page.getByText("Workspace unavailable", { exact: true }).waitFor();
    assert.equal(await headerText(), "Gateway unreachable");
    await assertNoRawText("gateway abort");
    assert.equal(await page.locator('[data-page-state="gateway"]').count(), 1);
    faults.delete("/api/status");
    await page.getByRole("button", { name: "Try again", exact: true }).click();
    await page.getByText("Requests / second", { exact: true }).waitFor();
    assert.equal(await headerText(), "Gateway connected");

    faults.set("/api/sites", { mode: "status", status: 500 });
    await open("#dashboard");
    await page.getByText("Workspace unavailable", { exact: true }).waitFor();
    assert.equal(await headerText(), "Gateway unreachable");
    faults.clear();

    faults.set("/api/sites", {
      mode: "status",
      status: 403,
      error: "Forbidden for this role",
    });
    await open("#dashboard");
    await page.locator('[data-page-state="data"]').waitFor();
    assert.equal(
      await page.getByText("Workspace unavailable", { exact: true }).count(),
      0,
      "a section refusal must not show the gateway page fallback",
    );
    assert.equal(await headerText(), "Gateway connected");
    await assertNoRawText("page refusal");
    faults.clear();

    // 2. Dashboard panels.
    faults.set("/api/dashboard", { mode: "abort" });
    await open("#dashboard");
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    const overviewFailure = sectionError("gateway", "Traffic overview").first();
    await overviewFailure.waitFor();
    assert.equal(await headerText(), "Gateway unreachable");
    await assertNoRawText("dashboard abort");
    assert.equal(
      await page.getByRole("button", { name: "Protection settings" }).count(),
      1,
      "dashboard controls stay usable when its data section fails",
    );
    faults.delete("/api/dashboard");
    await overviewFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByText("Requests / second", { exact: true }).waitFor();
    await noSectionError();
    assert.equal(await headerText(), "Gateway connected");

    faults.set("/api/dashboard", { mode: "status", status: 500 });
    await open("#dashboard");
    await sectionError("gateway", "Traffic overview").first().waitFor();
    await assertNoRawText("dashboard 500");
    faults.clear();

    faults.set("/api/endpoint-costs", { mode: "abort" });
    await open("#dashboard?site_id=2");
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    const costFailure = sectionError("gateway", "Cost of protection").first();
    await costFailure.waitFor();
    await page.getByText("Requests / second", { exact: true }).waitFor();
    faults.delete("/api/endpoint-costs");
    await costFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "Cost of protection", exact: true })
      .waitFor();
    await noSectionError();

    faults.set("/api/endpoint-costs", {
      mode: "status",
      status: 403,
      error: "Forbidden",
    });
    await open("#dashboard?site_id=2");
    await sectionError("data", "Cost of protection").first().waitFor();
    await page.getByText("Requests / second", { exact: true }).waitFor();
    assert.equal(await headerText(), "Gateway connected");
    faults.clear();

    faults.set("/api/dashboard", { mode: "shape", body: {} });
    await open("#dashboard");
    await sectionError("internal", "Traffic overview").first().waitFor();
    await assertNoRawText("dashboard internal fault");
    assert.equal(await headerText(), "Gateway connected");
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    faults.clear();

    // 3. Alerts page sections and tabs.
    faults.set("/api/alerts", { mode: "abort" });
    await open("#alerts");
    await page.getByRole("heading", { name: "Alerts", exact: true }).waitFor();
    const inboxFailure = sectionError("gateway", "Alert inbox").first();
    await inboxFailure.waitFor();
    await page.getByRole("button", { name: "Trigger rules", exact: true }).waitFor();
    await page.getByText("Wake your agent, investigate through MCP").waitFor();
    await assertNoRawText("alerts abort");
    faults.delete("/api/alerts");
    await inboxFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByText("Blocked volume on Portal").waitFor();
    await noSectionError();

    faults.set("/api/alert-rules", { mode: "status", status: 500 });
    await open("#alerts");
    await page.getByRole("button", { name: "Trigger rules", exact: true }).click();
    await sectionError("gateway", "Trigger rules").first().waitFor();
    await page.getByRole("button", { name: "Destinations", exact: true }).click();
    await page
      .getByRole("heading", { name: "Notification destinations", exact: true })
      .waitFor();
    assert.equal(
      await page.getByRole("heading", { name: "Delivery history", exact: true }).count(),
      1,
    );
    faults.clear();

    faults.set("/api/notification-channels", {
      mode: "status",
      status: 403,
      error: "Forbidden",
    });
    await open("#alerts");
    await page.getByRole("button", { name: "Destinations", exact: true }).click();
    const destinationFailure = sectionError(
      "data",
      "Notification destinations",
    ).first();
    await destinationFailure.waitFor();
    await page
      .getByRole("heading", { name: "Delivery history", exact: true })
      .waitFor();
    assert.equal(await headerText(), "Gateway connected");
    faults.delete("/api/notification-channels");
    await destinationFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByText("Ops webhook").first().waitFor();
    await noSectionError();

    faults.set("/api/alerts", { mode: "shape", body: {} });
    await open("#alerts");
    await sectionError("internal", "Alert inbox").first().waitFor();
    await assertNoRawText("alerts internal fault");
    assert.equal(await headerText(), "Gateway connected");
    await page.getByRole("button", { name: "Destinations", exact: true }).waitFor();
    faults.clear();

    // 4. System page sections.
    faults.set("/api/log-settings", { mode: "abort" });
    await open("#system");
    await page.getByRole("heading", { name: "System", exact: true }).waitFor();
    const logsFailure = sectionError("gateway", "Logs & retention").first();
    await logsFailure.waitFor();
    await page.locator("#rate-state-form").waitFor();
    await assertNoRawText("system logs abort");
    faults.delete("/api/log-settings");
    await logsFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByText("Logging status", { exact: true }).waitFor();
    await noSectionError();
    assert.equal(
      await page
        .getByRole("heading", { name: "Prometheus metrics", exact: true })
        .count(),
      1,
      "the System page renders the Prometheus metrics panel once",
    );
    assert.equal(
      await page
        .getByRole("heading", { name: "Deployment stays simple", exact: true })
        .count(),
      1,
      "the System page renders the deployment panel once",
    );

    faults.set("/api/rate-state", { mode: "status", status: 500 });
    await open("#system");
    await sectionError("gateway", "Rate-limit state").first().waitFor();
    await page.locator("#log-settings-form").waitFor();
    faults.clear();

    faults.set("/api/rate-state", { mode: "shape", body: {} });
    await open("#system");
    await sectionError("internal", "Rate-limit state").first().waitFor();
    await page.locator("#log-settings-form").waitFor();
    await assertNoRawText("system internal fault");
    assert.equal(await headerText(), "Gateway connected");
    faults.clear();

    // 5. Agent access page sections.
    faults.set("/api/agent-keys", { mode: "abort" });
    await open("#ai");
    await page.getByRole("heading", { name: "Agent access", exact: true }).waitFor();
    const keysFailure = sectionError("gateway", "Agent API keys").first();
    await keysFailure.waitFor();
    await page.locator("#agent-toggle-form").waitFor();
    await assertNoRawText("agent keys abort");
    faults.delete("/api/agent-keys");
    await keysFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByRole("button", { name: "Create API key", exact: true }).waitFor();
    await noSectionError();

    faults.set("/api/agent-access", { mode: "status", status: 500 });
    await open("#ai");
    await sectionError("gateway", "MCP endpoint").first().waitFor();
    await page.getByRole("heading", { name: "Agent API keys", exact: true }).waitFor();
    faults.clear();

    faults.set("/api/agent-keys", { mode: "shape", body: {} });
    await open("#ai");
    await sectionError("internal", "Agent API keys").first().waitFor();
    await page.locator("#agent-toggle-form").waitFor();
    await assertNoRawText("agent keys internal fault");
    assert.equal(await headerText(), "Gateway connected");
    faults.clear();

    // 6. Account and Activity page sections.
    faults.set("/api/sessions", { mode: "abort" });
    await open("#account");
    await page.getByRole("heading", { name: "Account", exact: true }).waitFor();
    const sessionsFailure = sectionError("gateway", "Sessions").first();
    await sessionsFailure.waitFor();
    await page.getByRole("heading", { name: "Password", exact: true }).waitFor();
    await page
      .getByRole("heading", { name: "Two-factor authentication", exact: true })
      .waitFor();
    await assertNoRawText("account sessions abort");
    faults.delete("/api/sessions");
    await sessionsFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByRole("heading", { name: "Sessions", exact: true }).waitFor();
    await noSectionError();

    faults.set("/api/audit", { mode: "abort" });
    await open("#activity");
    await page.getByRole("heading", { name: "Audit & requests", exact: true }).waitFor();
    const auditFailure = sectionError("gateway", "Administrative audit").first();
    await auditFailure.waitFor();
    await page
      .getByRole("heading", { name: "Application requests", exact: true })
      .first()
      .waitFor();
    await assertNoRawText("activity audit abort");
    faults.delete("/api/audit");
    await auditFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByText("0 events", { exact: true }).waitFor();
    await noSectionError();

    faults.set("/api/saved-searches", {
      mode: "status",
      status: 403,
      error: "Forbidden",
    });
    await open("#activity");
    await sectionError("data", "Saved searches").first().waitFor();
    await page
      .getByRole("heading", { name: "Administrative audit", exact: true })
      .first()
      .waitFor();
    await page
      .getByRole("heading", { name: "Application requests", exact: true })
      .first()
      .waitFor();
    assert.equal(await headerText(), "Gateway connected");
    faults.clear();

    faults.set("/api/access-logs", { mode: "shape", body: {} });
    await open("#activity");
    await sectionError("internal", "Application requests").first().waitFor();
    await page
      .getByRole("heading", { name: "Administrative audit", exact: true })
      .first()
      .waitFor();
    await assertNoRawText("activity internal fault");
    assert.equal(await headerText(), "Gateway connected");
    faults.clear();

    // 7. Application access page sections.
    faults.set("/api/identity-providers", { mode: "abort" });
    await open("#application-access");
    await page
      .getByRole("heading", { name: "Application access", exact: true })
      .waitFor();
    const providersFailure = sectionError("gateway", "Identity providers").first();
    await providersFailure.waitFor();
    await page
      .getByRole("heading", { name: "2. Application assignments", exact: true })
      .waitFor();
    await page
      .getByRole("heading", { name: "3. Active sessions", exact: true })
      .waitFor();
    await assertNoRawText("application access providers abort");
    faults.delete("/api/identity-providers");
    await providersFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "Connect your identity provider", exact: true })
      .waitFor();
    await noSectionError();

    faults.set("/api/application-sessions", {
      mode: "status",
      status: 403,
      error: "Forbidden",
    });
    await open("#application-access");
    await sectionError("data", "Active sessions").first().waitFor();
    await page
      .getByRole("heading", { name: "1. Identity providers", exact: true })
      .waitFor();
    assert.equal(await headerText(), "Gateway connected");
    await assertNoRawText("application access sessions refusal");
    faults.clear();

    // 8. Address objects page sections.
    faults.set("/api/address-groups", { mode: "status", status: 500 });
    await open("#address-objects");
    await page
      .getByRole("heading", { name: "Address objects", exact: true })
      .waitFor();
    const addressGroupsFailure = sectionError("gateway", "Address groups").first();
    await addressGroupsFailure.waitFor();
    await page
      .getByRole("heading", { name: "Local network location", exact: true })
      .waitFor();
    await page.getByRole("heading", { name: "Objects", exact: true }).waitFor();
    await assertNoRawText("address objects groups 500");
    faults.delete("/api/address-groups");
    await addressGroupsFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByRole("heading", { name: "Groups", exact: true }).waitFor();
    await noSectionError();
    faults.clear();

    // 8b. A 5xx sentence Aegis wrote for the operator reaches the page; an
    // unmarked 5xx from a proxy or internal fault keeps the general copy.
    await open("#address-objects");
    await page
      .getByRole("button", { name: "Set local network location", exact: true })
      .click();
    const locationDialog = page.locator("#editor");
    const detectStatus = locationDialog.locator("[data-detect-status]");
    const operatorDetection =
      "Public IP detection unavailable. Enter the address manually or try again.";
    faults.set("/api/geolocation/local/detect", {
      mode: "status",
      status: 503,
      error: operatorDetection,
      operator: true,
    });
    await locationDialog
      .getByRole("button", { name: "Detect public IP", exact: true })
      .click();
    await detectStatus.getByText(operatorDetection, { exact: true }).waitFor();
    const proxyText = "Internal upstream message that must stay hidden";
    faults.set("/api/geolocation/local/detect", {
      mode: "status",
      status: 503,
      error: proxyText,
    });
    await locationDialog
      .getByRole("button", { name: "Detect public IP", exact: true })
      .click();
    await detectStatus
      .getByText("The gateway could not be reached. Try again.", { exact: true })
      .waitFor();
    assert.equal(
      await locationDialog.getByText(proxyText).count(),
      0,
      "unmarked 5xx text must not reach the form",
    );
    faults.set("/api/geolocation/local", {
      mode: "status",
      status: 503,
      error: proxyText,
    });
    await locationDialog
      .getByLabel("Gateway public IP", { exact: true })
      .fill("203.0.113.10");
    await locationDialog.getByRole("button", { name: "Save local location", exact: true }).click();
    await locationDialog
      .getByText(
        "The gateway could not be reached. Check that it is running and try again.",
        { exact: true },
      )
      .waitFor();
    assert.equal(
      await locationDialog.getByText(proxyText).count(),
      0,
      "unmarked 5xx text must not reach the notice",
    );
    const operatorSave = "Local location could not be saved; try again.";
    faults.set("/api/geolocation/local", {
      mode: "status",
      status: 503,
      error: operatorSave,
      operator: true,
    });
    await locationDialog.locator("button[type=submit]").click();
    await locationDialog.getByText(operatorSave, { exact: true }).waitFor();
    faults.clear();

    // 9. Signature sets page sections.
    faults.set("/api/signature-sets", { mode: "abort" });
    await open("#signature-sets");
    await page.getByRole("heading", { name: "Rules", exact: true }).first().waitFor();
    const setsFailure = sectionError("gateway", "Loaded signature sets").first();
    await setsFailure.waitFor();
    await page
      .getByRole("region", { name: "Available signature sets" })
      .waitFor();
    await assertNoRawText("signature sets abort");
    faults.delete("/api/signature-sets");
    await setsFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "Loaded signature sets", exact: true })
      .waitFor();
    await noSectionError();
    faults.clear();

    // 10. Rules page section.
    faults.set("/api/rules", {
      mode: "status",
      status: 403,
      error: "Forbidden",
    });
    await open("#rules");
    const rulesFailure = sectionError("data", "Rules").first();
    await rulesFailure.waitFor();
    await page
      .getByRole("button", { name: "Import JSON", exact: true })
      .waitFor();
    assert.equal(await headerText(), "Gateway connected");
    await assertNoRawText("rules refusal");
    faults.delete("/api/rules");
    await rulesFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "No rules yet", exact: true })
      .waitFor();
    await noSectionError();

    faults.set("/api/rules", { mode: "shape", body: {} });
    await open("#rules");
    await sectionError("internal", "Rules").first().waitFor();
    await page
      .getByRole("button", { name: "Import JSON", exact: true })
      .waitFor();
    await assertNoRawText("rules internal fault");
    assert.equal(await headerText(), "Gateway connected");
    faults.clear();

    // 11. Traffic page sections.
    faults.set("/api/traffic-events", { mode: "abort" });
    await open("#traffic");
    await page.getByRole("heading", { name: "Traffic", exact: true }).waitFor();
    const evidenceFailure = sectionError("gateway", "Recent evidence").first();
    await evidenceFailure.waitFor();
    await page
      .getByRole("region", { name: "Traffic capture settings" })
      .waitFor();
    await assertNoRawText("traffic abort");
    faults.delete("/api/traffic-events");
    await evidenceFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "Recent evidence", exact: true })
      .waitFor();
    await noSectionError();
    faults.clear();

    // 12. Policies page sections, including temporary blocks and emergency rules.
    faults.set("/api/policies", {
      mode: "status",
      status: 403,
      error: "Forbidden",
    });
    await open("#policies");
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    const policiesFailure = sectionError("data", "Protection policies").first();
    await policiesFailure.waitFor();
    await page
      .getByRole("heading", { name: "Who gets which policy", exact: true })
      .waitFor();
    await page
      .getByRole("heading", { name: "Emergency rules", exact: true })
      .waitFor();
    assert.equal(await headerText(), "Gateway connected");
    await assertNoRawText("policies refusal");
    faults.delete("/api/policies");
    await policiesFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "No policies yet", exact: true })
      .waitFor();
    await noSectionError();

    faults.set("/api/temporary-blocks", { mode: "abort" });
    await open("#policies");
    const tempBlocksFailure = sectionError(
      "gateway",
      "Temporary blocks",
    ).first();
    await tempBlocksFailure.waitFor();
    await page
      .getByRole("heading", { name: "Who gets which policy", exact: true })
      .waitFor();
    await page
      .getByRole("heading", { name: "Emergency rules", exact: true })
      .waitFor();
    await assertNoRawText("temporary blocks abort");
    faults.delete("/api/temporary-blocks");
    await tempBlocksFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "Temporary blocks", exact: true })
      .waitFor();
    await noSectionError();

    faults.set("/api/emergency-rules", { mode: "status", status: 500 });
    await open("#policies");
    const emergencyFailure = sectionError(
      "gateway",
      "Emergency rules",
    ).first();
    await emergencyFailure.waitFor();
    await page
      .getByRole("heading", { name: "Temporary blocks", exact: true })
      .waitFor();
    await page
      .getByRole("heading", { name: "No policies yet", exact: true })
      .waitFor();
    await assertNoRawText("emergency rules 500");
    faults.clear();

    // A history fetch from an audit link that fails reaches the shared error
    // notice instead of an unhandled rejection, and opens no empty dialog.
    faults.set("/api/policies", {
      mode: "shape",
      body: [
        {
          id: 7,
          revision: 2,
          spec: {
            name: "External policy",
            description: "",
            mode: "block",
            groups: [],
            community_mitigations: { enabled: false, rules: [] },
          },
          applications: [],
        },
      ],
    });
    faults.set("/api/policies/7/history", { mode: "status", status: 500 });
    await open("#policies?history=7");
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    await page.getByRole("region", { name: "Protection policies" }).waitFor();
    await page
      .locator("#message .notice.error")
      .getByText(
        "The gateway could not be reached. Check that it is running and try again.",
        { exact: true },
      )
      .waitFor();
    assert.equal(
      await page.locator("dialog[open]").count(),
      0,
      "a failed history load must not open an empty history dialog",
    );
    await assertNoRawText("policy history 500");
    faults.clear();

    // 13. Proposals page section.
    faults.set("/api/agent-proposals", {
      mode: "status",
      status: 403,
      error: "Forbidden",
    });
    await open("#proposals");
    const proposalsFailure = sectionError("data", "Proposals").first();
    await proposalsFailure.waitFor();
    await page
      .getByRole("heading", { name: "Proposals", exact: true })
      .first()
      .waitFor();
    assert.equal(await headerText(), "Gateway connected");
    await assertNoRawText("proposals refusal");
    faults.delete("/api/agent-proposals");
    await proposalsFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByText(/No change proposals yet/).waitFor();
    await noSectionError();
    faults.clear();

    // 14. Applications detail sections.
    faults.set("/api/application-declarations/2", {
      mode: "status",
      status: 500,
    });
    await open("#applications/2");
    await page.getByRole("heading", { name: "Portal", exact: true }).waitFor();
    const declarationsFailure = page.locator(
      '#application-declarations [data-section-state="error"]',
    );
    await declarationsFailure.waitFor();
    await declarationsFailure
      .getByRole("button", { name: /Retry/ })
      .waitFor();
    await page
      .getByRole("heading", { name: "Routing & TLS", exact: true })
      .waitFor();
    await assertNoRawText("application declarations 500");
    faults.delete("/api/application-declarations/2");
    await declarationsFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByText(/No fields declared/).waitFor();
    await noSectionError();

    faults.set("/api/policies", { mode: "abort" });
    await open("#applications/2");
    await page.getByRole("heading", { name: "Portal", exact: true }).waitFor();
    const assignedFailure = page.locator(
      '#application-protection [data-section-state="error"]',
    );
    await assignedFailure.waitFor();
    await assignedFailure.getByRole("button", { name: /Retry/ }).waitFor();
    await page
      .getByRole("heading", { name: "Field declarations", exact: true })
      .waitFor();
    await assertNoRawText("application policies abort");
    faults.delete("/api/policies");
    await assignedFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "Local application settings", exact: true })
      .waitFor();
    await noSectionError();

    faults.set("/api/dashboard", { mode: "status", status: 500 });
    await open("#applications/2");
    await page.getByRole("heading", { name: "Portal", exact: true }).waitFor();
    const appTrafficFailure = page.locator(
      '#application-traffic [data-section-state="error"]',
    );
    await appTrafficFailure.waitFor();
    await appTrafficFailure.getByRole("button", { name: /Retry/ }).waitFor();
    await page
      .getByRole("heading", { name: "Protection status", exact: true })
      .waitFor();
    assert.equal(await headerText(), "Gateway unreachable");
    await assertNoRawText("application traffic 500");
    faults.delete("/api/dashboard");
    await appTrafficFailure.getByRole("button", { name: /Retry/ }).click();
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    await noSectionError();
    faults.clear();

    // 15. Rule feeds page section.
    faults.set("/api/rule-feeds", { mode: "status", status: 500 });
    await open("#rule-feeds");
    const feedsFailure = sectionError("gateway", "Rule sources").first();
    await feedsFailure.waitFor();
    await page
      .getByRole("heading", {
        name: "Aegis community mitigation feed",
        exact: true,
      })
      .waitFor();
    await assertNoRawText("rule feeds 500");
    faults.delete("/api/rule-feeds");
    await feedsFailure.getByRole("button", { name: /Retry/ }).click();
    await page.getByText(/No rule sources yet/).waitFor();
    await noSectionError();
    faults.clear();

    // 16. Sign-in screen copy follows the failure class without the section
    // wording, and the gateway screen states its sentence once.
    faults.set("/api/setup", {
      mode: "status",
      status: 403,
      error: "Forbidden",
    });
    await open("#dashboard");
    await page
      .getByRole("heading", { name: "Sign-in unavailable", exact: true })
      .waitFor();
    await page
      .getByText("The gateway refused the sign-in request. Try again.")
      .waitFor();
    assert.equal(
      await page.getByText(/this section|Other sections keep working/).count(),
      0,
      "the sign-in screen must not use section wording",
    );
    assert.equal(
      await page.locator("#message").innerText(),
      "Forbidden",
      "the sign-in refusal notice shows the API's own message",
    );
    await assertNoRawText("sign-in refusal");
    faults.clear();
    await page
      .getByRole("button", { name: "Retry connection", exact: true })
      .click();
    await page
      .getByRole("heading", { name: "Dashboard", exact: true })
      .waitFor();

    faults.set("/api/setup", { mode: "shape", body: null });
    await open("#dashboard");
    await page
      .getByRole("heading", { name: "Sign-in unavailable", exact: true })
      .waitFor();
    await page
      .getByText("Something went wrong while loading sign-in. Try again.")
      .waitFor();
    await assertNoRawText("sign-in internal fault");
    faults.clear();
    await page
      .getByRole("button", { name: "Retry connection", exact: true })
      .click();
    await page
      .getByRole("heading", { name: "Dashboard", exact: true })
      .waitFor();

    faults.set("/api/setup", { mode: "abort" });
    await open("#dashboard");
    await page
      .getByRole("heading", { name: "Gateway unavailable", exact: true })
      .waitFor();
    const gatewayScreen = await page.locator("#content").innerText();
    assert.equal(
      gatewayScreen.split("The gateway could not be reached").length - 1,
      1,
      "the gateway sign-in screen states the unreachable message once",
    );
    assert.equal(
      await page.locator("#message").innerText(),
      "",
      "the gateway sign-in screen does not repeat its sentence in the notice area",
    );
    await assertNoRawText("sign-in gateway abort");
    faults.clear();
    await page
      .getByRole("button", { name: "Retry connection", exact: true })
      .click();
    await page
      .getByRole("heading", { name: "Dashboard", exact: true })
      .waitFor();

    assert.deepEqual(errors, [], "no uncaught page errors");
    console.log(
      "dashboard errors: PASS — inline section retry for gateway, refusal and internal faults; header agrees with the gateway-only page fallback.",
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
