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
            json: { error: fault.error || "Refused" },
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
    await page.getByRole("heading", { name: "Activity", exact: true }).waitFor();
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
