/* Sidebar route fixture: production bundle, stubbed API.
   Every link in the main navigation must open its own page, mark its sidebar
   entry as current and set the page title and breadcrumb. An unknown address
   opens the Dashboard, and the logo links to the Dashboard in both shells.
   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/sidebar-routes-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const report = {
  minutes: 15,
  site_id: 0,
  at: "2026-12-22T15:04:00Z",
  connections: 0,
  inflight: 0,
  reporting_replicas: 1,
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
};

const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/login/sso": { enabled: false },
  "/api/me": {
    username: "route-test",
    csrf: "test-csrf",
    role: "owner",
    mfa_enabled: false,
  },
  "/api/status": {
    configuration_version: 1,
    database_available: true,
    propagation_seconds: 2,
    dropped_access_logs: 0,
    management_plaintext_non_loopback: false,
  },
  "/api/sites": [],
  "/api/certificates": [],
  "/api/acme/accounts": [],
  "/api/acme/jobs": [],
  "/api/dns/credentials": [],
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
    create_token_url: "https://dash.cloudflare.com/profile/api-tokens",
  },
  "/api/address-objects": [],
  "/api/address-groups": [],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/saved-searches": [],
  "/api/audit": { rows: [], next_cursor: "" },
  "/api/access-logs": { rows: [], next_cursor: "" },
  "/api/notification-channels": [],
  "/api/alert-rules": [],
  "/api/alert-setup": { default_rule_offer: false, default_rule: { name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 4, window_minutes: 5, cooldown_minutes: 15, channel_ids: [] }, certificate_rules_offer: false, certificate_rules: [] },
  "/api/alerts": [],
  "/api/alert-deliveries": [],
  "/api/identity-providers": [],
  "/api/identity-providers/presets": [],
  "/api/application-access": [],
  "/api/application-sessions": [],
  "/api/application-presets": [],
  "/api/policies": [],
  "/api/rules": [],
  "/api/rule-catalog": [],
  "/api/policy-capacity": {
    limit: 8,
    distinct: 0,
    remaining: 8,
    community_rules: {
      limit: 2000,
      stored: 0,
      remaining: 2000,
      per_source_limit: 2000,
      sources: 0,
    },
    configurations: [],
  },
  "/api/rule-feeds": [],
  "/api/signature-sets": [],
  "/api/signature-sets/catalogue": [],
  "/api/traffic-settings": [],
  "/api/traffic-events": [],
  "/api/agent-access": { enabled: false },
  "/api/agent-keys": [],
  "/api/rate-state": {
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
  },
  "/api/log-settings": {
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
  },
  "/api/sessions": [],
  "/api/administrators": [],
  "/api/dashboard": report,
  "/api/protection-settings": [],
};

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
      reducedMotion: "reduce",
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.route("**/api/**", async (route) => {
      const { pathname } = new URL(route.request().url());
      const json = fixtures[pathname] ?? [];
      await route.fulfill({ json });
    });
    const nav = (label) =>
      page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: label, exact: true });

    // #account opens the Account page with its sidebar entry marked current.
    await page.goto(base + "/#account");
    await page.getByRole("heading", { name: "Account", exact: true }).waitFor();
    assert.equal(await page.title(), "Account · Aegis WAF", "title says Account");
    assert.equal(
      await nav("Account").getAttribute("aria-current"),
      "page",
      "sidebar marks Account as the current page",
    );

    // The sidebar is the source of the link list: every link must open its page.
    const links = await page
      .locator('nav[aria-label="Main navigation"] a')
      .evaluateAll((nodes) =>
        nodes.map((a) => ({
          href: a.getAttribute("href"),
          label: (a.textContent || "").trim(),
        })),
      );
    assert.ok(links.length >= 14, "sidebar links were found");
    assert.ok(
      links.some((l) => l.href === "#account" && l.label === "Account"),
      "sidebar lists Account",
    );
    for (const { href, label } of links) {
      assert.ok(href && href.startsWith("#") && label, `link ${href} has a label`);
      await nav(label).click();
      await page
        .getByRole("heading", { name: label, exact: true })
        .waitFor();
      assert.equal(
        await page.evaluate(() => location.hash),
        href,
        `${href} is followed`,
      );
      assert.equal(
        await nav(label).getAttribute("aria-current"),
        "page",
        `${href} marks its sidebar entry current`,
      );
      assert.equal(
        await page.title(),
        `${label} · Aegis WAF`,
        `${href} sets the page title`,
      );
      assert.equal(
        (await page.locator(".topbar .breadcrumb + strong").textContent())?.trim(),
        label,
        `${href} sets the breadcrumb`,
      );
      assert.doesNotMatch(
        await page.locator("#content").innerText(),
        /proxy host/i,
        `${href} uses application wording`,
      );
    }

    // An unknown address opens the Dashboard, not Certificates.
    await page.goto(base + "/#not-a-page");
    await page.reload();
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    assert.equal(
      await nav("Dashboard").getAttribute("aria-current"),
      "page",
      "unknown address marks Dashboard as the current page",
    );
    assert.equal(
      await page.title(),
      "Dashboard · Aegis WAF",
      "unknown address sets the Dashboard title",
    );

    // The logo links to the Dashboard from any page.
    assert.equal(
      await page.locator("aside.sidebar a.brand").getAttribute("href"),
      "#dashboard",
      "the signed-in logo links to the Dashboard",
    );
    await nav("Account").click();
    await page.getByRole("heading", { name: "Account", exact: true }).waitFor();
    await page.locator("aside.sidebar a.brand").click();
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    assert.equal(
      await nav("Dashboard").getAttribute("aria-current"),
      "page",
      "the logo opens the Dashboard",
    );

    // The sign-in shell logo links to the Dashboard too.
    const signedOut = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
    });
    await signedOut.route("**/api/**", async (route) => {
      const { pathname } = new URL(route.request().url());
      if (pathname === "/api/me")
        return route.fulfill({ status: 401, json: { error: "Unauthorized" } });
      await route.fulfill({ json: fixtures[pathname] ?? [] });
    });
    await signedOut.goto(base + "/");
    await signedOut
      .getByRole("heading", { name: "Welcome back", exact: true })
      .waitFor();
    assert.equal(
      await signedOut.locator(".auth-story a.brand").getAttribute("href"),
      "#dashboard",
      "the sign-in logo links to the Dashboard",
    );
    const signInText = await signedOut.locator("body").innerText();
    assert.match(
      signInText,
      /manage certificates and applications/,
      "the sign-in page uses application wording",
    );
    assert.doesNotMatch(signInText, /proxy host/i);
    await signedOut.close();

    assert.deepEqual(errors, []);
    console.log(
      "PASS: every sidebar link opens its page with its heading, current marker, title and breadcrumb; unknown addresses and the logo open the Dashboard.",
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
