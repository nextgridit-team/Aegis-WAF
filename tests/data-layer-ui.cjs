/* aegis-browser-suite: {"name": "data-layer"} */
/* Dashboard shared data layer fixture: production bundle, stubbed management
   API. Checks the stage-5 contract in the browser: navigating between pages
   reuses fresh data instead of fetching the shared inventory again, the
   dashboard poll keeps its separate live traffic fresh, an expired window
   reads again, and a saved change is visible at once because a mutation
   clears the store. Browser time is driven by Playwright's clock so poll
   ticks and window expiry are deterministic.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/data-layer-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");

// Revalidation window of the shared store in web/src/data-store.ts.
const WINDOW_MS = 15000;

const report = () => ({
  minutes: 15,
  site_id: 0,
  connections: 0,
  inflight: 0,
  reporting_replicas: 1,
  geo_updated_at: null,
  dropped_logs: 0,
  at: "2026-12-27T15:04:00Z",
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
});

const site = {
  id: 2,
  name: "Portal",
  hostnames: ["portal.example.com"],
  upstream: "http://10.0.0.10:8080",
  enabled: true,
  redirect_https: true,
  preserve_host: true,
  certificate_id: 1,
  protection: {
    mode: "block",
    requests_per_second: 20,
    burst: 60,
    site_requests_per_second: 200,
    site_burst: 600,
    bot_mode: "observe",
  },
  policies: [],
  headers: { response_set: {}, response_remove: [], request_set: {} },
  protection_status: {
    state: "protected",
    reason: "Request inspection blocks attacks.",
    scopes: [],
  },
};

const fixtures = {
  "/api/login/sso": { enabled: false },
  "/api/setup": { setup_required: false },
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
  "/api/sites": [site],
  "/api/certificates": [],
  "/api/acme/accounts": [],
  "/api/acme/jobs": [],
  "/api/dns/credentials": [],
  "/api/address-groups": [
    { id: 1, name: "Trusted internal", description: "", object_ids: [1] },
  ],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/application-declarations/2": { revision: 1, declarations: [] },
  "/api/endpoint-costs": { site_id: 2, hours: 1, endpoints: [] },
  "/api/policies": [],
  "/api/policy-capacity": {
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
  },
  "/api/audit": { rows: [], next_cursor: "" },
  "/api/access-logs": { rows: [], next_cursor: "" },
  "/api/saved-searches": [],
  "/api/temporary-blocks": [],
  "/api/emergency-rules": [],
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(check, message) {
  for (let attempt = 0; attempt < 150; attempt++) {
    if (check()) return;
    await sleep(20);
  }
  assert.fail(message);
}

// A same-document hash navigation, then flush the app's zero-delay route
// timer under the installed clock.
async function navigate(page, hash) {
  await page.evaluate((target) => {
    location.hash = target;
  }, hash);
  await page.clock.runFor(1);
}

async function openPage(browser, base) {
  const page = await browser.newPage({
    viewport: { width: 1440, height: 1000 },
  });
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const calls = [];
  const state = {
    report: report(),
    objects: [
      {
        id: 1,
        name: "Office VPN",
        description: "",
        value: "192.0.2.0/24",
      },
    ],
  };
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    calls.push(`${request.method()} ${url.pathname}${url.search}`);
    if (request.method() === "POST" && url.pathname === "/api/address-objects") {
      const body = JSON.parse(request.postData() || "{}");
      const row = {
        id: state.objects.length + 1,
        name: String(body.name || ""),
        description: String(body.description || ""),
        value: String(body.value || ""),
      };
      state.objects.push(row);
      return route.fulfill({ json: row });
    }
    let json;
    if (url.pathname === "/api/address-objects") json = state.objects;
    else if (url.pathname === "/api/dashboard") json = state.report;
    else json = fixtures[url.pathname] ?? [];
    await route.fulfill({ json });
  });
  await page.clock.install();
  const count = (entry) => calls.filter((call) => call === entry).length;
  return { page, calls, count, errors, state };
}

const sharedReads = [
  "/api/sites?include_totals=1",
  "/api/certificates",
  "/api/acme/accounts",
  "/api/acme/jobs",
  "/api/status",
  "/api/dns/credentials",
  "/api/address-objects",
  "/api/address-groups",
];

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
    // 1. Page navigation reuses shared data; the dashboard poll stays live.
    {
      const { page, count, errors, state } = await openPage(browser, base);
      await page.goto(base + "/#dashboard");
      await page
        .getByRole("heading", { name: "Dashboard", exact: true })
        .waitFor();
      await page.locator("#dashboard-data .metric-card").first().waitFor();
      for (const endpoint of sharedReads)
        assert.equal(
          count("GET " + endpoint),
          1,
          `${endpoint} is read once on the first page load`,
        );
      assert.equal(
        count("GET /api/dashboard?minutes=15"),
        1,
        "the dashboard traffic is read once on mount",
      );

      await navigate(page, "#activity");
      await page
        .getByRole("heading", { name: "Audit & requests", exact: true })
        .waitFor();
      for (const endpoint of sharedReads)
        assert.equal(
          count("GET " + endpoint),
          1,
          `${endpoint} is reused when navigating to Audit & requests`,
        );
      assert.equal(
        count("GET /api/audit"),
        0,
        "the request search does not read the audit trail",
      );
      assert.equal(count("GET /api/access-logs"), 1);
      assert.equal(count("GET /api/saved-searches"), 1);

      await navigate(page, "#activity/audit");
      await page
        .getByRole("heading", { name: "Administrative audit", exact: true })
        .waitFor();
      assert.equal(
        count("GET /api/audit"),
        1,
        "the audit trail reads its own audit list",
      );
      assert.equal(
        count("GET /api/access-logs"),
        1,
        "the audit trail does not read the request list",
      );
      assert.equal(
        count("GET /api/saved-searches"),
        1,
        "the audit trail does not read saved searches",
      );

      await navigate(page, "#dashboard");
      await page
        .getByRole("heading", { name: "Dashboard", exact: true })
        .waitFor();
      await page.locator("#dashboard-data .metric-card").first().waitFor();
      for (const endpoint of sharedReads)
        assert.equal(
          count("GET " + endpoint),
          1,
          `${endpoint} is reused when returning to the Dashboard`,
        );
      assert.equal(
        count("GET /api/dashboard?minutes=15"),
        1,
        "fresh dashboard traffic is reused within the revalidation window",
      );

      // The dashboard poll must keep live figures moving, not serve the cache.
      state.report.totals.requests = 432;
      await page.clock.fastForward(4000);
      await waitFor(
        () => count("GET /api/dashboard?minutes=15") === 2,
        "the dashboard poll revalidates its traffic endpoint",
      );
      await page
        .locator(".metric-card")
        .filter({ hasText: "Total requests" })
        .getByText("432", { exact: true })
        .waitFor();
      for (const endpoint of sharedReads)
        assert.equal(
          count("GET " + endpoint),
          1,
          `${endpoint} is not refetched by a dashboard poll`,
        );
      assert.deepEqual(errors, []);
      await page.close();
    }

    // 2. A polled page revalidates shared data once per tick through the store.
    {
      const { page, count, errors } = await openPage(browser, base);
      await page.goto(base + "/#address-objects");
      await page
        .getByRole("heading", { name: "Address objects", exact: true })
        .waitFor();
      await page.getByText("Office VPN").first().waitFor();
      assert.equal(count("GET /api/sites?include_totals=1"), 1);
      assert.equal(count("GET /api/address-objects"), 1);
      await page.clock.fastForward(4000);
      await waitFor(
        () => count("GET /api/sites?include_totals=1") === 2,
        "the background poll revalidates shared data",
      );
      assert.equal(
        count("GET /api/geolocation/local"),
        1,
        "a page section fresh in the store is not fetched again by the poll",
      );
      assert.deepEqual(errors, []);
      await page.close();
    }

    // 3. Opening a form reuses the list the page already loaded.
    {
      const { page, count, errors } = await openPage(browser, base);
      await page.goto(base + "/#applications");
      await page
        .getByRole("heading", { name: "Applications", exact: true })
        .waitFor();
      await waitFor(
        () => count("GET /api/policies") === 1,
        "the Applications page loads its policy list",
      );
      await page.locator('[data-action="new-site"]').first().click();
      await page.locator("#site-form").waitFor();
      assert.equal(
        count("GET /api/policies"),
        1,
        "the add-application form reuses the fresh policy list",
      );
      assert.deepEqual(errors, []);
      await page.close();
    }

    // 4. Saving a change clears the store so the changed data shows at once.
    {
      const { page, count, errors } = await openPage(browser, base);
      await page.goto(base + "/#address-objects");
      await page
        .getByRole("heading", { name: "Address objects", exact: true })
        .waitFor();
      await page.getByText("Office VPN").first().waitFor();
      assert.equal(count("GET /api/address-objects"), 1);
      await page.locator('[data-action="address-object-new"]').click();
      await page.locator("#address-form").waitFor();
      await page
        .locator('#address-form input[name="name"]')
        .fill("Branch office");
      await page
        .locator('#address-form input[name="value"]')
        .fill("203.0.113.0/24");
      await page.locator('#address-form button[type="submit"]').click();
      await page.getByText("Address entry saved.").waitFor();
      await page.getByText("Branch office").waitFor();
      assert.equal(count("POST /api/address-objects"), 1);
      assert.ok(
        count("GET /api/address-objects") > 1,
        "the saved object is read again after the mutation",
      );
      assert.deepEqual(errors, []);
      await page.close();
    }

    // 5. Data older than the revalidation window is fetched again.
    {
      const { page, count, errors } = await openPage(browser, base);
      await page.goto(base + "/#activity");
      await page
        .getByRole("heading", { name: "Audit & requests", exact: true })
        .waitFor();
      assert.equal(count("GET /api/sites?include_totals=1"), 1);
      await page.clock.fastForward(WINDOW_MS + 1000);
      await navigate(page, "#applications");
      await page
        .getByRole("heading", { name: "Applications", exact: true })
        .waitFor();
      await waitFor(
        () => count("GET /api/sites?include_totals=1") === 2,
        "an entry older than the revalidation window is read again",
      );
      assert.deepEqual(errors, []);
      await page.close();
    }

    // 6. The same filter spelled in another parameter order shares one entry.
    {
      const { page, calls, count, errors } = await openPage(browser, base);
      const scoped = () =>
        calls.filter(
          (call) =>
            call.startsWith("GET /api/dashboard?") && call.includes("site_id=2"),
        ).length;
      await page.goto(base + "/#dashboard?site_id=2");
      await page
        .getByRole("heading", { name: "Dashboard", exact: true })
        .waitFor();
      await page.locator("#dashboard-data .metric-card").first().waitFor();
      assert.equal(scoped(), 1, "the scoped dashboard loads once");
      assert.equal(count("GET /api/endpoint-costs?site_id=2&hours=1"), 1);
      await navigate(page, "#applications/2/traffic");
      await page
        .getByRole("heading", { name: "Portal", exact: true })
        .waitFor();
      await page
        .getByRole("heading", { name: "Recent traffic", exact: true })
        .waitFor();
      assert.equal(
        scoped(),
        1,
        "the application detail reuses the same filter in another parameter order",
      );
      assert.deepEqual(errors, []);
      await page.close();
    }

    console.log("data layer: PASS");
  } finally {
    await browser.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
