/* aegis-browser-suite: {"name": "dashboard-health"} */
/* Overview and health hierarchy fixture: production bundle, stubbed API.

   Checks the stage-6 overview contract at 1440x900 and 390x844 in light and
   dark themes: the health verdict answers "is anything wrong?" in the first
   screen, healthy/degraded/attention states differ in both themes, the
   blocked and flagged figures are distinct from healthy figures, the page
   fits in about two screens with eight recent rows and a link to the full
   list, the unselected cost panel is a hint rather than a card, protection,
   response status and bot/flood signals share rows, and System groups are
   identifiable without reading prose.

   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/dashboard-health-ui.cjs
*/
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");

const now = "2026-12-22T15:04:00Z";
const certificate = {
  id: 1,
  name: "Fixture certificate",
  origin: "upload",
  domains: ["portal.example.com", "admin.example.com", "api.example.com"],
  issuer: "Fixture CA",
  not_before: "2020-01-01T00:00:00Z",
  not_after: "2099-01-01T00:00:00Z",
  validity: "valid",
  assigned_sites: [],
};
const protectionStatus = {
  state: "protected",
  reason: "Request inspection blocks attacks.",
  scopes: [
    {
      addresses: [],
      level: "protected",
      reason: "Request inspection blocks attacks.",
      policies: [],
    },
  ],
};
const makeSite = (id, name, host) => ({
  id,
  name,
  hostnames: [host],
  upstream: `http://10.0.0.${10 + id}:8080`,
  enabled: true,
  certificate_id: 1,
  redirect_https: true,
  preserve_host: true,
  protection_status: protectionStatus,
  policies: [],
});
const sites = [
  makeSite(2, "Portal", "portal.example.com"),
  makeSite(3, "Admin", "admin.example.com"),
  makeSite(4, "Payments API", "api.example.com"),
];
const row = (id, over = {}) => ({
  id,
  at: now,
  site_id: 2,
  method: "GET",
  status: 200,
  peer: "198.51.100.7",
  blocked: false,
  observed: false,
  signals: [],
  response_source: "upstream",
  rule_results: [],
  protection_exemptions: [],
  ...over,
});
const recent = Array.from({ length: 10 }, (_, index) => {
  const id = 100 + index;
  if (index === 0)
    return row(id, {
      method: "POST",
      status: 403,
      blocked: true,
      peer: "203.0.113.44",
      client_objects: ["Office VPN"],
      policy_name: "External traffic baseline",
      policy_revision: 12,
      signals: ["managed_signature"],
      response_source: "waf",
      managed_signatures: {
        set_id: "crs-fixture",
        version: "4.30.0",
        mode: "block",
        rule_ids: [942100, 942320],
        matched_count: 2,
        inspection: "complete",
      },
    });
  if (index === 1)
    return row(id, {
      site_id: 4,
      peer: "192.0.2.9",
      status: 502,
      response_source: "upstream",
    });
  if (index === 2)
    return row(id, {
      status: 429,
      blocked: true,
      peer: "203.0.113.9",
      signals: ["client_rate"],
      response_source: "waf",
    });
  if (index === 3)
    return row(id, {
      peer: "198.51.100.13",
      managed_signatures: {
        set_id: "crs-fixture",
        version: "4.30.0",
        mode: "block",
        inspection: "complete",
      },
    });
  return row(id, { peer: `198.51.100.${10 + index}` });
});
const healthyReport = {
  minutes: 15,
  site_id: 0,
  connections: 34,
  inflight: 3,
  reporting_replicas: 2,
  geo_updated_at: now,
  dropped_logs: 0,
  at: now,
  totals: {
    requests: 18432,
    blocked: 96,
    flagged: 210,
    exempt: 4,
    errors: 12,
    rps: 20.4,
    clients: 2811,
    mean_duration_ms: 18,
  },
  series: Array.from({ length: 90 }, (_, i) => ({
    at: new Date(Date.parse(now) - (89 - i) * 10000).toISOString(),
    requests: 180 + Math.round(40 * Math.sin(i / 7)),
    blocked: i % 9 === 0 ? 4 : 1,
  })),
  countries: [
    { country: "US", requests: 9200, blocked: 41 },
    { country: "DE", requests: 4100, blocked: 12 },
    { country: "BR", requests: 1900, blocked: 9 },
  ],
  statuses: [
    { status: 200, requests: 18120 },
    { status: 403, requests: 91 },
  ],
  response_statuses: [
    {
      site_id: 2,
      site_name: "Portal",
      hostnames: ["portal.example.com"],
      response_source: "upstream",
      status: 200,
      requests: 8800,
    },
    {
      site_id: 2,
      site_name: "Portal",
      hostnames: ["portal.example.com"],
      response_source: "waf",
      status: 403,
      requests: 80,
    },
    {
      site_id: 4,
      site_name: "Payments API",
      hostnames: ["api.example.com"],
      response_source: "upstream",
      status: 200,
      requests: 4100,
    },
  ],
  signals: [
    { signal: "client_rate", requests: 5 },
    { signal: "bot_challenge_required", requests: 41 },
  ],
  recent,
  systems: [
    {
      id: "aegis-1",
      cpu_percent: 22.5,
      cpu_cores: 8,
      memory_bytes: 512 * 1048576,
      memory_limit_bytes: 2 * 1073741824,
      source: "cgroup",
    },
    {
      id: "aegis-2",
      cpu_percent: 18.1,
      cpu_cores: 8,
      memory_bytes: 480 * 1048576,
      memory_limit_bytes: 2 * 1073741824,
      source: "cgroup",
    },
  ],
  protection_totals: {
    protected: 3,
    watching: 0,
    partial: 0,
    unprotected: 0,
    off: 0,
  },
  application_statuses: sites.map((site) => ({
    site_id: site.id,
    name: site.name,
    protection_status: protectionStatus,
  })),
};
const logSettings = {
  retention_hours: 24,
  audit_retention_hours: 720,
  revision: 4,
  last_cleanup_at: now,
  last_export_at: now,
  cleanup_error: "",
  export_error: "",
  access_deleted: 4120,
  audit_deleted: 36,
  evidence_deleted: 18,
  pending_access_export: false,
  pending_audit_export: false,
  unexported_access_logs: 0,
  unexported_audit_events: 0,
  log_storage_bytes: 629145600,
  dropped_stdout_logs: 0,
  dropped_database_logs: 0,
};
const rateState = {
  settings: {
    backend: "memory",
    address: "redis:6379",
    username: "",
    tls: false,
    timeout_ms: 120,
  },
  revision: 6,
  loaded_revision: 6,
  has_password: false,
  backend_failures: 0,
};
const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/me": { username: "operator", csrf: "fixture" },
  "/api/status": {
    database_available: true,
    configuration_version: 41,
    management_plaintext_non_loopback: false,
  },
  "/api/sites": sites,
  "/api/certificates": [certificate],
  "/api/acme/accounts": [],
  "/api/acme/jobs": [],
  "/api/dns/credentials": [],
  "/api/address-objects": [],
  "/api/address-groups": [],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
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
  "/api/policies": [],
  "/api/rule-feeds": [],
  "/api/signature-sets": [],
  "/api/audit": { rows: [], next_cursor: "" },
  "/api/access-logs": { rows: [], next_cursor: "" },
  "/api/rate-state": rateState,
  "/api/log-settings": logSettings,
  "/api/endpoint-costs": { site_id: 2, hours: 1, endpoints: [] },
};

function reportFor(mode) {
  const report = structuredClone(healthyReport);
  if (mode === "degraded") {
    report.totals.blocked = 6000;
    report.protection_totals = {
      protected: 2,
      watching: 1,
      partial: 0,
      unprotected: 0,
      off: 0,
    };
  }
  if (mode === "attention") {
    report.dropped_logs = 12;
    report.reporting_replicas = 1;
    report.protection_totals = {
      protected: 2,
      watching: 0,
      partial: 0,
      unprotected: 1,
      off: 0,
    };
  }
  if (mode === "crowded") {
    report.dropped_logs = 3;
    report.reporting_replicas = 1;
    report.protection_totals = {
      protected: 1,
      watching: 2,
      partial: 1,
      unprotected: 1,
      off: 0,
    };
  }
  return report;
}

(async () => {
  const server = http.createServer((req, res) => {
    const pathname = req.url.split("?")[0];
    const file = path.join(
      __dirname,
      "../internal/app/assets",
      pathname === "/" ? "index.html" : path.basename(pathname),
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
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({
      viewport: { width: 1440, height: 900 },
      reducedMotion: "reduce",
    });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message.slice(0, 200)));
    let healthMode = "healthy";
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const routePath = "/api" + url.pathname.slice(4);
      let json = fixtures[routePath];
      if (routePath === "/api/sites" && url.searchParams.get("include_totals")) {
        json = {
          applications: sites,
          protection_totals: reportFor(healthMode).protection_totals,
        };
      }
      if (routePath === "/api/dashboard") json = reportFor(healthMode);
      if (routePath === "/api/certificates" && healthMode === "crowded") {
        json = [
          {
            ...certificate,
            validity: "expired",
            not_after: "2020-01-02T00:00:00Z",
          },
        ];
      }
      if (json === undefined) json = [];
      await route.fulfill({ json });
    });
    const theme = async (value) => {
      await page.evaluate((themeValue) => {
        document.documentElement.dataset.theme = themeValue;
      }, value);
      await page.evaluate(
        () =>
          new Promise((resolve) =>
            requestAnimationFrame(() => requestAnimationFrame(resolve)),
          ),
      );
    };
    let load = 0;
    const open = async (route, mode = "healthy") => {
      healthMode = mode;
      load++;
      await page.goto(`${base}/?load=${load}#${route}`);
      await page.locator("#view h1").waitFor({ timeout: 15000 });
      if (route === "dashboard") {
        await page.locator("#dashboard-data .metric-card").first().waitFor({
          timeout: 15000,
        });
        await page.locator("#dashboard-data .dashboard-recent").waitFor({
          timeout: 15000,
        });
      }
      if (route === "system") {
        await page.locator("#log-settings-form").waitFor({ timeout: 15000 });
        await page.locator(".status-grid").waitFor({ timeout: 15000 });
      }
    };

    // Healthy overview at 1440x900 in both themes.
    for (const value of ["light", "dark"]) {
      await open("dashboard");
      await theme(value);
      const overview = await page.evaluate(() => {
        const rect = (selector) => {
          const el = document.querySelector(selector);
          if (!el) return null;
          const box = el.getBoundingClientRect();
          return {
            top: Math.round(box.top),
            bottom: Math.round(box.bottom),
            left: Math.round(box.left),
            right: Math.round(box.right),
            width: Math.round(box.width),
            height: Math.round(box.height),
          };
        };
        const bg = (selector) =>
          getComputedStyle(document.querySelector(selector)).backgroundColor;
        const fit = (selector) => {
          const el = document.querySelector(selector);
          return el
            ? { scroll: el.scrollWidth, client: el.clientWidth }
            : null;
        };
        const verdict = document.querySelector(".health-verdict");
        const badge = verdict?.querySelector(".status");
        return {
          height: document.documentElement.scrollHeight,
          overflow: document.documentElement.scrollWidth - innerWidth,
          verdict: rect(".health-verdict"),
          metrics: rect(".metric-grid"),
          level: verdict?.getAttribute("data-health"),
          badgeClass: badge?.getAttribute("class") || "",
          badgeText: (badge?.textContent || "").trim(),
          badgeIcons: badge?.querySelectorAll("svg").length || 0,
          normalCard: bg(".metric-card:not(.metric-card--danger):not(.metric-card--warning)"),
          dangerCard: bg(".metric-card--danger"),
          warningCard: bg(".metric-card--warning"),
          verdictBg: bg(".health-verdict"),
          recentRows: document.querySelectorAll(
            ".dashboard-recent tbody tr",
          ).length,
          matchCells: (() => {
            const matchIndex = [
              ...document.querySelectorAll(".dashboard-recent thead th"),
            ].findIndex((th) => (th.textContent || "").trim() === "Match");
            return Object.fromEntries(
              [...document.querySelectorAll(".dashboard-recent tbody tr")].map(
                (tr) => [
                  tr.getAttribute("data-id") ??
                    tr
                      .querySelector("[data-action=request-details]")
                      ?.getAttribute("data-id"),
                  (tr.children[matchIndex]?.textContent || "").trim(),
                ],
              ),
            );
          })(),
          recentLink: document
            .querySelector(".dashboard-recent a.text-button")
            ?.getAttribute("href"),
          costHeadings: [
            ...document.querySelectorAll(
              ".dashboard-panel h2, .dashboard-panel h3",
            ),
          ].filter((el) => el.textContent?.trim() === "Cost of protection").length,
          costHint: document.body.innerText.includes("Cost of protection: select an application"),
          shared: [".dashboard-protection", ".response-status-panel", ".signals-panel"].map(
            (selector) => rect(selector),
          ),
          dataWidth: rect("#dashboard-data").width,
          responseFit: fit(".response-status-panel .table-wrap"),
          recentFit: fit(".dashboard-recent .table-wrap"),
          rows: [
            ".dashboard-row-traffic",
            ".dashboard-row-shared",
          ].map((selector) => {
            const el = document.querySelector(selector);
            return {
              width: Math.round(el.getBoundingClientRect().width),
              panels: el.querySelectorAll(":scope > section.dashboard-panel, :scope > .dashboard-stack > section.dashboard-panel").length,
            };
          }),
        };
      });
      assert.equal(overview.level, "healthy", `${value}: healthy verdict`);
      assert.match(overview.badgeClass, /status--health/, `${value}: shared health kind`);
      assert.match(overview.badgeClass, /status--success/, `${value}: healthy tone`);
      assert.equal(overview.badgeText, "Healthy");
      assert.ok(overview.badgeIcons >= 1, `${value}: health badge has an icon`);
      assert.ok(overview.verdict, `${value}: verdict rendered`);
      assert.ok(
        overview.verdict.top >= 0 && overview.verdict.bottom <= 900,
        `${value}: health verdict answers in the first screen (${overview.verdict.bottom})`,
      );
      assert.ok(
        overview.verdict.bottom <= overview.metrics.top + 1,
        `${value}: verdict is above the figures`,
      );
      // Eight 44 px recent-request rows replace the earlier shorter table rows.
      assert.ok(
        overview.height <= 2000,
        `${value}: dashboard fits in about two screens (${overview.height})`,
      );
      assert.equal(overview.overflow, 0, `${value}: no sideways scroll`);
      assert.ok(
        overview.responseFit.scroll <= overview.responseFit.client + 1,
        `${value}: response status table fits its panel (${overview.responseFit.scroll} of ${overview.responseFit.client})`,
      );
      assert.ok(
        overview.recentFit.scroll <= overview.recentFit.client + 1,
        `${value}: recent requests table fits its panel (${overview.recentFit.scroll} of ${overview.recentFit.client})`,
      );
      assert.notEqual(
        overview.dangerCard,
        overview.normalCard,
        `${value}: blocked figure differs from a healthy figure`,
      );
      assert.notEqual(
        overview.warningCard,
        overview.normalCard,
        `${value}: flagged figure differs from a healthy figure`,
      );
      assert.notEqual(
        overview.dangerCard,
        overview.warningCard,
        `${value}: blocked and flagged figures differ`,
      );
      assert.equal(overview.recentRows, 8, `${value}: recent requests shows 8 rows`);
      assert.match(
        overview.matchCells["100"],
        /External traffic baseline · 2 matched/,
        `${value}: matched request shows its policy and match count`,
      );
      assert.equal(
        overview.matchCells["103"],
        "",
        `${value}: inspected clean request makes no match claim`,
      );
      assert.equal(overview.recentLink, "#activity", `${value}: link to the full list`);
      assert.equal(overview.costHeadings, 0, `${value}: unselected cost is not a card`);
      assert.equal(overview.costHint, true, `${value}: unselected cost is a short hint`);
      for (const [index, name] of [
        "protection",
        "response status",
        "bot/flood signals",
      ].entries()) {
        assert.ok(overview.shared[index], `${value}: ${name} panel present`);
        assert.ok(
          overview.shared[index].width < overview.dataWidth * 0.75,
          `${value}: ${name} is not a full-width card (${overview.shared[index].width} of ${overview.dataWidth})`,
        );
      }
      for (const row of overview.rows)
        assert.ok(
          row.panels >= 2,
          `${value}: shared dashboard row holds at least two panels (${row.panels} in ${row.width})`,
        );
      await page.screenshot({
        path: `/tmp/aegis-dashboard-health/dashboard-${value}.png`,
        fullPage: true,
      });
    }

    // Degraded and attention verdicts differ from each other and healthy in both themes.
    const backgrounds = {};
    for (const mode of ["healthy", "degraded", "attention"]) {
      backgrounds[mode] = {};
      for (const value of ["light", "dark"]) {
        await open("dashboard", mode);
        await theme(value);
        const state = await page.evaluate(() => {
          const verdict = document.querySelector(".health-verdict");
          const badge = verdict?.querySelector(".status");
          return {
            level: verdict?.getAttribute("data-health"),
            tone: badge?.getAttribute("class") || "",
            text: (badge?.textContent || "").trim(),
            bg: getComputedStyle(verdict).backgroundColor,
            notices: [...verdict.querySelectorAll(".health-notice a")].map(
              (link) => ({
                text: (link.textContent || "").trim(),
                href: link.getAttribute("href"),
              }),
            ),
          };
        });
        assert.equal(state.level, mode, `${mode} ${value}: verdict level`);
        backgrounds[mode][value] = state.bg;
        if (mode === "healthy") {
          assert.equal(state.text, "Healthy");
          assert.equal(state.notices.length, 0);
        }
        if (mode === "degraded") {
          assert.match(state.tone, /status--warning/);
          assert.equal(state.text, "Degraded");
          assert.ok(
            state.notices.some(
              (notice) =>
                notice.text === "1 application is watching only" &&
                notice.href === "#applications?protection=watching",
            ),
            `${value}: watching notice links to the filtered list`,
          );
          assert.ok(
            state.notices.some((notice) => /33% of requests were blocked/.test(notice.text)),
            `${value}: blocked ratio notice`,
          );
        }
        if (mode === "attention") {
          assert.match(state.tone, /status--danger/);
          assert.equal(state.text, "Needs attention");
          assert.ok(
            state.notices.some(
              (notice) =>
                notice.text === "12 access logs were dropped since start" &&
                notice.href === "#system",
            ),
            `${value}: dropped logs notice links to System`,
          );
          assert.ok(
            state.notices.some(
              (notice) =>
                notice.text === "1 application is not protected" &&
                notice.href === "#applications?protection=unprotected",
            ),
            `${value}: unprotected notice links to the filtered list`,
          );
        }
      }
    }
    for (const value of ["light", "dark"]) {
      assert.notEqual(backgrounds.healthy[value], backgrounds.degraded[value]);
      assert.notEqual(backgrounds.degraded[value], backgrounds.attention[value]);
      assert.notEqual(backgrounds.healthy[value], backgrounds.attention[value]);
    }

    // A list longer than the cap keeps every danger item, including the last.
    await open("dashboard", "crowded");
    const crowded = await page.evaluate(() => {
      const verdict = document.querySelector(".health-verdict");
      return {
        level: verdict?.getAttribute("data-health"),
        notices: [...verdict.querySelectorAll(".health-notice")].map((item) => ({
          tone: item.classList.contains("health-notice--danger")
            ? "danger"
            : "warning",
          text: (item.textContent || "").trim(),
          href: item.querySelector("a")?.getAttribute("href"),
        })),
      };
    });
    assert.equal(crowded.level, "attention", "crowded: danger verdict");
    assert.ok(crowded.notices.length <= 4, `crowded: list stays bounded (${crowded.notices.length})`);
    const dangers = crowded.notices.filter((item) => item.tone === "danger");
    const dangerTexts = dangers.map((item) => item.text);
    for (const expected of [
      "3 access logs were dropped since start",
      "1 application is not protected",
      "3 application certificates expired or unavailable",
    ])
      assert.ok(
        dangerTexts.includes(expected),
        `crowded: danger notice kept (${expected} in ${JSON.stringify(dangerTexts)})`,
      );
    assert.ok(
      dangers.some(
        (item) =>
          item.href === "#applications" &&
          item.text === "3 application certificates expired or unavailable",
      ),
      "crowded: certificate danger links to Applications",
    );
    assert.ok(
      crowded.notices.some(
        (item) =>
          item.tone === "warning" &&
          item.text === "1 application is partly protected",
      ),
      "crowded: warning shown beside the dangers",
    );

    // 390 px: no sideways scroll and the verdict remains on the screen edge-free.
    await open("dashboard", "attention");
    for (const value of ["light", "dark"]) {
      await page.setViewportSize({ width: 390, height: 844 });
      await theme(value);
      const narrow = await page.evaluate(() => {
        const verdict = document.querySelector(".health-verdict").getBoundingClientRect();
        return {
          overflow: document.documentElement.scrollWidth - innerWidth,
          width: Math.round(verdict.width),
          left: Math.round(verdict.left),
          right: Math.round(verdict.right),
          shared: [...document.querySelectorAll(".dashboard-row-shared > *")].map(
            (el) => Math.round(el.getBoundingClientRect().width),
          ),
        };
      });
      assert.equal(narrow.overflow, 0, `390 ${value}: no sideways scroll`);
      assert.ok(
        narrow.left >= 0 && narrow.right <= 390,
        `390 ${value}: verdict inside the viewport`,
      );
      assert.ok(
        narrow.shared.every((width) => width <= 350),
        `390 ${value}: shared panels stack at phone width`,
      );
      await page.screenshot({
        path: `/tmp/aegis-dashboard-health/dashboard-390-${value}.png`,
        fullPage: true,
      });
    }

    // System groups: clear headings, compact status grid and short page.
    await page.setViewportSize({ width: 1440, height: 900 });
    await open("system");
    for (const value of ["light", "dark"]) {
      await theme(value);
      const system = await page.evaluate(() => {
        const headings = [...document.querySelectorAll("#view h2, #view h3")].map((el) =>
          (el.textContent || "").trim(),
        );
        const statusItems = document.querySelectorAll(".status-grid > div").length;
        const statusRows = new Set(
          [...document.querySelectorAll(".status-grid > div")].map((el) =>
            Math.round(el.getBoundingClientRect().top),
          ),
        ).size;
        const rateSelect = document.querySelector("#rate-state-backend");
        const rateForm = document.querySelector("#rate-state-form");
        return {
          headings,
          height: document.documentElement.scrollHeight,
          overflow: document.documentElement.scrollWidth - innerWidth,
          statusItems,
          statusRows,
          primaries: [...document.querySelectorAll("#view .primary")].filter(
            (el) => el.offsetParent !== null,
          ).length,
          rateSelect: {
            width: Math.round(rateSelect.getBoundingClientRect().width),
            formWidth: Math.round(rateForm.getBoundingClientRect().width),
          },
        };
      });
      for (const heading of [
        "Logs & retention",
        "Rate-limit state",
        "Configuration backup",
        "Prometheus metrics",
      ])
        assert.ok(
          system.headings.includes(heading),
          `${value}: System group ${heading}`,
        );
      assert.ok(
        system.headings.includes("Deployment stays simple"),
        `${value}: deployment note present`,
      );
      assert.equal(system.statusItems, 8, `${value}: compact logging status grid`);
      assert.ok(system.statusRows <= 2, `${value}: status grid shares rows`);
      assert.ok(system.height <= 1700, `${value}: System fits compactly (${system.height})`);
      assert.equal(system.overflow, 0, `${value}: System no sideways scroll`);
      assert.equal(system.primaries, 1, `${value}: one primary button on System`);
      assert.ok(
        system.rateSelect.width >= system.rateSelect.formWidth - 1,
        `${value}: counter backend select spans the form (${system.rateSelect.width} of ${system.rateSelect.formWidth})`,
      );
    }
    await open("system");
    await page.setViewportSize({ width: 390, height: 844 });
    const systemNarrow = await page.evaluate(
      () => document.documentElement.scrollWidth - innerWidth,
    );
    assert.equal(systemNarrow, 0, "System 390: no sideways scroll");
    assert.deepEqual(errors, [], "no page errors");
    console.log("dashboard health: PASS");
  } finally {
    await browser?.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((error) => {
  console.error(error.message || error);
  process.exit(1);
});
