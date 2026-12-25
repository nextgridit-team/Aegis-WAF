const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-applications-ui";
  fs.mkdirSync(artifacts, { recursive: true });
  const shotDir = process.env.PROTECTION_SCREENSHOT_DIR;
  if (shotDir) fs.mkdirSync(shotDir, { recursive: true });
  const server = http.createServer((req, res) => {
    const file = path.join(
      __dirname,
      "../internal/app/assets",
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
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'",
    );
    res.end(fs.readFileSync(file));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1050 },
    });
    const errors = [],
      writes = [],
      trafficScopes = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const managed = {
      set_id: "crs-fixture",
      mode: "block",
      paranoia_level: 1,
      inbound_threshold: 5,
      body_limit_bytes: 1048576,
      body_limit_action: "reject",
      response_mode: "block",
      response_body_limit_bytes: 262144,
      response_body_limit_action: "reject",
      outbound_threshold: 4,
      excluded_rule_ids: [],
      scoped_exclusions: [],
    };
    const base = {
      name: "Public baseline",
      description: "",
      mode: "observe",
      flood_enabled: true,
      bot_enabled: false,
      block_empty_user_agent: false,
      requests_per_second: 20,
      burst: 60,
      site_requests_per_second: 1000,
      site_burst: 2000,
      groups: [],
      managed_signatures: managed,
      network_access: {
        block_cidrs: ["198.51.100.0/24"],
        allow_cidrs: ["192.0.2.0/24"],
        allow_scope: "all",
        geo_mode: "block",
        geo_strategy: "block_selected",
        countries: ["US"],
        unknown_country: "allow",
      },
      community_mitigations: { enabled: false, rules: [] },
    };
    let policies = [
      {
        id: 1,
        revision: 3,
        spec: structuredClone(base),
        applications: [
          { site_id: 1, source_cidrs: [], priority: 10000 },
          { site_id: 2, source_cidrs: [], priority: 10000 },
        ],
      },
      {
        id: 2,
        revision: 1,
        spec: {
          ...structuredClone(base),
          name: "Office policy",
          mode: "block",
        },
        applications: [
          { site_id: 1, source_cidrs: ["10.0.0.0/8"], priority: 100 },
        ],
      },
      {
        id: 3,
        revision: 1,
        built_in: true,
        built_in_key: "baseline-protection-observe",
        spec: {
          ...structuredClone(base),
          name: "Baseline protection (Observe)",
          mode: "observe",
        },
        applications: [],
      },
    ];
    const protectionTotals = () => {
      const totals = { protected: 0, watching: 0, partial: 0, unprotected: 0, off: 0 };
      for (const s of sites) if (s.protection_status) totals[s.protection_status.state]++;
      return totals;
    };
    const protectionStatus = (state, reason, scopes) => ({
      state,
      reason,
      scopes: scopes || [
        {
          addresses: [],
          level:
            state === "off"
              ? "unprotected"
              : state === "partial"
                ? "watching"
                : state,
          reason,
          policies: [],
        },
      ],
    });
    const local = {
      mode: "off",
      bot_mode: "off",
      requests_per_second: 20,
      burst: 60,
      site_requests_per_second: 1000,
      site_burst: 2000,
      trusted_proxies: [],
      flood_exempt_cidrs: [],
      bot_exempt_cidrs: [],
    };
    const app = (id, name, protection_status) => ({
      id,
      name,
      hostnames: [`app${id}.example.test`],
      upstream: `http://upstream${id}:8000`,
      enabled: true,
      certificate_id: 1,
      preserve_host: true,
      redirect_https: true,
      protection: local,
      traffic_profile: "web",
      policies: [],
      protection_status: protection_status || protectionStatus("unprotected", "No policy is assigned; rate limits and bot checks do not inspect requests."),
    });
    let sites = [
      app(1, "Customer portal", protectionStatus("partial", "Some clients block attacks; others only record matches.", [
        {
          addresses: [],
          level: "watching",
          reason: "Request inspection is in Observe mode.",
          policies: [
            { id: 1, name: "Public baseline", revision: 3, mode: "observe", priority: 10000 },
          ],
        },
        {
          addresses: ["10.0.0.0/8"],
          level: "protected",
          reason: "Request inspection blocks attacks.",
          policies: [
            { id: 2, name: "Office policy", revision: 1, mode: "block", priority: 100 },
          ],
        },
      ])),
      app(2, "Billing API", protectionStatus("protected", "Request inspection blocks attacks for every client.", [
        { addresses: [], level: "protected", reason: "Request inspection blocks attacks.", policies: [{ id: 2, name: "Office policy", revision: 1, mode: "block", priority: 10000 }] },
      ])),
      {
        ...app(3, "New application"),
        certificate_id: null,
        redirect_https: false,
      },
      { ...app(4, "Paused workspace"), enabled: false, protection_status: protectionStatus("off", "Application is disabled.") },
      {
        ...app(5, "Legacy console"),
        certificate_id: 2,
        upstream_problem: "Upstream returned HTTP 502 on the last check.",
        protection_status: protectionStatus("watching", "Request inspection records matches and allows traffic for every client.", [
          { addresses: [], level: "watching", reason: "Request inspection is in Observe mode.", policies: [{ id: 1, name: "Public baseline", revision: 3, mode: "observe", priority: 10000 }] },
        ]),
      },
    ];
    const certs = [
      {
        id: 1,
        name: "Applications TLS",
        validity: "valid",
        not_before: "2020-01-01T00:00:00Z",
        not_after: "2099-01-01T00:00:00Z",
        domains: ["*.example.test"],
        origin: "pem",
        assigned_sites: [],
      },
      {
        id: 2,
        name: "Expired TLS",
        validity: "expired",
        not_before: "2020-01-01T00:00:00Z",
        not_after: "2021-01-01T00:00:00Z",
        domains: ["*.example.test"],
        origin: "pem",
        assigned_sites: [],
      },
    ];
    const event = {
      id: 51,
      at: new Date().toISOString(),
      site_id: 1,
      peer: "203.0.113.7",
      method: "POST",
      status: 403,
      duration_ms: 2,
      blocked: true,
      signals: ["managed_signature"],
      rule_results: [],
      policy_id: 1,
      policy_name: "Public baseline",
      policy_revision: 2,
      managed_signatures: {
        set_id: "crs-fixture",
        mode: "block",
        rule_ids: [942100],
      },
    };
    const report = {
      at: new Date().toISOString(),
      minutes: 15,
      dropped_logs: 0,
      reporting_replicas: 1,
      connections: 1,
      inflight: 0,
      systems: [],
      totals: {
        requests: 40,
        blocked: 1,
        flagged: 2,
        exempt: 0,
        errors: 0,
        rps: 0.5,
        clients: 3,
        mean_duration_ms: 2,
      },
      series: [],
      countries: [],
      statuses: [],
      response_statuses: [],
      signals: [],
      recent: [event],
    };
    const rules = [
      {
        id: 942100,
        name: "SQL injection detection",
        category: "SQLI",
        tags: ["attack-sqli"],
        severity: "CRITICAL",
        phase: 2,
        paranoia_level: 1,
        selectable: true,
      },
      {
        id: 949110,
        name: "Anomaly scoring",
        category: "Scoring",
        tags: [],
        severity: "CRITICAL",
        phase: 2,
        paranoia_level: 1,
      },
    ];
    let failPolicies = false,
      failTraffic = false,
      delayTraffic,
      meRole = "owner",
      staleRelease;
    await page.route("**/api/**", async (route) => {
      const req = route.request(),
        url = new URL(req.url()),
        p = url.pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me")
        json = { username: "application-review", csrf: "fixture", role: meRole };
      if (p === "/api/status")
        json = { database_available: true, configuration_version: 42 };
      if (p === "/api/sites") {
        const rows = sites.map((s) => ({
          ...s,
          policies: policies.flatMap((p) =>
            p.applications
              .filter((a) => a.site_id === s.id)
              .map((a) => ({
                id: p.id,
                name: p.spec.name,
                mode: p.spec.mode,
                revision: p.revision,
                source_cidrs: a.source_cidrs,
                priority: a.priority,
              })),
          ),
        }));
        json = url.searchParams.get("include_totals")
          ? { applications: rows, protection_totals: protectionTotals() }
          : rows;
      }
      if (p === "/api/certificates") json = certs;
      if (p === "/api/policies") {
        json = policies;
        if (failPolicies) {
          status = 503;
          json = { error: "Unavailable" };
        }
      }
      if (p === "/api/signature-sets")
        json = [
          {
            id: "crs-fixture",
            name: "OWASP CRS",
            version: "4.30.0",
            rule_count: 2,
            digest: "a".repeat(64),
          },
        ];
      if (p === "/api/signature-sets/crs-fixture/rules") json = { rules };
      if (p === "/api/dashboard") {
        trafficScopes.push(url.searchParams.get("site_id"));
        if (delayTraffic) {
          delayTraffic = false;
          await new Promise((r) => (staleRelease = r));
        }
        json = {
          ...report,
          site_id: Number(url.searchParams.get("site_id")),
          protection_totals: protectionTotals(),
          application_statuses: sites.map((s) => ({
            site_id: s.id,
            name: s.name,
            protection_status: s.protection_status,
          })),
          ...(url.searchParams.get("site_id") === "2"
            ? {
                recent: [],
                totals: {
                  ...report.totals,
                  requests: 0,
                  blocked: 0,
                  flagged: 0,
                },
              }
            : {}),
        };
        if (failTraffic) {
          status = 503;
          json = { error: "Unavailable" };
        }
      }
      if (p === "/api/endpoint-costs")
        json = {
          site_id: Number(url.searchParams.get("site_id")) || 0,
          hours: 1,
          endpoints: [],
        };
      if (p === "/api/policy-capacity")
        json = {
          limit: 8,
          distinct: 1,
          remaining: 7,
          community_rules: {
            limit: 2000,
            stored: 102,
            remaining: 1898,
            per_source_limit: 2000,
            sources: 1,
          },
          configurations: [],
        };
      if (p === "/api/protection-settings")
        json = sites.map((s) => ({ site_id: s.id, settings: local }));
      if (p.startsWith("/api/application-declarations/")) {
        const sid = Number(p.split("/").pop());
        json =
          sid === 1
            ? {
                site_id: 1,
                revision: 2,
                declarations: [
                  {
                    path_prefix: "/kb/articles",
                    location: "form",
                    field_name: "body",
                    content_type: "rich-text",
                  },
                ],
              }
            : { site_id: sid, revision: 0, declarations: [] };
      }
      if (p === "/api/access-logs/51")
        json = {
          event,
          application: {
            name: "Customer portal",
            current_hostnames: ["app1.example.test"],
          },
          managed_rules: rules,
          custom_rules: [],
          evidence_state: "not_captured",
          evidence: null,
          policy_snapshot: { ...base, mode: "block" },
        };
      if (p.match(/^\/api\/sites\/\d+\/protection\/fix$/) && req.method() === "POST") {
        const sid = Number(p.split("/")[3]);
        const site = sites.find((s) => s.id === sid);
        const b = req.postDataJSON();
        if (site && b.action === "watch") {
          site.protection_status = protectionStatus("watching", "Request inspection records matches and allows traffic for every client.", [
            { addresses: [], level: "watching", reason: "Request inspection is in Observe mode.", policies: [{ id: 3, name: "Baseline protection (Observe)", revision: 1, mode: "observe", priority: 10000 }] },
          ]);
        }
        if (site && b.action === "block") {
          site.protection_status = protectionStatus("protected", "Request inspection blocks attacks for every client.", [
            { addresses: [], level: "protected", reason: "Request inspection blocks attacks.", policies: [{ id: 1, name: "Public baseline", revision: 3, mode: "block", priority: 10000 }] },
          ]);
        }
        json = { applied: true };
      }
      if (req.method() !== "GET" && p !== "/api/policy-capacity/check") {
        // The save-time capacity preflight is expected editor chatter, not a
        // policy write: the editor POSTs /policy-capacity/check before every
        // managed-signature save and only then PUTs the policy.
        writes.push({ p, body: req.postDataJSON() });
        if (p === "/api/policies/1") {
          const b = req.postDataJSON();
          policies[0] = {
            id: 1,
            revision: 4,
            spec: b.spec,
            applications: b.applications,
          };
          json = { id: 1 };
        }
      }
      await route.fulfill({ status, json });
    });
    const url = `http://127.0.0.1:${server.address().port}/`;
    const go = async (hash) => {
      if (page.url() === url + "#" + hash) await page.reload();
      else await page.goto(url + "#" + hash);
      await page.locator("#view h1").waitFor();
    };
    await go("proxy-hosts"); // Existing bookmarks continue to work.
    await page
      .getByRole("heading", { name: "Applications", exact: true })
      .waitFor();
    assert.equal(
      await page
        .getByRole("link", { name: "Applications", exact: true })
        .getAttribute("aria-current"),
      "page",
    );
    const row = page
      .locator("#application-list tr")
      .filter({ hasText: "Customer portal" });
    assert.match(await row.innerText(), /Partly protected/);
    assert.match(await row.innerText(), /Some clients block attacks/);
    assert.match(await page.locator(".protection-totals").innerText(), /Protected/);
    await page.screenshot({
      path: path.join(artifacts, "applications-overview.png"),
      fullPage: true,
      animations: "disabled",
    });
    await page.getByLabel("Find an application").fill("app2.example");
    assert.equal(await page.locator("#application-list tbody tr").count(), 1);
    await page.getByLabel("Find an application").fill("no match");
    await page
      .getByRole("heading", { name: "No applications match" })
      .waitFor();
    await page.getByLabel("Find an application").fill("");
    await page
      .getByLabel("Filter applications", { exact: true })
      .selectOption("paused");
    assert.match(
      await page.locator("#application-list").innerText(),
      /Paused workspace/,
    );
    await page
      .getByLabel("Filter applications", { exact: true })
      .selectOption("attention");
    assert.equal(await page.locator("#application-list tbody tr").count(), 2);
    await page
      .getByLabel("Filter applications", { exact: true })
      .selectOption("all");
    await row.getByRole("link", { name: "Open", exact: true }).click();
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    assert.equal(trafficScopes.at(-1), "1");
    const baseline = page
      .locator(".application-policy")
      .filter({ hasText: "Default · all other clients" });
    for (const label of [
      "Request signatures",
      "Response inspection",
      "HTTP flood",
      "CIDR blocking",
      "Geo blocking",
    ]) {
      const component = baseline
        .locator(".application-components > div")
        .filter({ hasText: label });
      assert.equal(
        await component.locator(".badge").innerText(),
        "Observe",
        label,
      );
    }
    assert.match(await baseline.innerText(), /bypass all WAF protection/);
    assert.match(await baseline.innerText(), /Shared by 2 applications/);
    await page.screenshot({
      path: path.join(artifacts, "application-detail.png"),
      fullPage: true,
      animations: "disabled",
    });
    await page
      .getByRole("button", { name: "View details", exact: true })
      .click();
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Draft exception", exact: true })
      .waitFor();
    assert.equal(
      await page
        .getByRole("button", { name: "Draft exception", exact: true })
        .count(),
      1,
      "scoring rules cannot be excluded",
    );
    await page
      .getByRole("button", { name: "Draft exception", exact: true })
      .click();
    await page.locator("#policy-form").waitFor();
    assert.match(
      await page.locator("#policy-form").innerText(),
      /Unsaved exception.*request #51/,
    );
    assert.match(
      await page.locator("#policy-form").innerText(),
      /current policy \(v3\), shared by 2/,
    );
    const exception = page.locator(".policy-exception-row").last();
    assert.equal(
      await exception.getByLabel("Signature rule IDs").inputValue(),
      "942100",
    );
    assert.equal(
      await page.locator("#policy-form").evaluate((f) => f.checkValidity()),
      false,
      "unscoped drafts must not be saveable",
    );
    assert.equal(writes.length, 0);
    await exception.getByLabel("Request path prefix").fill("/search");
    await page.screenshot({
      path: path.join(artifacts, "request-exception-draft.png"),
      fullPage: true,
      animations: "disabled",
    });
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await page.locator("#policy-form").waitFor({ state: "detached" });
    assert.equal(writes.length, 1);
    assert.deepEqual(writes[0].body.spec.managed_signatures.scoped_exclusions, [
      { rule_ids: [942100], path_prefix: "/search" },
    ]);
    assert.equal(
      writes[0].body.spec.mode,
      "observe",
      "current policy mode preserved",
    );
    assert.equal(writes[0].body.revision, 3);
    assert.equal(writes[0].body.applications.length, 2);
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    await page.getByRole("link", { name: "Open traffic dashboard" }).click();
    await page.locator("#dashboard-data .metric-grid").waitFor();
    assert.equal(
      await page.getByLabel("Application", { exact: true }).inputValue(),
      "1",
    );
    await page.goBack();
    await page
      .getByRole("heading", { name: "Customer portal", exact: true })
      .waitFor();
    // Historical matches must never draft against a different current set or create a replacement policy.
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    policies[0].spec.managed_signatures.set_id = "replacement-set";
    await page
      .getByRole("button", { name: "View details", exact: true })
      .click();
    await page
      .getByRole("button", { name: "Draft exception", exact: true })
      .click();
    await page
      .locator("#form-message")
      .filter({ hasText: "different signature set" })
      .waitFor();
    assert.equal(await page.locator("#policy-form").count(), 0);
    policies[0].spec.managed_signatures.set_id = "crs-fixture";
    const removed = policies.shift();
    await page
      .getByRole("button", { name: "Review current policy", exact: true })
      .click();
    await page
      .locator("#form-message")
      .filter({ hasText: "no longer available" })
      .waitFor();
    assert.equal(await page.locator("#policy-form").count(), 0);
    assert.equal(writes.length, 1);
    policies.unshift(removed);
    await page
      .getByRole("button", { name: "Close dialog", exact: true })
      .click();
    await go("applications/2");
    await page
      .getByRole("heading", { name: "No requests recorded in this window" })
      .waitFor();
    await go("applications/4");
    assert.match(await page.locator("#view").innerText(), /Routing is paused/);
    await go("applications/5");
    assert.match(
      await page.locator("#view").innerText(),
      /Certificate expired/,
    );
    // Field declarations (#301): per-application state with its own editor,
    // shown on the application page and saved through a revision-guarded PUT.
    await go("applications/1");
    await page
      .getByRole("button", { name: "Field declarations", exact: true })
      .click();
    const declarationsPanel = page.locator("#application-declarations");
    await declarationsPanel.waitFor();
    assert.match(await declarationsPanel.innerText(), /\/kb\/articles/);
    assert.match(await declarationsPanel.innerText(), /rich-text/);
    await page
      .getByRole("button", { name: "Edit declarations", exact: true })
      .click();
    const declarationsForm = page.locator("#declarations-form");
    await declarationsForm.waitFor();
    assert.match(
      await declarationsForm.getByLabel("Declarations (JSON)").inputValue(),
      /"field_name": "body"/,
    );
    await declarationsForm
      .getByLabel("Declarations (JSON)")
      .fill(
        JSON.stringify([
          {
            path_prefix: "/kb/articles",
            location: "form",
            field_name: "body",
            content_type: "rich-text",
          },
          {
            path_prefix: "/api",
            location: "json",
            field_name: "post.content",
            content_type: "rich-text",
          },
        ]),
      );
    await page
      .getByRole("button", { name: "Save declarations", exact: true })
      .click();
    await declarationsForm.waitFor({ state: "detached" });
    const declarationWrite = writes.find(
      (w) => w.p === "/api/application-declarations/1",
    );
    assert.equal(declarationWrite.body.revision, 2);
    assert.equal(declarationWrite.body.declarations.length, 2);
    assert.deepEqual(declarationWrite.body.declarations[1], {
      path_prefix: "/api",
      location: "json",
      field_name: "post.content",
      content_type: "rich-text",
    });
    await go("applications/2");
    assert.match(
      await page.locator("#application-declarations").innerText(),
      /No fields declared/,
    );
    await go("applications/999");
    await page
      .getByRole("heading", { name: "Application unavailable" })
      .waitFor();
    failPolicies = true;
    await go("applications");
    assert.match(
      await page.locator("#application-list").innerText(),
      /Partly protected/,
    );
    await go("applications/1");
    assert.match(
      await page.locator("#application-protection").innerText(),
      /could not be loaded/,
    );
    failPolicies = false;
    failTraffic = true;
    await go("applications/1");
    await page.getByRole("heading", { name: "Traffic unavailable" }).waitFor();
    assert.match(
      await page.locator("#view").innerText(),
      /Assigned policy details/,
    );
    failTraffic = false;
    delayTraffic = true;
    await go("applications/1");
    for (let i = 0; !staleRelease && i < 100; i++)
      await page.waitForTimeout(10);
    assert.equal(typeof staleRelease, "function");
    await page
      .getByRole("link", { name: "All applications", exact: true })
      .click();
    await page
      .getByRole("heading", { name: "Applications", exact: true })
      .waitFor();
    staleRelease();
    await page.waitForTimeout(100);
    assert.equal(
      await page.locator("#application-traffic").count(),
      0,
      "late traffic must not overwrite navigation",
    );
    // Protection status: all five server states, totals, URL filter, fixes
    // and separate certificate/upstream badges.
    const statusShot = async (name, options = {}) => {
      if (!shotDir) return;
      await page.screenshot({
        path: path.join(shotDir, name + ".png"),
        fullPage: true,
        animations: "disabled",
        ...options,
      });
    };
    for (const state of ["Protected", "Watching", "Partly protected", "Not protected", "Off"]) {
      assert.match(await page.locator("#application-list").innerText(), new RegExp(state));
    }
    const legacyRow = page.locator("#application-list tr").filter({ hasText: "Legacy console" });
    assert.match(await legacyRow.innerText(), /Certificate expired/);
    assert.match(await legacyRow.innerText(), /Upstream problem/);
    assert.match(await legacyRow.innerText(), /Watching/);
    const totals = page.locator(".application-protection-totals .protection-totals");
    assert.match(await totals.locator('[data-protection-total="protected"]').innerText(), /1/);
    assert.match(await totals.locator('[data-protection-total="partial"]').innerText(), /1/);
    assert.match(await totals.locator('[data-protection-total="watching"]').innerText(), /1/);
    assert.match(await totals.locator('[data-protection-total="unprotected"]').innerText(), /1/);
    assert.match(await totals.locator('[data-protection-total="off"]').innerText(), /1/);
    await page.setViewportSize({ width: 1440, height: 1050 });
    await statusShot("applications-all-states-1440-light");
    await page.locator(".protection-totals").first().getByRole("link", { name: /Not protected/ }).click();
    await page.waitForFunction(() => location.hash.includes("protection=unprotected"));
    await page.waitForFunction(() => document.querySelector("#protection-filter")?.value === "unprotected");
    assert.equal(await page.getByLabel("Filter by protection status").inputValue(), "unprotected");
    assert.equal(await page.locator("#application-list tbody tr").count(), 1);
    assert.match(await page.locator("#application-list").innerText(), /New application/);
    await page.getByRole("link", { name: "Clear filter", exact: true }).click();
    await page.waitForFunction(() => document.querySelectorAll("#application-list tbody tr").length === 5);
    assert.doesNotMatch(await page.evaluate(() => location.hash), /protection=/);
    await page.getByLabel("Filter by protection status").focus();
    await page.getByLabel("Filter by protection status").selectOption("watching");
    assert.equal(await page.getByLabel("Filter by protection status").inputValue(), "watching");
    assert.match(await page.evaluate(() => location.hash), /protection=watching/);
    assert.equal(await page.locator("#application-list tbody tr").count(), 1);
    await page.getByLabel("Filter by protection status").selectOption("all");
    // Dashboard totals link and all five states.
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    const dashTotals = page.locator(".dashboard-protection .protection-totals");
    assert.match(await dashTotals.innerText(), /Protected/);
    assert.match(await dashTotals.innerText(), /Partly protected/);
    assert.match(await dashTotals.innerText(), /Not protected/);
    await statusShot("dashboard-all-states-1440-light");
    await dashTotals.getByRole("link", { name: /Not protected/ }).click();
    await page.waitForFunction(() => location.hash.includes("protection=unprotected"));
    await page.waitForFunction(() => document.querySelector("#protection-filter")?.value === "unprotected");
    assert.match(await page.locator("#application-list").innerText(), /New application/);
    await page.setViewportSize({ width: 390, height: 844 });
    await go("applications");
    await statusShot("applications-all-states-390-light");
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    await statusShot("dashboard-all-states-390-light");
    await page.setViewportSize({ width: 1440, height: 1050 });
    await page.getByRole("button", { name: "Switch color theme" }).click();
    await page.waitForTimeout(200);
    await go("applications");
    await statusShot("applications-all-states-1440-dark");
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    await statusShot("dashboard-all-states-1440-dark");
    await page.setViewportSize({ width: 390, height: 844 });
    await go("applications");
    await statusShot("applications-all-states-390-dark");
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    await statusShot("dashboard-all-states-390-dark");
    await page.setViewportSize({ width: 1440, height: 1050 });
    // Creation form preselects the Observe baseline.
    await go("applications");
    await page.getByRole("button", { name: /Add application/ }).first().click();
    await page.locator("#site-form").waitFor();
    assert.equal(await page.getByLabel("Initial protection policy").inputValue(), "3");
    await statusShot("application-create-1440-dark");
    await page.setViewportSize({ width: 390, height: 844 });
    await statusShot("application-create-390-dark");
    await page.getByRole("button", { name: "Close dialog", exact: true }).click();
    await page.getByRole("button", { name: "Switch color theme" }).click();
    await page.waitForTimeout(200);
    await page.setViewportSize({ width: 1440, height: 1050 });
    await page.getByRole("button", { name: /Add application/ }).first().click();
    await page.locator("#site-form").waitFor();
    await statusShot("application-create-1440-light");
    await page.setViewportSize({ width: 390, height: 844 });
    await statusShot("application-create-390-light");
    await page.getByRole("button", { name: "Close dialog", exact: true }).click();
    await page.setViewportSize({ width: 1440, height: 1050 });
    // Start watching one click on the unprotected application.
    const newRow = page.locator("#application-list tr").filter({ hasText: "New application" });
    assert.equal(await newRow.locator('[data-action="protection-fix"]').count(), 1);
    await newRow.getByRole("button", { name: "Start watching", exact: true }).click();
    await page.locator("#application-list tr").filter({ hasText: "New application" }).getByText("Watching", { exact: true }).waitFor();
    assert.equal(
      writes.filter((w) => w.p === "/api/sites/3/protection/fix").at(-1).body.action,
      "watch",
    );
    // Start blocking needs a short confirmation; a shared policy says so.
    const fixedRow = page.locator("#application-list tr").filter({ hasText: "New application" });
    await fixedRow.getByRole("button", { name: "Start blocking", exact: true }).click();
    await page.getByRole("dialog").getByRole("heading", { name: "Start blocking" }).waitFor();
    assert.match(await page.getByRole("dialog").innerText(), /New application/);
    await statusShot("application-block-confirmation-1440-light");
    await page.setViewportSize({ width: 390, height: 844 });
    await statusShot("application-block-confirmation-390-light");
    await page.setViewportSize({ width: 1440, height: 1050 });
    await page.getByRole("dialog").getByRole("button", { name: "Start blocking", exact: true }).click();
    await page.getByRole("dialog").waitFor({ state: "detached" });
    await page.locator("#application-list tr").filter({ hasText: "New application" }).getByText("Protected", { exact: true }).waitFor();
    // Shared watching policy: confirmation names the shared policy and others.
    await page.locator("#application-list tr").filter({ hasText: "Legacy console" }).getByRole("button", { name: "Start blocking", exact: true }).click();
    await page.getByRole("dialog").getByRole("heading", { name: "Start blocking" }).waitFor();
    const confirmText = await page.getByRole("dialog").innerText();
    assert.match(confirmText, /Public baseline is shared/);
    assert.match(confirmText, /Customer portal/);
    await page.getByRole("dialog").getByRole("button", { name: "Close dialog", exact: true }).click();
    // Read-only viewers see no fix action.
    meRole = "read_only";
    await page.reload();
    await page.locator("#view h1").waitFor();
    assert.equal(await page.locator('[data-action="protection-fix"]').count(), 0);
    meRole = "owner";
    await page.reload();
    await page.locator("#view h1").waitFor();
    assert.ok(await page.locator('[data-action="protection-fix"]').count() > 0);
    assert.deepEqual(errors, []);

    sites.push({
      ...app(6, "Untrusted <img src=x onerror=alert(1)> " + "x".repeat(100)),
      hostnames: ["a".repeat(63) + ".example.test"],
    });
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 950 });
      await go("applications");
      assert.equal(await page.locator("#view img").count(), 0);
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
        `overview overflow ${width}`,
      );
      await go("applications/1");
      await page
        .getByRole("heading", { name: "Recent traffic", exact: true })
        .waitFor();
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
        `detail overflow ${width}`,
      );
      if (width === 390)
        await page.screenshot({
          path: path.join(artifacts, "application-mobile.png"),
          fullPage: true,
          animations: "disabled",
        });
    }
    await page.setViewportSize({ width: 320, height: 950 });
    await go("applications/6");
    assert.equal(await page.locator("#view img").count(), 0);
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
      "long detail name overflow",
    );
    await page.setViewportSize({ width: 1440, height: 1050 });
    await go("applications/1");
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    assert.equal(
      await page
        .locator(".application-sections")
        .evaluate((el) => getComputedStyle(el).flexDirection),
      "row",
    );
    await page.getByRole("button", { name: "Switch color theme" }).click();
    await page.waitForTimeout(200);
    await page.screenshot({
      path: path.join(artifacts, "application-dark.png"),
      fullPage: true,
      animations: "disabled",
    });
    await page.setViewportSize({ width: 720, height: 500 });
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
      "200% layout equivalent",
    );
    sites = [];
    await go("applications");
    await page
      .getByRole("heading", {
        name: "Connect it. Choose protection. Verify traffic.",
      })
      .waitFor();
    assert.equal(
      await page
        .getByRole("button", { name: "Request certificate", exact: true })
        .count(),
      1,
    );
    assert.deepEqual(errors, []);
    console.log(
      "PASS: application overview/detail, search, routing/TLS attention, effective modes, CIDR scopes, shared-policy exception draft/save, scoped traffic, legacy links, browser history, missing data, stale replies, escaping and responsive themes.",
    );
  } finally {
    await browser.close();
    await new Promise((r) => server.close(r));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
