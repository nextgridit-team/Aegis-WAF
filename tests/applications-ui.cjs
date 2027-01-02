/* aegis-browser-suite: {"name": "applications"} */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const helpTopics = require("../web/src/help-topics.json");
const helpTopicIDs = new Set(helpTopics.map((topic) => topic.id));
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-applications-ui";
  fs.mkdirSync(artifacts, { recursive: true });
  const shotDir = process.env.PROTECTION_SCREENSHOT_DIR;
  if (shotDir) fs.mkdirSync(shotDir, { recursive: true });
  const tabletShotDir = process.env.TABLET_SCREENSHOT_DIR;
  if (tabletShotDir) fs.mkdirSync(tabletShotDir, { recursive: true });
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
          managed_signatures: {
            ...structuredClone(managed),
            excluded_rule_ids: [941100],
            scoped_exclusions: [
              {
                rule_ids: [942100],
                path_prefix: "/search",
                parameters: ["q"],
                client_cidrs: ["10.0.0.0/8"],
              },
            ],
          },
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
          memory_budget: 536870912,
          estimated_bytes: 314572800,
          distinct: 1,
          engines: 1,
          evictions: 2,
          recompiles: 1,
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
        json = sites.map((s, i) => ({ site_id: s.id, name: s.name, settings: local, default: i === sites.length - 1 }));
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
      if (p === "/api/sites" && req.method() === "POST") {
        const b = req.postDataJSON();
        const pol = policies.find((policy) => policy.id === b.initial_policy_id);
        const state =
          pol?.spec.mode === "observe"
            ? protectionStatus("watching", "Request inspection records matches and allows traffic for every client.", [
                { addresses: [], level: "watching", reason: "Request inspection is in Observe mode.", policies: [{ id: pol.id, name: pol.spec.name, revision: pol.revision, mode: pol.spec.mode, priority: 10000 }] },
              ])
            : pol?.spec.mode === "block"
              ? protectionStatus("protected", "Request inspection blocks attacks for every client.", [
                  { addresses: [], level: "protected", reason: "Request inspection blocks attacks.", policies: [{ id: pol.id, name: pol.spec.name, revision: pol.revision, mode: pol.spec.mode, priority: 10000 }] },
                ])
              : protectionStatus("unprotected", "No policy is assigned; rate limits and bot checks do not inspect requests.");
        sites.push({
          ...app(99, b.name, state),
          hostnames: b.hostnames,
          upstream: b.upstream,
          certificate_id: b.certificate_id,
          traffic_profile: b.traffic_profile,
          redirect_https: b.redirect_https,
          preserve_host: b.preserve_host,
          enabled: b.enabled,
          policies: pol
            ? [{ id: pol.id, name: pol.spec.name, mode: pol.spec.mode, revision: pol.revision, source_cidrs: [], priority: 10000 }]
            : [],
        });
        if (pol) {
          pol.applications = pol.applications || [];
          pol.applications.push({ site_id: 99, source_cidrs: [], priority: 10000 });
        }
        json = { id: 99 };
      }
      if (p.match(/^\/api\/sites\/\d+\/protection\/fix$/) && req.method() === "GET") {
        const sid = Number(p.split("/")[3]);
        const site = sites.find((s) => s.id === sid);
        const scopes = (site?.protection_status?.scopes || []).filter(
          (scope) => scope.level === "watching",
        );
        json = {
          action: "block",
          scopes: scopes.map((scope) => {
            const watching = scope.policies[0] || { id: 0, name: "" };
            const full = policies.find((policy) => policy.id === watching.id);
            const others = [
              ...new Set(
                (full?.applications || [])
                  .filter((a) => a.site_id !== sid)
                  .map(
                    (a) =>
                      sites.find((s) => s.id === a.site_id)?.name ||
                      `Application ${a.site_id}`,
                  ),
              ),
            ];
            if (!others.length) {
              return {
                addresses: scope.addresses,
                policy_id: watching.id,
                policy_name: watching.name,
                outcome: "switch",
                target_id: watching.id,
                target_name: watching.name,
              };
            }
            const suffix = ` for ${site.name}${scope.addresses.length ? ` · ${scope.addresses.join(",")}` : ""}`;
            return {
              addresses: scope.addresses,
              policy_id: watching.id,
              policy_name: watching.name,
              outcome: "create",
              target_name: `${watching.name}${suffix}`,
              other_applications: others,
            };
          }),
        };
      }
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
    const assertHelpers = async () => {
      const rows = await page.evaluate(() =>
        [...document.querySelectorAll("#site-form .field-help")]
          .filter((el) => el.getClientRects().length > 0)
          .map((el) => ({
            text: (el.textContent || "").trim(),
            href: el.querySelector("a")?.getAttribute("href") || "",
          })),
      );
      assert.ok(rows.length >= 3, `visible helpers expected, got ${rows.length}`);
      for (const row of rows) {
        const prose = row.text.replace(/\s*Details\s*$/, "").trim();
        const sentences = prose.split(/[.!?]+(?:\s|$)/).filter((part) => part.trim());
        assert.ok(sentences.length <= 1, `helper must be one sentence: ${row.text}`);
        if (row.href) {
          assert.match(row.href, /^\/help\.html#[a-z0-9-]+$/);
          assert.ok(
            helpTopicIDs.has(row.href.split("#")[1]),
            `help topic must exist: ${row.href}`,
          );
        }
      }
      return rows;
    };
    const assertButtonInViewport = async (selector, where) => {
      const box = await page.locator(selector).boundingBox();
      assert.ok(box, `${where}: ${selector} must be laid out`);
      assert.ok(box.y >= 0 && box.y + box.height <= (await page.evaluate(() => innerHeight)) + 1, `${where}: ${selector} must be visible without scrolling`);
    };
    await go("proxy-hosts"); // Existing bookmarks continue to work.
    await page
      .getByRole("heading", { name: "Applications", exact: true })
      .waitFor();
    assert.equal(
      await page
        .getByRole("navigation", { name: "Main navigation" })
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
      .getByRole("heading", { name: "No match for these filters" })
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
      .getByRole("heading", { name: "Routing & TLS", exact: true })
      .waitFor();
    // The application sections are addressed tabs (#468); traffic loads on
    // its own tab and the assigned policies on the Protection tab.
    await page.getByRole("link", { name: "Recent traffic", exact: true }).click();
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    assert.equal(trafficScopes.at(-1), "1");
    await page.getByRole("link", { name: "Protection", exact: true }).click();
    await page.locator(".application-protection-summary").waitFor();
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
    assert.match(await baseline.innerText(), /bypass(?:es)? all WAF protection/);
    assert.match(await baseline.innerText(), /Shared by 2 applications/);
    assert.match(
      await page.locator("#application-protection").innerText(),
      /Who gets which policy/,
    );
    const scopes = page.locator("#application-protection .scope-group");
    assert.equal(await scopes.count(), 2, "one group per client scope");
    const defaultScope = scopes.filter({ hasText: "All other clients" });
    assert.match(
      await defaultScope.locator(".scope-group-heading").innerText(),
      /Client scope[\s\S]*All other clients/,
    );
    assert.match(
      await defaultScope.innerText(),
      /No detection rule exclusions/,
    );
    const officeScope = scopes.filter({ hasText: "10.0.0.0/8" });
    assert.match(
      await officeScope.locator(".scope-group-heading").innerText(),
      /Protected/,
    );
    assert.match(await officeScope.innerText(), /Office policy/);
    assert.match(await officeScope.innerText(), /Priority 100 · 10\.0\.0\.0\/8/);
    const exclusions = await officeScope
      .locator(".scope-exclusions")
      .innerText();
    assert.match(exclusions, /Detection rule exclusions/);
    assert.match(exclusions, /Every client: #941100/);
    assert.match(
      exclusions,
      /#942100 · path \/search · parameters q · clients 10\.0\.0\.0\/8/,
    );
    const panelText = await page.locator("#application-protection").innerText();
    assert.doesNotMatch(panelText, /1 ranges|1 allow ranges/);
    assert.match(panelText, /1 range \/ address selection/);
    assert.match(panelText, /1 allow range \/ address selection bypasses all WAF protection/);
    await page.screenshot({
      path: path.join(artifacts, "application-detail.png"),
      fullPage: true,
      animations: "disabled",
    });
    await page.getByRole("link", { name: "Recent traffic", exact: true }).click();
    await page
      .locator('#application-traffic tr[data-action="request-details"]')
      .first()
      .click();
    await page.waitForFunction(() => location.hash === "#requests/51");
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #51", exact: true })
      .waitFor();
    assert.equal(
      await page.locator("dialog[open]").count(),
      0,
      "request details open as a routed page, not a dialog",
    );
    await page
      .locator("#view")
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
    await page.waitForFunction(() => location.hash === "#policies/1/edit");
    await page.locator("#policy-form").waitFor();
    assert.equal(
      await page.locator("dialog[open]").count(),
      0,
      "the policy editor opens as a routed page, not a dialog",
    );
    const capacityCaption = await page
      .locator("#policy-form [data-policy-capacity]")
      .innerText();
    assert.match(
      capacityCaption,
      /1 distinct configuration \(~300 MiB estimated of 512 MiB budget\), 1 resident, 2 evictions, 1 recompile on this replica/,
      "managed-signature caption renders the capacity report",
    );
    assert.doesNotMatch(
      capacityCaption,
      /NaN|undefined/,
      "managed-signature caption has no placeholder values",
    );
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
    // The draft travels in history state, so a reload of the seeded URL keeps it.
    await page.reload();
    await page.locator("#policy-form").waitFor();
    assert.equal(
      await page.evaluate(() => location.hash),
      "#policies/1/edit",
      "the seeded editor address survives reload",
    );
    assert.match(
      await page.locator("#policy-form").innerText(),
      /Unsaved exception.*request #51/,
      "reload keeps the seeded exception draft",
    );
    const reloadedException = page.locator(".policy-exception-row").last();
    assert.equal(
      await reloadedException.getByLabel("Signature rule IDs").inputValue(),
      "942100",
    );
    await reloadedException.getByLabel("Request path prefix").fill("/search");
    await page.screenshot({
      path: path.join(artifacts, "request-exception-draft.png"),
      fullPage: true,
      animations: "disabled",
    });
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await page.locator("#policy-form").waitFor({ state: "detached" });
    await page.waitForFunction(() => location.hash === "#requests/51");
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #51", exact: true })
      .waitFor();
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
    await page.locator("#view [data-request-back]").click();
    await page.waitForFunction(
      () => location.hash === "#applications/1/traffic",
    );
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    await page.waitForFunction(
      () =>
        document.activeElement?.dataset.action === "request-details" &&
        document.activeElement?.dataset.id === "51",
      null,
      { timeout: 5000 },
    );
    await page.getByRole("link", { name: "Open traffic dashboard" }).click();
    await page.locator("#dashboard-data .metric-grid").waitFor();
    assert.equal(
      await page
        .getByRole("combobox", { name: "Application", exact: true })
        .inputValue(),
      "1",
    );
    await page.goBack();
    await page
      .getByRole("heading", { name: "Customer portal", exact: true })
      .waitFor();
    // Historical matches must never draft against a different current set or create a replacement policy.
    // The fixture changes outside the app; a fresh page load starts an empty
    // shared read store so the policy guard reads the changed set.
    policies[0].spec.managed_signatures.set_id = "replacement-set";
    await page.reload();
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    await page
      .locator('#application-traffic tr[data-action="request-details"]')
      .first()
      .click();
    await page.waitForFunction(() => location.hash === "#requests/51");
    await page
      .locator("#view")
      .getByRole("button", { name: "Draft exception", exact: true })
      .click();
    await page
      .locator("#view #route-message")
      .filter({ hasText: "different signature set" })
      .waitFor();
    assert.equal(await page.locator("#policy-form").count(), 0);
    assert.equal(
      await page.evaluate(() => location.hash),
      "#requests/51",
      "a refused draft stays on the request page",
    );
    // The policy list changes outside the app; reload for a fresh read store
    // so the request page reads the policy that is gone.
    policies[0].spec.managed_signatures.set_id = "crs-fixture";
    const removed = policies.shift();
    await page.reload();
    await page
      .getByRole("heading", { name: "Request #51", exact: true })
      .waitFor();
    await page
      .getByRole("button", { name: "Review current policy", exact: true })
      .click();
    await page
      .locator("#view #route-message")
      .filter({ hasText: "no longer available" })
      .waitFor();
    assert.equal(await page.locator("#policy-form").count(), 0);
    assert.equal(writes.length, 1);
    policies.unshift(removed);
    await page.locator("#view [data-request-back]").click();
    await page.waitForFunction(() => location.hash === "#applications/1/traffic");
    await go("applications/2/traffic");
    await page
      .getByText("No requests recorded in this window", { exact: false })
      .waitFor();
    await go("applications/4");
    await page.waitForFunction(() =>
      /Routing is paused/.test(document.getElementById("view")?.innerText || ""),
    );
    assert.match(await page.locator("#view").innerText(), /Routing is paused/);
    await go("applications/5");
    await page.waitForFunction(() =>
      /Certificate expired/.test(document.getElementById("view")?.innerText || ""),
    );
    assert.match(
      await page.locator("#view").innerText(),
      /Certificate expired/,
    );
    // Field declarations (#301): per-application state with its own editor,
    // shown on the application page and saved through a revision-guarded PUT.
    await go("applications/1");
    await page
      .getByRole("link", { name: "Field declarations", exact: true })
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
    await go("applications/2/declarations");
    await page.waitForFunction(() =>
      /No fields declared/.test(
        document.querySelector("#application-declarations")?.innerText || "",
      ),
    );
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
    // The fault is injected outside the app: reload for a fresh read store so
    // the Applications detail requests the policy list again.
    await page.reload();
    await page
      .getByRole("heading", { name: "Applications", exact: true })
      .waitFor();
    await page.waitForFunction(() =>
      /Partly protected/.test(
        document.querySelector("#application-list")?.innerText || "",
      ),
    );
    assert.match(
      await page.locator("#application-list").innerText(),
      /Partly protected/,
    );
    await go("applications/1/protection");
    await page.waitForFunction(() =>
      /could not be loaded/.test(
        document.querySelector("#application-protection")?.innerText || "",
      ),
    );
    assert.match(
      await page.locator("#application-protection").innerText(),
      /could not be loaded/,
    );
    failPolicies = false;
    failTraffic = true;
    await go("applications/1/traffic");
    await page.getByRole("heading", { name: "Traffic unavailable" }).waitFor();
    await go("applications/1/protection");
    assert.match(
      await page.locator("#view").innerText(),
      /Who gets which policy/,
    );
    failTraffic = false;
    delayTraffic = true;
    await go("applications/1/traffic");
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
    const tabletShot = async (name) => {
      if (!tabletShotDir) return;
      await page.screenshot({
        path: path.join(tabletShotDir, name + ".png"),
        fullPage: true,
        animations: "disabled",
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
    await page.locator("#application-list tbody tr").first().waitFor();
    await statusShot("applications-all-states-390-light");
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    await statusShot("dashboard-all-states-390-light");
    // Protection layout: totals stay one left-aligned wrapping row, the
    // dashboard panel follows the figures with needs-first ordering and a
    // bounded list, mobile cards expose status and fix, and attention names
    // unprotected applications first.
    const totalsLayout = async (selector) =>
      page.evaluate((sel) => {
        const nav = document.querySelector(sel);
        if (!nav) return null;
        const bounds = nav.getBoundingClientRect();
        const links = [...nav.querySelectorAll("a")].map((a) => {
          const r = a.getBoundingClientRect();
          return { left: r.left, right: r.right, top: r.top };
        });
        return { left: bounds.left, right: bounds.right, links, width: innerWidth };
      }, selector);
    const assertTotalsLayout = async (selector, width, singleRow) => {
      const info = await totalsLayout(selector);
      assert.ok(info, `${selector} missing at ${width}`);
      assert.equal(info.links.length, 5, `${selector} links at ${width}`);
      assert.ok(info.right <= info.width + 1, `${selector} overflows at ${width}`);
      const rows = [];
      for (const box of info.links) {
        assert.ok(box.left >= info.left - 1, `${selector} starts left at ${width}`);
        assert.ok(box.right <= info.right + 1, `${selector} stays inside at ${width}`);
        const row = rows.find((r) => Math.abs(r.top - box.top) <= 2);
        if (row) row.boxes.push(box);
        else rows.push({ top: box.top, boxes: [box] });
      }
      for (const row of rows) {
        row.boxes.sort((a, b) => a.left - b.left);
        assert.ok(
          Math.abs(row.boxes[0].left - info.left) <= 1.5,
          `${selector} row left aligned at ${width}`,
        );
        for (let i = 1; i < row.boxes.length; i++)
          assert.ok(
            row.boxes[i].left >= row.boxes[i - 1].right,
            `${selector} no overlap at ${width}`,
          );
      }
      if (singleRow) assert.equal(rows.length, 1, `${selector} one row at ${width}`);
      return rows.length;
    };
    for (const width of [1440, 1024, 820]) {
      await page.setViewportSize({ width, height: 1050 });
      await go("applications");
      await page.locator("#application-list tbody tr").first().waitFor();
      await assertTotalsLayout(
        ".application-protection-totals .protection-totals",
        width,
        width >= 1024,
      );
      await go("dashboard");
      await page.locator("#dashboard-data .dashboard-protection").waitFor();
      await assertTotalsLayout(
        ".dashboard-protection .protection-totals",
        width,
        width >= 1024,
      );
    }
    await page.setViewportSize({ width: 820, height: 1050 });
    await go("applications");
    await page.locator("#application-list tbody tr").first().waitFor();
    await statusShot("applications-all-states-820-light");
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    await statusShot("dashboard-all-states-820-light");
    // Dashboard: protection status shares the shared panel row with response
    // status and bot/flood signals; needs-first order; at most eight rows with
    // a link to all; totals still count every application.
    await page.setViewportSize({ width: 1440, height: 1050 });
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    const dashLayout = await page.evaluate(() => ({
      shared: [
        "#dashboard-data .dashboard-row-shared .dashboard-protection",
        "#dashboard-data .dashboard-row-traffic .response-status-panel",
        "#dashboard-data .dashboard-row-shared .signals-panel",
      ].map((selector) => document.querySelector(selector) !== null),
      rows: [
        ...document.querySelectorAll(
          ".dashboard-protection .protection-row strong",
        ),
      ].map((el) => el.textContent),
      all: document
        .querySelector(".dashboard-protection .protection-all a")
        ?.getAttribute("href"),
      total: [
        ...document.querySelectorAll(
          ".dashboard-protection .protection-totals a strong",
        ),
      ].reduce((n, el) => n + Number(el.textContent), 0),
    }));
    assert.deepEqual(dashLayout.shared, [true, true, true]);
    assert.deepEqual(dashLayout.rows, [
      "New application",
      "Customer portal",
      "Legacy console",
      "Billing API",
      "Paused workspace",
    ]);
    assert.equal(dashLayout.all, "#applications");
    assert.equal(dashLayout.total, 5);
    const extras = Array.from({ length: 6 }, (_, i) =>
      app(
        20 + i,
        `Extra protected ${i + 1}`,
        protectionStatus(
          "protected",
          "Request inspection blocks attacks for every client.",
        ),
      ),
    );
    sites.push(...extras);
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    const limited = await page.evaluate(() => ({
      rows: [
        ...document.querySelectorAll(
          ".dashboard-protection .protection-row strong",
        ),
      ].map((el) => el.textContent),
      total: [
        ...document.querySelectorAll(
          ".dashboard-protection .protection-totals a strong",
        ),
      ].reduce((n, el) => n + Number(el.textContent), 0),
    }));
    assert.equal(limited.rows.length, 8);
    assert.deepEqual(limited.rows.slice(0, 4), [
      "New application",
      "Customer portal",
      "Legacy console",
      "Billing API",
    ]);
    assert.equal(limited.total, 11);
    await page
      .getByRole("combobox", { name: "Application", exact: true })
      .selectOption("1");
    await page.waitForFunction(
      () =>
        document.querySelectorAll(".dashboard-protection .protection-row")
          .length === 1,
    );
    const filteredTotal = await page.evaluate(() =>
      [
        ...document.querySelectorAll(
          ".dashboard-protection .protection-totals a strong",
        ),
      ].reduce((n, el) => n + Number(el.textContent), 0),
    );
    assert.equal(filteredTotal, 11, "totals count all applications in scope");
    sites = sites.filter((s) => !extras.includes(s));
    // Mobile cards up to 700px: name, protection with reason and fix, routing
    // and certificate badges, then actions, with no sideways scrolling.
    for (const width of [700, 390]) {
      await page.setViewportSize({ width, height: 950 });
      await page.goto(url + "#applications");
      await page.reload();
      await page.locator("#view h1").waitFor();
      await page.locator("#application-list tbody tr").first().waitFor();
      const cards = await page.evaluate(() => {
        const wrap = document.querySelector("#application-list .table-wrap");
        const row = [...wrap.querySelectorAll("tbody tr")].find((tr) =>
          tr.innerText.includes("Customer portal"),
        );
        const box = (el) => {
          const r = el.getBoundingClientRect();
          return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width };
        };
        const cells = [...row.children];
        return {
          table: getComputedStyle(wrap.querySelector("table")).display,
          head: getComputedStyle(wrap.querySelector("thead")).display,
          scrollWidth: wrap.scrollWidth,
          clientWidth: wrap.clientWidth,
          viewport: innerWidth,
          documentWidth: document.documentElement.scrollWidth,
          name: box(row.querySelector(".application-name")),
          protection: box(row.querySelector(".protection-status")),
          reason: box(row.querySelector(".application-protection-cell small")),
          fix: box(row.querySelector('[data-action="protection-fix"]')),
          routing: box(cells[1].querySelector(".badge")),
          actions: box(cells[4]),
        };
      });
      assert.equal(cards.table, "block", `card table at ${width}`);
      assert.equal(cards.head, "none", `card heading hidden at ${width}`);
      assert.ok(
        cards.scrollWidth <= cards.clientWidth + 1,
        `no card sideways scroll at ${width}`,
      );
      assert.ok(cards.documentWidth <= width + 1, `no page scroll at ${width}`);
      for (const key of ["name", "protection", "reason", "fix", "routing", "actions"]) {
        assert.ok(cards[key].width > 0, `${key} visible at ${width}`);
        assert.ok(
          cards[key].left >= 0 && cards[key].right <= cards.viewport + 1,
          `${key} inside viewport at ${width}`,
        );
      }
      assert.ok(cards.name.bottom <= cards.protection.top + 1);
      assert.ok(cards.protection.bottom <= cards.reason.top + 1);
      assert.ok(cards.reason.bottom <= cards.fix.top + 1);
      assert.ok(cards.fix.bottom <= cards.routing.top + 1);
      assert.ok(cards.routing.bottom <= cards.actions.top + 1);
    }
    // Attention names enabled unprotected applications first.
    await page.setViewportSize({ width: 1440, height: 1050 });
    await page.goto(url + "#applications");
    await page.reload();
    await page.locator("#view h1").waitFor();
    assert.equal(
      await page.locator(".application-overview-stats > div:nth-child(3) strong").innerText(),
      "2",
    );
    const newAppRow = page.locator("#application-list tr").filter({ hasText: "New application" });
    assert.match(await newAppRow.locator("td").nth(3).innerText(), /^Not protected/);
    assert.match(await newAppRow.locator("td").nth(3).innerText(), /\+1 more to review/);
    const newAppTls = newAppRow.locator("td").nth(1);
    assert.match(await newAppTls.innerText(), /HTTP only/);
    assert.equal(await newAppTls.locator(".badge.danger").count(), 0, "missing certificate is not a danger state");
    assert.ok(await newAppTls.locator(".badge.neutral").count() >= 1);
    const gapSite = app(
      21,
      "Valid TLS gap",
      protectionStatus("unprotected", "No policy is assigned."),
    );
    gapSite.certificate_id = 2;
    sites.push(gapSite);
    await page.goto(url + "#applications");
    await page.reload();
    await page.locator("#view h1").waitFor();
    assert.equal(
      await page.locator(".application-overview-stats > div:nth-child(3) strong").innerText(),
      "3",
    );
    const gapRow = page.locator("#application-list tr").filter({ hasText: "Valid TLS gap" });
    assert.match(await gapRow.locator("td").nth(3).innerText(), /^Not protected/);
    await page.getByLabel("Filter applications", { exact: true }).selectOption("attention");
    assert.equal(await page.locator("#application-list tbody tr").count(), 3);
    await page.getByLabel("Filter applications", { exact: true }).selectOption("all");
    sites.pop();
    await page.goto(url + "#applications");
    await page.reload();
    await page.locator("#view h1").waitFor();
    const missingCert = app(22, "Missing certificate reference", protectionStatus("protected", "Request inspection blocks attacks for every client."));
    missingCert.certificate_id = 404;
    sites.push(missingCert);
    await page.goto(url + "#applications");
    await page.reload();
    await page.locator("#view h1").waitFor();
    const missingRow = page.locator("#application-list tr").filter({ hasText: "Missing certificate reference" });
    assert.match(await missingRow.locator("td").nth(1).innerText(), /Certificate unavailable/);
    assert.equal(await missingRow.locator("td").nth(1).locator(".badge.danger").count(), 0, "missing certificate reference is neutral");
    assert.ok(await missingRow.locator("td").nth(1).locator(".badge.neutral").count() >= 1);
    sites.pop();
    await page.goto(url + "#applications");
    await page.reload();
    await page.locator("#view h1").waitFor();
    const offIcon = await page
      .locator('#application-list [data-protection-state="off"] svg path')
      .getAttribute("d");
    assert.match(offIcon, /M12 3v9/);
    assert.doesNotMatch(offIcon, /M4 12h16/);
    await page.setViewportSize({ width: 1440, height: 1050 });
    await page.getByRole("button", { name: "Switch color theme" }).click();
    await page.waitForTimeout(200);
    await go("applications");
    await page.locator("#application-list tbody tr").first().waitFor();
    await statusShot("applications-all-states-1440-dark");
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    await statusShot("dashboard-all-states-1440-dark");
    await page.setViewportSize({ width: 390, height: 844 });
    await go("applications");
    await page.locator("#application-list tbody tr").first().waitFor();
    await statusShot("applications-all-states-390-dark");
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    await statusShot("dashboard-all-states-390-dark");
    await page.setViewportSize({ width: 820, height: 1050 });
    await go("applications");
    await page.locator("#application-list tbody tr").first().waitFor();
    await statusShot("applications-all-states-820-dark");
    await go("dashboard");
    await page.locator("#dashboard-data .dashboard-protection").waitFor();
    await statusShot("dashboard-all-states-820-dark");
    await page.setViewportSize({ width: 1440, height: 1050 });
    // Creation form: two steps, sticky actions, one-sentence helpers.
    await go("applications");
    for (const theme of ["dark", "light"]) {
      await page.evaluate((t) => localStorage.setItem("aegis-theme", t), theme);
      await page.reload();
      await page.locator("#view h1").waitFor();
      for (const width of [1440, 820, 390]) {
        await page.setViewportSize({ width, height: width === 390 ? 844 : 1050 });
        await page.getByRole("button", { name: /Add application/ }).first().click();
        await page.locator("#site-form").waitFor();
        await page.evaluate(() => scrollTo(0, 0));
        assert.equal(await page.evaluate(() => scrollY), 0);
        assert.equal(await page.locator('[data-site-step="connection"]').isVisible(), true);
        assert.equal(await page.locator('[data-site-step="protection"]').isVisible(), false);
        assert.equal(await page.getByLabel("Initial protection policy").inputValue(), "3");
        await assertButtonInViewport('[data-site-step-next]', `${width} ${theme} step 1`);
        const stepOne = await assertHelpers();
        assert.ok(stepOne.some((row) => row.href === "/help.html#endpoint-type"));
        assert.equal(
          await page.locator("#editor").evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
          true,
          `step 1 dialog overflow ${width} ${theme}`,
        );
        await statusShot(`application-create-${width}-${theme}`, { fullPage: false });
        await page.getByRole("button", { name: "Continue", exact: true }).click();
        assert.equal(await page.locator('[data-site-step="connection"]').isVisible(), true);
        assert.equal(await page.locator('[data-site-step="protection"]').isVisible(), false);
        await page.getByLabel("Name", { exact: true }).fill("Create preview");
        await page.getByLabel("Domains", { exact: true }).fill("preview.example.test");
        await page.getByLabel("Upstream URL", { exact: true }).fill("http://192.0.2.10:8080");
        await page.getByRole("button", { name: "Continue", exact: true }).click();
        await page.locator('[data-site-step="protection"]').waitFor();
        assert.equal(await page.locator('[data-site-step="protection"]').isVisible(), true);
        assert.match(
          await page.locator("[data-initial-policy-summary]").innerText(),
          /New applications start with Baseline protection \(Observe\): matches are recorded without blocking\./,
        );
        await page.getByLabel("Initial protection policy").selectOption("1");
        assert.match(
          await page.locator("[data-initial-policy-summary]").innerText(),
          /Public baseline: matches are recorded without blocking\./,
        );
        await page.getByLabel("Initial protection policy").selectOption("3");
        await assertHelpers();
        await assertButtonInViewport('button[type="submit"]', `${width} ${theme} step 2`);
        assert.equal(
          await page.locator("#editor").evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
          true,
          `step 2 dialog overflow ${width} ${theme}`,
        );
        await statusShot(`application-create-protection-${width}-${theme}`, { fullPage: false });
        await page.getByRole("button", { name: "Close dialog", exact: true }).click();
        await page.waitForFunction(() => !document.querySelector("#editor")?.open);
        const closedEditor = await page.locator("#editor").evaluate((el) => ({
          display: getComputedStyle(el).display,
          rects: el.getClientRects().length,
        }));
        assert.equal(closedEditor.display, "none", `the closed application dialog is hidden (${width} ${theme})`);
        assert.equal(closedEditor.rects, 0, `the closed application dialog takes no space (${width} ${theme})`);
      }
    }
    await page.setViewportSize({ width: 1440, height: 1050 });
    await go("applications");
    // Create an application and assign its initial policy in one flow.
    await page.getByRole("button", { name: /Add application/ }).first().click();
    await page.locator("#site-form").waitFor();
    await page.getByLabel("Name", { exact: true }).fill("Onboarding app");
    await page.getByLabel("Domains", { exact: true }).fill("onboard.example.test");
    await page.getByLabel("Upstream URL", { exact: true }).fill("http://192.0.2.10:8080");
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await page.locator('[data-site-step="protection"]').waitFor();
    assert.equal(await page.getByLabel("Initial protection policy").inputValue(), "3");
    assert.match(
      await page.locator("[data-initial-policy-summary]").innerText(),
      /Baseline protection \(Observe\): matches are recorded without blocking\./,
    );
    await page.getByRole("button", { name: "Save application", exact: true }).click();
    await page.waitForFunction(() => !document.querySelector("#editor")?.open);
    await page.locator("#application-list tr").filter({ hasText: "Onboarding app" }).getByText("Watching", { exact: true }).waitFor();
    const createWrite = writes.filter((w) => w.p === "/api/sites").at(-1);
    assert.equal(createWrite.body.initial_policy_id, 3);
    assert.equal(createWrite.body.name, "Onboarding app");
    assert.deepEqual(createWrite.body.hostnames, ["onboard.example.test"]);
    await go("applications/99/traffic");
    await page.getByRole("heading", { name: "Recent traffic", exact: true }).waitFor();
    await page.getByRole("link", { name: "Protection", exact: true }).click();
    const assignedPolicy = page.locator("#application-protection");
    await assignedPolicy.waitFor();
    assert.match(await assignedPolicy.innerText(), /Baseline protection \(Observe\)/);
    assert.doesNotMatch(await assignedPolicy.innerText(), /Local application settings/);
    sites.pop();
    for (const policy of policies)
      if (policy.applications)
        policy.applications = policy.applications.filter((a) => a.site_id !== 99);
    await page.setViewportSize({ width: 1440, height: 1050 });
    await go("applications");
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
    const unscopedConfirm = await page.getByRole("dialog").innerText();
    assert.match(unscopedConfirm, /New application/);
    assert.match(unscopedConfirm, /for every client/);
    assert.doesNotMatch(unscopedConfirm, /all other clients/);
    await page.evaluate(() => scrollTo(0, 0));
    assert.equal(await page.evaluate(() => scrollY), 0);
    const dialogCenter = await page.evaluate(() => {
      const r = document
        .querySelector("dialog[open]")
        .getBoundingClientRect();
      return { middle: (r.top + r.bottom) / 2, viewport: innerHeight };
    });
    assert.ok(
      Math.abs(dialogCenter.middle - dialogCenter.viewport / 2) <
        dialogCenter.viewport * 0.25,
      "confirmation opens centered in the unscrolled viewport",
    );
    await statusShot("application-block-confirmation-1440-light", { fullPage: false });
    await page.setViewportSize({ width: 820, height: 1050 });
    await page.evaluate(() => scrollTo(0, 0));
    await statusShot("application-block-confirmation-820-light", { fullPage: false });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.evaluate(() => scrollTo(0, 0));
    await statusShot("application-block-confirmation-390-light", { fullPage: false });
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
    assert.match(
      confirmText,
      /moves to a new blocking policy Public baseline for Legacy console/,
      "the confirmation names the blocking copy it will create",
    );
    await page.getByRole("dialog").getByRole("button", { name: "Close dialog", exact: true }).click();
    // A scoped watching policy names its client ranges in the confirmation.
    const scopedSite = app(
      30,
      "Scoped watching",
      protectionStatus(
        "watching",
        "Request inspection records matches and allows traffic for office clients.",
        [
          {
            addresses: ["10.0.0.0/8"],
            level: "watching",
            reason: "Request inspection is in Observe mode.",
            policies: [
              { id: 1, name: "Public baseline", revision: 3, mode: "observe", priority: 100 },
            ],
          },
        ],
      ),
    );
    sites.push(scopedSite);
    await page.goto(url + "#applications");
    await page.reload();
    await page.locator("#view h1").waitFor();
    await page
      .locator("#application-list tr")
      .filter({ hasText: "Scoped watching" })
      .getByRole("button", { name: "Start blocking", exact: true })
      .click();
    await page.getByRole("dialog").getByRole("heading", { name: "Start blocking" }).waitFor();
    const scopedConfirm = await page.getByRole("dialog").innerText();
    assert.match(scopedConfirm, /clients in 10\.0\.0\.0\/8/);
    assert.doesNotMatch(scopedConfirm, /for every client/);
    assert.match(
      scopedConfirm,
      /Public baseline for Scoped watching · 10\.0\.0\.0\/8/,
      "the scoped confirmation names the copy for those clients",
    );
    await page.getByRole("dialog").getByRole("button", { name: "Close dialog", exact: true }).click();
    sites.pop();
    await page.goto(url + "#applications");
    await page.reload();
    await page.locator("#view h1").waitFor();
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
      ...app(
        6,
        "Untrusted <img src=x onerror=alert(1)> " + "x".repeat(100),
        protectionStatus("partial", "Some client scopes have less protection than others.", [
          {
            addresses: ["10.0.0.0/8", "192.0.2.0/24 <img src=x onerror=alert(1)>"],
            level: "protected",
            reason: "Request inspection blocks attacks. <img src=x onerror=alert(1)>",
            policies: [
              { id: 2, name: "Office <img src=x onerror=alert(1)> policy", revision: 1, mode: "block", priority: 10 },
            ],
          },
          {
            addresses: [],
            level: "watching",
            reason: "Request inspection is in Observe mode. <img src=x onerror=alert(1)>",
            policies: [
              { id: 1, name: "Public <img src=x onerror=alert(1)> baseline", revision: 3, mode: "observe", priority: 10000 },
            ],
          },
        ]),
      ),
      hostnames: ["a".repeat(63) + ".example.test"],
    });
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 950 });
      await go("applications");
      await page.locator("#application-list tbody tr").first().waitFor();
      assert.equal(await page.locator("#view img").count(), 0);
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
        `overview overflow ${width}`,
      );
      await go("applications/1/traffic");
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
    await go("applications/6/protection");
    await page.locator(".protection-scopes").waitFor();
    assert.equal(await page.locator("#view img").count(), 0);
    assert.equal(await page.locator(".protection-scopes img").count(), 0);
    assert.ok(
      (await page.locator(".protection-scopes").innerText()).includes(
        "<img src=x onerror=alert(1)>",
      ),
      "scope list text must remain escaped",
    );
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
      "long detail name overflow",
    );
    await page.setViewportSize({ width: 1440, height: 1050 });
    await go("applications/1/traffic");
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
    assert.equal(
      await page
        .locator("#view .workspace-tabs")
        .evaluate((el) => getComputedStyle(el).flexDirection),
      "row",
    );
    // Tablet widths (#548): below about 900 px of content width the filters
    // wrap so the search field keeps its own line (at least 240 px) and the
    // list uses the phone cards, two side by side when they fit.
    const tabletSites = sites.slice();
    const longTabletApp = {
      ...app(
        90,
        "A very long application name that wraps across a tablet card without overflowing",
        protectionStatus(
          "partial",
          "Some clients block attacks while others only record matches.",
        ),
      ),
      hostnames: [
        "a".repeat(63) + ".example.test",
        "second-long-hostname-for-tablet-layout.example.test",
      ],
      upstream: "http://a-long-upstream-hostname.example.test:8000",
    };
    const tabletFixture = (count) =>
      Array.from({ length: count }, (_, i) =>
        i === 0
          ? longTabletApp
          : app(
              100 + i,
              `Application ${i + 1}`,
              protectionStatus(
                i % 2 ? "protected" : "unprotected",
                "Request inspection blocks attacks for every client.",
              ),
            ),
      );
    const separated = (a, b) =>
      a.right <= b.left + 1 ||
      b.right <= a.left + 1 ||
      a.bottom <= b.top + 1 ||
      b.bottom <= a.top + 1;
    for (const theme of ["light", "dark"]) {
      await page.evaluate((t) => localStorage.setItem("aegis-theme", t), theme);
      for (const count of [0, 1, 60]) {
        sites =
          count === 0
            ? []
            : count === 1
              ? [longTabletApp]
              : tabletFixture(count);
        for (const width of [720, 820, 900, 1024]) {
          await page.setViewportSize({ width, height: 1050 });
          await page.goto(url + "#applications");
          // The fixture changes outside the app; reload for a fresh read store.
          await page.reload();
          await page.locator("#view h1").waitFor();
          assert.equal(
            await page.evaluate(() => document.documentElement.dataset.theme),
            theme,
          );
          if (count === 0) {
            await page
              .getByRole("heading", {
                name: "Connect it. Choose protection. Verify traffic.",
              })
              .waitFor();
            assert.equal(await page.locator(".application-list-region").count(), 0);
            assert.ok(
              await page.evaluate(
                () => document.documentElement.scrollWidth <= innerWidth + 1,
              ),
              `empty page scroll at ${width} ${theme}`,
            );
            continue;
          }
          await page.locator("#application-list tbody tr").first().waitFor();
          const layout = await page.evaluate(() => {
            const rect = (el) => {
              if (!el) return null;
              const r = el.getBoundingClientRect();
              return {
                left: r.left,
                right: r.right,
                top: r.top,
                bottom: r.bottom,
                width: r.width,
                height: r.height,
              };
            };
            const view = rect(document.querySelector("#view"));
            const wrap = document.querySelector("#application-list .table-wrap");
            const list = document.querySelector("#application-list");
            const rows = [
              ...document.querySelectorAll("#application-list tbody tr"),
            ];
            const field = (id) =>
              rect(document.querySelector(id)?.closest(".field-group"));
            return {
              view,
              documentWidth: document.documentElement.scrollWidth,
              wrapScroll: wrap.scrollWidth,
              wrapWidth: wrap.clientWidth,
              listScroll: list.scrollWidth,
              listWidth: list.clientWidth,
              table: getComputedStyle(wrap.querySelector("table")).display,
              head: getComputedStyle(wrap.querySelector("thead")).display,
              rows: rows.slice(0, 3).map(rect),
              rowCount: rows.length,
              searchLabel: rect(document.querySelector(".application-search")),
              search: rect(document.querySelector("#application-search")),
              show: field("#application-filter"),
              protection: field("#protection-filter"),
              count: rect(document.querySelector("#application-result-count")),
              resultCount: document.querySelector(
                "#application-result-count",
              ).textContent,
            };
          });
          const where = `${width} ${theme} ${count}`;
          assert.ok(layout.view.width <= 900, `content width at ${where}`);
          assert.equal(layout.table, "block", `cards at ${where}`);
          assert.equal(layout.head, "none", `card heading hidden at ${where}`);
          assert.ok(
            layout.documentWidth <= width + 1,
            `no page scroll at ${where}`,
          );
          assert.ok(
            layout.wrapScroll <= layout.wrapWidth + 1,
            `no list scroll at ${where}`,
          );
          assert.ok(
            layout.listScroll <= layout.listWidth + 1,
            `no list overflow at ${where}`,
          );
          assert.equal(layout.rowCount, count, `all cards rendered at ${where}`);
          assert.equal(
            layout.resultCount,
            `${count} of ${count} applications`,
            `result count at ${where}`,
          );
          assert.ok(
            layout.search.width >= 240,
            `search at least 240 px at ${where}`,
          );
          for (const key of ["searchLabel", "show", "protection", "count"]) {
            const box = layout[key];
            assert.ok(
              box.left >= layout.view.left - 1 &&
                box.right <= layout.view.right + 1,
              `${key} inside content at ${where}`,
            );
          }
          for (const key of ["show", "protection", "count"]) {
            assert.ok(
              layout.searchLabel.bottom <= layout[key].top + 1,
              `${key} below the search field at ${where}`,
            );
          }
          assert.ok(
            separated(layout.show, layout.protection),
            `filters do not overlap at ${where}`,
          );
          assert.ok(
            separated(layout.protection, layout.count),
            `count does not overlap filters at ${where}`,
          );
          assert.ok(
            separated(layout.show, layout.count),
            `count does not overlap Show at ${where}`,
          );
          const first = layout.rows[0];
          assert.ok(
            first.left >= layout.view.left - 1 &&
              first.right <= layout.view.right + 1,
            `card inside content at ${where}`,
          );
          if (count > 1) {
            const second = layout.rows[1];
            const twoFit = layout.view.width >= 280 * 2 + 12;
            if (twoFit) {
              assert.ok(
                Math.abs(second.top - first.top) <= 1,
                `cards side by side at ${where}`,
              );
              assert.ok(
                second.left >= first.right,
                `cards do not overlap at ${where}`,
              );
            } else {
              assert.ok(
                second.top >= first.bottom,
                `cards stack at ${where}`,
              );
            }
            assert.ok(
              second.right <= layout.view.right + 1,
              `second card inside content at ${where}`,
            );
          }
        }
      }
    }
    // Long names stay readable, and the two target widths are captured.
    for (const theme of ["light", "dark"]) {
      await page.evaluate((t) => localStorage.setItem("aegis-theme", t), theme);
      sites = tabletFixture(6);
      for (const width of [820, 1024]) {
        await page.setViewportSize({ width, height: 1050 });
        await go("applications");
        await page.locator("#application-list tbody tr").first().waitFor();
        assert.match(
          await page.locator("#application-list").innerText(),
          /A very long application name that wraps across a tablet card without overflowing/,
        );
        await tabletShot(`applications-tablet-${width}-${theme}`);
      }
    }
    sites = tabletSites;
    await page.evaluate(() => localStorage.setItem("aegis-theme", "light"));
    await page.setViewportSize({ width: 1440, height: 1050 });
    // The fixture changes outside the app; reload for a fresh read store.
    await page.goto(url + "#applications/1/traffic");
    await page.reload();
    await page
      .getByRole("heading", { name: "Recent traffic", exact: true })
      .waitFor();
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
    // A seeded baseline policy stores its empty JSON lists as null; both the
    // overview and the detail must render instead of the workspace error.
    const savedNetwork = policies[0].spec.network_access;
    const savedExcluded = policies[0].spec.managed_signatures.excluded_rule_ids;
    policies[0].spec.network_access = {
      ...savedNetwork,
      block_cidrs: null,
      allow_cidrs: null,
      countries: null,
    };
    policies[0].spec.managed_signatures.excluded_rule_ids = null;
    // The fixture changes outside the app; reload for a fresh read store.
    await page.goto(url + "#applications");
    await page.reload();
    await page.waitForFunction(() =>
      /Customer portal[\s\S]*Partly protected/.test(
        document.querySelector("#application-list")?.innerText || "",
      ),
    );
    assert.match(
      await page.locator("#application-list").innerText(),
      /Customer portal[\s\S]*Partly protected/,
    );
    await go("applications/1/protection");
    await page.locator(".application-policy").first().waitFor();
    assert.match(await page.locator("#view").innerText(), /Public baseline/);
    policies[0].spec.network_access = savedNetwork;
    policies[0].spec.managed_signatures.excluded_rule_ids = savedExcluded;
    sites = [];
    // The fixture changes outside the app; reload for a fresh read store.
    await page.goto(url + "#applications");
    await page.reload();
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
