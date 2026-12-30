/* aegis-browser-suite: {"name": "policies"} */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-policy-editor-ui";
  fs.mkdirSync(artifacts, { recursive: true });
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
      viewport: { width: 1440, height: 1000 },
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const original = {
      name: "Custom exact policy",
      description: "Preserve every configured value",
      mode: "observe",
      flood_enabled: false,
      bot_enabled: true,
      block_empty_user_agent: true,
      requests_per_second: 37,
      burst: 111,
      site_requests_per_second: 12345,
      site_burst: 54321,
      endpoint_rates: [
        { path_pattern: "/login", requests_per_second: 5, burst: 9 },
        {
          path_pattern: "/api/",
          match: "exact",
          requests_per_second: 40,
          burst: 80,
          scope: "site-wide",
        },
      ],
      deception: {
        traps: [
          { path_pattern: "/.env" },
          { path_pattern: "/gone", match: "exact", method: "POST" },
        ],
        decoy_response: "content",
        decoy_content: "<!doctype html><html><body>gone</body></html>",
        hidden_link: {
          routes: [{ path_pattern: "/docs/", match: "prefix" }],
        },
      },
      bot_challenge: {
        enabled: false,
        score_threshold: 73,
        clearance_minutes: 47,
        risk_requests_per_second: 61,
        risk_burst: 211,
      },
      client_risk: {
        mode: "observe",
        weights: {
          managed_rule_hit: 4,
          scanner_path: 2,
          upstream_4xx: 1,
          challenge_failure: 9,
          rate_denial: 3,
          trap_path: 6,
          robots_ignored: 4,
          canary_trip: 95,
        },
        half_life_s: 3600,
        thresholds: { log: 12, challenge: 30, block: 60, long_block: 120 },
        block_minutes: 20,
        escalation_factor: 3,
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
        response_mode: "observe",
        response_body_limit_bytes: 50000,
        response_body_limit_action: "process_partial",
        excluded_rule_ids: [941100],
        application_presets: ["wordpress"],
        scoped_exclusions: [
          { rule_ids: [942100], path_prefix: "//search" },
          {
            rule_ids: [941100],
            parameters: ["q"],
            client_cidrs: ["192.0.2.0/24"],
          },
        ],
      },
      network_access: {
        block_addresses: { object_ids: [1], group_ids: [] },
        allow_addresses: { object_ids: [], group_ids: [1] },
        block_cidrs: ["198.51.100.0/24"],
        allow_cidrs: ["192.0.2.0/24"],
        allow_scope: "geo",
        geo_mode: "observe",
        geo_strategy: "block_selected",
        countries: ["US", "CA", "AX"],
        unknown_country: "allow",
      },
      community_mitigations: { enabled: false, mode: "observe", rules: [] },
      groups: [
        {
          name: "WebDAV",
          path_prefix: "/dav",
          methods: ["PROPFIND", "GET"],
          rules: [],
        },
      ],
    };
    const applications = [
      { site_id: 1, source_cidrs: [], priority: 10000 },
      { site_id: 2, source_cidrs: ["10.0.0.0/8"], priority: 101 },
    ];
    let policies = [
        { id: 1, revision: 3, spec: structuredClone(original), applications },
      ],
      saved,
      failSave = false,
      rollbacks = [];
    await page.route("**/api/**", async (route) => {
      const request = route.request(),
        p = new URL(request.url()).pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "policy-test", csrf: "fixture" };
      if (p === "/api/status")
        json = { database_available: true, configuration_version: 1 };
      if (p === "/api/sites")
        json = [
          { id: 1, name: "Public app", policies: [] },
          { id: 2, name: "Internal app", policies: [] },
        ];
      if (p === "/api/address-objects")
        json = [
          { id: 1, name: "Office", value: "192.0.2.0/24" },
          { id: 2, name: "Remote team", value: "203.0.113.0/24" },
        ];
      if (p === "/api/address-groups")
        json = [{ id: 1, name: "Trusted team", object_ids: [1, 2] }];
      if (p === "/api/signature-sets")
        json = [
          {
            id: "crs-fixture",
            name: "OWASP CRS",
            version: "4.30.0",
            rule_count: 627,
            digest: "a".repeat(64),
          },
        ];
      if (p === "/api/signature-sets/crs-fixture/rules")
        json = {
          rules: Array.from({ length: 30 }, (_, i) => ({
            id: 942100 + i,
            name: `Fixture detector ${i}`,
            category: i < 20 ? "First twenty" : "Remaining",
            scope: "request",
            selectable: true,
            tags: [],
            severity: "CRITICAL",
            phase: 2,
            paranoia_level: 1,
            source: "fixture.conf",
          })),
        };
      if (p === "/api/rule-catalog") json = [
        {id: 101, official: true, recommended: true, revision: 1, spec: {name: "Official guard"}},
        {id: 102, official: false, revision: 1, spec: {name: "Custom guard"}},
        {id: 103, official: true, revision: 1, spec: {name: "Containment guard"}},
        {id: 104, official: true, retired: true, replaced_by: "Official guard", revision: 1, spec: {name: "Retired guard"}},
      ];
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
      if (p === "/api/application-presets")
        json = [
          {
            id: "wordpress",
            name: "WordPress",
            description: "Block-editor saves and posts",
            exclusions: [
              {
                rule_ids: [941180],
                path_prefix: "/wp-json/wp/v2/",
                parameters: ["json.content"],
              },
            ],
          },
        ];
      if (p === "/api/policies") json = policies;
      if (p === "/api/policies/1/history")
        json = [
          { revision: 4, at: "2026-12-28T10:00:00Z", actor: "operator", spec: policies[0].spec },
          { revision: 3, at: "2026-12-27T10:00:00Z", actor: "operator", spec: structuredClone(original) },
        ];
      if (p === "/api/policies/1/rollback" && request.method() === "POST") {
        rollbacks.push(request.postDataJSON());
        json = {};
      }
      if (p === "/api/emergency-rules")
        json = [
          {
            id: 1,
            site_id: 1,
            rule_id: 44,
            rule_name: "Virtual patch for CVE-2023-42793",
            rule_action: "block",
            reason: "Virtual patch while the CVE is unpatched",
            created_by: "agent-key:3",
            created_at: "2026-12-25T14:20:00Z",
            expires_at: "2026-12-25T15:20:00Z",
            permanent: false,
            status: "active",
            remaining_seconds: 600,
            warning: true,
          },
          {
            id: 2,
            site_id: 2,
            rule_id: 46,
            rule_name: "Block scanner source",
            rule_action: "block",
            reason: "Live attack campaign",
            created_by: "operator",
            created_at: "2026-12-20T09:00:00Z",
            permanent: true,
            status: "permanent",
            remaining_seconds: 0,
            warning: false,
          },
        ];
      if (
        /\/api\/policies(?:\/1)?$/.test(p) &&
        ["POST", "PUT"].includes(request.method())
      ) {
        saved = request.postDataJSON();
        if (failSave) {
          status = 503;
          json = { error: "Database unavailable", operator_message: true };
        } else {
          policies = [
            {
              id: 1,
              revision: 4,
              spec: {
                ...saved.spec,
                groups: saved.spec.groups.map((g) => ({ ...g, rules: [] })),
                community_mitigations: {
                  enabled: saved.spec.community_mitigations.enabled,
                  mode: saved.spec.community_mitigations.mode,
                  update_mode: saved.spec.community_mitigations.update_mode,
                  ...(saved.spec.community_mitigations.selection
                    ? { selection: saved.spec.community_mitigations.selection }
                    : {}),
                  technologies:
                    saved.spec.community_mitigations.technologies || [],
                  rules: [],
                },
              },
              applications: saved.applications,
            },
          ];
          json = { id: 1 };
        }
      }
      await route.fulfill({ status, json });
    });
    const form = () => page.locator("#policy-form");
    const open = async () => {
      await page.locator('[data-action="edit-policy"]').first().click();
      await form().waitFor();
    };
    const section = async (text) => {
      await page
        .getByRole("navigation", { name: "Policy sections" })
        .getByRole("button", { name: text })
        .click();
    };
    const expand = async (text) => {
      const d = form()
        .locator("details")
        .filter({ has: page.locator(":scope > summary", { hasText: text }) });
      if (!(await d.getAttribute("open")))
        await d.locator(":scope > summary").click();
    };
    await page.goto(`http://127.0.0.1:${server.address().port}/#policies`);
    // Emergency rules row actions: one quiet visible action, the rest in the
    // row menu with comfortable click targets.
    await page.locator('[aria-label="Emergency rules"] tbody tr').first().waitFor();
    const emergencyActions = await page.evaluate(() => {
      const wrap = document.querySelector('[aria-label="Emergency rules"]');
      if (!wrap) return null;
      return [...wrap.querySelectorAll("tbody tr")].map((row) => ({
        visible: [...row.querySelectorAll("td:last-child .row-action")].map(
          (b) => b.textContent.trim(),
        ),
        menu: [...row.querySelectorAll(".row-menu .row-menu-item")].map((b) =>
          b.textContent.trim(),
        ),
        hasToggle: !!row.querySelector("[data-row-menu]"),
      }));
    });
    assert.ok(emergencyActions, "emergency rules table renders");
    const activeRow = emergencyActions.find((row) =>
      row.menu.includes("Make permanent"),
    );
    assert.ok(activeRow, "active emergency rule offers extend, permanent and cancel");
    assert.deepEqual(activeRow.visible, ["Extend"], "one visible row action");
    assert.deepEqual(activeRow.menu, ["Make permanent", "Cancel"]);
    assert.equal(activeRow.hasToggle, true, "remaining actions sit in a menu");
    const emergencyRow = page
      .locator('[aria-label="Emergency rules"] tbody tr')
      .filter({ hasText: "Virtual patch for CVE-2023-42793" });
    await emergencyRow.locator("[data-row-menu]").click();
    const menuBoxes = await emergencyRow.evaluate((row) =>
      [...row.querySelectorAll(".row-menu .row-menu-item")]
        .filter((b) => {
          const r = b.getBoundingClientRect();
          return r.width > 0 && r.height > 0;
        })
        .map((b) => {
          const r = b.getBoundingClientRect();
          return { text: b.textContent.trim(), top: r.top, bottom: r.bottom, left: r.left, right: r.right, height: r.height };
        }),
    );
    assert.deepEqual(menuBoxes.map((b) => b.text), ["Make permanent", "Cancel"]);
    for (const box of menuBoxes) {
      assert.ok(box.height >= 24, `${box.text} menu item is at least 24px`);
      assert.ok(box.left >= 0 && box.right <= 1440, `${box.text} stays in the viewport`);
    }
    assert.ok(
      menuBoxes[1].top >= menuBoxes[0].bottom + 1,
      "menu items do not overlap",
    );
    await page.keyboard.press("Escape");
    await open();
    const saveAction = page.getByRole("button", {
      name: "Save policy",
      exact: true,
    });
    const saveImpact = form().locator("[data-save-applications]");
    assert.equal(
      await saveImpact.textContent(),
      "Shared by 2 applications",
      "the save action names the affected application count",
    );
    assert.equal(
      await saveImpact.evaluate(
        (el) =>
          el.nextElementSibling ===
          el.parentElement?.querySelector('button[type="submit"]'),
      ),
      true,
      "the affected-application count sits beside the save button",
    );
    // Policy editing is a routed page, deep-linkable and reload-stable, with
    // focus moved into the view instead of a modal.
    assert.equal(
      await page.evaluate(() => location.hash),
      "#policies/1/edit",
      "policy editor has its own address",
    );
    assert.equal(
      await page.locator("dialog[open]").count(),
      0,
      "policy editor renders in the document flow, not a modal",
    );
    await page
      .locator("#view")
      .getByRole("heading", { name: "Edit policy", exact: true })
      .waitFor();
    assert.equal(
      await page.title(),
      "Edit policy · Aegis WAF",
      "routed policy editor sets the page title",
    );
    const capacityCaption = await form()
      .locator("[data-policy-capacity]")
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
    assert.equal(
      await page
        .locator(".topbar strong")
        .textContent()
        .then((text) => text.trim()),
      "Policy editor",
      "header names the routed policy editor location",
    );
    assert.equal(
      await page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: "Policies", exact: true })
        .getAttribute("aria-current"),
      "page",
      "policy editor keeps the Policies group current in the sidebar",
    );
    assert.equal(
      await page
        .locator("nav.group-tabs")
        .getByRole("link", { name: "Policies", exact: true })
        .getAttribute("aria-current"),
      "page",
      "policy editor marks the Policies tab current",
    );
    await page.waitForFunction(() => {
      const active = document.activeElement;
      return active?.tagName === "H1" && active.textContent === "Edit policy";
    });
    await page.reload();
    await form().waitFor();
    assert.equal(
      await page.evaluate(() => location.hash),
      "#policies/1/edit",
      "reloading keeps the policy editor address",
    );
    await page.waitForFunction(() => document.activeElement?.tagName === "H1");
    assert.equal(
      await page.evaluate(
        () => getComputedStyle(document.activeElement).outlineStyle,
      ),
      "solid",
      "the routed heading takes the token focus ring, not the user-agent default",
    );
    assert.equal(await form().locator(".policy-editor-nav button").count(), 6);
    assert.match(
      await form().locator(".policy-live-summary").innerText(),
      /capped to Observe/,
    );
    // Untouched edit must preserve exact values, including fractional KiB and dormant settings.
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    const expected = structuredClone(original);
    expected.community_mitigations = {
      enabled: false,
      mode: "observe",
      update_mode: "pinned",
      technologies: [],
      rule_ids: [],
    };
    expected.endpoint_rates = original.endpoint_rates.map((rate) => ({
      match: "prefix",
      scope: "per-client",
      ...rate,
    }));
    expected.deception = {
      traps: [
        { path_pattern: "/.env", match: "prefix" },
        { path_pattern: "/gone", match: "exact", method: "POST" },
      ],
      decoy_response: "content",
      decoy_content: "<!doctype html><html><body>gone</body></html>",
      hidden_link: {
        routes: [{ path_pattern: "/docs/", match: "prefix" }],
      },
    };
    expected.groups = original.groups.map(({ rules, ...g }) => ({
      ...g,
      rule_ids: [],
    }));
    assert.deepEqual(saved.spec, expected);
    assert.deepEqual(saved.applications, applications);
    assert.equal(saved.refresh_rules, false);
    assert.deepEqual(saved.refresh_rule_ids, []);
    // Client risk scoring: the saved tuning round-trips through the editor,
    // editing a field lands in the payload, and Off omits the object —
    // absence means off, so the spec must not carry a tombstone.
    await open();
    await expand("Client risk scoring");
    assert.equal(
      await form().locator("[name=client_risk_mode]").inputValue(),
      "observe",
      "saved mode must be restored",
    );
    assert.equal(
      await form().locator("[name=client_risk_weight_managed_rule_hit]").inputValue(),
      "4",
      "saved weight must be restored",
    );
    assert.equal(
      await form().locator("[name=client_risk_weight_trap_path]").inputValue(),
      "6",
      "saved trap-path weight must be restored",
    );
    assert.equal(
      await form().locator("[name=client_risk_weight_robots_ignored]").inputValue(),
      "4",
      "saved robots-ignored weight must be restored",
    );
    assert.equal(
      await form().locator("[name=client_risk_weight_canary_trip]").inputValue(),
      "95",
      "saved canary-trip weight must be restored",
    );
    assert.equal(
      await form().locator("[data-client-risk] input[type=number]").count(),
      8,
      "the scorer accumulates eight signals, so eight weight fields are offered",
    );
    for (const name of [
      "client_risk_weight_trap_path",
      "client_risk_weight_canary_trip",
    ]) {
      const field = form().locator(`[name=${name}]`);
      assert.equal(await field.getAttribute("min"), "0", `${name} minimum`);
      assert.equal(await field.getAttribute("max"), "100", `${name} maximum`);
    }
    assert.match(
      await form()
        .locator("details")
        .filter({
          has: page.locator(":scope > summary", {
            hasText: "Client risk scoring",
          }),
        })
        .locator("p.muted")
        .innerText(),
      /robots\.txt-disallowed paths and canary-credential trips/,
      "help text must name all eight signal classes",
    );
    assert.equal(
      await form().locator("[name=client_risk_threshold_log]").inputValue(),
      "12",
      "saved threshold must be restored",
    );
    await form().locator("[name=client_risk_half_life_s]").fill("7200");
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(
      saved.spec.client_risk.half_life_s,
      7200,
      "edited half-life must land in the saved spec",
    );
    assert.deepEqual(
      { ...saved.spec.client_risk, half_life_s: 3600 },
      structuredClone(original.client_risk),
      "edited client_risk must save with every field intact",
    );
    await open();
    await expand("Client risk scoring");
    // A zero weight is the documented way to disable a signal's contribution;
    // a custom weight on the two newest signals must survive the save.
    await form().locator("[name=client_risk_weight_trap_path]").fill("0");
    await form().locator("[name=client_risk_weight_canary_trip]").fill("55");
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(
      saved.spec.client_risk.weights.trap_path,
      0,
      "a zero trap-path weight must round-trip through the spec",
    );
    assert.equal(
      saved.spec.client_risk.weights.canary_trip,
      55,
      "an edited canary-trip weight must land in the saved spec",
    );
    await open();
    await expand("Client risk scoring");
    assert.equal(
      await form().locator("[name=client_risk_weight_trap_path]").inputValue(),
      "0",
      "a saved zero trap-path weight must be shown on reload",
    );
    assert.equal(
      await form().locator("[name=client_risk_weight_canary_trip]").inputValue(),
      "55",
      "a saved custom canary-trip weight must be shown on reload",
    );
    await form().locator("[name=client_risk_mode]").selectOption("off");
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(
      saved.spec.client_risk,
      undefined,
      "off must omit client_risk from the spec",
    );
    await open();
    await section("Policy basics");
    const modes = form().getByRole("radiogroup", {
      name: "Policy mode",
      exact: true,
    });
    await modes.getByRole("radio", { checked: true }).press("End");
    assert.equal(await form().locator("[name=mode]").inputValue(), "block");
    await modes.getByRole("radio", { checked: true }).press("Home");
    assert.equal(await form().locator("[name=mode]").inputValue(), "off");
    await section("Bot & flood protection");
    await form()
      .getByRole("switch", {
        name: "Enable HTTP flood protection",
        exact: true,
      })
      .check();
    const rate = form().locator("[data-scale-for=requests_per_second]");
    await rate.press("ArrowRight");
    assert.equal(
      await form().locator("[name=requests_per_second]").inputValue(),
      "39",
    );
    await form().locator("[name=burst]").fill("1");
    assert.equal(
      await form()
        .locator("[name=burst]")
        .evaluate((e) => e.validity.valid),
      false,
    );
    await form().locator("[name=burst]").fill("120");
    assert.equal(
      await form()
        .locator("[name=burst]")
        .evaluate((e) => e.validity.valid),
      true,
    );
    assert.equal(await form().locator(".policy-endpoint-rate-row").count(), 2);
    await form()
      .getByRole("button", { name: "Add endpoint override", exact: true })
      .click();
    const endpoint = form().locator(".policy-endpoint-rate-row").last();
    assert.equal(
      await endpoint
        .getByLabel("Path pattern", { exact: true })
        .evaluate((e) => e.validity.valid),
      false,
    );
    await endpoint.getByLabel("Path pattern", { exact: true }).fill("login");
    assert.equal(
      await endpoint
        .getByLabel("Path pattern", { exact: true })
        .evaluate((e) => e.validity.valid),
      false,
    );
    await endpoint.getByLabel("Path pattern", { exact: true }).fill("/search");
    await endpoint
      .getByLabel("Endpoint requests / second", { exact: true })
      .fill("12");
    await endpoint.getByLabel("Endpoint burst allowance", { exact: true }).fill("6");
    assert.equal(
      await endpoint
        .getByLabel("Endpoint burst allowance", { exact: true })
        .evaluate((e) => e.validity.valid),
      false,
    );
    await endpoint.getByLabel("Endpoint burst allowance", { exact: true }).fill("30");
    await endpoint.getByLabel("Match", { exact: true }).selectOption("exact");
    await endpoint.getByLabel("Scope", { exact: true }).selectOption("site-wide");
    const ratesJSON = form().locator("[name=endpoint_rates]");
    assert.deepEqual(JSON.parse(await ratesJSON.inputValue()).at(-1), {
      path_pattern: "/search",
      match: "exact",
      requests_per_second: 12,
      burst: 30,
      scope: "site-wide",
    });
    const remove = endpoint.getByRole("button", {
      name: /Remove endpoint override/,
    });
    assert.equal(await remove.isEnabled(), true);
    await remove.click();
    assert.equal(await form().locator(".policy-endpoint-rate-row").count(), 2);
    // Deception traps: the structured editor drives the JSON field.
    await form().getByRole("button", { name: "Add trap" }).click();
    const trapRow = form().locator(".policy-deception-trap-row").last();
    await trapRow.getByLabel("Path pattern", { exact: true }).fill("/.git/");
    await trapRow.getByLabel("Method", { exact: true }).selectOption("POST");
    const trapsJSON = form().locator("[name=deception]");
    assert.equal(JSON.parse(await trapsJSON.inputValue()).traps.length, 3);
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).traps.at(-1), {
      path_pattern: "/.git/",
      match: "prefix",
      method: "POST",
    });
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).decoy_content, "<!doctype html><html><body>gone</body></html>");
    await form()
      .getByRole("button", { name: "Load suggested starter list" })
      .click();
    assert.equal(await form().locator(".policy-deception-trap-row").count(), 11);
    assert.equal(
      JSON.parse(await trapsJSON.inputValue()).traps[0].path_pattern,
      "/.env",
    );
    await form().locator("#deception-decoy-response").selectOption("not_found");
    assert.equal(
      "decoy_response" in JSON.parse(await trapsJSON.inputValue()),
      false,
    );
    await form()
      .locator(".policy-deception-trap-row")
      .last()
      .getByRole("button", { name: "Remove trap" })
      .click();
    assert.equal(await form().locator(".policy-deception-trap-row").count(), 10);
    // Application robots.txt controls: on, a non-default interval in both
    // directions, then off. The rebuild stays quiet and the JSON omits robots_txt.
    const robotsEnabled = form().locator("[data-robots-enabled]");
    const robotsRefresh = form().locator("[data-robots-refresh]");
    assert.equal(await robotsEnabled.inputValue(), "false");
    assert.equal(await robotsRefresh.isDisabled(), true);
    await robotsEnabled.selectOption("true");
    assert.equal(await robotsRefresh.isDisabled(), false);
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
      enabled: true,
      refresh_seconds: 3600,
    });
    await robotsRefresh.fill("7200");
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
      enabled: true,
      refresh_seconds: 7200,
    });
    await robotsRefresh.fill("1800");
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
      enabled: true,
      refresh_seconds: 1800,
    });
    await robotsEnabled.selectOption("false");
    assert.equal(
      await page.evaluate(() => 1),
      1,
      "the editor still answers after turning robots.txt off with a custom interval",
    );
    assert.equal(
      "robots_txt" in JSON.parse(await trapsJSON.inputValue()),
      false,
    );
    assert.equal(await robotsRefresh.isDisabled(), true);
    assert.equal(
      await form().locator(".policy-deception-trap-row").count(),
      10,
      "turning robots.txt off keeps the trap rows",
    );
    // Hidden link injection: on by default from the saved fixture, route rows
    // drive hidden_link.routes, removing the last route turns the option off,
    // and a raw JSON paste restores both the toggle and the rows.
    const hiddenEnabled = form().locator("[data-hidden-link-enabled]");
    const hiddenRoutes = form().locator(".policy-hidden-link-row");
    assert.equal(await hiddenEnabled.inputValue(), "true");
    assert.equal(await hiddenRoutes.count(), 1);
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).hidden_link, {
      routes: [{ path_pattern: "/docs/", match: "prefix" }],
    });
    await form().getByRole("button", { name: "Add hidden link route", exact: true }).click();
    const hiddenRow = hiddenRoutes.last();
    await hiddenRow.getByLabel("Path pattern", { exact: true }).fill("/blog");
    await hiddenRow.getByLabel("Match", { exact: true }).selectOption("exact");
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).hidden_link, {
      routes: [
        { path_pattern: "/docs/", match: "prefix" },
        { path_pattern: "/blog", match: "exact" },
      ],
    });
    await hiddenRow.getByLabel("Match", { exact: true }).selectOption("prefix");
    await hiddenRow.getByLabel("Path pattern", { exact: true }).fill("/");
    assert.equal(
      await hiddenRow
        .getByLabel("Path pattern", { exact: true })
        .evaluate((el) => el.validity.valid),
      false,
      "a prefix route of / must not match every page",
    );
    await hiddenRow.getByLabel("Path pattern", { exact: true }).fill("/blog");
    await hiddenRow
      .getByRole("button", { name: /Remove hidden link route 2/ })
      .click();
    assert.equal(await hiddenRoutes.count(), 1);
    await hiddenRoutes
      .first()
      .getByRole("button", { name: /Remove hidden link route 1/ })
      .click();
    assert.equal(await hiddenEnabled.inputValue(), "false");
    assert.equal("hidden_link" in JSON.parse(await trapsJSON.inputValue()), false);
    await hiddenEnabled.selectOption("true");
    assert.equal(await hiddenRoutes.count(), 1);
    await hiddenRoutes
      .first()
      .getByLabel("Path pattern", { exact: true })
      .fill("/docs/");
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).hidden_link, {
      routes: [{ path_pattern: "/docs/", match: "prefix" }],
    });
    // Raw JSON paste path: an external change carrying robots_txt must leave
    // the structured controls and the serialized JSON in agreement, and later
    // change events must not flip the toggle against the saved value.
    await expand("Edit deception as JSON");
    await trapsJSON.fill(
      JSON.stringify({
        traps: [{ path_pattern: "/probe-a" }, { path_pattern: "/probe-b" }],
        robots_txt: { enabled: true, refresh_seconds: 7200 },
      }),
    );
    await trapsJSON.dispatchEvent("change");
    assert.equal(await form().locator(".policy-deception-trap-row").count(), 2);
    assert.equal(await robotsEnabled.inputValue(), "true");
    assert.equal(await robotsRefresh.inputValue(), "7200");
    assert.equal(await robotsRefresh.isDisabled(), false);
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
      enabled: true,
      refresh_seconds: 7200,
    });
    await trapsJSON.blur();
    await trapsJSON.dispatchEvent("change");
    assert.equal(await robotsEnabled.inputValue(), "true");
    assert.equal(await robotsRefresh.inputValue(), "7200");
    assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
      enabled: true,
      refresh_seconds: 7200,
    });
    // A paste that omits robots.txt turns the controls off and keeps the JSON
    // free of robots_txt across later change events, despite a non-default
    // interval left in the refresh input.
    await trapsJSON.fill(
      JSON.stringify({ traps: [{ path_pattern: "/probe-a" }] }),
    );
    await trapsJSON.dispatchEvent("change");
    assert.equal(await robotsEnabled.inputValue(), "false");
    assert.equal(await robotsRefresh.isDisabled(), true);
    assert.equal(
      "robots_txt" in JSON.parse(await trapsJSON.inputValue()),
      false,
    );
    await trapsJSON.blur();
    await trapsJSON.dispatchEvent("change");
    assert.equal(await robotsEnabled.inputValue(), "false");
    assert.equal(
      "robots_txt" in JSON.parse(await trapsJSON.inputValue()),
      false,
    );
    // A raw JSON paste carrying hidden_link restores the toggle and routes,
    // and one without it clears both without touching the trap rows.
    await trapsJSON.fill(
      JSON.stringify({
        traps: [{ path_pattern: "/probe-a" }],
        hidden_link: { routes: [{ path_pattern: "/landing", match: "exact" }] },
      }),
    );
    await trapsJSON.dispatchEvent("change");
    assert.equal(await hiddenEnabled.inputValue(), "true");
    assert.equal(await hiddenRoutes.count(), 1);
    assert.deepEqual(
      JSON.parse(await trapsJSON.inputValue()).hidden_link,
      { routes: [{ path_pattern: "/landing", match: "exact" }] },
    );
    await trapsJSON.fill(JSON.stringify({ traps: [{ path_pattern: "/probe-a" }] }));
    await trapsJSON.dispatchEvent("change");
    assert.equal(await hiddenEnabled.inputValue(), "false");
    assert.equal("hidden_link" in JSON.parse(await trapsJSON.inputValue()), false);
    assert.equal(await form().locator(".policy-deception-trap-row").count(), 1);
    await page.screenshot({ path: path.join(artifacts, "deception.png") });
    await page.screenshot({ path: path.join(artifacts, "traffic.png") });
    await section("Signature protection");
    assert.match(
      await form().locator("[data-sensitivity-label]").innerText(),
      /Custom/,
    );
    await expand("Advanced signature tuning");
    await expand("Body and response inspection");
    const sensitivity = form().getByLabel("Signature sensitivity", {exact:true});
    await sensitivity.press("End");
    await form().locator("[name=signature_outbound_threshold]").fill("6");
    await sensitivity.evaluate(el=>el.scrollIntoView({block:"center",behavior:"instant"}));
    const sensitivityBox = await sensitivity.boundingBox();
    await sensitivity.click({position:{x:sensitivityBox.width-8,y:sensitivityBox.height/2}});
    assert.equal(await form().locator("[data-sensitivity-label]").textContent(), "Custom");
    for (const [name,value] of [["signature_paranoia","2"],["signature_threshold","7"],["signature_outbound_threshold","6"]]) {
      const field=form().locator(`[name=${name}]`);
      if (name==="signature_paranoia") await field.selectOption(value); else await field.fill(value);
    }
    assert.equal(
      await form().locator("[name=signature_body_kib]").inputValue(),
      "64.0625",
    );
    await form().locator("[data-scale-for=signature_body_kib]").press("End");
    assert.equal(
      await form().locator("[name=signature_body_kib]").inputValue(),
      "1024",
    );
    assert.equal(
      await form().locator("[name=signature_argument_limit]").inputValue(),
      "1000",
    );
    await form().locator("[name=signature_argument_limit]").fill("2500");
    await expand("Signature exceptions");
    assert.equal(await form().locator(".policy-exception-row").count(), 2);
    await form()
      .getByRole("button", { name: "Add scoped exception", exact: true })
      .click();
    const row = form().locator(".policy-exception-row").last();
    await row.getByLabel("Signature rule IDs", { exact: true }).fill("942100");
    assert.equal(
      await row
        .getByLabel("Request path prefix", { exact: true })
        .evaluate((e) => e.validity.valid),
      false,
    );
    await row.getByLabel("Request path prefix", { exact: true }).fill("/api");
    const raw = form().locator("[name=signature_scoped_exclusions]");
    assert.deepEqual(JSON.parse(await raw.inputValue()).at(-1), {
      rule_ids: [942100],
      path_prefix: "/api",
    });
    // The GraphQL preset fills the #119 shape in one click: the two rules that
    // read query syntax as an attack, scoped to the query argument on a path.
    await form()
      .getByRole("button", { name: "Add GraphQL exception", exact: true })
      .click();
    const graphqlRow = form().locator(".policy-exception-row").last();
    assert.deepEqual(JSON.parse(await raw.inputValue()).at(-1), {
      rule_ids: [942190, 932235],
      path_prefix: "/graphql",
      parameters: ["query", "json.query"],
    });
    assert.match(
      await form().locator("[data-exception-status]").textContent(),
      /GraphQL exception added/,
    );
    await graphqlRow
      .getByLabel("Request path prefix", { exact: true })
      .fill("/api/graphql");
    assert.equal(
      JSON.parse(await raw.inputValue()).at(-1).path_prefix,
      "/api/graphql",
    );
    await graphqlRow
      .getByRole("button", { name: "Remove exception 4", exact: true })
      .click();
    const firstRow = form().locator(".policy-exception-row").first();
    await firstRow
      .getByRole("button", { name: "Choose rules", exact: true })
      .click();
    const picker = firstRow.locator("[data-exception-browser]");
    await picker
      .getByLabel("Category", { exact: true })
      .selectOption("First twenty");
    await picker
      .getByRole("button", { name: "Select matching", exact: true })
      .click();
    assert.equal(JSON.parse(await raw.inputValue())[0].rule_ids.length, 20);
    await picker
      .getByLabel("Category", { exact: true })
      .selectOption("Remaining");
    await picker
      .getByRole("button", { name: "Select matching", exact: true })
      .click();
    assert.match(
      await picker.locator("[data-signature-count]").innerText(),
      /at most 20/,
    );
    await picker.getByLabel("Include rule 942120", { exact: true }).click();
    assert.equal(
      await picker
        .getByLabel("Include rule 942120", { exact: true })
        .isChecked(),
      false,
    );
    assert.equal(JSON.parse(await raw.inputValue())[0].rule_ids.length, 20);
    // Changing even to an empty set clears stale inventory and preserves typed exceptions.
    const beforeSetChange = await raw.inputValue();
    await form().locator("[name=signature_set]").selectOption("");
    assert.equal(await picker.innerHTML(), "");
    assert.equal(await raw.inputValue(), beforeSetChange);
    await form().locator("[name=signature_set]").selectOption("crs-fixture");
    await expand("Edit scoped exclusions as JSON");
    await raw.fill("{broken");
    assert.equal(await raw.evaluate((e) => e.validity.valid), false);
    await raw.fill(
      JSON.stringify(original.managed_signatures.scoped_exclusions),
    );
    assert.equal(await raw.evaluate((e) => e.validity.valid), true);
    assert.equal(
      await form().locator(".policy-exception-row:disabled").count(),
      0,
    );
    await page.screenshot({ path: path.join(artifacts, "signatures.png") });
    await section("Access & location");
    const blockObjects = form().locator(".policy-checkbox-picker").first();
    await blockObjects
      .getByPlaceholder("Find an object or group")
      .fill("Remote");
    await blockObjects.getByRole("checkbox", { name: /Remote team/ }).check();
    assert.equal(
      await form()
        .locator('[name="network_block_addresses"] option:checked')
        .count(),
      2,
    );
    const countrySearch = form().getByPlaceholder(
      "Find a country by name or code",
    );
    await countrySearch.fill("France");
    await form()
      .getByLabel(/France.*FR/)
      .check();
    assert.deepEqual(
      (await form().locator("[name=network_countries]").inputValue()).split(
        ", ",
      ),
      ["AX", "CA", "FR", "US"],
    );
    await page.screenshot({ path: path.join(artifacts, "access.png") });
    await section("Targeted rules");
    assert.equal(
      await form().locator("[data-group-methods]").inputValue(),
      "PROPFIND, GET",
    );
    await form().getByRole("button", { name: "POST", exact: true }).click();
    assert.match(
      await form().locator("[data-group-methods]").inputValue(),
      /PROPFIND/,
    );
    await section("Application assignments");
    await form()
      .locator("[data-scale-for=assignment_priority]")
      .last()
      .press("ArrowRight");
    assert.equal(
      await form().locator("[data-assignment-priority]").last().inputValue(),
      "102",
    );
    failSave = true;
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await page.getByText("Database unavailable", { exact: true }).waitFor();
    assert.equal(await form().count(), 1);
    assert.equal(
      await form().locator("[name=requests_per_second]").inputValue(),
      "39",
    );
    assert.equal(
      await form().locator("[name=signature_argument_limit]").inputValue(),
      "2500",
    );
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 950 });
      await section("Bot & flood protection");
      assert.equal(
        await page
          .locator("#view")
          .evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
        true,
        `editor overflow at ${width}`,
      );
      assert.equal(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
        true,
        `page overflow at ${width}`,
      );
      assert.equal(
        await form()
          .locator("[data-rate-match]")
          .first()
          .evaluate((e) => getComputedStyle(e).textOverflow),
        "ellipsis",
        `endpoint selects ellipsize clipped values at ${width}`,
      );
      if (width <= 850) {
        assert.equal(
          await form()
            .locator(".policy-editor-nav")
            .evaluate((e) => getComputedStyle(e, "::after").position),
          "sticky",
          `stepper shows its scroll affordance at ${width}`,
        );
      }
      await page.screenshot({
        path: path.join(artifacts, `width-${width}.png`),
      });
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "dark";
      document.documentElement.style.zoom = "2";
    });
    await section("Policy basics");
    assert.equal(
      await page
        .locator("#view")
        .evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
      true,
      "zoomed editor overflow",
    );
    await page.screenshot({ path: path.join(artifacts, "dark-zoom-200.png") });
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
      document.documentElement.style.zoom = "1";
    });
    await form().getByRole("button", { name: "Cancel", exact: true }).click();
    await page.waitForFunction(() => location.hash === "#policies");
    await page
      .getByRole("heading", { name: "Policies", exact: true })
      .waitFor();
    await page.waitForFunction(
      () => document.activeElement?.dataset.action === "edit-policy",
      null,
      { timeout: 5000 },
    );
    // A background poll repaints the same list. Mark the current row action,
    // let the poll repaint, and wait until the marked node is replaced.
    await page.evaluate(() => {
      const row = document.querySelector('#view [data-action="edit-policy"]');
      if (row) row.dataset.repaint = "before";
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await page.waitForFunction(
      () =>
        document.querySelector('#view [data-action="edit-policy"]')?.dataset
          .repaint !== "before",
      null,
      { timeout: 5000 },
    );
    await page.waitForTimeout(200);
    assert.equal(
      await page.evaluate(() => document.activeElement?.dataset.action),
      "edit-policy",
      "a background list repaint must not drop the restored row-action focus",
    );
    await page
      .getByRole("button", { name: "Create policy", exact: true })
      .click();
    await form().waitFor();
    assert.equal(
      await page.evaluate(() => location.hash),
      "#policies/new",
      "creating a policy has its own address",
    );
    await page
      .locator("#view")
      .getByRole("heading", { name: "Create policy", exact: true })
      .waitFor();
    await page.reload();
    await form().waitFor();
    assert.equal(
      await page.evaluate(() => location.hash),
      "#policies/new",
      "reloading keeps the create policy address",
    );
    assert.equal(await form().locator("[name=mode]").inputValue(), "observe");
    await expand("Client risk scoring");
    assert.equal(
      await form().locator("[name=client_risk_weight_trap_path]").inputValue(),
      "8",
      "new policies must offer the trap-path default weight of 8",
    );
    assert.equal(
      await form().locator("[name=client_risk_weight_canary_trip]").inputValue(),
      "100",
      "new policies must offer the canary-trip default weight of 100",
    );
    assert.equal(
      await form().locator("[name=signature_threshold]").inputValue(),
      "5",
    );
    assert.equal(
      await form().locator("[name=signature_outbound_threshold]").inputValue(),
      "4",
    );
    assert.equal(
      await form().locator("[name=signature_argument_limit]").inputValue(),
      "1000",
    );
    await page.screenshot({ path: path.join(artifacts, "create.png") });
    // Explicit community mode survives form submission and reload, even while disabled.
    assert.equal(
      await form().locator("[name=community_mode]").inputValue(),
      "inherit",
    );
    await section("Targeted rules");
    await form().locator("[name=community_enabled]").check();
    await form()
      .locator("[name=community_mode]")
      .selectOption("observe");
    await form().getByLabel("Follow official feed automatically", { exact: true }).check();
    const officialRule = form().locator('[data-community-rule][value="101"]');
    const customRule = form().locator('[data-community-rule][value="102"]');
    const containmentRule = form().locator('[data-community-rule][value="103"]');
    const retiredRule = form().locator('[data-community-rule][value="104"]');
    const selectionField = form().locator("[name=community_selection]");
    // A following policy defaults to the curated Recommended set: the
    // recommended official rule is checked and the other official rule is not.
    assert.equal(await selectionField.inputValue(), "recommended");
    assert.equal(await officialRule.isChecked(), true);
    assert.equal(await officialRule.isDisabled(), true);
    assert.equal(await containmentRule.isChecked(), false);
    assert.equal(await containmentRule.isDisabled(), true);
    // A retired rule is never selected or editable while following.
    assert.equal(await retiredRule.isChecked(), false);
    assert.equal(await retiredRule.isDisabled(), true);
    assert.equal(await customRule.isChecked(), false);
    assert.equal(await customRule.isDisabled(), false);
    await selectionField.selectOption("all");
    assert.equal(await containmentRule.isChecked(), true);
    assert.equal(await retiredRule.isChecked(), false);
    assert.equal(await retiredRule.isDisabled(), true);
    await selectionField.selectOption("recommended");
    assert.equal(await containmentRule.isChecked(), false);
    assert.equal(await officialRule.isChecked(), true);
    await form().getByLabel("Follow official feed automatically", { exact: true }).uncheck();
    assert.equal(await officialRule.isDisabled(), false);
    assert.equal(await retiredRule.isDisabled(), false);
    assert.equal(await retiredRule.isChecked(), false);
    await officialRule.uncheck();
    await form().getByLabel("Follow official feed automatically", { exact: true }).check();
    // Technology selection drives technology-scoped guards; duplicates collapse.
    await form()
      .locator("[name=community_technologies]")
      .fill("php, php");
    await page.screenshot({ path: path.join(artifacts, "community-mode.png") });
    await form().locator("[name=community_enabled]").uncheck();
    // Policy-owned API starting values and connection controls round-trip explicitly.
    await section("Signature protection");
    await form()
      .getByRole("button", { name: "Use API starting settings", exact: true })
      .click();
    assert.equal(
      await form().locator("[name=signature_body_kib]").inputValue(),
      "1024",
    );
    assert.equal(
      await form().locator("[name=signature_response_mode]").inputValue(),
      "off",
    );
    assert.equal(await form().locator("[name=bot_enabled]").isChecked(), false);
    await expand("API methods and stream inspection");
    assert.equal(
      await form().locator("[name=signature_methods_auto]").isChecked(),
      false,
    );
    assert.deepEqual(
      new Set(
        (
          await form().locator("[name=signature_allowed_methods]").inputValue()
        ).split(/[, ]+/),
      ),
      new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]),
    );
    await form().locator("[name=signature_types_auto]").uncheck();
    await form()
      .locator("[name=signature_allowed_content_types]")
      .fill("application/x-ndjson, application/x-protobuf");
    await form().locator("[name=signature_stream_window_kib]").fill("16");
    await expand("Signature exceptions");
    // Field declarations moved to the application (#301); the policy keeps
    // only the honour switch, which round-trips through the saved spec.
    await form()
      .locator("[name=signature_declarations]")
      .selectOption("off");
    await form()
      .locator("[name=signature_declaration_content_types]")
      .fill("rich-text, sql");
    await section("Bot & flood protection");
    await expand("Connection and stream limits");
    await form()
      .getByLabel("Enable connection and stream limits", { exact: true })
      .check();
    await form().locator("[name=connection_client_max]").fill("2");
    await form().locator("[name=connection_max]").fill("5");
    await form().locator("[name=connection_duration]").fill("90");
    await form().locator("[name=connection_idle]").fill("30");
    await form().locator("[name=name]").fill("API starting policy");
    failSave = false;
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    await page.waitForFunction(() => location.hash === "#policies");
    assert.equal(saved.spec.managed_signatures.stream_window_bytes, 16384);
    assert.deepEqual(saved.spec.managed_signatures.allowed_content_types, [
      "application/x-ndjson",
      "application/x-protobuf",
    ]);
    assert.equal(saved.spec.mode, "observe");
    assert.equal(saved.spec.community_mitigations.mode, "observe");
    assert.equal(saved.spec.community_mitigations.update_mode, "follow");
    assert.equal(saved.spec.community_mitigations.selection, "recommended");
    assert.deepEqual(saved.spec.community_mitigations.rule_ids, [101]);
    assert.deepEqual(saved.spec.community_mitigations.technologies, ["php"]);
    assert.equal(saved.spec.managed_signatures.body_limit_bytes, 1048576);
    assert.equal(saved.spec.managed_signatures.argument_limit, 1000);
    assert.equal(saved.spec.managed_signatures.declarations, "off");
    assert.deepEqual(saved.spec.managed_signatures.declaration_content_types, [
      "rich-text",
      "sql",
    ]);
    assert.deepEqual(saved.spec.connection_limits, {
      enabled: true,
      max_concurrent: 5,
      max_per_client: 2,
      max_duration_seconds: 90,
      idle_timeout_seconds: 30,
    });
    const savedAPI = structuredClone(saved.spec);
    await open();
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.deepEqual(saved.spec, savedAPI);
    // Application presets: catalogue-driven checkboxes round-trip the selection.
    await open();
    await section("Signature protection");
    const presetBox = form().locator(
      '[name=application_preset][value="wordpress"]',
    );
    assert.equal(await presetBox.isChecked(), false);
    assert.match(
      await form().locator("[data-application-presets]").innerText(),
      /WordPress/,
    );
    await presetBox.check();
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.deepEqual(saved.spec.managed_signatures.application_presets, [
      "wordpress",
    ]);
    await open();
    await section("Signature protection");
    assert.equal(await presetBox.isChecked(), true);
    await presetBox.uncheck();
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(
      Object.hasOwn(saved.spec.managed_signatures, "application_presets"),
      false,
    );
    // Detection pack: checkbox round-trips a boolean and stays absent when off.
    await open();
    await section("Signature protection");
    const packBox = form().locator('[name=signature_detection_pack]');
    assert.equal(await packBox.isChecked(), false);
    await packBox.check();
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(saved.spec.managed_signatures.detection_pack, true);
    await open();
    await section("Signature protection");
    assert.equal(await packBox.isChecked(), true);
    await packBox.uncheck();
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(
      Object.hasOwn(saved.spec.managed_signatures, "detection_pack"),
      false,
    );
    // Observe-first save: adding a scoped exception on a Block policy asks
    // before enforcing it, and a cancelled choice leaves the policy untouched.
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    await open();
    await section("Application assignments");
    assert.match(
      await form().locator("[data-save-applications]").textContent(),
      /^Affects 0 applications$/,
      "a new policy with no assignments shows zero affected applications",
    );
    await form()
      .getByRole("button", { name: "Add application", exact: true })
      .click();
    const firstName = await form()
      .locator("[data-policy-assignment]")
      .first()
      .locator("[data-assignment-site]")
      .inputValue();
    const impactLabel = await form()
      .locator("[data-save-applications]")
      .textContent();
    const affectedCount = Number(impactLabel.match(/(\d+)/)[1]);
    assert.equal(affectedCount, 1);
    const affectedApplications = `${affectedCount} application${affectedCount === 1 ? "" : "s"}`;
    await form()
      .getByRole("button", { name: "Add application", exact: true })
      .click();
    const duplicateAssignment = form()
      .locator("[data-policy-assignment]")
      .last();
    await duplicateAssignment
      .getByLabel("Assignment application", { exact: true })
      .selectOption(firstName);
    assert.equal(
      await form().locator("[data-save-applications]").textContent(),
      impactLabel,
      "the count names distinct applications, not assignment rows",
    );
    await duplicateAssignment
      .getByRole("button", { name: "Remove assignment", exact: true })
      .click();
    await section("Policy basics");
    await form()
      .getByRole("radiogroup", { name: "Policy mode", exact: true })
      .getByRole("radio", { name: /^Block/ })
      .click();
    await section("Signature protection");
    await form()
      .locator("[name=signature_mode]")
      .selectOption("block", { force: true });
    await expand("Signature exceptions");
    await form()
      .getByRole("button", { name: "Add scoped exception", exact: true })
      .click();
    const observeRow = form().locator(".policy-exception-row").last();
    await observeRow
      .getByLabel("Signature rule IDs", { exact: true })
      .fill("942100");
    await observeRow
      .getByLabel("Request path prefix", { exact: true })
      .fill("/observe-check");
    const savedBeforeChoice = JSON.stringify(saved);
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    const observeDialog = page.getByRole("dialog", {
      name: "Save with Observe first?",
    });
    await observeDialog
      .getByRole("heading", { name: "Save with Observe first?" })
      .waitFor();
    assert.match(
      await observeDialog.innerText(),
      new RegExp(`shared by ${affectedApplications}`),
      "the choice names the affected applications",
    );
    assert.deepEqual(
      await observeDialog
        .getByRole("button")
        .evaluateAll((buttons) =>
          buttons.map((b) => b.getAttribute("aria-label") || b.textContent.trim()),
        ),
      ["Close dialog", "Cancel", "Save in Block mode", "Save in Observe mode"],
    );
    assert.equal(
      await page.locator("dialog.confirm-dialog[open]").count(),
      1,
      "the choice is a styled in-system dialog",
    );
    assert.equal(await form().count(), 1, "the editor stays open behind the choice");
    await page.keyboard.press("Escape");
    await observeDialog.waitFor({ state: "detached" });
    await page.waitForFunction(
      () => document.activeElement?.textContent === "Save policy",
    );
    assert.equal(
      JSON.stringify(saved),
      savedBeforeChoice,
      "cancelling the choice saves nothing",
    );
    assert.equal(await form().count(), 1);
    await page
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    await observeDialog
      .getByRole("button", { name: "Save in Observe mode", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(
      saved.spec.mode,
      "observe",
      "Observe-first saves the policy in Observe mode",
    );
    assert.deepEqual(saved.spec.managed_signatures.scoped_exclusions.at(-1), {
      rule_ids: [942100],
      path_prefix: "/observe-check",
    });
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    assert.match(
      await page.locator("tbody tr").first().innerText(),
      /Observe/,
      "the policy list reflects the Observe-first save",
    );
    // Restoring a version opens a styled, labelled dialog; Escape returns
    // focus to the Restore control and only the confirmation rolls back.
    await page
      .getByRole("heading", { name: "Policies", exact: true })
      .waitFor();
    await page
      .locator('[aria-label="Protection policies"] [data-row-menu]')
      .first()
      .click();
    await page.locator('[data-action="policy-history"]').first().click();
    await page
      .locator("#editor[open]")
      .getByRole("heading", { name: /history/ })
      .waitFor();
    const restoreButton = page.locator(
      '[data-action="rollback-policy"][data-version="3"]',
    );
    await restoreButton.click();
    const restoreDialog = page.getByRole("dialog", {
      name: "Restore version 3",
    });
    await restoreDialog
      .getByRole("heading", { name: "Restore version 3" })
      .waitFor();
    assert.deepEqual(
      await restoreDialog.evaluate((dialog) => {
        const heading = dialog.querySelector("h2");
        const body = dialog.querySelector(".confirm-body");
        return {
          styled: dialog.classList.contains("confirm-dialog") && dialog.open,
          labelled: dialog.getAttribute("aria-labelledby") === heading?.id,
          described: dialog.getAttribute("aria-describedby") === body?.id,
          rounded: getComputedStyle(dialog).borderRadius !== "0px",
          parentHidden: document
            .querySelector("#editor")
            .classList.contains("dialog-behind"),
        };
      }),
      {
        styled: true,
        labelled: true,
        described: true,
        rounded: true,
        parentHidden: true,
      },
      "the restore dialog is styled, described and hides the dialog behind it",
    );
    assert.match(
      await restoreDialog.innerText(),
      new RegExp(`Shared by ${affectedApplications}\\.`),
    );
    await page.keyboard.press("Escape");
    await restoreDialog.waitFor({ state: "detached" });
    await page.waitForFunction(
      () =>
        document.activeElement?.dataset?.version === "3" &&
        !document.querySelector("#editor").classList.contains("dialog-behind"),
    );
    assert.equal(rollbacks.length, 0, "dismissing Restore does not roll back");
    await restoreButton.click();
    await restoreDialog
      .getByRole("button", { name: "Restore version", exact: true })
      .click();
    await page
      .locator("#message")
      .getByText(/Policy version restored/)
      .waitFor();
    assert.equal(rollbacks.length, 1);
    assert.deepEqual(rollbacks[0], { revision: 4, target_revision: 3 });
    assert.deepEqual(errors, []);
    console.log(
      "PASS: exact edit round trip; mode keyboard; scales; validation; scoped exceptions; endpoint rate overrides; country/method selection; failed save; responsive layouts; creation defaults; detection pack",
    );
  } finally {
    await browser.close();
    await new Promise((r) => server.close(r));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
