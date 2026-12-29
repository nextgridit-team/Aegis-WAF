/* aegis-browser-suite: {"name": "status-colours"} */
/* Status colours: one meaning on every page, over the production bundle with
   stubbed API fixtures. Run BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/status-colours-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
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
    const shotDir = process.env.STATUS_SCREENSHOT_DIR;
    if (shotDir) fs.mkdirSync(shotDir, { recursive: true });
    const errors = [];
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
    const baseSpec = {
      name: "Policy",
      description: "",
      mode: "block",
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
        block_cidrs: [],
        allow_cidrs: [],
        allow_scope: "all",
        geo_mode: "off",
        geo_strategy: "block_selected",
        countries: [],
        unknown_country: "allow",
      },
      community_mitigations: { enabled: false, rules: [] },
    };
    const policies = [
      { id: 1, revision: 1, spec: { ...structuredClone(baseSpec), name: "Block policy", mode: "block" }, applications: [{ site_id: 1, source_cidrs: [], priority: 10000 }] },
      { id: 2, revision: 1, spec: { ...structuredClone(baseSpec), name: "Observe policy", mode: "observe" }, applications: [] },
      { id: 3, revision: 1, spec: { ...structuredClone(baseSpec), name: "Off policy", mode: "off" }, applications: [] },
    ];
    const protectionStatus = (state, reason) => ({
      state,
      reason,
      scopes: [
        {
          addresses: [],
          level: state === "off" ? "unprotected" : state,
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
    const sites = [
      {
        id: 1,
        name: "Shop",
        hostnames: ["shop.example.test"],
        upstream: "http://upstream1:8000",
        enabled: true,
        certificate_id: null,
        preserve_host: true,
        redirect_https: false,
        protection: local,
        traffic_profile: "web",
        protection_status: protectionStatus("protected", "Request inspection blocks attacks for every client."),
      },
      {
        id: 2,
        name: "Paused workspace",
        hostnames: ["paused.example.test"],
        upstream: "http://upstream2:8000",
        enabled: false,
        certificate_id: null,
        preserve_host: true,
        redirect_https: false,
        protection: local,
        traffic_profile: "web",
        protection_status: protectionStatus("off", "Application is disabled."),
      },
    ];
    const at = new Date().toISOString();
    const baseEvent = {
      at,
      site_id: 1,
      method: "GET",
      peer: "203.0.113.10",
      country: "US",
      duration_ms: 4,
      signals: [],
      rule_results: [],
      protection_exemptions: [],
      blocked: false,
      observed: false,
      response_source: "upstream",
    };
    const events = [
      { ...baseEvent, id: 201, status: 200, peer: "203.0.113.21" },
      { ...baseEvent, id: 202, status: 403, peer: "203.0.113.22", blocked: true, signals: ["managed_signature"], response_source: "waf" },
      { ...baseEvent, id: 203, status: 200, peer: "203.0.113.23", signals: ["automation_user_agent"] },
      { ...baseEvent, id: 204, status: 502, peer: "198.51.100.24" },
      {
        ...baseEvent,
        id: 205,
        status: 403,
        peer: "203.0.113.25",
        blocked: true,
        signals: ["bot_challenge_required"],
        response_source: "waf",
        bot: { decision: "challenge", score: 80, threshold: 60, reasons: ["automation_user_agent"] },
      },
      {
        ...baseEvent,
        id: 206,
        status: 303,
        peer: "203.0.113.26",
        bot: { decision: "passed", score: 80, threshold: 60, reasons: [] },
      },
      // A request let in although a policy in Observe would have blocked it,
      // even though a signal also matched: Watched only takes precedence.
      {
        ...baseEvent,
        id: 207,
        status: 200,
        peer: "203.0.113.27",
        observed: true,
        signals: ["method_would_block"],
      },
    ];
    const expected = {
      201: { key: "allowed", tone: "success", label: "Allowed" },
      202: { key: "blocked", tone: "danger", label: "Blocked" },
      203: { key: "flagged", tone: "warning", label: "Flagged · allowed" },
      204: { key: "upstream-error", tone: "danger", label: "Upstream error" },
      205: { key: "verification-required", tone: "info", label: "Verification required" },
      206: { key: "verification-passed", tone: "info", label: "Verification passed" },
      207: { key: "watched", tone: "warning", label: "Watched only" },
    };
    const ruleSpec = (name, action) => ({
      schema_version: 1,
      name,
      scope: { site_id: 1 },
      all: [{ field: "path", op: "equals", value: "/.env" }],
      action,
      ttl_seconds: 3600,
    });
    const rules = [
      { id: 11, site_id: 1, spec: ruleSpec("Observe rule", "observe"), enabled: true, expires_at: at, revision: 1, status: "observe" },
      { id: 12, site_id: 1, spec: ruleSpec("Block rule", "block"), enabled: true, expires_at: at, revision: 1, status: "block" },
      { id: 13, site_id: 1, spec: ruleSpec("Draft rule", "observe"), enabled: false, expires_at: null, revision: 1, status: "draft" },
      { id: 14, site_id: 1, spec: ruleSpec("Expired rule", "block"), enabled: true, expires_at: at, revision: 1, status: "expired" },
      { id: 15, site_id: 1, spec: ruleSpec("Disabled rule", "observe"), enabled: false, expires_at: at, revision: 1, status: "disabled" },
    ];
    const report = {
      at,
      minutes: 15,
      site_id: 0,
      dropped_logs: 0,
      reporting_replicas: 1,
      connections: 1,
      inflight: 0,
      systems: [],
      geo_updated_at: null,
      totals: { requests: events.length, blocked: 2, flagged: 2, exempt: 0, errors: 1, rps: 0.5, clients: 6, mean_duration_ms: 4 },
      series: [],
      countries: [],
      statuses: [],
      response_statuses: [],
      signals: [],
      recent: events,
      protection_totals: { protected: 1, watching: 0, partial: 0, unprotected: 0, off: 1 },
      application_statuses: sites.map((s) => ({ site_id: s.id, name: s.name, protection_status: s.protection_status })),
    };
    await page.route("**/api/**", async (route) => {
      const req = route.request(),
        url = new URL(req.url()),
        p = url.pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "status-review", csrf: "fixture", role: "owner" };
      if (p === "/api/status") json = { database_available: true, configuration_version: 1, management_plaintext_non_loopback: false };
      if (p === "/api/sites")
        json = sites.map((s) => ({
          ...s,
          policies: policies.flatMap((pol) =>
            pol.applications
              .filter((a) => a.site_id === s.id)
              .map((a) => ({ id: pol.id, name: pol.spec.name, mode: pol.spec.mode, revision: pol.revision, source_cidrs: a.source_cidrs, priority: a.priority })),
          ),
        }));
      if (p === "/api/policies") json = policies;
      if (p === "/api/rules") json = rules;
      if (p === "/api/policy-capacity")
        json = { memory_budget: 536870912, estimated_bytes: 314572800, distinct: 1, engines: 1, evictions: 2, recompiles: 1, community_rules: { limit: 2000, stored: 0, remaining: 2000, per_source_limit: 2000, sources: 0 }, configurations: [] };
      if (p === "/api/protection-settings") json = sites.map((s) => ({ site_id: s.id, settings: local }));
      if (p === "/api/application-declarations/1") json = { site_id: 1, revision: 0, declarations: [] };
      if (p === "/api/dashboard") {
        const siteID = Number(url.searchParams.get("site_id")) || 0;
        json = { ...report, site_id: siteID, recent: siteID ? events.filter((e) => e.site_id === siteID) : events };
      }
      if (p === "/api/endpoint-costs") json = { site_id: Number(url.searchParams.get("site_id")) || 0, hours: 1, endpoints: [] };
      if (p.startsWith("/api/access-logs/")) {
        const id = Number(p.split("/").pop());
        const event = events.find((e) => e.id === id);
        if (!event) {
          status = 404;
          json = { error: "not found" };
        } else
          json = {
            event,
            application: { name: "Shop", current_hostnames: ["shop.example.test"] },
            managed_rules: [],
            custom_rules: [],
            managed_metadata: "available",
            evidence_state: "not_captured",
            evidence_expires_at: null,
            evidence: null,
            policy_snapshot: null,
          };
      }
      await route.fulfill({ status, json });
    });
    const url = `http://127.0.0.1:${server.address().port}/`;
    const go = async (hash) => {
      if (page.url() === url + "#" + hash) await page.reload();
      else await page.goto(url + "#" + hash);
      await page.locator("#view h1").waitFor();
    };
    const rowBadge = async (scope, id) =>
      readStatus(() =>
        page
          .locator(`${scope} button[data-action="request-details"][data-id="${id}"]`)
          .first()
          .locator("xpath=ancestor::tr")
          .locator(".status--outcome"),
      );
    // The shell polls every four seconds and re-renders the table, which can
    // detach a badge between locating it and reading its computed style; a
    // detached element reads as empty, so read once and retry when empty.
    const readStatus = async (resolve) => {
      let last = null;
      for (let attempt = 0; attempt < 5; attempt++) {
        const badge = await resolve();
        await badge.waitFor();
        try {
          last = await badge.evaluate((el) => {
            const style = getComputedStyle(el);
            return {
              connected: el.isConnected,
              status: el.getAttribute("data-status"),
              mode: el.getAttribute("data-mode"),
              text: (el.textContent || "").trim(),
              cls: el.getAttribute("class") || "",
              color: style.color,
              background: style.backgroundColor,
              radius: style.borderRadius,
              icon: el.querySelectorAll("svg").length,
            };
          });
        } catch (error) {
          last = { error: error instanceof Error ? error.message : String(error) };
        }
        if (last.connected && last.text && last.color && last.background) {
          delete last.connected;
          return last;
        }
        await page.waitForTimeout(150);
      }
      throw new Error(`status badge read failed: ${JSON.stringify(last)}`);
    };
    const modeInfo = async (locator) =>
      readStatus(async () => {
        await locator.waitFor();
        return locator;
      });
    const contrastFindings = () =>
      page.evaluate(() => {
        const parse = (value) => {
          const match = value.match(/rgba?\(([^)]+)\)/);
          if (!match) return null;
          const parts = match[1].split(/[ ,/]+/).map(Number);
          return { r: parts[0], g: parts[1], b: parts[2], a: parts[3] ?? 1 };
        };
        const lum = (color) => {
          const channel = (v) => {
            const s = v / 255;
            return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
          };
          return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
        };
        return [...document.querySelectorAll(".status")]
          .filter((el) => {
            const rect = el.getBoundingClientRect();
            if (rect.width < 1 || rect.height < 1) return false;
            const style = getComputedStyle(el);
            return style.visibility !== "hidden" && style.display !== "none";
          })
          .map((el) => {
            const style = getComputedStyle(el);
            const fg = parse(style.color),
              bg = parse(style.backgroundColor);
            const ratio = fg && bg && bg.a > 0 ? (Math.max(lum(fg), lum(bg)) + 0.05) / (Math.min(lum(fg), lum(bg)) + 0.05) : 0;
            return {
              text: (el.textContent || "").trim(),
              fg: style.color,
              bg: style.backgroundColor,
              ratio: Math.round(ratio * 100) / 100,
              icons: el.querySelectorAll("svg").length,
            };
          });
      });
    const checkContrast = async (where, theme) => {
      await page.evaluate((value) => {
        document.documentElement.dataset.theme = value;
      }, theme);
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const rows = await contrastFindings();
      const layout = await page.evaluate(() => {
        const offscreen = [...document.querySelectorAll(".status")]
          .filter((el) => {
            const rect = el.getBoundingClientRect();
            if (rect.width < 1 || rect.height < 1) return false;
            const style = getComputedStyle(el);
            if (style.visibility === "hidden" || style.display === "none") return false;
            if (el.closest(".table-wrap, .live-scroll")) return false;
            return rect.left < -1 || rect.right > innerWidth + 1;
          })
          .map((el) => (el.textContent || "").trim());
        return { page: document.documentElement.scrollWidth, viewport: innerWidth, offscreen };
      });
      if (shotDir)
        await page.screenshot({
          path: path.join(shotDir, `${where.replaceAll(" ", "-")}-${layout.viewport}-${theme}.png`),
          fullPage: true,
          animations: "disabled",
        });
      await page.evaluate(() => {
        document.documentElement.dataset.theme = "light";
      });
      assert.ok(rows.length > 0, `no status component at ${where} ${theme}`);
      assert.ok(layout.page <= layout.viewport + 1, `${where} ${theme}: page scrolls sideways (${layout.page} > ${layout.viewport})`);
      assert.deepEqual(layout.offscreen, [], `${where} ${theme}: status badge extends past the viewport`);
      for (const row of rows) {
        assert.ok(row.icons >= 1, `${where} ${theme}: status "${row.text}" has no icon`);
        assert.ok(row.text.length > 0, `${where} ${theme}: status has no text`);
        assert.ok(row.ratio >= 4.5, `${where} ${theme}: status "${row.text}" contrast ${row.ratio} (${row.fg} on ${row.bg})`);
      }
    };

    await go("dashboard");
    await page.getByRole("region", { name: "Recent requests", exact: true }).waitFor();
    assert.equal(await page.locator(".protection-status").count(), 2, "protection states still render");
    const dashboardBadges = {};
    for (const [id, exp] of Object.entries(expected)) {
      const badge = await rowBadge("#view", id);
      assert.equal(badge.status, exp.key, `dashboard event ${id} status`);
      assert.match(badge.cls, /status--outcome/, `dashboard event ${id} is the shared outcome component`);
      assert.match(badge.cls, new RegExp(`status--${exp.tone}`), `dashboard event ${id} tone`);
      assert.equal(badge.text, exp.label, `dashboard event ${id} text`);
      assert.equal(badge.icon, 1, `dashboard event ${id} icon`);
      dashboardBadges[id] = badge;
    }
    await checkContrast("dashboard", "light");
    await checkContrast("dashboard", "dark");

    await go("applications/1/traffic");
    await page.getByRole("heading", { name: "Recent traffic", exact: true }).waitFor();
    for (const [id, exp] of Object.entries(expected)) {
      const badge = await rowBadge("#application-traffic", id);
      assert.equal(badge.status, exp.key, `application event ${id} status`);
      assert.equal(badge.text, exp.label, `application event ${id} text`);
      assert.equal(badge.color, dashboardBadges[id].color, `application and dashboard colour agree for ${exp.label}`);
      assert.equal(badge.background, dashboardBadges[id].background, `application and dashboard background agree for ${exp.label}`);
    }
    await checkContrast("applications traffic", "light");
    await checkContrast("applications traffic", "dark");

    await go("applications/1/protection");
    const appMode = page.locator("#application-protection .status--mode").filter({ hasText: "Block" }).first();
    await appMode.waitFor();
    const appModeInfo = await modeInfo(appMode);
    assert.equal(appModeInfo.mode, "block");
    assert.equal(appModeInfo.text, "Block");
    assert.match(appModeInfo.cls, /status--mode/);
    assert.match(appModeInfo.cls, /status--neutral/);
    assert.equal(appModeInfo.icon, 1);
    assert.notEqual(appModeInfo.radius, dashboardBadges[201].radius, "mode chip is not the outcome pill");
    await checkContrast("applications protection", "light");
    await checkContrast("applications protection", "dark");

    await go("applications/1");
    await checkContrast("applications connection", "light");
    await checkContrast("applications connection", "dark");

    await go("policies");
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    const policyTable = page.getByRole("region", { name: "Protection policies" });
    const modeCells = policyTable.locator("tbody tr td:nth-child(2) .status--mode");
    assert.equal(await modeCells.count(), 3, "every policy mode uses the shared mode component");
    const policyModes = {};
    for (let index = 0; index < 3; index++) {
      const info = await modeInfo(modeCells.nth(index));
      policyModes[info.mode] = info;
    }
    assert.equal(policyModes.block.text, "Block");
    assert.equal(policyModes.observe.text, "Observe");
    assert.equal(policyModes.off.text, "Off");
    const signatureCell = policyTable.locator("tbody tr").first().locator("td").nth(2);
    assert.match(
      await signatureCell.innerText(),
      /OWASP CRS ·\s*Block/,
      "OWASP CRS label and its mode chip are separated",
    );
    assert.equal(policyModes.block.radius, appModeInfo.radius, "mode chip radius agrees across pages");
    assert.equal(policyModes.block.color, appModeInfo.color, "mode chip colour agrees across pages");
    assert.equal(policyModes.block.background, appModeInfo.background, "mode chip background agrees across pages");
    assert.match(policyModes.block.cls, /status--mode/);
    await checkContrast("policies", "light");
    await checkContrast("policies", "dark");

    await policyTable
      .locator("tbody tr")
      .filter({ hasText: "Block policy" })
      .getByRole("button", { name: "Edit", exact: true })
      .click();
    await page.waitForFunction(() => /^#policies\/\d+\/edit$/.test(location.hash));
    const editor = page.locator("#view");
    await editor.getByRole("heading", { name: "Edit policy", exact: true }).waitFor();
    const previewMode = editor.locator(".policy-live-summary [data-preview-mode] .status--mode");
    await previewMode.waitFor();
    const editorBlock = await modeInfo(previewMode);
    assert.equal(editorBlock.mode, "block");
    assert.equal(editorBlock.text, "Block");
    assert.equal(editorBlock.cls, policyModes.block.cls, "editor mode chip uses the same classes");
    assert.equal(editorBlock.color, policyModes.block.color, "editor mode chip colour agrees with Policies");
    assert.equal(editorBlock.background, policyModes.block.background, "editor mode chip background agrees with Policies");
    await editor.locator('select[name="mode"]').selectOption("observe", { force: true });
    await page.waitForFunction(
      () => document.querySelector("#view .policy-live-summary [data-preview-mode] .status--mode")?.getAttribute("data-mode") === "observe",
    );
    const editorObserve = await modeInfo(previewMode);
    assert.equal(editorObserve.text, "Observe");
    assert.equal(editorObserve.color, policyModes.observe.color, "editor observe colour agrees with Policies");
    assert.equal(editorObserve.background, policyModes.observe.background, "editor observe background agrees with Policies");
    await editor.getByRole("button", { name: "Cancel", exact: true }).click();
    await page.waitForFunction(() => location.hash === "#policies");
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();

    await go("rules");
    await page.getByRole("heading", { name: "Rules", exact: true }).waitFor();
    const rulesTable = page.getByRole("region", { name: "Rules", exact: true });
    const ruleModes = rulesTable.locator("tbody tr td:nth-child(3) .status--mode");
    await page.waitForFunction(
      () =>
        document.querySelectorAll(
          '[role="region"][aria-label="Rules"] tbody tr td:nth-child(3) .status--mode',
        ).length === 2,
    );
    assert.equal(await ruleModes.count(), 2, "rule Observe and Block statuses use the shared mode component");
    const ruleModeByKey = {};
    for (let index = 0; index < 2; index++) {
      const info = await modeInfo(ruleModes.nth(index));
      ruleModeByKey[info.mode] = info;
    }
    assert.equal(ruleModeByKey.observe.text, "Observe");
    assert.equal(ruleModeByKey.block.text, "Block");
    for (const key of ["observe", "block"]) {
      assert.equal(ruleModeByKey[key].cls, policyModes[key].cls, `rules ${key} chip uses the same classes as Policies`);
      assert.equal(ruleModeByKey[key].color, policyModes[key].color, `rules ${key} chip colour agrees with Policies`);
      assert.equal(ruleModeByKey[key].background, policyModes[key].background, `rules ${key} chip background agrees with Policies`);
      assert.equal(ruleModeByKey[key].radius, policyModes[key].radius, `rules ${key} chip radius agrees with Policies`);
    }
    for (const [name, label, raw] of [
      ["Draft rule", "Draft", "draft"],
      ["Expired rule", "Expired", "expired"],
      ["Disabled rule", "Disabled", "disabled"],
    ]) {
      const badge = rulesTable.locator("tbody tr").filter({ hasText: name }).locator("td").nth(2).locator(".badge").first();
      assert.equal((await badge.innerText()).trim(), label, `${name} shows its status in plain words`);
      assert.equal(await badge.getAttribute("title"), raw, `${name} keeps the raw status value in its title`);
      assert.equal(await badge.getAttribute("class"), "badge neutral", `${name} is a neutral badge without a mode tone`);
    }
    await checkContrast("rules", "light");
    await checkContrast("rules", "dark");

    await go("dashboard");
    await page.getByRole("region", { name: "Recent requests", exact: true }).waitFor();
    for (const id of ["201", "202", "204", "205", "207"]) {
      const exp = expected[id];
      await page.locator(`#view button[data-action="request-details"][data-id="${id}"]`).first().click();
      await page.waitForFunction((expected) => location.hash === `#requests/${expected}`, id);
      const detail = page.locator("#view");
      await detail.getByRole("heading", { name: `Request #${id}`, exact: true }).waitFor();
      const heading = detail.getByRole("heading", { name: exp.label, exact: true });
      await heading.waitFor();
      const badge = detail.locator(".request-decision h3 .status--outcome");
      assert.equal(await badge.getAttribute("data-status"), exp.key, `request ${id} detail heading outcome`);
      assert.equal((await badge.innerText()).trim(), exp.label, `request ${id} detail heading text`);
      assert.match(await badge.getAttribute("class"), new RegExp(`status--${exp.tone}`), `request ${id} detail heading tone`);
      const panel = detail.locator(".request-decision");
      assert.match(await panel.getAttribute("class"), new RegExp(`request-decision--${exp.tone}`), `request ${id} panel tone`);
      assert.equal(await detail.locator(".info-panel.request-decision").count(), 0, "decision panel is not the green info panel");
      assert.equal(
        await badge.evaluate((el) => getComputedStyle(el).color),
        dashboardBadges[id].color,
        `request ${id} heading colour matches the list outcome`,
      );
      if (id === "202") await checkContrast("request detail", "dark");
      await detail.getByRole("button", { name: "Back", exact: true }).click();
      await page.waitForFunction(() => location.hash === "#dashboard");
    }

    await page.setViewportSize({ width: 390, height: 844 });
    await go("dashboard");
    await page.getByRole("region", { name: "Recent requests", exact: true }).waitFor();
    await checkContrast("dashboard", "light");
    await checkContrast("dashboard", "dark");
    await go("applications/1/traffic");
    await page.getByRole("heading", { name: "Recent traffic", exact: true }).waitFor();
    await checkContrast("applications traffic", "light");
    await checkContrast("applications traffic", "dark");
    await go("applications/1/protection");
    await checkContrast("applications protection", "light");
    await checkContrast("applications protection", "dark");
    await go("applications/1");
    await checkContrast("applications connection", "light");
    await checkContrast("applications connection", "dark");
    await go("policies");
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    await checkContrast("policies", "light");
    await checkContrast("policies", "dark");
    await go("rules");
    await page.getByRole("heading", { name: "Rules", exact: true }).waitFor();
    await checkContrast("rules", "light");
    await checkContrast("rules", "dark");
    assert.deepEqual(errors, []);
    console.log("status colours: PASS");
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
