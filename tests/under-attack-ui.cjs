/* aegis-browser-suite: {"name": "under-attack", "timeout": 600} */
/* Under attack switch browser suite (#1427): the application page button and
 * preview, start/extend/end flows with their notices and summary, and the
 * active note on the dashboard and Live page. Built bundle, stubbed API. */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { createFixtures } = require("./accessibility-fixtures.cjs");

(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-under-attack-ui";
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
    res.end(fs.readFileSync(file));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    const writes = [];
    page.on("pageerror", (error) => errors.push(error.message));
    const state = createFixtures();
    const NOW = "2026-12-22T15:04:00Z";
    const limits = {
      client_requests_per_second: 5,
      client_burst: 30,
      application_requests_per_second: 100,
      application_burst: 400,
      browser_check_threshold: 25,
      browser_check: true,
    };
    const active = (reason) => ({
      id: 1,
      site_id: 2,
      started_by: "operator",
      reason,
      started_at: "2026-12-22T14:54:00Z",
      expires_at: "2026-12-22T15:54:00Z",
      remaining_seconds: 3000,
    });
    const ended = {
      started_by: "operator",
      reason: "Live attack",
      started_at: "2026-12-22T14:54:00Z",
      expires_at: "2026-12-22T15:54:00Z",
      ended_at: "2026-12-22T15:04:00Z",
      ended_by: "operator",
      status: "ended",
      summary: { stopped: 3, rate_limited: 2, challenged: 1 },
    };
    let current = { "2": { active: null, last: null }, "3": { active: null, last: null }, "4": { active: null, last: null } };
    const viewFor = (id) => {
      const site = state.sites.find((row) => row.id === id) || state.sites[0];
      const entry = current[String(id)] || { active: null, last: null };
      return {
        site_id: site.id,
        site_name: site.name,
        active: entry.active,
        last: entry.last,
        limits: { ...limits, browser_check: site.name !== "Payments API" },
      };
    };
    const liveSummary = () => {
      const empty = { requests: 0, allowed: 0, blocked: 0, observed: 0 };
      const tally = { ...empty, internet: { ...empty }, lan: { ...empty } };
      const app = {
        site_id: 2,
        name: "Portal",
        status: "normal",
        requests: 10,
        allowed: 10,
        blocked: 0,
        observed: 0,
        internet: { ...empty, requests: 10, allowed: 10 },
        lan: { ...empty },
        trend_requests: Array(30).fill(0),
      };
      return {
        minutes: 30,
        filters: {},
        status: { state: "quiet", code: "quiet", headline: "All quiet", message: "10 requests in the last 30 minutes: 0 blocked, 0 watched only. Nothing unusual.", got_through: 0, advice: { code: "none", text: "No action needed." } },
        incidents: { items: [], omitted: 0 },
        totals: { ...tally, requests: 10, allowed: 10 },
        applications: { items: [app], omitted: 0, idle: [], idle_omitted: 0 },
        sources: { gateway: { public_ip: "", country: "", region: "" }, countries: [], omitted: 0, lan: { ...empty }, unknown: { ...empty } },
        timeline: { step_seconds: 30, from: "2026-12-22T14:34:00Z", to: NOW, allowed: [5, 5], blocked: [0, 0], observed: [0, 0] },
        top: { kinds: [], kinds_omitted: 0, stopped_addresses: [], stopped_addresses_omitted: 0, rules: [], rules_omitted: 0, countries: [], countries_omitted: 0 },
        coverage: { at: NOW, from: "2026-12-22T14:34:00Z", to: NOW, complete: true, lost_events: 0, lost_by_cause: { queue_full: 0, database_unavailable: 0, crash_recovery: 0 }, retained_hours: 24, retention_limited: false, truncated: false },
      };
    };
    await page.route("**/api/**", async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const p = url.pathname;
      const method = req.method();
      if (p === "/api/me") return route.fulfill({ json: { username: "operator", csrf: "fixture", role: "owner" } });
      if (p === "/api/under-attack") return route.fulfill({ json: state.sites.map((site) => viewFor(site.id)) });
      if (/^\/api\/sites\/\d+\/under-attack\/preview$/.test(p)) {
        const id = Number(p.split("/")[3]);
        return route.fulfill({
          json: {
            site_id: id,
            site_name: viewFor(id).site_name,
            window_seconds: 900,
            recent_visitors: 5,
            would_slow_down: 2,
            would_check: 1,
            browser_check: true,
          },
        });
      }
      let match = /^\/api\/sites\/(\d+)\/under-attack(\/extend|\/end)?$/.exec(p);
      if (match) {
        const id = match[1];
        const action = match[2] || "";
        if (method === "GET" && !action) return route.fulfill({ json: viewFor(Number(id)) });
        const body = req.postDataJSON() || {};
        writes.push({ path: p, method, body });
        if (method === "POST" && !action) {
          current[id] = { active: active(body.reason || ""), last: current[id]?.last || null };
          return route.fulfill({ json: viewFor(Number(id)) });
        }
        if (method === "POST" && action === "/extend") {
          const entry = current[id];
          if (entry?.active) entry.active = { ...entry.active, expires_at: "2026-12-22T16:54:00Z", remaining_seconds: 6600 };
          return route.fulfill({ json: viewFor(Number(id)) });
        }
        if (method === "POST" && action === "/end") {
          current[id] = { active: null, last: ended };
          return route.fulfill({ json: viewFor(Number(id)) });
        }
      }
      if (p === "/api/live-traffic/summary") return route.fulfill({ json: liveSummary() });
      if (p === "/api/live-traffic") {
        return route.fulfill({
          json: {
            at: NOW,
            limit: 200,
            window_seconds: 60,
            refresh_seconds: 1,
            events: [],
            gateway_location: { country: "US", public_ip: "198.51.100.10", region: "Oregon", map_point: { latitude: 44, longitude: -120.5 } },
          },
        });
      }
      if (/^\/api\/application-declarations\/\d+$/.test(p)) {
        return route.fulfill({ json: { site_id: Number(p.split("/").pop()), revision: 0, declarations: [] } });
      }
      let json = state.fixtures[p + url.search];
      if (json === undefined) json = state.fixtures[p];
      if (json === undefined) json = [];
      return route.fulfill({ json: structureClone(json) });
    });
    const structureClone = (value) => JSON.parse(JSON.stringify(value));
    const go = async (hash, selector) => {
      await page.goto(base + "/#" + hash);
      await page.locator(selector).first().waitFor({ timeout: 8000 });
      await page.waitForTimeout(250);
    };
    const openApp = async () => {
      await go("applications/2", "#application-under-attack");
      await page.locator("#application-under-attack h2").filter({ hasText: /Under attack/ }).waitFor();
    };

    // Application page: inactive panel with button, then start dialog with preview.
    await go("applications/2", "#application-under-attack");
    assert.equal(await page.locator("#application-under-attack h2").textContent(), "Under attack");
    assert.equal(await page.locator('#application-under-attack [data-action="under-attack-start"]').count(), 1);
    await page.locator('#application-under-attack [data-action="under-attack-start"]').click();
    await page.locator("#editor[open] #under-attack-form").waitFor();
    await page.locator("#under-attack-preview").filter({ hasText: /5 visitors arrived/ }).waitFor({ timeout: 5000 });
    assert.match(await page.locator("#under-attack-preview").textContent(), /slow down 2 of them.*ask 1 to complete the browser check/);
    assert.match(await page.locator("#editor[open] .dialog-body").textContent(), /saved policy and protection settings do not change/i);
    assert.match(await page.locator("#editor[open] .dialog-body").textContent(), /a watching application keeps watching/i);
    await page.locator("#under-attack-duration").selectOption("custom");
    await page.locator("#under-attack-minutes").fill("30");
    await page.locator("#under-attack-reason").fill("Live attack on the login form");
    await page.locator('#under-attack-form button[type="submit"]').click();
    await page.locator("#application-under-attack h2").filter({ hasText: "Under attack is on" }).waitFor({ timeout: 8000 });
    const startWrite = writes.find((w) => w.path === "/api/sites/2/under-attack" && w.method === "POST");
    assert.equal(startWrite?.body.duration_seconds, 1800, "custom 30 minutes becomes 1800 seconds");
    assert.equal(startWrite?.body.reason, "Live attack on the login form");
    const note = await page.locator("#application-under-attack").textContent();
    assert.match(note, /Started by operator/);
    assert.match(note, /Live attack on the login form/);
    assert.match(note, /Ends /);
    assert.equal(await page.locator('#application-under-attack [data-action="under-attack-extend"]').count(), 1);
    assert.equal(await page.locator('#application-under-attack [data-action="under-attack-end"]').count(), 1);

    // Extend dialog moves the end time.
    await page.locator('#application-under-attack [data-action="under-attack-extend"]').click();
    await page.locator("#editor[open] #under-attack-extend-form").waitFor();
    await page.locator('#under-attack-extend-form button[type="submit"]').click();
    await page.waitForFunction(() => document.querySelectorAll("#editor[open]").length === 0);
    assert.ok(writes.some((w) => w.path === "/api/sites/2/under-attack/extend" && w.body.duration_seconds === 3600), "extend sends the chosen duration");

    // End dialog shows the summary after ending.
    await page.locator('#application-under-attack [data-action="under-attack-end"]').click();
    await page.locator("#editor[open] #under-attack-end-form").waitFor();
    await page.locator('#under-attack-end-form button[type="submit"]').click();
    await page.locator("#application-under-attack h2").filter({ hasText: /^Under attack$/ }).waitFor({ timeout: 8000 });
    const summary = await page.locator("#application-under-attack").textContent();
    assert.match(summary, /Last switch ended by operator/);
    assert.match(summary, /It stopped 3 requests: 2 above the lower request limit and 1 at the browser check/);

    // Dashboard and Live page show the active note and actions, with text escaped.
    const hostile = '<img src=x onerror="window.__xss=1">';
    current["2"] = { active: active(hostile), last: ended };
    await go("dashboard", ".dashboard-panel");
    await page.locator("#dashboard-data .under-attack-notices").waitFor({ timeout: 8000 });
    const dash = await page.locator("#dashboard-data .under-attack-notices").textContent();
    assert.match(dash, /Under attack is on/);
    assert.match(dash, /Portal/);
    assert.match(dash, /Started by operator/);
    assert.match(dash, /Reason: <img src=x onerror="window.__xss=1">/);
    assert.equal(await page.locator("#dashboard-data .under-attack-notices img").count(), 0);
    assert.equal(await page.locator("#dashboard-data .under-attack-notices [data-action='under-attack-extend']").count(), 1);
    assert.equal(await page.locator("#dashboard-data .under-attack-notices [data-action='under-attack-end']").count(), 1);
    await page.evaluate(() => { window.__xss = undefined; });
    await go("live-map", "#live-under-attack .under-attack-notices");
    const live = await page.locator("#live-under-attack").textContent();
    assert.match(live, /Portal/);
    assert.match(live, /Started by operator/);
    assert.equal(await page.locator("#live-under-attack img").count(), 0);
    await page.locator('#live-apps [data-action="under-attack-start"][data-id="2"]').waitFor({ timeout: 8000 });
    assert.equal(await page.evaluate(() => window.__xss), undefined);

    // Layout check: 1440/390 light/dark on the changed views; no sideways scrolling.
    for (const [hash, selector] of [
      ["applications/2", "#application-under-attack"],
      ["dashboard", "#dashboard-data .under-attack-notices"],
      ["live-map", "#live-under-attack .under-attack-notices"],
    ]) {
      for (const width of [1440, 390]) {
        for (const theme of ["light", "dark"]) {
          await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 });
          await page.evaluate((value) => {
            if (value === "dark") document.documentElement.dataset.theme = "dark";
            else document.documentElement.removeAttribute("data-theme");
            try { localStorage.setItem("aegis-theme", value); } catch {}
          }, theme);
          await go(hash, selector);
          const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
          assert.ok(overflow <= 1, `${hash} at ${width} ${theme} scrolls sideways by ${overflow}px`);
          await page.screenshot({ path: path.join(artifacts, `under-attack-${hash.split("/")[0]}-${width}-${theme}.png`), fullPage: true });
        }
      }
    }
    // The Live notice panel keeps the same inner inset as its neighbouring panels.
    await page.setViewportSize({ width: 1440, height: 1000 });
    await go("live-map", "#live-under-attack .under-attack-notices");
    const liveInset = await page.evaluate(() => {
      const panel = document.querySelector("#live-under-attack .under-attack-notices");
      const heading = panel && panel.querySelector(".section-heading");
      if (!panel || !heading) return null;
      const outer = panel.getBoundingClientRect();
      const inner = heading.getBoundingClientRect();
      return {
        left: Math.round(inner.left - outer.left),
        right: Math.round(outer.right - inner.right),
        top: Math.round(inner.top - outer.top),
      };
    });
    assert.ok(
      liveInset && liveInset.left >= 16 && liveInset.right >= 16 && liveInset.top >= 8,
      `Live Under attack notice lacks panel padding: ${JSON.stringify(liveInset)}`,
    );
    assert.deepEqual(errors, [], "no page errors");
    console.log("PASS: Under attack application page preview, start, extend, end summary, dashboard and Live notes, escaped reason text, and 1440/390 light/dark layout without sideways scrolling.");
  } finally {
    await browser.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
