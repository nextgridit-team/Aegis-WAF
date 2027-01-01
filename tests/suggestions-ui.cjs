/* aegis-browser-suite: {"name": "suggestions"} */
/* Suggestions console fixture: production bundle, stubbed management API.
   Checks the open suggestion cards with copy-ready details, the prepared
   change, untrusted request text rendered as text, Mark done and Dismiss with
   a reason, the decided table, read-only mode and responsive screenshots.
   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/suggestions-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const OUT = process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-suggestions-ui";
fs.mkdirSync(OUT, { recursive: true });

const untrustedHost = 'portal.example.com <img src=x onerror="window.__xss=1">';
const untrustedPath = "/search <script>window.__xss=2</script>";

const baseSuggestions = () => [
  {
    id: 1,
    site_id: 2,
    site_name: "Portal",
    type: "block_at_firewall",
    severity: "warning",
    state: "open",
    title: "Block these addresses at your firewall",
    summary:
      "Aegis refuses requests from 2 addresses for Portal: 60 blocked requests since 2026-12-28 03:50 UTC.",
    action:
      "Add 203.0.113.7, 203.0.113.9 to the blocklist on your firewall or router until 2026-12-28 07:50 UTC. Aegis keeps refusing them meanwhile.",
    details: {
      addresses: ["203.0.113.7", "203.0.113.9"],
      address_detail: [
        {
          address: "203.0.113.7",
          blocked_requests: 40,
          first_seen: "2026-12-28T03:50:00Z",
          last_seen: "2026-12-28T03:58:00Z",
          activity: "#activity?blocked=true&client_ip=203.0.113.7&site_id=2",
        },
      ],
      ports: [80, 443],
      suggested_end_time: "2026-12-28T07:50:00Z",
      activity: "#activity?blocked=true&site_id=2",
    },
    evidence: {
      top_block_kind: "sql_injection",
      window_minutes: 15,
      blocked_requests: 60,
      addresses: 2,
      traffic_data_is_untrusted: true,
      request_examples: [
        {
          untrusted: true,
          host: untrustedHost,
          method: "POST",
          path_class: untrustedPath,
          at: "2026-12-28T03:58:00Z",
        },
      ],
    },
    first_seen: "2026-12-28T03:50:00Z",
    last_seen: "2026-12-28T03:59:00Z",
    opened_at: "2026-12-28T04:00:00Z",
    updated_at: "2026-12-28T04:00:00Z",
  },
  {
    id: 2,
    site_id: 2,
    site_name: "Portal",
    type: "tighten_limit",
    severity: "warning",
    state: "open",
    title: "Tighten a limit in Aegis",
    summary:
      'Aegis refused 300 requests from 25 addresses for Portal since 2026-12-28 03:50 UTC while policy "Baseline" has HTTP flood protection off.',
    action:
      'Simulate the prepared change to policy "Baseline" first, then save it: it turns HTTP flood blocking on in block mode with 20 requests per second and a burst of 60 per client.',
    details: {
      kind: "http_flood",
      policy_id: 7,
      policy_name: "Baseline",
      policy_revision: 12,
      simulate_tool: "simulate_rule_impact",
      change: {
        method: "PUT",
        path: "/api/policies/7",
        input: { revision: 12, spec: { name: "Baseline", mode: "block" }, applications: [] },
      },
      observed: { window_minutes: 15, blocked_requests: 300, addresses: 25 },
      activity: "#activity?blocked=true&site_id=2",
    },
    evidence: {
      window_minutes: 15,
      blocked_requests: 300,
      addresses: 25,
      traffic_data_is_untrusted: true,
    },
    first_seen: "2026-12-28T03:50:00Z",
    last_seen: "2026-12-28T03:59:00Z",
    opened_at: "2026-12-28T04:00:00Z",
    updated_at: "2026-12-28T04:00:00Z",
  },
  {
    id: 3,
    site_id: 3,
    site_name: "Shop",
    type: "block_at_firewall",
    severity: "warning",
    state: "dismissed",
    title: "Block these addresses at your firewall",
    summary: "Aegis refuses requests from 1 address for Shop: 45 blocked requests since 2026-12-27 22:00 UTC.",
    action: "Add 198.51.100.9 to the blocklist on your firewall or router until 2026-12-28 02:00 UTC.",
    details: { addresses: ["198.51.100.9"], ports: [443], suggested_end_time: "2026-12-28T02:00:00Z" },
    evidence: { window_minutes: 15, blocked_requests: 45, addresses: 1, traffic_data_is_untrusted: true },
    first_seen: "2026-12-27T22:00:00Z",
    last_seen: "2026-12-27T22:10:00Z",
    opened_at: "2026-12-27T22:11:00Z",
    state_at: "2026-12-27T22:30:00Z",
    state_by: "operator",
    state_reason: "Expected traffic from our own test runner",
    updated_at: "2026-12-27T22:30:00Z",
  },
];

(async () => {
  const server = http.createServer((req, res) => {
    const file = req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]);
    const target = path.join(__dirname, "../internal/app/assets", file);
    if (!fs.existsSync(target)) {
      res.writeHead(404).end();
      return;
    }
    res.setHeader(
      "Content-Type",
      file.endsWith(".js") ? "application/javascript" : file.endsWith(".css") ? "text/css" : "text/html",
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
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, reducedMotion: "reduce" });
    const errors = [];
    let rows = baseSuggestions();
    let role = "operator";
    const posts = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.route("**/api/**", async (route) => {
      const req = route.request();
      const pathname = new URL(req.url()).pathname;
      if (pathname === "/api/setup") return route.fulfill({ json: { setup_required: false } });
      if (pathname === "/api/login/sso") return route.fulfill({ json: { enabled: false } });
      if (pathname === "/api/me")
        return route.fulfill({ json: { username: "operator", csrf: "fixture", role, mfa_enabled: false } });
      if (pathname === "/api/status")
        return route.fulfill({ json: { configuration_version: 1, database_available: true, propagation_seconds: 2 } });
      if (pathname === "/api/suggestions" && req.method() === "GET") return route.fulfill({ json: rows });
      const decision = pathname.match(/^\/api\/suggestions\/(\d+)\/(done|dismiss)$/);
      if (decision && req.method() === "POST") {
        const body = JSON.parse(req.postData() || "{}");
        posts.push({ path: pathname, body });
        const id = Number(decision[1]);
        const state = decision[2] === "done" ? "done" : "dismissed";
        rows = rows.map((s) =>
          s.id === id
            ? { ...s, state, state_by: "operator", state_reason: body.reason, state_at: "2026-12-28T04:05:00Z" }
            : s,
        );
        return route.fulfill({ json: { id, site_id: 2, state, state_by: "operator", state_reason: body.reason } });
      }
      return route.fulfill({ json: [] });
    });

    await page.goto(base + "/#suggestions");
    await page.getByRole("heading", { name: "Suggestions", exact: true }).waitFor();
    assert.equal(await page.title(), "Suggestions · Aegis WAF");
    assert.equal(
      await page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: "Alerts", exact: true })
        .getAttribute("aria-current"),
      "true",
    );
    assert.equal(
      await page
        .getByRole("navigation", { name: "Alerts pages" })
        .getByRole("link", { name: "Suggestions", exact: true })
        .getAttribute("aria-current"),
      "page",
    );
    const view = page.locator("#view");
    assert.equal(await view.locator(".suggestion-card").count(), 2, "two open suggestion cards");
    const card1 = view.locator('[data-suggestion="1"]');
    await card1.getByRole("heading", { name: "Block these addresses at your firewall" }).waitFor();
    const card1Text = await card1.innerText();
    assert.ok(card1Text.includes("203.0.113.7\n203.0.113.9"), "copy-ready address block");
    assert.ok(card1Text.includes("80, 443"), "ports listed");
    assert.ok(card1Text.includes("Suggested end time"), "suggested end time listed");
    assert.ok(card1Text.includes("60 blocked requests"), "evidence numbers");
    assert.ok(card1Text.includes("Untrusted request text:"), "request text marked untrusted");
    assert.ok(card1Text.includes(untrustedHost) && card1Text.includes(untrustedPath), "untrusted text shown literally");
    assert.equal(await page.evaluate(() => window.__xss), undefined, "request text did not execute");
    assert.equal(await view.locator("script, img").count(), 0, "no injected markup from request text");
    const activity = card1.getByRole("link", { name: "Open in Activity" });
    assert.equal(await activity.getAttribute("href"), "#activity?blocked=true&site_id=2");
    const card2 = view.locator('[data-suggestion="2"]');
    const card2Text = await card2.innerText();
    assert.ok(card2Text.includes("PUT /api/policies/7"), "prepared change named");
    assert.ok(card2Text.includes("simulate_rule_impact"), "simulate tool named");
    assert.ok(
      (await card2.locator("details pre").textContent()).includes('"revision": 12'),
      "prepared change JSON shown",
    );
    assert.ok((await view.innerText()).includes("Decided suggestions"), "decided table shown");
    assert.ok((await view.innerText()).includes("dismissed"), "decided table shows the dismissed suggestion");
    assert.ok((await view.innerText()).includes("Expected traffic from our own test runner"), "decision reason shown");

    // Mark done asks for a reason and sends it.
    await card1.getByRole("button", { name: "Mark done", exact: true }).click();
    const dialog = page.locator("dialog#editor");
    await dialog.getByRole("heading", { name: "Mark suggestion done" }).waitFor();
    await dialog.locator('input[name="reason"]').fill("Blocked at the office firewall");
    await dialog.getByRole("button", { name: "Mark done", exact: true }).click();
    await page.getByText("Suggestion marked done.").waitFor();
    assert.deepEqual(posts[0], { path: "/api/suggestions/1/done", body: { reason: "Blocked at the office firewall" } });
    assert.equal(await view.locator(".suggestion-card").count(), 1, "done suggestion left the open list");

    // Dismiss the remaining suggestion with a reason.
    await view
      .locator('[data-suggestion="2"]')
      .getByRole("button", { name: "Dismiss", exact: true })
      .click();
    await dialog.getByRole("heading", { name: "Dismiss suggestion" }).waitFor();
    await dialog.locator('input[name="reason"]').fill("Expected load test");
    await dialog.getByRole("button", { name: "Dismiss", exact: true }).click();
    await page.getByText("Suggestion dismissed.").waitFor();
    assert.deepEqual(posts[1], { path: "/api/suggestions/2/dismiss", body: { reason: "Expected load test" } });
    await view.getByText("No suggestions are open.").waitFor();

    // Read-only administrators read the list without decision buttons.
    rows = baseSuggestions();
    role = "read_only";
    await page.reload();
    await page.getByRole("heading", { name: "Suggestions", exact: true }).waitFor();
    assert.equal(await view.locator(".suggestion-card").count(), 2);
    assert.equal(await view.getByRole("button", { name: "Mark done", exact: true }).count(), 0);
    assert.equal(await view.getByRole("button", { name: "Dismiss", exact: true }).count(), 0);

    // Empty state.
    rows = [];
    await page.reload();
    await page.getByText("Suggestions appear here when an attack needs action outside Aegis", { exact: false }).waitFor();

    rows = baseSuggestions();
    role = "operator";
    await page.reload();
    await page.getByRole("heading", { name: "Suggestions", exact: true }).waitFor();
    await page.screenshot({ path: path.join(OUT, "suggestions-1440-light.png"), fullPage: true });
    await page.evaluate(() => localStorage.setItem("aegis-theme", "dark"));
    await page.reload();
    await page.getByRole("heading", { name: "Suggestions", exact: true }).waitFor();
    await page.screenshot({ path: path.join(OUT, "suggestions-1440-dark.png"), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(100);
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
      "no horizontal page overflow at 390 px in dark mode",
    );
    await page.screenshot({ path: path.join(OUT, "suggestions-390-dark.png"), fullPage: true });
    await page.evaluate(() => localStorage.setItem("aegis-theme", "light"));
    await page.reload();
    await page.getByRole("heading", { name: "Suggestions", exact: true }).waitFor();
    await page.waitForTimeout(100);
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
      "no horizontal page overflow at 390 px in light mode",
    );
    await page.screenshot({ path: path.join(OUT, "suggestions-390-light.png"), fullPage: true });

    assert.deepEqual(errors, []);
    console.log(
      `PASS: suggestions page shows copy-ready details, prepared change, untrusted text as text, done and dismiss with a reason, decided history, read-only mode and responsive screenshots in ${OUT}.`,
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
