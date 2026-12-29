/* aegis-browser-suite: {"name": "proposals"} */
/* Agent change proposals console fixture (issue #616): production bundle,
 * stubbed management API. Checks text-only agent input, readable difference,
 * simulation result, Approve with re-simulation confirmation, Reject and
 * responsive screenshots.
 * Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/agent-proposals-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const OUT = process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-proposals-ui";
fs.mkdirSync(OUT, { recursive: true });

const reasonText =
  'Block /private after the campaign. <img src=x onerror="window.__xss=1"> <script>window.__xss=2</script>';
const oldSimulation = {
  eligible_for_enforcement: true,
  sampled_requests: 12,
  sample_truncated: false,
  previously_allowed: 10,
  newly_blocked: 1,
  newly_unblocked: 0,
  unknown: 1,
  test_results: [
    { index: 0, evaluable: true, outcome: "block", passed: true },
    { index: 1, evaluable: true, outcome: "allow", passed: true },
  ],
  warnings: ["Recorded allowed requests are not verified legitimate traffic."],
};
const newSimulation = {
  ...oldSimulation,
  newly_blocked: 3,
  unknown: 0,
  sampled_requests: 15,
};
const baseProposals = () => [
  {
    id: 7,
    key_id: 3,
    key_name: "Review agent",
    status: "open",
    method: "POST",
    path: "/api/rules/44/activate",
    operation: "POST /api/rules/{id}/activate",
    reason: reasonText,
    diff: [
      { field: "enabled", before: "false", after: "true" },
      { field: "action", before: "observe", after: "block" },
    ],
    simulation: oldSimulation,
    config_version: 12,
    created_at: "2026-12-26T09:00:00Z",
    expires_at: "2026-12-27T09:00:00Z",
    can_approve: true,
    can_reject: true,
  },
  {
    id: 8,
    key_id: 4,
    key_name: "Scoped agent",
    status: "open",
    method: "PUT",
    path: "/api/sites/2",
    operation: "PUT /api/sites/{id}",
    reason: "Rename the application for the new owner",
    diff: [{ field: "name", before: "Portal", after: "Customer portal" }],
    simulation: oldSimulation,
    config_version: 12,
    created_at: "2026-12-26T09:01:00Z",
    expires_at: "2026-12-27T09:01:00Z",
    can_approve: false,
    can_reject: false,
  },
  {
    id: 9,
    key_id: 3,
    key_name: "Review agent",
    status: "open",
    method: "POST",
    path: "/api/rules/44/disable",
    operation: "POST /api/rules/{id}/disable",
    reason: "Retire the temporary block",
    diff: [{ field: "enabled", before: "true", after: "false" }],
    simulation: oldSimulation,
    config_version: 12,
    created_at: "2026-12-26T09:02:00Z",
    expires_at: "2026-12-27T09:02:00Z",
    can_approve: true,
    can_reject: true,
  },
  {
    id: 6,
    key_id: 3,
    key_name: "Review agent",
    status: "rejected",
    method: "POST",
    path: "/api/rules/44/disable",
    operation: "POST /api/rules/{id}/disable",
    reason: "Early attempt before the campaign ended",
    diff: [{ field: "enabled", before: "true", after: "false" }],
    simulation: oldSimulation,
    config_version: 10,
    created_at: "2026-12-25T09:00:00Z",
    expires_at: "2026-12-26T09:00:00Z",
    decided_at: "2026-12-25T10:00:00Z",
    decided_by: "operator",
    can_approve: false,
    can_reject: false,
  },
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
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
      reducedMotion: "reduce",
    });
    const errors = [];
    let proposals = baseProposals();
    const posts = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.route("**/api/**", async (route) => {
      const req = route.request();
      const pathname = new URL(req.url()).pathname;
      if (pathname === "/api/setup") return route.fulfill({ json: { setup_required: false } });
      if (pathname === "/api/login/sso") return route.fulfill({ json: { enabled: false } });
      if (pathname === "/api/me")
        return route.fulfill({ json: { username: "operator", csrf: "fixture", role: "operator", mfa_enabled: false } });
      if (pathname === "/api/status")
        return route.fulfill({ json: { configuration_version: 12, database_available: true, propagation_seconds: 2 } });
      if (pathname === "/api/agent-proposals" && req.method() === "GET")
        return route.fulfill({ json: proposals });
      if (pathname === "/api/agent-proposals/7/approve" && req.method() === "POST") {
        const body = JSON.parse(req.postData() || "{}");
        posts.push({ path: pathname, body });
        if (!body.confirmed_fingerprint)
          return route.fulfill({
            json: {
              applied: false,
              outcome: "simulation_changed",
              message:
                "The simulation result differs from the proposal. Review it and approve again to apply.",
              simulation: newSimulation,
              previous_simulation: oldSimulation,
              confirmation_fingerprint: "fp-new-result",
              config_changed: false,
            },
          });
        proposals = proposals.map((p) =>
          p.id === 7 ? { ...p, status: "approved", decided_by: "operator", decided_at: "2026-12-26T09:10:00Z", can_approve: false, can_reject: false } : p,
        );
        return route.fulfill({ json: { applied: true, outcome: "applied", status: "approved" } });
      }
      if (pathname === "/api/agent-proposals/9/reject" && req.method() === "POST") {
        posts.push({ path: pathname, body: JSON.parse(req.postData() || "{}") });
        proposals = proposals.map((p) =>
          p.id === 9 ? { ...p, status: "rejected", decided_by: "operator", decided_at: "2026-12-26T09:11:00Z", can_approve: false, can_reject: false } : p,
        );
        return route.fulfill({ json: { rejected: true, status: "rejected" } });
      }
      return route.fulfill({ json: [] });
    });

    await page.goto(base + "/#proposals");
    await page.getByRole("heading", { name: "Proposals", exact: true }).waitFor();
    assert.equal(await page.title(), "Proposals · Aegis WAF");
    assert.equal(
      await page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: "Access", exact: true })
        .getAttribute("aria-current"),
      "true",
      "sidebar marks the Access group as current on Proposals",
    );
    assert.equal(
      await page
        .locator("nav.group-tabs")
        .getByRole("link", { name: "Proposals", exact: true })
        .getAttribute("aria-current"),
      "page",
      "the Access tab strip marks Proposals as the current page",
    );

    // Agent text renders as text only.
    const view = page.locator("#view");
    assert.equal(await page.evaluate(() => window.__xss), undefined);
    assert.equal(await view.locator("img[src=x]").count(), 0);
    assert.equal(
      await view.locator("[data-proposal] script").count(),
      0,
      "agent text did not create a script element inside a proposal",
    );
    assert.ok(
      (await view.innerText()).includes('<img src=x onerror="window.__xss=1">'),
      "agent reason is shown literally as text",
    );

    // Difference, simulation result and decision buttons.
    const card7 = view.locator('[data-proposal="7"]');
    await card7.getByText("Activate rule", { exact: true }).waitFor();
    const cardText = await card7.innerText();
    assert.ok(cardText.includes("observe → block"), "difference line is readable");
    assert.ok(cardText.includes("false → true"), "enabled difference is shown");
    assert.ok(
      cardText.includes("12 requests sampled, 1 newly blocked"),
      "proposal simulation result is shown",
    );
    assert.ok(cardText.includes("Tests: 2 passed, 0 failed"));
    assert.equal(await card7.getByRole("button", { name: "Approve", exact: true }).count(), 1);
    assert.equal(await card7.getByRole("button", { name: "Reject", exact: true }).count(), 1);

    // A person without permission for the change gets no decision buttons.
    const card8 = view.locator('[data-proposal="8"]');
    assert.equal(await card8.getByRole("button").count(), 0);
    assert.ok(
      (await card8.innerText()).includes("cannot decide this change"),
      "missing permission is explained",
    );

    // Approve: a changed simulation result asks for a second decision.
    await card7.getByRole("button", { name: "Approve", exact: true }).click();
    await card7.getByText("New simulation result").waitFor();
    const confirmText = await card7.innerText();
    assert.ok(confirmText.includes("15 requests sampled, 3 newly blocked"));
    assert.ok(confirmText.includes("Proposal result"));
    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0].body, {});
    await card7
      .getByRole("button", { name: "Approve with this result", exact: true })
      .click();
    await page.getByText("Proposal approved and applied.").waitFor();
    assert.equal(posts.length, 2);
    assert.deepEqual(posts[1].body, { confirmed_fingerprint: "fp-new-result" });
    await view
      .locator(".section")
      .getByText("Activate rule", { exact: true })
      .waitFor();

    // Reject closes a proposal without applying it.
    const card9 = view.locator('[data-proposal="9"]');
    await card9.getByRole("button", { name: "Reject", exact: true }).click();
    await page
      .locator("dialog#editor")
      .getByRole("button", { name: "Reject proposal", exact: true })
      .click();
    await page.getByText("Proposal rejected.").waitFor();
    assert.equal(posts.length, 3);
    assert.ok(posts[2].path.endsWith("/9/reject"));
    assert.deepEqual(posts[2].body, {});

    await page.screenshot({ path: path.join(OUT, "proposals-1440-light.png"), fullPage: true });

    // Dark theme at desktop and both themes at phone width.
    await page.evaluate(() => localStorage.setItem("aegis-theme", "dark"));
    await page.reload();
    await page.getByRole("heading", { name: "Proposals", exact: true }).waitFor();
    await page.screenshot({ path: path.join(OUT, "proposals-1440-dark.png"), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(100);
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
      "no horizontal page overflow at 390 px in dark mode",
    );
    await page.screenshot({ path: path.join(OUT, "proposals-390-dark.png"), fullPage: true });
    await page.evaluate(() => localStorage.setItem("aegis-theme", "light"));
    await page.reload();
    await page.getByRole("heading", { name: "Proposals", exact: true }).waitFor();
    await page.waitForTimeout(100);
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
      "no horizontal page overflow at 390 px in light mode",
    );
    await page.screenshot({ path: path.join(OUT, "proposals-390-light.png"), fullPage: true });

    assert.deepEqual(errors, []);
    console.log(
      `PASS: proposals page shows text-only agent input, readable difference, simulation result, approve with confirmation, reject, and responsive screenshots in ${OUT}.`,
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
