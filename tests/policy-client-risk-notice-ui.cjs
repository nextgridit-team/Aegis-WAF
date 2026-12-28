/* aegis-browser-suite: {"name": "client-risk-notice"} */
/* Client-risk zero-weight notice fixture: production bundle, stubbed API.
   Run BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/policy-client-risk-notice-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-client-risk-notice";
  fs.mkdirSync(artifacts, { recursive: true });
  const server = http.createServer((req, res) => {
    const f = path.join(
      __dirname,
      "../internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]),
    );
    if (!fs.existsSync(f)) return res.writeHead(404).end();
    res.setHeader(
      "Content-Type",
      f.endsWith(".js")
        ? "application/javascript"
        : f.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'",
    );
    res.end(fs.readFileSync(f));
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
    const policy = (id, name, zeroed) => ({
      id,
      revision: id === 3 ? 4 : 1,
      spec: {
        name,
        description: "",
        mode: "observe",
        flood_enabled: false,
        bot_enabled: false,
        block_empty_user_agent: false,
        requests_per_second: 20,
        burst: 60,
        site_requests_per_second: 1000,
        site_burst: 2000,
        groups: [],
        community_mitigations: { enabled: false, mode: "observe", rules: [] },
        client_risk: {
          mode: "observe",
          weights: {
            managed_rule_hit: 2,
            scanner_path: 1,
            upstream_4xx: 1,
            challenge_failure: 8,
            rate_denial: 1,
            trap_path: zeroed ? 0 : 8,
            canary_trip: zeroed ? 0 : 100,
          },
          half_life_s: 3600,
          thresholds: { log: 11, challenge: 26, block: 51, long_block: 101 },
          block_minutes: 12,
          escalation_factor: 3,
        },
      },
      applications: [{ site_id: 1, source_cidrs: [], priority: 10000 }],
      client_risk_zero_weights_notice: zeroed,
    });
    let policies = [
      policy(1, "Legacy keep-off policy", true),
      policy(2, "Healthy policy", false),
      policy(3, "Legacy restore policy", true),
    ];
    const puts = [],
      keepOffs = [];
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const p = new URL(request.url()).pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "notice-test", csrf: "fixture" };
      if (p === "/api/status")
        json = {
          database_available: true,
          configuration_version: 1,
          management_plaintext_non_loopback: false,
        };
      if (p === "/api/sites")
        json = [{ id: 1, name: "Public app", hostnames: ["app.example.com"] }];
      if (
        p === "/api/certificates" ||
        p === "/api/acme/accounts" ||
        p === "/api/acme/jobs" ||
        p === "/api/dns/credentials" ||
        p === "/api/address-objects" ||
        p === "/api/address-groups"
      )
        json = [];
      if (p === "/api/policies" && request.method() === "GET")
        json = policies;
      if (p === "/api/policies/3" && request.method() === "PUT") {
        const body = request.postDataJSON();
        puts.push(body);
        policies = policies.map((item) =>
          item.id === 3
            ? {
                ...item,
                revision: item.revision + 1,
                spec: body.spec,
                applications: body.applications,
                client_risk_zero_weights_notice: false,
              }
            : item,
        );
        json = { id: 3 };
      }
      if (
        p === "/api/policies/1/client-risk-zero-weights/keep-off" &&
        request.method() === "POST"
      ) {
        keepOffs.push(request.postDataJSON());
        policies = policies.map((item) =>
          item.id === 1
            ? { ...item, client_risk_zero_weights_notice: false }
            : item,
        );
        json = { kept_off: true };
      }
      await route.fulfill({ status, json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#policies`);
    await page.getByRole("heading", { name: "Policies" }).waitFor();
    const notice = (id) => page.locator(`[data-client-risk-zero-notice="${id}"]`);
    assert.equal(await notice(1).count(), 1, "flagged policy shows a notice");
    assert.equal(await notice(3).count(), 1, "second flagged policy shows a notice");
    assert.equal(await notice(2).count(), 0, "healthy policy shows no notice");
    const text = await notice(1).innerText();
    assert.match(text, /Trap-path weight scores requests to decoy routes/);
    assert.match(text, /canary-trip weight scores requests carrying a planted decoy credential/);
    assert.match(text, /Both weights are 0 now/);
    assert.match(text, /Restoring sets them to 8 and 100/);
    assert.deepEqual(
      await notice(1).locator("button").allInnerTexts(),
      ["Restore defaults", "Keep them off"],
    );
    const noticeBox = await notice(1).boundingBox();
    const tableBox = await page.locator(".table-wrap").first().boundingBox();
    assert.ok(
      noticeBox && tableBox && noticeBox.y + noticeBox.height <= tableBox.y + 1,
      "notice sits apart from the policy table",
    );
    const infoPanelBox = await page
      .locator(".info-panel", { hasText: "Match the client" })
      .first()
      .boundingBox();
    assert.ok(
      infoPanelBox &&
        noticeBox &&
        noticeBox.y - (infoPanelBox.y + infoPanelBox.height) >= 20,
      "notice sits apart from the routing hint panel",
    );
    const buttonBox = await notice(1).locator("button").first().boundingBox();
    assert.ok(buttonBox && buttonBox.height >= 24, "notice buttons meet the click-target size");
    await page.screenshot({ path: path.join(artifacts, "light-1440.png") });

    // The changed page fits at 1440 and 390 px in both themes while the notice shows.
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 });
      for (const theme of ["light", "dark"]) {
        await page.evaluate(async (next) => {
          document.documentElement.dataset.theme = next;
          // Let the button colour transition finish before the screenshot.
          await new Promise((resolve) => requestAnimationFrame(resolve));
          const running = document
            .getAnimations()
            .filter((animation) => animation.playState === "running");
          await Promise.all(
            running.map((animation) =>
              animation.finished.catch(() => undefined),
            ),
          );
        }, theme);
        assert.equal(
          await notice(1).count(),
          1,
          "notice remains visible while checking layout",
        );
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth > window.innerWidth + 1,
        );
        assert.equal(overflow, false, `no overflow at ${width}px ${theme}`);
        await page.screenshot({
          path: path.join(artifacts, `${theme}-${width}.png`),
          fullPage: true,
        });
      }
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });

    // Keep them off: no policy save, same revision and weights, notice gone.
    await notice(1).getByRole("button", { name: "Keep them off", exact: true }).click();
    await notice(1).waitFor({ state: "detached" });
    assert.equal(keepOffs.length, 1);
    assert.deepEqual(keepOffs[0], { revision: 1 });
    assert.equal(puts.length, 0, "keep-off must not save the policy");
    const kept = policies.find((item) => item.id === 1);
    assert.equal(kept.revision, 1);
    assert.equal(kept.spec.client_risk.weights.trap_path, 0);
    assert.equal(kept.spec.client_risk.weights.canary_trip, 0);

    // Restore defaults: one normal policy save with the current revision.
    await notice(3).getByRole("button", { name: "Restore defaults", exact: true }).click();
    await notice(3).waitFor({ state: "detached" });
    assert.equal(puts.length, 1);
    assert.equal(puts[0].revision, 4);
    assert.equal(puts[0].spec.client_risk.weights.trap_path, 8);
    assert.equal(puts[0].spec.client_risk.weights.canary_trip, 100);
    assert.equal(puts[0].spec.client_risk.weights.challenge_failure, 8);
    assert.equal(puts[0].spec.client_risk.half_life_s, 3600);
    assert.deepEqual(puts[0].applications, [
      { site_id: 1, source_cidrs: [], priority: 10000 },
    ]);
    assert.equal(policies.find((item) => item.id === 3).revision, 5);

    assert.deepEqual(errors, [], "no page errors");
    console.log("client-risk notice UI fixture passed");
  } finally {
    await browser.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
