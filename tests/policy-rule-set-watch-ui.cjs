/* aegis-browser-suite: {"name": "rule-set-watch"} */
/* Rule set watch fixture: production bundle, stubbed API.
   Run BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/policy-rule-set-watch-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-rule-set-watch";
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
    page.on("dialog", (dialog) => {
      errors.push(`native ${dialog.type()} dialog: ${dialog.message()}`);
      dialog.dismiss();
    });
    const basePolicy = (id, name, setID) => ({
      id,
      revision: id === 1 ? 1 : 4,
      spec: {
        name,
        description: "",
        mode: "block",
        flood_enabled: false,
        bot_enabled: false,
        block_empty_user_agent: false,
        requests_per_second: 20,
        burst: 60,
        site_requests_per_second: 1000,
        site_burst: 2000,
        groups: [],
        community_mitigations: { enabled: false, mode: "observe", rules: [] },
        managed_signatures: {
          set_id: setID,
          mode: "block",
          paranoia_level: 2,
          inbound_threshold: 5,
          body_limit_bytes: 1048576,
          body_limit_action: "reject",
          argument_limit: 1000,
          response_mode: "observe",
          response_body_limit_bytes: 262144,
          response_body_limit_action: "reject",
          outbound_threshold: 4,
          excluded_rule_ids: [920100],
        },
      },
      applications: [{ site_id: 1, source_cidrs: [], priority: 10000 }],
    });
    const updateNotice = () => ({
      set_id: "owasp-crs-v4.30.0-old",
      set_name: "OWASP Core Rule Set",
      current_version: "v4.30.0",
      available_set_id: "owasp-crs-v4.32.0-new",
      available_version: "v4.32.0",
      security_fixes: true,
      curated: false,
      needs_review: false,
      switch_available: true,
    });
    const cost = { per_request_ms: 0.95, engine_memory_mib: 25 };
    const defaultWatch = () => ({
      enabled: false,
      window_minutes: 60,
      min_compared_requests: 20,
      allowed_result: "clean",
      cost,
      state: "off",
    });
    let policies = [
      {
        ...basePolicy(1, "Watch policy", "owasp-crs-v4.30.0-old"),
        rule_set_update: updateNotice(),
        rule_set_watch: defaultWatch(),
      },
      {
        ...basePolicy(2, "Kept watch policy", "owasp-crs-v4.30.0-old"),
        rule_set_update: updateNotice(),
        rule_set_watch: {
          enabled: true,
          window_minutes: 30,
          min_compared_requests: 10,
          allowed_result: "clean",
          cost,
          state: "kept",
          latest: {
            watch_id: 12,
            status: "kept",
            from_set_id: "owasp-crs-v4.30.0-old",
            from_version: "v4.30.0",
            to_set_id: "owasp-crs-v4.32.0-new",
            to_version: "v4.32.0",
            window_minutes: 30,
            min_compared_requests: 10,
            allowed_result: "clean",
            started_at: "2026-12-27T10:00:00Z",
            window_end: "2026-12-27T10:30:00Z",
            compared: 25,
            newly_blocked: 2,
            newly_allowed: 0,
            would_change: 2,
            dropped: 0,
            decision_reason: "Not switched: 2 requests would be newly blocked.",
          },
        },
      },
    ];
    const saves = [];
    let holdPath = null;
    let requestHeld = () => {};
    let releaseHeld = () => {};
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const p = new URL(request.url()).pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "watch-test", csrf: "fixture" };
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
      if (
        p === "/api/policies/1/rule-set-watch" &&
        request.method() === "PUT"
      ) {
        const body = request.postDataJSON();
        saves.push(body);
        policies = policies.map((item) =>
          item.id === 1
            ? {
                ...item,
                revision: item.revision + 1,
                rule_set_watch: body.enabled
                  ? {
                      ...defaultWatch(),
                      enabled: true,
                      window_minutes: body.window_minutes,
                      min_compared_requests: body.min_compared_requests,
                      allowed_result: body.allowed_result,
                      state: "watching",
                      comparison: "active",
                      latest: {
                        watch_id: 21,
                        status: "watching",
                        from_set_id: "owasp-crs-v4.30.0-old",
                        from_version: "v4.30.0",
                        to_set_id: "owasp-crs-v4.32.0-new",
                        to_version: "v4.32.0",
                        window_minutes: body.window_minutes,
                        min_compared_requests: body.min_compared_requests,
                        allowed_result: body.allowed_result,
                        started_at: "2026-12-27T10:00:00Z",
                        window_end: "2026-12-27T11:30:00Z",
                        compared: 4,
                        newly_blocked: 0,
                        newly_allowed: 0,
                        would_change: 0,
                        dropped: 2,
                      },
                    }
                  : { ...defaultWatch(), enabled: false, state: "stopped" },
              }
            : item,
        );
        json = policies.find((item) => item.id === 1).rule_set_watch;
      }
      if (holdPath && p === holdPath && request.method() === "GET") {
        holdPath = null;
        requestHeld();
        await new Promise((resolve) => (releaseHeld = resolve));
      }
      await route.fulfill({ status, json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#policies`);
    await page.getByRole("heading", { name: "Policies" }).waitFor();
    const watchFor = (id) => page.locator(`[data-rule-set-watch="${id}"]`);
    await watchFor(1).waitFor();
    await watchFor(2).waitFor();
    const firstText = await watchFor(1).innerText();
    assert.match(firstText, /watch a newer rule set before switching/);
    assert.match(firstText, /0\.95 ms of inspection per watched request/);
    assert.match(firstText, /25 MiB of engine memory/);
    assert.equal(
      await watchFor(1)
        .getByRole("checkbox", { name: "Watch a newer rule set before switching" })
        .isChecked(),
      false,
    );
    assert.equal(
      await watchFor(1).locator('input[name="rule-set-watch-window"]').inputValue(),
      "60",
    );
    assert.equal(
      await watchFor(1).locator('input[name="rule-set-watch-min"]').inputValue(),
      "20",
    );
    const secondText = await watchFor(2).innerText();
    assert.match(secondText, /did not switch to v4\.32\.0/);
    assert.match(secondText, /2 requests would be newly blocked/);
    assert.match(secondText, /Automatic switching is paused/);
    await page.screenshot({ path: path.join(artifacts, "light-1440.png") });
    const card = await watchFor(1).evaluate((el) => {
      const box = el.getBoundingClientRect();
      const inner = el.firstElementChild.getBoundingClientRect();
      const small = el.querySelector("small").getBoundingClientRect();
      const actions = el.querySelector(".row-actions").getBoundingClientRect();
      const fields = [...el.querySelectorAll(".form-grid > .field-group")].map(
        (field) => field.getBoundingClientRect(),
      );
      return {
        cardWidth: box.width,
        innerWidth: inner.width,
        actionGap: actions.top - small.bottom,
        fieldLefts: fields.map((f) => Math.round(f.left)),
      };
    });
    assert.ok(
      card.cardWidth - card.innerWidth <= 40,
      `watch notice inner column ${card.innerWidth} of ${card.cardWidth}px card`,
    );
    assert.ok(
      card.actionGap >= 12,
      `watch notice action gap ${card.actionGap}px, want at least 12px`,
    );
    assert.equal(new Set(card.fieldLefts).size, 3, "three watch fields side by side");
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 });
      for (const theme of ["light", "dark"]) {
        await page.evaluate(async (next) => {
          document.documentElement.dataset.theme = next;
          await new Promise((resolve) => requestAnimationFrame(resolve));
          // Let the 150 ms colour transitions finish so the capture shows the
          // settled theme, not buttons frozen mid-transition.
          await new Promise((resolve) => setTimeout(resolve, 250));
        }, theme);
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
    await page.setViewportSize({ width: 390, height: 900 });
    const narrowLefts = await watchFor(1).evaluate((el) =>
      [...el.querySelectorAll(".form-grid > .field-group")].map((field) =>
        Math.round(field.getBoundingClientRect().left),
      ),
    );
    assert.equal(new Set(narrowLefts).size, 1, "three watch fields stack at 390px");
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });
    // The page re-renders on each background poll; typed values stay. Hold a
    // poll response so the edits land while the render is awaiting it: the
    // page must read the form after every response, not before. Hold the
    // policy list first, then a section response beside it.
    const editWhileHeld = async (heldPath, edits, want) => {
      holdPath = heldPath;
      await new Promise((resolve) => (requestHeld = resolve));
      await edits();
      await page.evaluate(() => {
        const box = document.querySelector('[data-rule-set-watch="1"]');
        if (box) box.dataset.passMarker = "before";
      });
      releaseHeld();
      await page.waitForFunction(
        (expected) => {
          const box = document.querySelector('[data-rule-set-watch="1"]');
          return (
            box &&
            box.dataset.passMarker !== "before" &&
            box.querySelector('input[name="rule-set-watch-window"]')?.value ===
              expected.window &&
            box.querySelector('input[name="rule-set-watch-min"]')?.value ===
              expected.min &&
            box.querySelector('select[name="rule-set-watch-result"]')?.value ===
              expected.result
          );
        },
        want,
        { timeout: 10000 },
      );
    };
    const fillDraft = async (window, min, result) => {
      await watchFor(1)
        .getByRole("checkbox", { name: "Watch a newer rule set before switching" })
        .check();
      await watchFor(1)
        .locator('input[name="rule-set-watch-window"]')
        .fill(window);
      await watchFor(1).locator('input[name="rule-set-watch-min"]').fill(min);
      await watchFor(1)
        .locator('select[name="rule-set-watch-result"]')
        .selectOption(result);
    };
    await editWhileHeld(
      "/api/policies",
      () => fillDraft("90", "5", "exact"),
      { window: "90", min: "5", result: "exact" },
    );
    await editWhileHeld(
      "/api/temporary-blocks",
      () =>
        watchFor(1)
          .locator('input[name="rule-set-watch-window"]')
          .fill("120"),
      { window: "120", min: "5", result: "exact" },
    );
    await watchFor(1)
      .locator('input[name="rule-set-watch-window"]')
      .fill("90");
    assert.equal(
      await watchFor(1).locator('input[name="rule-set-watch-window"]').inputValue(),
      "90",
    );
    assert.equal(
      await watchFor(1).locator('input[name="rule-set-watch-min"]').inputValue(),
      "5",
    );
    assert.equal(
      await watchFor(1).locator('select[name="rule-set-watch-result"]').inputValue(),
      "exact",
    );
    await watchFor(1)
      .getByRole("button", { name: "Save watch setting", exact: true })
      .click();
    await page.getByText(/watching v4\.32\.0 beside v4\.30\.0/).waitFor();
    assert.equal(saves.length, 1);
    assert.deepEqual(saves[0], {
      revision: 1,
      enabled: true,
      window_minutes: 90,
      min_compared_requests: 5,
      allowed_result: "exact",
    });
    const watchingText = await watchFor(1).innerText();
    assert.match(watchingText, /Compared 4 requests: 0 would be newly blocked and 0 blocked today would get through/);
    assert.match(watchingText, /2 comparisons were dropped before they could be counted/);
    await watchFor(1)
      .getByRole("checkbox", { name: "Watch a newer rule set before switching" })
      .uncheck();
    await watchFor(1)
      .getByRole("button", { name: "Save watch setting", exact: true })
      .click();
    await page.getByText("Rule set watch stopped.").waitFor();
    assert.equal(saves.length, 2);
    assert.equal(saves[1].enabled, false);
    assert.equal(saves[1].revision, 2);
    assert.deepEqual(errors, [], "no page errors");
    console.log("rule set watch UI fixture passed");
  } finally {
    await browser.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
