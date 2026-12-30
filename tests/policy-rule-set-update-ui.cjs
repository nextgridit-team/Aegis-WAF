/* aegis-browser-suite: {"name": "rule-set-update"} */
/* Policy rule set update fixture: production bundle, stubbed API.
   Run BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/policy-rule-set-update-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-rule-set-update";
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
      revision: 1,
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
    const updateNotice = (curated) => ({
      set_id: curated ? "curated-old" : "owasp-crs-v4.30.0-old",
      set_name: curated ? "Old curated" : "OWASP Core Rule Set",
      current_version: "v4.30.0",
      available_set_id: "owasp-crs-v4.32.0-new",
      available_version: "v4.32.0",
      security_fixes: true,
      curated,
      needs_review: curated,
      review_reason: curated
        ? "Curated sets need a review of their selected detections against the new source before switching; create an updated curated set and select it in the policy."
        : undefined,
      switch_available: !curated,
    });
    let policies = [
      {
        ...basePolicy(1, "Older CRS policy", "owasp-crs-v4.30.0-old"),
        rule_set_update: updateNotice(false),
      },
      {
        ...basePolicy(2, "Curated old policy", "curated-old"),
        rule_set_update: updateNotice(true),
      },
    ];
    const switches = [],
      rollbacks = [];
    const preview = {
      policy_id: 1,
      revision: 1,
      current: {
        set_id: "owasp-crs-v4.30.0-old",
        name: "OWASP Core Rule Set",
        version: "v4.30.0",
        curated: false,
      },
      available: {
        set_id: "owasp-crs-v4.32.0-new",
        name: "OWASP Core Rule Set",
        version: "v4.32.0",
        curated: false,
      },
      notice: true,
      security_fixes: true,
      switch_available: true,
      needs_review: false,
      incompatible_exclusions: [
        { rule_id: 942999 },
        { rule_id: 942998, path_prefix: "/old", parameters: ["q"] },
        { category: "OLD TEST", path_prefix: "/old" },
      ],
      recorded_traffic: {
        lookback_minutes: 60,
        covered_applications: 1,
        sampled_requests: 2,
        sample_truncated: false,
        evaluated_requests: 1,
        newly_blocked: 0,
        newly_unblocked: 1,
        unknown_requests: 1,
        unknown_path_not_recorded: 1,
        warnings: [
          "Recorded requests are re-evaluated from metadata and opt-in captured fields only.",
        ],
      },
    };
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const p = new URL(request.url()).pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "rule-set-test", csrf: "fixture" };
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
      if (p === "/api/policies/1/rule-set-update") json = preview;
      if (
        p === "/api/policies/1/rule-set/switch" &&
        request.method() === "POST"
      ) {
        switches.push(request.postDataJSON());
        policies = policies.map((item) =>
          item.id === 1
            ? {
                ...item,
                revision: 2,
                spec: {
                  ...item.spec,
                  managed_signatures: {
                    ...item.spec.managed_signatures,
                    set_id: "owasp-crs-v4.32.0-new",
                  },
                },
                rule_set_update: undefined,
                rule_set_rollback: {
                  switch_id: 7,
                  from_set_id: "owasp-crs-v4.30.0-old",
                  from_version: "v4.30.0",
                  to_set_id: "owasp-crs-v4.32.0-new",
                  to_version: "v4.32.0",
                },
              }
            : item,
        );
        json = {
          id: 1,
          revision: 2,
          switched: true,
          set_id: "owasp-crs-v4.32.0-new",
          version: "v4.32.0",
          dropped_exclusions: [
            { rule_id: 942999 },
            { rule_id: 942998, path_prefix: "/old", parameters: ["q"] },
            { category: "OLD TEST", path_prefix: "/old" },
          ],
        };
      }
      if (
        p === "/api/policies/1/rule-set/rollback" &&
        request.method() === "POST"
      ) {
        rollbacks.push(request.postDataJSON());
        policies = policies.map((item) =>
          item.id === 1
            ? {
                ...item,
                revision: 3,
                spec: {
                  ...item.spec,
                  managed_signatures: {
                    ...item.spec.managed_signatures,
                    set_id: "owasp-crs-v4.30.0-old",
                  },
                },
                rule_set_update: updateNotice(false),
                rule_set_rollback: undefined,
              }
            : item,
        );
        json = {
          id: 1,
          revision: 3,
          rolled_back: true,
          set_id: "owasp-crs-v4.30.0-old",
          version: "v4.30.0",
        };
      }
      await route.fulfill({ status, json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#policies`);
    await page.getByRole("heading", { name: "Policies" }).waitFor();
    const updateNoticeFor = (id) =>
      page.locator(`[data-rule-set-update-notice="${id}"]`);
    assert.equal(await updateNoticeFor(1).count(), 1);
    assert.equal(await updateNoticeFor(2).count(), 1);
    const text = await updateNoticeFor(1).innerText();
    assert.match(text, /uses older rule set v4\.30\.0/);
    assert.match(text, /Bundled set is v4\.32\.0/);
    assert.match(text, /includes security fixes/);
    assert.deepEqual(
      await updateNoticeFor(1).locator("button").allInnerTexts(),
      ["Review switch"],
    );
    assert.equal(
      await updateNoticeFor(2)
        .getByRole("button", { name: "Review switch" })
        .count(),
      0,
      "curated notice offers no automatic switch",
    );
    assert.match(await updateNoticeFor(2).innerText(), /Curated sets need a review/);
    await page.screenshot({ path: path.join(artifacts, "light-1440.png") });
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
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });
    await updateNoticeFor(1)
      .getByRole("button", { name: "Review switch", exact: true })
      .click();
    await page.getByText("Exclusions that no longer fit v4.32.0").waitFor();
    const dialogText = await page.locator("dialog[open]").innerText();
    assert.match(dialogText, /#942999/);
    assert.match(dialogText, /#942998 on \/old \(q\)/);
    assert.match(dialogText, /OLD TEST on \/old/);
    assert.match(
      dialogText,
      /1 of 2 recorded requests in the last 60 minutes were re-evaluated for 1 application: 0 newly blocked, 1 newly allowed, 1 unknown/,
    );
    assert.match(
      dialogText,
      /Recorded requests are re-evaluated from metadata and opt-in captured fields only/,
    );
    assert.ok(
      dialogText.indexOf("Exclusions that no longer fit") <
        dialogText.indexOf("Recorded traffic"),
      "exclusions that no longer fit are shown first",
    );
    await page.screenshot({ path: path.join(artifacts, "review-dialog.png") });
    await page
      .getByRole("button", { name: "Switch to v4.32.0", exact: true })
      .click();
    await updateNoticeFor(1).waitFor({ state: "detached" });
    assert.equal(switches.length, 1);
    assert.deepEqual(switches[0], { revision: 1 });
    const rollbackNotice = page.locator('[data-rule-set-rollback-notice="1"]');
    await rollbackNotice.waitFor();
    assert.match(await rollbackNotice.innerText(), /switched from v4\.30\.0 to v4\.32\.0/);
    await rollbackNotice
      .getByRole("button", { name: "Return to v4.30.0", exact: true })
      .click();
    const returnDialog = page.getByRole("dialog", { name: "Return to v4.30.0" });
    await returnDialog.getByRole("heading", { name: "Return to v4.30.0" }).waitFor();
    await returnDialog
      .getByRole("button", { name: "Return to v4.30.0", exact: true })
      .click();
    await updateNoticeFor(1).waitFor();
    assert.equal(rollbacks.length, 1);
    assert.deepEqual(rollbacks[0], { revision: 2 });
    assert.equal(await rollbackNotice.count(), 0);
    assert.deepEqual(errors, [], "no page errors");
    console.log("rule set update UI fixture passed");
  } finally {
    await browser.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
