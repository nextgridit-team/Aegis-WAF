/* aegis-browser-suite: {"name": "policy-community-selection"} */
/* Community selection notice and Recommended offer fixture: production bundle,
   stubbed API.
   Run BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/policy-community-selection-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-community-selection";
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
    const rule = (id, name) => ({
      rule_id: id,
      spec: { name },
      feed: { entry_id: name.toLowerCase().replaceAll(" ", "-"), revision: 1 },
    });
    const policy = (id, name, community, extra) => ({
      id,
      revision: id === 4 ? 3 : 1,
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
        community_mitigations: community,
      },
      applications: [{ site_id: 1, source_cidrs: [], priority: 10000 }],
      ...extra,
    });
    const offerRules = [
      { rule_id: 21, entry_id: "rule-beta", name: "Rule Beta" },
      { rule_id: 22, entry_id: "rule-gamma", name: "Rule Gamma" },
    ];
    const summaryOffer = {
      recommended_count: 1,
      rules_that_would_go_count: 2,
    };
    const fullOffer = {
      current: "all",
      recommended: "recommended",
      ...summaryOffer,
      rules_that_would_go: offerRules,
      preview: { available: true, query: "community_selection=recommended" },
    };
    const offer = summaryOffer;
    let policies = [
      policy(
        1,
        "Moved keep policy",
        {
          enabled: true,
          mode: "inherit",
          update_mode: "follow",
          selection: "recommended",
          rules: [rule(11, "Rule Alpha"), rule(12, "Rule Beta")],
        },
        { community_selection_notice: true },
      ),
      policy(
        2,
        "Offered policy",
        {
          enabled: true,
          mode: "inherit",
          update_mode: "follow",
          selection: "all",
          rules: [rule(11, "Rule Alpha"), rule(21, "Rule Beta")],
        },
        { community_selection_offer: offer },
      ),
      policy(3, "Healthy policy", { enabled: false, mode: "inherit", rules: [] }),
      policy(
        4,
        "Moved restore policy",
        {
          enabled: true,
          mode: "inherit",
          update_mode: "follow",
          selection: "recommended",
          rules: [rule(11, "Rule Alpha"), rule(12, "Rule Beta")],
        },
        { community_selection_notice: true },
      ),
    ];
    const puts = [],
      keeps = [],
      previews = [],
      fullReads = [];
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const p = url.pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "community-test", csrf: "fixture" };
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
      if (p === "/api/rule-catalog") {
        assert.equal(url.searchParams.get("summary"), "true");
        json = [
          { id: 11, official: true, retired: false },
          { id: 12, official: true, retired: false },
          { id: 13, official: true, retired: false },
          { id: 90, official: true, retired: true },
        ];
      }
      if (p === "/api/policies" && request.method() === "GET")
        json = policies;
      if (p === "/api/policies/2" && request.method() === "GET") {
        fullReads.push(p);
        json = { ...policies.find((item) => item.id === 2), community_selection_offer: fullOffer };
      }
      if (p === "/api/policies/2/rule-set-update") {
        assert.equal(url.searchParams.get("community_selection"), "recommended");
        previews.push(url.search);
        json = {
          policy_id: 2,
          revision: 1,
          community_selection: "recommended",
          incompatible_exclusions: [],
          recorded_traffic: {
            lookback_minutes: 60,
            covered_applications: 1,
            sampled_requests: 0,
            sample_truncated: false,
            evaluated_requests: 0,
            newly_blocked: 0,
            newly_unblocked: 0,
            unknown_requests: 0,
            unknown_path_not_recorded: 0,
            warnings: ["Recorded requests are re-evaluated from metadata."],
          },
        };
      }
      if (p === "/api/policies/1/community-selection-notice/keep-recommended") {
        keeps.push(request.postDataJSON());
        policies = policies.map((item) =>
          item.id === 1
            ? { ...item, community_selection_notice: false }
            : item,
        );
        json = { kept_recommended: true };
      }
      if (p.startsWith("/api/policies/") && request.method() === "PUT") {
        const id = Number(p.split("/").pop());
        const body = request.postDataJSON();
        puts.push({ id, body });
        policies = policies.map((item) =>
          item.id === id
            ? {
                ...item,
                revision: item.revision + 1,
                spec: body.spec,
                applications: body.applications,
                community_selection_notice: false,
                community_selection_offer: undefined,
              }
            : item,
        );
        json = { id };
      }
      await route.fulfill({ status, json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#policies`);
    await page.getByRole("heading", { name: "Policies" }).waitFor();
    const notice = (id) =>
      page.locator(`[data-community-selection-notice="${id}"]`);
    const offerBox = (id) =>
      page.locator(`[data-community-selection-offer="${id}"]`);
    assert.equal(await notice(1).count(), 1, "moved policy shows the notice");
    assert.equal(await notice(4).count(), 1, "second moved policy shows a notice");
    assert.equal(await notice(3).count(), 0, "healthy policy shows no notice");
    assert.equal(await offerBox(2).count(), 1, "policy on All available shows the offer");
    assert.equal(await offerBox(1).count(), 0, "Recommended policy shows no offer");
    const noticeText = await notice(1).innerText();
    assert.match(noticeText, /community rules moved to Recommended/);
    assert.deepEqual(await notice(1).locator("button").allInnerTexts(), [
      "Use All available",
      "Keep recommended",
    ]);
    const offerText = await offerBox(2).innerText();
    assert.match(offerText, /Recommended \(1\) removes 2 rules from this policy/);
    assert.deepEqual(await offerBox(2).locator("button").allInnerTexts(), [
      "Show rules that would go",
      "Preview effect",
      "Use Recommended",
    ]);
    await offerBox(2)
      .getByRole("button", { name: "Show rules that would go", exact: true })
      .click();
    await page
      .locator('[data-community-offer-rules="2"]')
      .getByText("Rule Beta, Rule Gamma")
      .waitFor();
    assert.equal(fullReads.length, 1, "opening the offer rules reads get_policy");
    await page.screenshot({ path: path.join(artifacts, "light-1440.png") });

    // The changed page fits at 1440 and 390 px in both themes.
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 });
      for (const theme of ["light", "dark"]) {
        await page.evaluate(async (next) => {
          document.documentElement.dataset.theme = next;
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
        assert.equal(await notice(1).count(), 1, "notice remains visible");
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

    // Keep recommended: dismiss only, no policy save, same revision.
    await notice(1)
      .getByRole("button", { name: "Keep recommended", exact: true })
      .click();
    await notice(1).waitFor({ state: "detached" });
    assert.equal(keeps.length, 1);
    assert.deepEqual(keeps[0], { revision: 1 });
    assert.equal(puts.length, 0, "keep recommended must not save the policy");
    assert.equal(policies.find((item) => item.id === 1).revision, 1);

    // Use All available: the normal policy save with the current revision and
    // every active official rule.
    await notice(4)
      .getByRole("button", { name: "Use All available", exact: true })
      .click();
    await notice(4).waitFor({ state: "detached" });
    assert.equal(puts.length, 1);
    assert.equal(puts[0].id, 4);
    assert.equal(puts[0].body.revision, 3);
    assert.equal(puts[0].body.spec.community_mitigations.selection, "all");
    assert.deepEqual(puts[0].body.spec.community_mitigations.rule_ids, [
      11, 12, 13,
    ]);

    // Preview effect: the existing endpoint with the offered query, then Use
    // Recommended through the ordinary policy save from the dialog.
    await offerBox(2)
      .getByRole("button", { name: "Preview effect", exact: true })
      .click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    assert.equal(previews.length, 1);
    assert.match(await dialog.innerText(), /Recorded traffic/);
    assert.match(await dialog.innerText(), /No recorded requests in the last 60 minutes/);
    await dialog
      .getByRole("button", { name: "Use Recommended", exact: true })
      .click();
    await dialog.waitFor({ state: "detached" });
    await offerBox(2).waitFor({ state: "detached" });
    assert.equal(puts.length, 2);
    assert.equal(puts[1].id, 2);
    assert.equal(puts[1].body.spec.community_mitigations.selection, "recommended");

    assert.deepEqual(errors, [], "no page errors");
    console.log("policy community selection UI fixture passed");
  } finally {
    await browser.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
