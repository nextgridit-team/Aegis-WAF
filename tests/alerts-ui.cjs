/* aegis-browser-suite: {"name": "alerts"} */
const { chromium } = require("playwright");
const alertRuleLabels = require("./alert-rule-labels.cjs");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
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
    res.end(fs.readFileSync(f));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({
        viewport: { width: 1440, height: 1000 },
      }),
      errors = [],
      created = [],
      edits = [],
      offer = { open: true, created: 0, dismissed: 0 },
      certificateOffer = { open: false, created: 0, dismissed: 0 },
      defaultRule = {
        id: 3,
        revision: 0,
        name: "Unusual blocked requests",
        enabled: true,
        kind: "blocked_volume",
        site_id: 0,
        threshold: 4,
        window_minutes: 5,
        cooldown_minutes: 15,
        channel_ids: [],
      },
      rules = [
        {
          id: 1,
          revision: 1,
          name: "Fixture blocks",
          enabled: true,
          kind: "blocked_volume",
          site_id: 0,
          threshold: 10,
          window_minutes: 5,
          cooldown_minutes: 15,
          channel_ids: [4],
        },
        {
          id: 6,
          revision: 2,
          name: "Fixed certificate days",
          enabled: true,
          kind: "certificate_expiry",
          site_id: 0,
          threshold: 14,
          window_minutes: 5,
          cooldown_minutes: 60,
          channel_ids: [],
        },
        {
          id: 7,
          revision: 1,
          name: "Scheduled certificate expiry",
          enabled: true,
          kind: "certificate_expiry",
          site_id: 0,
          threshold: 14,
          window_minutes: 5,
          cooldown_minutes: 60,
          follows_renewal: true,
          channel_ids: [],
        },
      ],
      inbox = [
        {
          id: 7,
          rule_id: 1,
          at: "2026-11-16T12:00:00Z",
          kind: "inspection_saturation",
          site_id: 0,
          title: "Inspection pool exhausted",
          count: 64,
          window_start: "2026-11-16T11:55:00Z",
          window_end: "2026-11-16T12:00:00Z",
          acknowledged_at: null,
          acknowledged_by: "",
        },
        {
          id: 8,
          rule_id: 2,
          at: "2026-11-16T12:05:00Z",
          kind: "feed_stale",
          site_id: 0,
          title: "Stale rule feeds",
          details: "Stale CRS feed: last success 2 hours ago",
          count: 1,
          window_start: "2026-11-16T12:00:00Z",
          window_end: "2026-11-16T12:05:00Z",
          acknowledged_at: null,
          acknowledged_by: "",
        },
        {
          id: 9,
          rule_id: 3,
          at: "2026-11-16T12:10:00Z",
          kind: "storage_pressure",
          severity: "warning",
          site_id: 0,
          title: "Database volume",
          details:
            "database volume 85.0% in use (warning threshold 80%); 300.0 MiB free of 2.0 GiB",
          count: 85,
          window_start: "2026-11-16T12:10:00Z",
          window_end: "2026-11-16T12:10:00Z",
          acknowledged_at: null,
          acknowledged_by: "",
          cleared_at: "2026-11-16T13:00:00Z",
        },
      ];
    page.on("pageerror", (e) => errors.push(e.message));
    const channel = {
      id: 4,
      name: "Fixture receiver",
      provider: "automation",
      enabled: true,
      revision: 0,
      has_config: true,
    };
    await page.route("**/api/**", async (route) => {
      const req = route.request(),
        p = new URL(req.url()).pathname;
      let json = [];
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "test", csrf: "fixture" };
      if (p === "/api/status")
        json = { database_available: true, configuration_version: 1 };
      if (p === "/api/notification-channels") json = [channel];
      if (p === "/api/alert-rules") {
        if (req.method() === "POST") {
          const body = req.postDataJSON();
          created.push(body);
          rules.push({
            id: 2,
            revision: 1,
            name: body.name,
            enabled: body.enabled,
            kind: body.kind,
            site_id: body.site_id,
            threshold: body.threshold,
            critical_threshold: body.critical_threshold,
            window_minutes: body.window_minutes,
            cooldown_minutes: body.cooldown_minutes,
            channel_ids: body.channel_ids,
          });
          json = { id: 2 };
        } else json = rules;
      }
      if (p.startsWith("/api/alert-rules/") && req.method() === "PUT") {
        const id = Number(p.split("/").pop());
        const body = req.postDataJSON();
        edits.push({ id, body });
        const index = rules.findIndex((r) => r.id === id);
        if (index >= 0) rules[index] = { ...rules[index], ...body };
        json = { ...body };
      }
      if (p === "/api/alerts") json = inbox;
      if (p === "/api/alert-setup")
        json = {
          default_rule_offer: offer.open,
          default_rule: defaultRule,
          certificate_rules_offer: certificateOffer.open,
          certificate_rules: [],
        };
      if (p === "/api/alert-setup/default-rule" && req.method() === "POST") {
        offer.created++;
        offer.open = false;
        rules.push({ ...defaultRule, id: 3, revision: 1 });
        json = { id: 3 };
      }
      if (p === "/api/alert-setup/default-rule/dismiss" && req.method() === "POST") {
        offer.dismissed++;
        offer.open = false;
        json = { dismissed: true };
      }
      if (
        p === "/api/alert-setup/certificate-rules" &&
        req.method() === "POST"
      ) {
        certificateOffer.created++;
        certificateOffer.open = false;
        json = { ids: [4, 5] };
      }
      if (
        p === "/api/alert-setup/certificate-rules/dismiss" &&
        req.method() === "POST"
      ) {
        certificateOffer.dismissed++;
        certificateOffer.open = false;
        json = { dismissed: true };
      }
      if (p === "/api/alert-deliveries") json = [];
      if (p === "/api/sites") json = [];
      await route.fulfill({ json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#alerts`);
    await page.getByRole("heading", { name: "Alerts", exact: true }).waitFor();
    // The existing-installation offer explains inbox-only alerts, dismisses
    // for good and can also create the default rule in one click.
    const banner = page.locator("[data-alert-rule-offer]");
    await banner.getByText("No alert rule is set up yet").waitFor();
    await banner
      .getByText("Without a destination, alerts only appear in this inbox and nobody is notified.")
      .waitFor();
    await page.getByRole("button", { name: "Dismiss", exact: true }).click();
    await banner.waitFor({ state: "detached" });
    assert.equal(offer.dismissed, 1);
    offer.open = true;
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await banner.waitFor();
    await page
      .getByRole("button", { name: "Create alert rule", exact: true })
      .click();
    await banner.waitFor({ state: "detached" });
    assert.equal(offer.created, 1);
    // The inbox renders the saturation trigger with its human label.
    await page
      .locator("tbody tr")
      .filter({ hasText: "Inspection pool exhausted" })
      .getByText("Signature inspection saturation")
      .waitFor();
    await page.getByRole("link", { name: "Trigger rules", exact: true }).click();
    // A rule without a destination says plainly that nobody is notified.
    await page
      .locator("[data-alert-no-destination]")
      .getByText("No destination is set")
      .waitFor();
    await page
      .locator("tbody tr")
      .filter({ hasText: "Unusual blocked requests" })
      .getByText("No destination — nobody is notified")
      .waitFor();
    // The renewal-schedule option belongs to certificate rules only and an
    // untouched save of a fixed-day rule leaves it out of the request body.
    const ruleDialog = page.getByRole("dialog");
    await page
      .locator("tbody tr")
      .filter({ hasText: "Fixture blocks" })
      .getByRole("button", { name: "Edit", exact: true })
      .click();
    await ruleDialog.waitFor();
    assert.equal(
      await ruleDialog.locator('input[name="follows_renewal"]').isVisible(),
      false,
    );
    await ruleDialog
      .getByRole("button", { name: "Save alert rule", exact: true })
      .click();
    await ruleDialog.waitFor({ state: "detached" });
    assert.equal(edits.length, 1);
    assert.equal(edits[0].id, 1);
    assert.equal("follows_renewal" in edits[0].body, false);
    await page
      .locator("tbody tr")
      .filter({ hasText: "Fixed certificate days" })
      .getByRole("button", { name: "Edit", exact: true })
      .click();
    await ruleDialog.waitFor();
    const renewalBox = ruleDialog.locator('input[name="follows_renewal"]');
    assert.equal(await renewalBox.isVisible(), true);
    assert.equal(await renewalBox.isChecked(), false);
    await ruleDialog
      .getByRole("button", { name: "Save alert rule", exact: true })
      .click();
    await ruleDialog.waitFor({ state: "detached" });
    assert.equal(edits.length, 2);
    assert.equal(edits[1].id, 6);
    assert.equal(edits[1].body.kind, "certificate_expiry");
    assert.equal(edits[1].body.threshold, 14);
    assert.equal("follows_renewal" in edits[1].body, false);
    await page
      .locator("tbody tr")
      .filter({ hasText: "Scheduled certificate expiry" })
      .getByRole("button", { name: "Edit", exact: true })
      .click();
    await ruleDialog.waitFor();
    assert.equal(await renewalBox.isChecked(), true);
    await ruleDialog
      .getByRole("button", { name: "Save alert rule", exact: true })
      .click();
    await ruleDialog.waitFor({ state: "detached" });
    assert.equal(edits.length, 3);
    assert.equal(edits[2].id, 7);
    assert.equal(edits[2].body.follows_renewal, true);
    await page
      .getByRole("button", { name: "Add alert rule", exact: true })
      .click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    // The editor offers the saturation trigger and explains its meaning.
    await dialog
      .getByLabel("Trigger", { exact: true })
      .selectOption("inspection_saturation");
    await dialog.getByText(/fail-open/).waitFor();
    await dialog.getByText(/503/).waitFor();
    await dialog.getByLabel("Name", { exact: true }).fill("Pool exhausted");
    await dialog.getByLabel("Fixture receiver", { exact: true }).check();
    await dialog
      .getByRole("button", { name: "Save alert rule", exact: true })
      .click();
    await dialog.waitFor({ state: "detached" });
    assert.equal(created.length, 1);
    assert.equal(created[0].kind, "inspection_saturation");
    assert.equal(created[0].name, "Pool exhausted");
    assert.deepEqual(created[0].channel_ids, [4]);
    assert.ok(created[0].enabled);
    // The rules table labels the new trigger for operators.
    await page
      .locator("tbody tr")
      .filter({ hasText: "Pool exhausted" })
      .getByText("Signature inspection saturation")
      .waitFor();
    // The feed-stale trigger is offered with hour-scale threshold semantics:
    // inbox label, detail reason and the feeds named in the alert.
    await page.getByRole("link", { name: /^Inbox ·/ }).click();
    await page
      .locator("tbody tr")
      .filter({ hasText: "Stale rule feeds" })
      .getByText("Rule feed staleness or sync failure")
      .waitFor();
    await page
      .locator("tbody tr")
      .filter({ hasText: "Stale rule feeds" })
      .getByRole("button", { name: "Details", exact: true })
      .click();
    const detail = page.getByRole("dialog");
    await detail.waitFor();
    await detail.getByText("Rule feed staleness or sync failure").waitFor();
    await detail
      .getByText("Stale CRS feed: last success 2 hours ago")
      .waitFor();
    await detail
      .getByRole("button", { name: "Close dialog" })
      .click();
    await detail.waitFor({ state: "detached" });
    await page.getByRole("link", { name: "Trigger rules", exact: true }).click();
    await page
      .getByRole("button", { name: "Add alert rule", exact: true })
      .click();
    await dialog.waitFor();
    await dialog
      .getByLabel("Trigger", { exact: true })
      .selectOption("feed_stale");
    await dialog.getByLabel(/hours for feed staleness/).waitFor();
    // The browser suite fills this field through the same shared pattern.
    await dialog.getByLabel(alertRuleLabels.threshold).waitFor();
    await dialog.getByText(/threshold hours \(1–2160\)/).waitFor();
    await dialog.getByLabel("Name", { exact: true }).fill("Feeds stale");
    await dialog.getByLabel(/hours for feed staleness/).fill("48");
    await dialog.getByLabel("Fixture receiver", { exact: true }).check();
    await dialog
      .getByRole("button", { name: "Save alert rule", exact: true })
      .click();
    await dialog.waitFor({ state: "detached" });
    assert.equal(created.length, 2);
    assert.equal(created[1].kind, "feed_stale");
    assert.equal(created[1].threshold, 48);
    // The rules table renders the threshold in hours for feed staleness.
    await page
      .locator("tbody tr")
      .filter({ hasText: "Feeds stale" })
      .getByText("48 hours")
      .waitFor();
    // The storage pressure trigger defaults to warning 80 and critical 90 and
    // sends both thresholds; the rules table names the percent unit.
    await page
      .getByRole("button", { name: "Add alert rule", exact: true })
      .click();
    await dialog.waitFor();
    await dialog
      .getByLabel("Trigger", { exact: true })
      .selectOption("storage_pressure");
    assert.equal(
      await dialog
        .getByLabel(/percent for storage pressure/)
        .inputValue(),
      "80",
    );
    assert.equal(
      await dialog.getByLabel(/Critical threshold/).inputValue(),
      "90",
    );
    await dialog.getByLabel("Name", { exact: true }).fill("Database volume");
    await dialog.getByLabel("Fixture receiver", { exact: true }).check();
    await dialog
      .getByRole("button", { name: "Save alert rule", exact: true })
      .click();
    await dialog.waitFor({ state: "detached" });
    assert.equal(created.length, 3);
    assert.equal(created[2].kind, "storage_pressure");
    assert.equal(created[2].threshold, 80);
    assert.equal(created[2].critical_threshold, 90);
    await page
      .locator("tbody tr")
      .filter({ hasText: "Database volume" })
      .getByText("80% (critical 90%)")
      .waitFor();
    // A cleared storage alert shows its cleared time in the inbox and details.
    await page.getByRole("link", { name: /^Inbox ·/ }).click();
    await page
      .locator("tbody tr")
      .filter({ hasText: "Database volume" })
      .getByText("Database storage pressure")
      .waitFor();
    await page
      .locator("tbody tr")
      .filter({ hasText: "Database volume" })
      .getByText("Cleared", { exact: false })
      .waitFor();
    await page
      .locator("tbody tr")
      .filter({ hasText: "Database volume" })
      .getByRole("button", { name: "Details", exact: true })
      .click();
    const storageDetail = page.getByRole("dialog");
    await storageDetail.waitFor();
    await storageDetail.getByText("(warning)").waitFor();
    await storageDetail.getByText("Cleared").waitFor();
    await storageDetail
      .getByRole("button", { name: "Close dialog" })
      .click();
    await storageDetail.waitFor({ state: "detached" });
    // Existing installations are offered the certificate alert rules once.
    // The fixture changes outside the app: reload for a fresh read store.
    certificateOffer.open = true;
    await page.reload();
    await page
      .getByRole("heading", { name: "Alerts", exact: true })
      .waitFor();
    const certBanner = page.locator("[data-alert-certificate-offer]");
    await certBanner
      .getByText("Certificate alert rules are available")
      .waitFor();
    await certBanner.getByText(/nobody is notified/).waitFor();
    await certBanner
      .getByRole("button", { name: "Dismiss", exact: true })
      .click();
    await certBanner.waitFor({ state: "detached" });
    assert.equal(certificateOffer.dismissed, 1);
    certificateOffer.open = true;
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await certBanner.waitFor();
    await certBanner
      .getByRole("button", { name: "Create certificate rules", exact: true })
      .click();
    await certBanner.waitFor({ state: "detached" });
    assert.equal(certificateOffer.created, 1);
    // A new certificate rule shows the renewal-schedule option and opts into
    // following the renewal schedule by default.
    await page.getByRole("link", { name: "Trigger rules", exact: true }).click();
    await page
      .getByRole("button", { name: "Add alert rule", exact: true })
      .click();
    await ruleDialog.waitFor();
    assert.equal(
      await ruleDialog.locator('input[name="follows_renewal"]').isVisible(),
      false,
    );
    await ruleDialog
      .getByLabel("Trigger", { exact: true })
      .selectOption("certificate_expiry");
    const newRenewalBox = ruleDialog.locator('input[name="follows_renewal"]');
    assert.equal(await newRenewalBox.isVisible(), true);
    assert.equal(await newRenewalBox.isChecked(), true);
    await ruleDialog.getByLabel("Name", { exact: true }).fill("Certificate watch");
    await ruleDialog
      .getByRole("button", { name: "Save alert rule", exact: true })
      .click();
    await ruleDialog.waitFor({ state: "detached" });
    assert.equal(created.length, 4);
    assert.equal(created[3].kind, "certificate_expiry");
    assert.equal(created[3].follows_renewal, true);
    for (const width of [390, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
      );
      if (process.env.BROWSER_ARTIFACT_DIR) {
        fs.mkdirSync(process.env.BROWSER_ARTIFACT_DIR, { recursive: true });
        await page.screenshot({
          path: path.join(
            process.env.BROWSER_ARTIFACT_DIR,
            `alerts-${width}.png`,
          ),
          fullPage: true,
        });
      }
    }
    assert.deepEqual(errors, []);
    console.log(
      "PASS: saturation trigger offered in the rule editor with fail-open/503 copy, saved kind, inbox and rules labels, responsive layouts.",
    );
  } finally {
    if (browser) await browser.close();
    await new Promise((r) => server.close(r));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
