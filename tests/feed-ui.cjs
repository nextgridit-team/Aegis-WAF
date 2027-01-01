/* aegis-browser-suite: {"name": "feeds"} */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
(async () => {
  const assets = path.join(__dirname, "../internal/app/assets");
  const server = http.createServer((req, res) => {
    const file =
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]);
    const target = path.join(assets, file);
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
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    res.end(fs.readFileSync(target));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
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
    let sources = [];
    let syncFails = true;
    let capped = false;
    let calm = false;
    let calmKeepsSuccess = false;
    let imported = 0;
    const requests = [];
    const spec = {
      schema_version: 1,
      name: "Configuration <img src=x onerror=alert(1)>",
      scope: { site_id: 1 },
      all: [{ field: "path", op: "equals", value: "/.env" }],
      action: "observe",
      ttl_seconds: 3600,
    };
    await page.route("**/api/**", async (route) => {
      const req = route.request(),
        url = new URL(req.url()),
        method = req.method();
      let json = [],
        status = 200;
      if (url.pathname === "/api/setup") json = { setup_required: false };
      if (url.pathname === "/api/me")
        json = { username: "feed-tester", csrf: "test-csrf" };
      if (url.pathname === "/api/status")
        json = {
          configuration_version: 1,
          database_available: true,
          propagation_seconds: 2,
          dropped_access_logs: 0,
        };
      if (url.pathname === "/api/sites")
        json = [
          {
            id: 1,
            name: "Example app",
            hostnames: ["example.test"],
            enabled: true,
          },
        ];
      if (url.pathname === "/api/rule-feeds") {
        if (method === "POST") {
          const body = req.postDataJSON();
          requests.push(body);
          sources = [
            {
              id: 1,
              ...body,
              last_attempt: null,
              last_success: null,
              next_sync: new Date().toISOString(),
              error: "",
              notice: "",
              candidates: 0,
              pending: 0,
              rule_count: 0,
              rule_limit: 2000,
            },
          ];
          status = 201;
          json = { id: 1 };
        } else json = sources;
      }
      if (url.pathname === "/api/rule-feeds/1/sync") {
        if (calm) {
          sources[0] = {
            ...sources[0],
            error: "",
            notice:
              "the rules in this build are newer than the last signed release",
            last_success: calmKeepsSuccess ? sources[0].last_success : null,
          };
          json = { synced: true, notice: sources[0].notice };
        } else if (capped) {
          status = 400;
          sources[0] = {
            ...sources[0],
            error:
              "source rule cap reached: this release would grow the source from 1 to 2001 stored rules, over the per-source rule cap of 2000 (RULE_FEED_SOURCE_LIMIT); the previous catalogue stays applied",
            rule_count: 2001,
          };
          json = { error: sources[0].error };
        } else if (syncFails) {
          status = 502;
          sources[0].error = "Feed is temporarily unavailable";
          sources[0].last_success = new Date(
            Date.now() - 2 * 60 * 60 * 1000,
          ).toISOString();
          json = { error: sources[0].error, operator_message: true };
        } else {
          sources[0] = {
            ...sources[0],
            error: "",
            notice: "",
            last_success: new Date().toISOString(),
            candidates: 1,
            pending: 1,
            rule_count: 1,
          };
          json = { synced: true };
        }
      }
      if (url.pathname === "/api/rule-feeds/1/items")
        json = [
          {
            entry_id: "config-probes",
            spec,
            available: true,
            rule_id: null,
            pending: true,
          },
        ];
      if (url.pathname === "/api/rule-feeds/1/import") {
        imported++;
        sources[0].pending = 0;
        json = { rule_ids: [42], enabled: false };
      }
      if (url.pathname === "/api/rule-feeds/1" && method === "DELETE") {
        sources = [];
        json = { deleted: true };
      }
      await route.fulfill({ status, json });
    });
    const base = `http://127.0.0.1:${server.address().port}`;
    await page.goto(base + "/#rule-feeds");
    await page
      .getByRole("heading", { name: "Rules", exact: true })
      .waitFor();
    await page
      .getByRole("button", { name: "Add source", exact: true })
      .click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name", { exact: true }).waitFor();
    assert.equal(await page.getByRole("button",{name:"Use Aegis starter feed",exact:true}).count(),0);
    await dialog.getByLabel("Name",{exact:true}).fill("Aegis starter rules");
    await dialog.getByLabel("Feed URL",{exact:true}).fill("https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/starter.json");
    await dialog.getByLabel("Application",{exact:true}).selectOption({label:"Example app · legacy v1"});
    assert.equal(
      await dialog.getByLabel("Name", { exact: true }).inputValue(),
      "Aegis starter rules",
    );
    assert.ok(
      (
        await dialog.getByLabel("Feed URL", { exact: true }).inputValue()
      ).endsWith("/contents/rules/starter.json"),
    );
    await dialog
      .getByRole("button", { name: "Add source", exact: true })
      .click();
    await dialog.waitFor({ state: "detached" });
    assert.equal(requests.length, 1);
    assert.equal(requests[0].site_id, 1);
    await page.getByRole("button", { name: "Sync now", exact: true }).click();
    await page
      .getByRole("alert")
      .filter({ hasText: "Feed is temporarily unavailable" })
      .waitFor();
    // The stale surfaces operators monitor: the row state with its
    // last-success detail, and the page notice pointing at feed-stale
    // alert rules instead of manual checking.
    await page.getByText("Needs attention", { exact: true }).waitFor();
    await page
      .getByText("Custom · untrusted source", { exact: true })
      .waitFor();
    await page.getByText("Last success:").first().waitFor();
    const feedNotice = page
      .getByRole("alert")
      .filter({ hasText: "Rule feed problems." });
    await feedNotice.waitFor();
    await feedNotice
      .getByRole("link", { name: "Create a feed-stale alert rule" })
      .waitFor();
    syncFails = false;
    await page.getByRole("button", { name: "Sync now", exact: true }).click();
    await page.getByText("1 pending import", { exact: true }).waitFor();
    await page.getByText("1 of 2000 rules stored", { exact: true }).waitFor();
    // Growth past the per-source cap must be visible on the source row: the
    // stored count over the cap and the warning that further growth is
    // refused, mirroring the import-time refusal the API reports.
    capped = true;
    await page.getByRole("button", { name: "Sync now", exact: true }).click();
    await page
      .getByText("2001 of 2000 rules stored", { exact: true })
      .waitFor();
    await page
      .getByText("Over the per-source rule cap; further growth is refused", {
        exact: true,
      })
      .waitFor();
    await page
      .getByRole("alert")
      .filter({ hasText: "source rule cap reached" })
      .waitFor();
    capped = false;
    await page.getByRole("button", { name: "Sync now", exact: true }).click();
    await page.getByText("1 of 2000 rules stored", { exact: true }).waitFor();
    const sourceRow = () =>
      page.locator(".table-wrap tbody tr").filter({ hasText: "Aegis starter rules" });
    await sourceRow().locator("[data-row-menu]").click();
    await page.getByRole("menuitem", { name: "Review", exact: true }).click();
    await dialog.getByText(spec.name, { exact: true }).waitFor();
    assert.equal(await dialog.locator("img").count(), 0);
    await dialog.getByText("View rule JSON", { exact: true }).click();
    assert.ok(
      (await dialog.locator("pre").textContent()).includes("schema_version"),
    );
    await dialog
      .getByRole("button", { name: "Import pending as drafts", exact: true })
      .click();
    await dialog.waitFor({ state: "detached" });
    assert.equal(imported, 1);
    await page
      .getByRole("status")
      .filter({ hasText: "1 draft rules imported" })
      .waitFor();
    fs.mkdirSync("/tmp/aegis-dashboard-review", { recursive: true });
    await page.screenshot({
      path: "/tmp/aegis-dashboard-review/rule-feeds-desktop.png",
      fullPage: true,
    });
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      assert.equal(
        await page.evaluate(
          () => document.documentElement.scrollWidth > innerWidth,
        ),
        false,
        `feed overflow ${width}`,
      );
    }
    await sourceRow().locator("[data-row-menu]").click();
    await page.getByRole("menuitem", { name: "Remove", exact: true }).click();
    const removeDialog = page.getByRole("dialog", { name: "Remove rule source" });
    await removeDialog
      .getByRole("heading", { name: "Remove rule source" })
      .waitFor();
    assert.match(
      await removeDialog.innerText(),
      /Aegis starter rules/,
      "the remove dialog names the rule source it removes",
    );
    await removeDialog
      .getByRole("button", { name: "Remove source", exact: true })
      .click();
    await page
      .getByRole("heading", { name: "Nothing yet", exact: true })
      .waitFor();
    await page
      .getByRole("button", { name: "Use Aegis community feed", exact: true })
      .click();
    // The quick-add prefills the schema-5 channel main builds, not the frozen
    // schema-3/4 channel v1.0 installations read.
    assert.equal(
      await dialog.getByLabel("Feed URL", { exact: true }).inputValue(),
      "https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release-v5.json",
    );
    await dialog
      .getByRole("button", { name: "Add source", exact: true })
      .click();
    await dialog.waitFor({ state: "detached" });
    // A freshly added source has not synced yet, so the official badge must
    // not claim verification: the corrected trust badge asserts state, not
    // URL equality. Only a successful sync (which for the official URL means
    // a verified signature) upgrades the badge.
    await page
      .getByText("Official · not yet synced", { exact: true })
      .waitFor();
    // A development build whose own rule release is unsigned shows the calm
    // built-in-rules state, not the error state or its alert banner.
    calm = true;
    await page.getByRole("button", { name: "Sync now", exact: true }).click();
    const officialRow = page
      .locator(".table-wrap tbody tr")
      .filter({ hasText: "Aegis community mitigations" });
    await officialRow
      .getByText("Official · built-in rules", { exact: true })
      .waitFor();
    await officialRow.getByText("Built-in rules", { exact: true }).waitFor();
    await officialRow
      .getByText(
        "the rules in this build are newer than the last signed release",
        { exact: true },
      )
      .waitFor();
    assert.equal(
      await page
        .getByRole("alert")
        .filter({ hasText: "Rule feed problems." })
        .count(),
      0,
    );
    calm = false;
    await page.getByRole("button", { name: "Sync now", exact: true }).click();
    await page
      .getByText("Official · signature-verified", { exact: true })
      .waitFor();
    // The same calm state one upgrade later: a source that already completed a
    // signed sync keeps its last success and up-to-date status, and must still
    // show the calm notice beside them.
    calm = true;
    calmKeepsSuccess = true;
    await page.getByRole("button", { name: "Sync now", exact: true }).click();
    await officialRow
      .getByText("Official · signature-verified", { exact: true })
      .waitFor();
    await officialRow.getByText("Up to date", { exact: true }).waitFor();
    await officialRow
      .getByText(
        "the rules in this build are newer than the last signed release",
        { exact: true },
      )
      .waitFor();
    calm = false;
    calmKeepsSuccess = false;
    await page.getByRole("button", { name: "Sync now", exact: true }).click();
    await officialRow
      .getByText("Official · signature-verified", { exact: true })
      .waitFor();
    for (const width of [320, 390]) {
      await page.setViewportSize({ width, height: 900 });
      assert.equal(
        await page.evaluate(
          () => document.documentElement.scrollWidth > innerWidth,
        ),
        false,
        `official feed overflow ${width}`,
      );
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    // With the official source present, the community button opens its review
    // instead of offering a second subscription.
    await page
      .getByRole("button", { name: "Use Aegis community feed", exact: true })
      .click();
    await dialog
      .getByRole("heading", {
        name: "Aegis community mitigations",
        exact: true,
      })
      .waitFor();
    assert.equal(await dialog.getByLabel("Name", { exact: true }).count(), 0);
    await dialog.getByRole("button", { name: "Close", exact: true }).click();
    await dialog.waitFor({ state: "detached" });
    await page
      .locator(".table-wrap tbody tr")
      .filter({ hasText: "Aegis community mitigations" })
      .locator("[data-row-menu]")
      .click();
    await page.getByRole("menuitem", { name: "Remove", exact: true }).click();
    await removeDialog
      .getByRole("heading", { name: "Remove rule source" })
      .waitFor();
    assert.match(
      await removeDialog.innerText(),
      /Aegis community mitigations/,
      "the remove dialog names the official source",
    );
    await removeDialog
      .getByRole("button", { name: "Remove source", exact: true })
      .click();
    await page
      .getByRole("heading", { name: "Nothing yet", exact: true })
      .waitFor();
    // The published schema-3/4 channel for v1.0 installations is also an
    // official, signature-verified source.
    await page.getByRole("button", { name: "Add source", exact: true }).click();
    await dialog
      .getByLabel("Name", { exact: true })
      .fill("Published v1 channel");
    await dialog
      .getByLabel("Feed URL", { exact: true })
      .fill(
        "https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release.json",
      );
    await dialog
      .getByRole("button", { name: "Add source", exact: true })
      .click();
    await dialog.waitFor({ state: "detached" });
    await page
      .getByText("Official · not yet synced", { exact: true })
      .waitFor();
    assert.equal(
      await page
        .getByText("Custom · untrusted source", { exact: true })
        .count(),
      0,
    );
    // The community button recognises a subscription at the old official
    // address as the existing one and opens it.
    await page
      .getByRole("button", { name: "Use Aegis community feed", exact: true })
      .click();
    await dialog
      .getByRole("heading", { name: "Published v1 channel", exact: true })
      .waitFor();
    assert.equal(await dialog.getByLabel("Name", { exact: true }).count(), 0);
    assert.deepEqual(errors, []);
    console.log(
      "PASS: custom rule source form, trust badges on both official channels, legacy URL compatibility, sync failure/retry, per-source rule cap visibility, escaped review JSON, draft imports, removal and 4 responsive layouts.",
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
