/* aegis-browser-suite: {"name": "saved-searches"} */
/* Saved-search fixture: production bundle, stubbed API.
   Run BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/saved-searches-ui.cjs */
const { chromium } = require("playwright");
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
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    page.on("dialog", (dialog) => {
      errors.push(`native ${dialog.type()} dialog: ${dialog.message()}`);
      dialog.dismiss();
    });
    let meRole = "operator";
    let saved = [];
    let nextID = 1;
    const posts = [], puts = [], deletes = [];
    const row = (id, over = {}) => ({
      id,
      at: "2026-11-17T12:00:00Z",
      site_id: 2,
      method: "POST",
      status: 403,
      duration_ms: 4,
      peer: "198.51.100.7",
      blocked: true,
      request_id: "fix-" + id,
      rule_results: [],
      ...over,
    });
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const p = url.pathname;
      let json = [];
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "test", csrf: "fixture", role: meRole };
      if (p === "/api/status")
        json = {
          database_available: true,
          configuration_version: 1,
          management_plaintext_non_loopback: false,
        };
      if (p === "/api/sites")
        json = [
          { id: 2, name: "Portal", hostnames: ["portal.example.com"] },
          { id: 3, name: "Admin", hostnames: ["admin.example.com"] },
        ];
      if (p === "/api/certificates" || p === "/api/acme/accounts" || p === "/api/dns/credentials" || p === "/api/address-objects" || p === "/api/address-groups")
        json = [];
      if (p === "/api/jobs") json = [];
      if (p === "/api/audit")
        json = {
          rows: [
            { id: 5, at: "2026-11-17T12:00:02Z", actor: "admin", action: "saved_search.created", resource: "1" },
          ],
          next_cursor: "",
        };
      if (p === "/api/access-logs")
        json = { rows: [row(11), row(12)], next_cursor: "" };
      if (p === "/api/saved-searches" || p.startsWith("/api/saved-searches/")) {
        if (route.request().method() === "GET" && p === "/api/saved-searches") json = saved;
        if (route.request().method() === "POST") {
          const body = route.request().postDataJSON();
          posts.push(body);
          saved = [{ id: nextID++, name: body.name, filters: body.filters }];
          json = saved[0];
        }
        if (route.request().method() === "PUT") {
          const body = route.request().postDataJSON();
          puts.push({ path: p, body });
          saved = saved.map((s) => ({ ...s, name: body.name }));
          json = saved[0];
        }
        if (route.request().method() === "DELETE") {
          deletes.push(p);
          saved = [];
          json = { deleted: true };
        }
      }
      await route.fulfill({ json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#activity`);
    await page.locator("#access-filters").waitFor();
    await page.getByRole("heading", { name: "Saved searches" }).waitFor();
    // Set the request filters the saved search will capture.
    await page.getByLabel("Application", { exact: true }).selectOption("2");
    await page.getByLabel("Decision", { exact: true }).selectOption("true");
    await page.locator("#access-filters [name=from]").fill("2026-11-17T11:00");
    await page.evaluate(() => {
      window.__preFilterSavedForm = document.querySelector("#saved-search-form");
    });
    await page.locator("#access-filters button[type=submit]").click();
    await page.waitForFunction(() => location.hash.includes("blocked=true"));
    // The filter submit re-enters the activity view: wait for the reloaded
    // composition so the form filled below is the new one, not a node the
    // in-flight render is about to replace.
    await page.waitForFunction(() => {
      const form = document.querySelector("#saved-search-form");
      return (
        form &&
        form !== window.__preFilterSavedForm &&
        !document.querySelector("#view .loading")
      );
    });
    await page.waitForFunction(() => document.body.textContent.includes("198.51.100.7"));
    // Saving captures exactly the filters in the URL, timestamps included.
    await page.locator("#saved-search-form input[name=name]").fill("Blocked POSTs");
    await page.locator("#saved-search-form button[type=submit]").click();
    await page.getByText("Blocked POSTs").first().waitFor();
    assert.equal(posts.length, 1, "one create call");
    assert.equal(posts[0].name, "Blocked POSTs");
    assert.equal(posts[0].filters.site_id, "2");
    assert.equal(posts[0].filters.blocked, "true");
    assert.ok(posts[0].filters.from, "time-range filter must be captured");
    assert.match(
      await page.getByText("Application: Portal").first().textContent() || "",
      /Portal/,
      "summary shows the site name",
    );
    // Clear, then apply: the saved search restores the filters into the URL.
    await page.locator('[data-activity-action="clear"]').first().click();
    await page.waitForFunction(() => location.hash === "#activity");
    await page.waitForFunction(
      () =>
        document.querySelector('#access-filters [name="site_id"]')?.value === "" &&
        document.querySelector('#access-filters [name="blocked"]')?.value === "",
    );
    await page.locator('[data-activity-action="saved-search-apply"]').click();
    await page.waitForFunction(() => location.hash.includes("site_id=2"));
    assert.match(decodeURIComponent(page.url()), /blocked=true/, "apply restores the decision filter");
    assert.match(decodeURIComponent(page.url()), /from=/, "apply restores the time filter");
    await page.waitForFunction(() => document.body.textContent.includes("198.51.100.7"));
    // URL state survives reload: the filters render from the hash.
    await page.reload();
    await page.locator("#access-filters").waitFor();
    assert.equal(
      await page.getByLabel("Application", { exact: true }).inputValue(),
      "2",
      "applied search must restore the site filter",
    );
    assert.equal(
      await page.locator("#access-filters [name=from]").inputValue(),
      "2026-11-17T11:00",
      "applied search must restore the time filter in local time",
    );
    // Rename through the row menu and the inline form.
    await page
      .locator("tbody tr")
      .filter({ hasText: "Blocked POSTs" })
      .locator("[data-row-menu]")
      .click();
    await page
      .locator('[data-activity-action="saved-search-rename"]')
      .waitFor({ state: "visible" });
    await page.locator('[data-activity-action="saved-search-rename"]').click();
    await page.locator("#saved-search-rename input[name=name]").fill("Blocked POSTs renamed");
    await page.locator("#saved-search-rename button[type=submit]").click();
    await page.getByText("Blocked POSTs renamed").first().waitFor();
    assert.equal(puts.length, 1, "one rename call");
    assert.match(puts[0].path, /\/api\/saved-searches\/\d+$/, "rename targets the saved search id");
    assert.equal(puts[0].body.name, "Blocked POSTs renamed");
    // Delete asks in the dashboard dialog: it names the saved search, focus
    // starts on Cancel, Escape cancels without calling the API, and focus
    // returns to the Delete action that opened it.
    await page
      .locator("tbody tr")
      .filter({ hasText: "Blocked POSTs renamed" })
      .locator("[data-row-menu]")
      .click();
    const deleteButton = page.locator('[data-activity-action="saved-search-delete"]');
    await deleteButton.click();
    const deleteDialog = page.getByRole("dialog", { name: "Delete saved search" });
    await deleteDialog
      .getByRole("heading", { name: "Delete saved search" })
      .waitFor();
    assert.match(
      await deleteDialog.innerText(),
      /Blocked POSTs renamed/,
      "the dialog names the saved search it deletes",
    );
    assert.deepEqual(
      await deleteDialog
        .getByRole("button")
        .evaluateAll((buttons) =>
          buttons.map((b) => b.getAttribute("aria-label") || b.textContent.trim()),
        ),
      ["Close dialog", "Cancel", "Delete saved search"],
    );
    assert.equal(
      await page.evaluate(() => document.activeElement?.textContent),
      "Cancel",
      "focus starts on the safe choice",
    );
    await page.keyboard.press("Escape");
    await deleteDialog.waitFor({ state: "detached" });
    assert.equal(deletes.length, 0, "Escape cancels the delete");
    await page.waitForFunction(
      () =>
        document.activeElement?.getAttribute("data-activity-action") ===
        "saved-search-delete",
    );
    await deleteButton.click();
    await deleteDialog
      .getByRole("button", { name: "Delete saved search", exact: true })
      .click();
    await page.getByText("Set request filters and save them under a name to reopen them later.").waitFor();
    assert.equal(deletes.length, 1, "one delete call");
    // A read-only administrator sees the panel without manage controls.
    meRole = "read_only";
    saved = [{ id: 9, name: "Owner's view", filters: { blocked: "true" } }];
    await page.reload();
    await page.getByRole("heading", { name: "Saved searches" }).waitFor();
    assert.equal(await page.locator("#saved-search-form").count(), 0, "read-only admin cannot save searches");
    assert.equal(await page.locator('[data-activity-action="saved-search-rename"]').count(), 0, "read-only admin cannot rename");
    assert.equal(await page.locator('[data-activity-action="saved-search-delete"]').count(), 0, "read-only admin cannot delete");
    await page.locator('[data-activity-action="saved-search-apply"]').click();
    await page.waitForFunction(() => location.hash.includes("blocked=true"));
    assert.deepEqual(errors, []);
    console.log("saved searches activity panel: PASS");
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
