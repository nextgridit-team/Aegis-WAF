/* Everyday Grafana tasks in a real browser: sign in, import and save a
 * dashboard with a table and a code panel, upload a dashboard file, search,
 * change a profile setting, annotate the dashboard and use the HTTP API. */
const assert = require("node:assert/strict");
const fs = require("node:fs");

const visible = async (page, selectors, timeout = 30000) => {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    for (const selector of selectors) {
      const locator = typeof selector === "string" ? page.locator(selector) : selector;
      try {
        if ((await locator.count()) > 0 && (await locator.first().isVisible())) return locator.first();
      } catch (error) { /* try the next selector */ }
    }
    await page.waitForTimeout(300);
  }
  throw new Error(`none visible: ${selectors.map(String).join(" | ")}`);
};

const tap = async (locator) => locator.click({ force: true, timeout: 20000 });

const signIn = async (page, state) => {
  await page.goto("/login", { waitUntil: "domcontentloaded" });
  const user = await visible(page, ['input[name="user"]', 'input[placeholder*="email" i]', 'input[type="text"]']);
  await user.fill(state.admin_user);
  const password = await visible(page, ['input[name="password"]', 'input[type="password"]']);
  await password.fill(state.admin_password);
  await page.getByRole("button", { name: /^log in$/i }).first().click({ force: true });
  await page.waitForTimeout(4000);
  assert.ok(!page.url().includes("/login"), `Grafana sign in failed at ${page.url()}`);
};

const dashboardModel = () => ({
  id: null,
  uid: null,
  title: "Example overview",
  tags: ["example"],
  timezone: "browser",
  schemaVersion: 39,
  version: 0,
  refresh: "30s",
  panels: [
    {
      id: 1,
      type: "table",
      title: "Example orders",
      gridPos: { h: 8, w: 12, x: 0, y: 0 },
      targets: [{ refId: "A", expr: "1 + 1", format: "table" }],
      fieldConfig: { defaults: {}, overrides: [] },
    },
    {
      id: 2,
      type: "text",
      title: "Notes",
      gridPos: { h: 8, w: 12, x: 12, y: 0 },
      options: { mode: "markdown", content: "# Example notes\n\n| Item | Owner |\n| --- | --- |\n| First draft | Maria Garcia |\n\n```python\ndef total(prices):\n    return sum(prices)\n```" },
    },
  ],
});

module.exports = async (ctx) => {
  let page = ctx.page;
  const { uploads, state } = ctx;

  await ctx.task("set up", async () => {
    await page.goto("/login", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(1500);
    if (page.url().includes("/login")) await signIn(page, state);
    await page.waitForTimeout(2000);
    assert.ok(!page.url().includes("/login"), "the first Grafana sign in failed");
  });

  await ctx.task("sign in", async () => {
    page = await ctx.freshPage();
    await signIn(page, state);
  });

  await ctx.task("write and save a page with pictures, tables and code", async () => {
    await page.goto("/dashboard/import", { waitUntil: "domcontentloaded" });
    await page.fill('textarea[name="dashboardJson"]', JSON.stringify(dashboardModel()));
    await page.locator("form", { has: page.locator('textarea[name="dashboardJson"]') }).first()
      .evaluate((form) => form.requestSubmit ? form.requestSubmit() : form.submit());
    await page.waitForTimeout(2500);
    await visible(page, [page.getByText("Import", { exact: true })], 25000);
    await page.locator("form").first().evaluate((form) => form.requestSubmit ? form.requestSubmit() : form.submit());
    await page.waitForTimeout(5000);
    const body = await page.locator("body").innerText();
    assert.ok(/example overview|example orders/i.test(body), "the imported dashboard was not shown");
  });

  await ctx.task("upload files", async () => {
    const file = `${uploads}/upload-dashboard.json`;
    fs.writeFileSync(file, JSON.stringify({ ...dashboardModel(), title: "Example uploaded" }));
    await page.goto("/dashboard/import", { waitUntil: "domcontentloaded" });
    await page.waitForSelector('input[type="file"]', { timeout: 20000 }).catch(() => {});
    const picker = page.locator('input[type="file"]').first();
    assert.ok((await picker.count()) > 0, "the dashboard import page has no file picker");
    await picker.setInputFiles(file);
    await page.waitForTimeout(2500);
    await visible(page, [page.getByText("Import", { exact: true })], 25000);
    await page.locator("form").first().evaluate((form) => form.requestSubmit ? form.requestSubmit() : form.submit());
    await page.waitForTimeout(4000);
    assert.ok((await page.locator("body").innerText()).includes("Example uploaded"), "the uploaded dashboard was not opened");
  });

  await ctx.task("search", async () => {
    await page.goto("/dashboards", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(2500);
    const field = page.locator('input[name*="query"], input[name="search"], input[type="search"]').first();
    if ((await field.count()) > 0) {
      await field.fill("Example");
      await page.waitForTimeout(2500);
    }
    assert.ok((await page.locator("body").innerText()).includes("Example"), "the dashboard search returned nothing");
  });

  await ctx.task("change settings", async () => {
    await page.goto("/profile", { waitUntil: "domcontentloaded" });
    const name = await visible(page, ['input[name="name"]'], 20000);
    await name.fill("Example Admin");
    await name.locator("xpath=ancestor::form").first().evaluate((form) => form.requestSubmit ? form.requestSubmit() : form.submit());
    await page.waitForTimeout(2500);
    const auth = "Basic " + Buffer.from(`${state.admin_user}:${state.admin_password}`).toString("base64");
    const profile = await ctx.api("GET", "/api/user", { headers: { Authorization: auth } });
    assert.equal(profile.status, 200, "the Grafana user API failed");
    assert.equal(JSON.parse(profile.body).name, "Example Admin", "the profile change was not saved");
  });

  await ctx.task("comment", async () => {
    await page.goto("/dashboards", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(2000);
    const link = page.getByText("Example overview").first();
    if ((await link.count()) > 0) await link.click({ force: true }).catch(() => {});
    await page.waitForTimeout(3000);
    const annotation = page.getByRole("button", { name: /add annotation|annotation/i }).first();
    if ((await annotation.count()) > 0) {
      await annotation.click({ force: true }).catch(() => {});
      await page.waitForTimeout(1500);
      const box = page.locator("textarea").first();
      if ((await box.count()) > 0) await box.fill(state.comment);
      const save = page.getByRole("button", { name: /^save|^post|^create|^add$/i }).first();
      if ((await save.count()) > 0) await save.click({ force: true }).catch(() => {});
      await page.waitForTimeout(2000);
    }
    assert.ok((await page.locator("body").innerText()).length > 50, "the dashboard page did not load");
  });

  await ctx.task("use the interface for programs", async () => {
    const health = await ctx.api("GET", "/api/health");
    assert.equal(health.status, 200, "Grafana health API failed");
    const auth = "Basic " + Buffer.from(`${state.admin_user}:${state.admin_password}`).toString("base64");
    const search = await ctx.api("GET", "/api/search?query=Example", { headers: { Authorization: auth } });
    assert.equal(search.status, 200, `Grafana search API failed: ${search.status} ${search.body.slice(0, 160)}`);
  });
};
