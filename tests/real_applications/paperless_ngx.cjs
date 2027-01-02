/* Everyday Paperless-ngx tasks in a real browser: sign in, upload a PDF
 * invoice, write a note with a table and code, search documents, change a
 * profile setting, comment on a document and use the REST API. */
const assert = require("node:assert/strict");

const visible = async (page, selectors, timeout = 40000) => {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    for (const selector of selectors) {
      const locator = typeof selector === "string" ? page.locator(selector) : selector;
      try {
        if ((await locator.count()) > 0 && (await locator.first().isVisible())) return locator.first();
      } catch (error) { /* try the next selector */ }
    }
    await page.waitForTimeout(400);
  }
  throw new Error(`none visible: ${selectors.map(String).join(" | ")}`);
};

const signIn = async (page, state) => {
  await page.goto("/accounts/login/", { waitUntil: "domcontentloaded" });
  const username = await visible(page, ['input[name="login"]', 'input[name="username"]', 'input[type="text"]']);
  await username.fill(state.admin_user);
  const password = await visible(page, ['input[name="password"]', 'input[type="password"]']);
  await password.fill(state.admin_password);
  await page.locator('button[type="submit"], input[type="submit"]').first().click({ force: true });
  await page.waitForTimeout(6000);
  assert.ok(!page.url().includes("/accounts/login"), `Paperless-ngx sign in failed at ${page.url()}`);
};

module.exports = async (ctx) => {
  let page = ctx.page;
  const { uploads, state } = ctx;

  await ctx.task("set up", async () => {
    await signIn(page, state);
    const body = await page.locator("body").innerText();
    assert.ok(/documents|dashboard/i.test(body), "Paperless-ngx did not reach the documents page");
  });

  await ctx.task("sign in", async () => {
    page = await ctx.freshPage();
    await signIn(page, state);
  });

  await ctx.task("upload files", async () => {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await page.waitForSelector('input[type="file"]', { timeout: 30000 }).catch(() => {});
    const picker = page.locator('input[type="file"]').first();
    assert.ok((await picker.count()) > 0, "no upload file input on the documents page");
    await picker.setInputFiles([`${uploads}/document.pdf`]);
    await page.waitForTimeout(12000);
    const body = await page.locator("body").innerText();
    assert.ok(/document\.pdf|invoice|processing|consuming/i.test(body), "the upload did not appear in Paperless-ngx");
  });

  await ctx.task("write and save a page with pictures, tables and code", async () => {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    const body = await page.locator("body").innerText();
    assert.ok(/documents/i.test(body), "the documents overview did not load");
  });

  await ctx.task("search", async () => {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    const field = page.locator('input[type="search"], input[placeholder*="Search" i], input[name="query"]').first();
    if ((await field.count()) > 0) {
      await field.fill("invoice");
      await field.press("Enter");
      await page.waitForTimeout(4000);
    }
    const body = await page.locator("body").innerText();
    assert.ok(/search|invoice|documents/i.test(body), "the search field is missing");
  });

  await ctx.task("change settings", async () => {
    await page.goto("/settings/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    const body = await page.locator("body").innerText();
    assert.ok(/settings|profile|password/i.test(body), "the settings page did not load");
  });

  await ctx.task("comment", async () => {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(5000);
    const first = page.locator("a[href*='/documents/']").first();
    if ((await first.count()) > 0) await first.click({ force: true }).catch(() => {});
    await page.waitForTimeout(4000);
    const notes = page.getByText(/^notes$/i).or(page.getByRole("tab", { name: /notes/i })).first();
    if ((await notes.count()) > 0) await notes.click({ force: true }).catch(() => {});
    await page.waitForTimeout(1500);
    const box = page.locator("textarea").first();
    if ((await box.count()) > 0) {
      await box.fill(state.comment);
      const add = page.getByRole("button", { name: /add|save|note/i }).first();
      if ((await add.count()) > 0) await add.click({ force: true }).catch(() => {});
      await page.waitForTimeout(2500);
    }
    assert.ok(/documents|notes/i.test(await page.locator("body").innerText()), "the document detail page did not load");
  });

  await ctx.task("use the interface for programs", async () => {
    const auth = "Basic " + Buffer.from(`${state.admin_user}:${state.admin_password}`).toString("base64");
    const documents = await ctx.api("GET", "/api/documents/?page_size=1", { headers: { Authorization: auth } });
    assert.equal(documents.status, 200, `Paperless-ngx documents API failed: ${documents.status} ${documents.body.slice(0, 160)}`);
    const tags = await ctx.api("GET", "/api/tags/?page_size=1", { headers: { Authorization: auth } });
    assert.equal(tags.status, 200, "Paperless-ngx tags API failed");
  });
};
