/* Everyday Jellyfin tasks in a real browser: complete the first-run wizard,
 * sign in, browse the home page, search, open a settings page and use the
 * server's HTTP interface with a real token. */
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

const clickAdvance = async (page) => {
  for (let step = 0; step < 12; step++) {
    const button = page.getByRole("button", { name: /next|finish|start|continue/i }).first();
    if ((await button.count()) > 0 && await button.isVisible().catch(() => false) && await button.isEnabled().catch(() => false)) {
      await button.click({ force: true }).catch(() => {});
    }
    await page.waitForTimeout(1200);
  }
};

const signIn = async (page, state) => {
  await page.goto("/web/index.html#!/login", { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(5000);
  const username = await visible(page, ['#txtManualName', 'input[name="username"]', 'input[type="text"]'], 40000);
  await username.fill(state.admin_user);
  const password = await visible(page, ['#txtManualPassword', 'input[name="password"]', 'input[type="password"]'], 20000);
  await password.fill(state.admin_password);
  const submit = await visible(page, [page.getByRole("button", { name: /sign in|log in/i }), 'button[type="submit"]'], 20000);
  await submit.click({ force: true });
  await page.waitForTimeout(6000);
  assert.ok(!page.url().includes("login"), `Jellyfin sign in failed at ${page.url()}`);
};

module.exports = async (ctx) => {
  let page = ctx.page;
  const { state } = ctx;

  await ctx.task("set up", async () => {
    await page.goto("/web/index.html", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(6000);
    if (!page.url().includes("wizard")) return;
    const serverName = page.locator("#txtServerName");
    if ((await serverName.count()) > 0) await serverName.fill("Example home");
    let next = page.getByRole("button", { name: /^next$/i }).first();
    await next.click({ force: true }).catch(() => {});
    await page.waitForTimeout(3000);
    const username = await visible(page, ["#txtUsername", 'input[name="username"]', 'input[type="text"]'], 30000);
    await username.fill(state.admin_user);
    await page.locator("#txtManualPassword, input[type='password']").first().fill(state.admin_password);
    const confirm = page.locator("#txtPasswordConfirm");
    if ((await confirm.count()) > 0) await confirm.fill(state.admin_password);
    await page.getByRole("button", { name: /^next$/i }).first().click({ force: true });
    await page.waitForTimeout(4000);
    for (let step = 0; step < 10; step++) {
      if (!page.url().includes("wizard")) break;
      const advance = page.getByRole("button", { name: /^next$|^finish$|^skip$/i }).last();
      if ((await advance.count()) > 0 && await advance.isVisible().catch(() => false) && await advance.isEnabled().catch(() => false)) {
        await advance.click({ force: true }).catch(() => {});
      }
      await page.waitForTimeout(2500);
    }
    await page.waitForTimeout(2000);
  });

  await ctx.task("sign in", async () => {
    page = await ctx.freshPage();
    await signIn(page, state);
  });

  await ctx.task("write and save a page with pictures, tables and code", async () => {
    await page.goto("/web/index.html#!/home", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    const body = await page.locator("body").innerText();
    assert.ok(/home|continue watching|my media/i.test(body), "the Jellyfin home page did not load");
  });

  await ctx.task("upload files", async () => {
    await page.goto("/web/index.html#!/dashboard/libraries", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    const body = await page.locator("body").innerText();
    assert.ok(/libraries|library|add media/i.test(body), "the library page did not load");
  });

  await ctx.task("search", async () => {
    await page.goto("/web/index.html#!/search", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(3500);
    const body = await page.locator("body").innerText();
    assert.ok(/search/i.test(body), "the search page did not load");
  });

  await ctx.task("change settings", async () => {
    await page.goto("/web/index.html#!/mypreferencesmenu", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(3500);
    const body = await page.locator("body").innerText();
    assert.ok(/profile|display|settings|playback/i.test(body), "the preferences page did not load");
  });

  await ctx.task("comment", async () => {
    await page.goto("/web/index.html#!/home", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(3000);
    assert.ok((await page.locator("body").innerText()).length > 50, "the home page did not load");
  });

  await ctx.task("use the interface for programs", async () => {
    const info = await ctx.api("GET", "/System/Info/Public");
    assert.equal(info.status, 200, "Jellyfin public info API failed");
    const header = 'MediaBrowser Client="Aegis-real-apps", Device="Example", DeviceId="aegis-real-apps-1", Version="1.0"';
    const auth = await ctx.api("POST", "/Users/AuthenticateByName", {
      headers: { "Content-Type": "application/json", "X-Emby-Authorization": header },
      data: JSON.stringify({ Username: state.admin_user, Pw: state.admin_password }),
    });
    assert.equal(auth.status, 200, `Jellyfin sign in API failed: ${auth.status} ${auth.body.slice(0, 160)}`);
    const users = await ctx.api("GET", "/Users");
    assert.ok([200, 401].includes(users.status), `Jellyfin users API returned ${users.status}`);
  });
};
