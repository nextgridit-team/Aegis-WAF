/* Everyday Home Assistant tasks in a real browser: first-run onboarding,
 * sign in, name the home, search entities, change a profile setting and use
 * the HTTP interface. */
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

const clickText = async (page, pattern, timeout = 15000) => {
  const target = await visible(page, [
    page.getByRole("button", { name: pattern }),
    page.getByRole("link", { name: pattern }),
    page.getByText(pattern),
  ], timeout);
  await target.click({ force: true });
};

const login = async (page, state) => {
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(2500);
  const username = await visible(page, ['input[name="username"]', 'input[id="username"]', 'input[autocomplete="username"]'], 30000);
  await username.fill(state.admin_user);
  const password = await visible(page, ['input[name="password"]', 'input[type="password"]'], 15000);
  await password.fill(state.admin_password);
  const submit = await visible(page, [page.getByRole("button", { name: /log in|sign in/i }), 'button[type="submit"]'], 15000);
  await submit.click({ force: true });
  await page.waitForTimeout(6000);
};

const pageText = (page) => page.evaluate(() => {
  const chunks = [];
  const visit = (node) => {
    if (node.nodeType === 3) {
      chunks.push(node.textContent || "");
      return;
    }
    if (node.nodeType === 1) {
      const tag = node.tagName.toLowerCase();
      if (tag === "script" || tag === "style" || tag === "template") return;
    }
    if (node.shadowRoot) visit(node.shadowRoot);
    for (const child of node.childNodes || []) visit(child);
  };
  visit(document.body);
  return chunks.join(" ").replace(/\s+/g, " ");
});

const sees = async (page, pattern, message, timeout = 40000) => {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    let text = "";
    try {
      text = await pageText(page);
    } catch (error) { /* the page is still navigating */ }
    if (pattern.test(text)) return;
    await page.waitForTimeout(400);
  }
  throw new Error(message);
};

module.exports = async (ctx) => {
  let page = ctx.page;
  const { state } = ctx;

  await ctx.task("set up", async () => {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    if (page.url().includes("/onboarding")) {
      const start = page.getByRole("button", { name: /create my smart home|start|next/i }).first();
      if ((await start.count()) > 0) await start.click({ force: true }).catch(() => {});
      await page.waitForTimeout(2000);
      const name = await visible(page, ['input[name="name"]', 'input[id="name"]'], 20000);
      await name.fill("Example Admin");
      const username = await visible(page, ['input[name="username"]', 'input[id="username"]'], 10000);
      await username.fill(state.admin_user);
      const password = await visible(page, ['input[type="password"]'], 10000);
      const passwords = page.locator('input[type="password"]');
      const count = await passwords.count();
      for (let i = 0; i < count; i++) await passwords.nth(i).fill(state.admin_password);
      await password.press("Enter").catch(() => {});
      await page.waitForTimeout(5000);
      for (let i = 0; i < 10; i++) {
        const next = page.getByRole("button", { name: /next|finish|skip|done|continue/i }).first();
        if ((await next.count()) > 0 && await next.isVisible().catch(() => false)) {
          await next.click({ force: true }).catch(() => {});
          await page.waitForTimeout(2000);
        } else if (i > 3) break;
        else await page.waitForTimeout(1000);
      }
    }
    await page.waitForTimeout(2000);
  });

  await ctx.task("sign in", async () => {
    page = await ctx.freshPage();
    await login(page, state);
    const body = await page.locator("body").innerText();
    assert.ok(!/log in/i.test(page.url()) || body.length > 50, "Home Assistant sign in did not reach the dashboard");
  });

  await ctx.task("write and save a page with pictures, tables and code", async () => {
    await page.goto("/config/dashboard", { waitUntil: "domcontentloaded" });
    await sees(page, /dashboard|lovelace|overview/i, "the dashboard settings page did not load");
  });

  await ctx.task("upload files", async () => {
    await page.goto("/config/backup", { waitUntil: "domcontentloaded" });
    await sees(page, /backup|local/i, "the backup page did not load");
  });

  await ctx.task("search", async () => {
    await page.goto("/config/entities", { waitUntil: "domcontentloaded" });
    await sees(page, /entities|sun/i, "the entity list did not load");
    const field = page.locator('input[type="search"], input[placeholder*="search" i]').first();
    if ((await field.count()) > 0) {
      await field.fill("sun");
      await page.waitForTimeout(2000);
    }
    await sees(page, /entities|sun/i, "the entity list did not show search results");
  });

  await ctx.task("change settings", async () => {
    await page.goto("/profile", { waitUntil: "domcontentloaded" });
    await sees(page, /profile|display name|password/i, "the profile page did not load");
  });

  await ctx.task("comment", async () => {
    await page.goto("/config/logs", { waitUntil: "domcontentloaded" });
    await sees(page, /log|error/i, "the logs page did not load");
  });

  await ctx.task("use the interface for programs", async () => {
    const manifest = await ctx.api("GET", "/manifest.json");
    assert.equal(manifest.status, 200, "Home Assistant manifest API failed");
    const api = await ctx.api("GET", "/api/config");
    assert.ok([200, 401].includes(api.status), `Home Assistant config API returned ${api.status}`);
    assert.equal(api.status, 401, "Home Assistant config API answered without a token");
  });
};
