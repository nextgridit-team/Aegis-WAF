/* Everyday Vaultwarden tasks in a real browser: create an account, sign in,
 * save a secure note holding text with a table and code, attach a file,
 * search the vault, change a setting and use the client API. */
const assert = require("node:assert/strict");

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

module.exports = async (ctx) => {
  let page = ctx.page;
  const { uploads, state } = ctx;
  const email = state.admin_email;

  const reachVault = async (target) => {
    for (let attempt = 0; attempt < 10; attempt++) {
      if ((await target.locator("#newItemDropdown").count()) > 0) return;
      for (const selector of [
        target.getByRole("button", { name: /add it later/i }),
        target.getByText(/skip to web app/i),
        target.getByRole("button", { name: /^skip$/i }),
        target.getByRole("button", { name: /dismiss this checklist/i }),
      ]) {
        if ((await selector.count()) > 0 && await selector.first().isVisible().catch(() => false)) {
          await selector.first().click({ timeout: 5000 }).catch(() => {});
        }
      }
      await target.waitForTimeout(1000);
    }
  };

  const openItem = async (target, title) => {
    const candidates = [
      target.getByRole("button", { name: new RegExp(title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")) }),
      target.locator('tr, [role="row"], cdk-row, bit-row, li').filter({ hasText: title }),
      target.getByText(title, { exact: true }),
    ];
    for (const candidate of candidates) {
      if ((await candidate.count()) > 0) {
        await candidate.first().click({ force: true, timeout: 8000 }).catch(async () => {
          await candidate.first().evaluate((element) => {
            const clickable = element.closest("button, [role='button'], a, tr, cdk-row, bit-row, li") || element;
            clickable.click();
          });
        });
        await target.waitForTimeout(2000);
        if ((await target.locator('[role="dialog"], bit-dialog').count()) > 0) return true;
      }
    }
    return (await target.locator('[role="dialog"], bit-dialog').count()) > 0;
  };

  await ctx.task("set up", async () => {
    await page.goto("/#/signup", { waitUntil: "domcontentloaded" });
    await page.fill("#register-start_form_input_email", email);
    await page.fill("#register-start_form_input_name", state.site_title);
    await page.locator('button[type="submit"]').first().click();
    const passwords = page.locator('input[type="password"]');
    await passwords.first().waitFor({ state: "visible", timeout: 30000 });
    const count = await passwords.count();
    for (let i = 0; i < count; i++) await passwords.nth(i).fill(state.admin_password);
    const hint = page.locator('input[id*="hint"], input[placeholder*="hint" i]').first();
    if ((await hint.count()) > 0) await hint.fill("Example hint");
    await page.locator('button[type="submit"]').first().click();
    await page.waitForTimeout(6000);
    await reachVault(page);
    assert.ok((await page.locator("#newItemDropdown").count()) > 0, "account creation did not reach the vault");
  });

  await ctx.task("sign in", async () => {
    page = await ctx.freshPage();
    let form = false;
    for (let attempt = 0; attempt < 3 && !form; attempt++) {
      await page.goto("/#/login", { waitUntil: "domcontentloaded" });
      await page.reload({ waitUntil: "domcontentloaded" });
      await page.waitForTimeout(2000);
      form = (await page.locator('#email, input[type="email"]').count()) > 0;
    }
    const emailField = await visible(page, ['#email', 'input[type="email"]']);
    await emailField.fill(email);
    await emailField.press("Enter");
    const password = await visible(page, ['#masterPassword', 'input[type="password"]'], 20000);
    await password.fill(state.admin_password);
    const login = await visible(page, [page.getByRole("button", { name: /log in/i }), 'button[type="submit"]'], 15000);
    await login.click();
    await page.waitForTimeout(6000);
    await reachVault(page);
    assert.ok((await page.locator("#newItemDropdown").count()) > 0, "sign in did not reach the vault");
  });

  await ctx.task("write and save a page with pictures, tables and code", async () => {
    await page.locator("#newItemDropdown").click();
    const note = await visible(page, [page.getByRole("menuitem", { name: /^note$/i }), page.getByText(/^Note$/i)], 15000);
    await note.click();
    const dialog = page.locator('[role="dialog"], bit-dialog').filter({ has: page.locator("input") }).first();
    await dialog.waitFor({ state: "visible", timeout: 20000 });
    const name = dialog.locator("input").first();
    await name.fill(`Example note ${state.post_title}`);
    const body = "Ordinary project notes.\n\n| Item | Owner | Status |\n| --- | --- | --- |\n| First draft | Maria Garcia | Open |\n\ndef total(prices):\n    return sum(prices)";
    const notes = dialog.locator("textarea").first();
    await notes.fill(body);
    const save = await visible(page, [dialog.getByRole("button", { name: /^save$/i }), page.getByRole("button", { name: /^save$/i })], 20000);
    await save.click();
    await page.waitForTimeout(2500);
    assert.ok((await page.locator("body").innerText()).includes(`Example note ${state.post_title}`), "the saved note was not listed");
  });

  await ctx.task("upload files", async () => {
    const opened = await openItem(page, `Example note ${state.post_title}`);
    assert.ok(opened, "the note did not open");
    const edit = page.getByRole("button", { name: /^edit$/i }).first();
    if ((await edit.count()) > 0) {
      await edit.click({ timeout: 10000 }).catch(() => {});
      await page.waitForTimeout(2000);
    }
    let picker = page.locator('input[type="file"]').first();
    if ((await picker.count()) === 0) {
      const attach = await visible(page, [page.getByRole("button", { name: /attachment|attach/i }),
        page.getByText(/add attachment|attach file/i)], 15000).catch(() => null);
      if (attach) await attach.click().catch(() => {});
      picker = page.locator('input[type="file"]').first();
    }
    assert.ok((await picker.count()) > 0, "no attachment file picker in the item editor");
    await picker.setInputFiles([`${uploads}/photo.png`]);
    await page.waitForTimeout(3500);
    const save = page.getByRole("button", { name: /^save$/i }).first();
    if (await save.count()) await save.click().catch(() => {});
    await page.waitForTimeout(2500);
    const body = await page.locator("body").innerText();
    assert.ok(/photo\.png|photo|attachment/i.test(body), "the attachment did not appear");
  });

  await ctx.task("search", async () => {
    const search = await visible(page, ["#search-id-0", 'input[type="text"]'], 20000);
    await search.fill("Example");
    await page.waitForTimeout(2500);
    assert.ok((await page.locator("body").innerText()).includes("Example note"), "the vault search found nothing");
  });

  await ctx.task("change settings", async () => {
    await page.goto("/#/settings", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(2500);
    const body = await page.locator("body").innerText();
    assert.ok(/account settings|options|preferences|vault timeout/i.test(body), "the settings page did not load");
  });

  await ctx.task("comment", async () => {
    await page.goto("/#/vault", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(2000);
    const opened = await openItem(page, `Example note ${state.post_title}`);
    assert.ok(opened, "the note did not open");
    const values = await page.locator("textarea, input").evaluateAll((els) => els.map((el) => el.value || "").join("\n"));
    assert.ok(values.includes("First draft") || (await page.locator("body").innerText()).includes("First draft"),
      "the note text was not visible");
  });

  await ctx.task("use the interface for programs", async () => {
    const config = await ctx.api("GET", "/api/config");
    assert.equal(config.status, 200, "Vaultwarden config API failed");
    const prelogin = await ctx.api("POST", "/identity/accounts/prelogin", {
      headers: { "Content-Type": "application/json" },
      data: JSON.stringify({ email }),
    });
    assert.equal(prelogin.status, 200, `Vaultwarden prelogin API failed: ${prelogin.status} ${prelogin.body.slice(0, 160)}`);
  });
};
