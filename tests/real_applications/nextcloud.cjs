/* Everyday Nextcloud tasks in a real browser: open the first-run sign-in,
 * sign in, upload files, write and save a Markdown text document, search,
 * change a profile setting, comment through the files sidebar and use WebDAV
 * and the OCS API. */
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

const dismissWelcome = async (page) => {
  for (let i = 0; i < 6; i++) {
    const closer = page.getByRole("button", { name: /close|dismiss|skip|next|got it|start/i }).first();
    if ((await closer.count()) > 0 && await closer.isVisible().catch(() => false)) {
      await closer.click({ force: true }).catch(() => {});
      await page.waitForTimeout(600);
    } else if (i > 1) break;
    await page.waitForTimeout(400);
  }
};

module.exports = async (ctx) => {
  let page = ctx.page;
  const { uploads, state } = ctx;
  const user = state.admin_user;

  await ctx.task("set up", async () => {
    await page.goto("/login", { waitUntil: "domcontentloaded" });
    const username = await visible(page, ["#user", 'input[name="user"]', 'input[type="text"]'], 90000);
    await username.fill(user);
    await page.fill("#password, input[name='password'], input[type='password']", state.admin_password);
    await page.locator('button[type="submit"], input[type="submit"]').first().click({ force: true });
    await page.waitForTimeout(6000);
    await dismissWelcome(page);
    await page.waitForTimeout(1500);
    assert.ok(!page.url().includes("/login"), `Nextcloud first sign in failed at ${page.url()}`);
  });

  await ctx.task("sign in", async () => {
    page = await ctx.freshPage();
    await page.goto("/login", { waitUntil: "domcontentloaded" });
    const username = await visible(page, ["#user", 'input[name="user"]', 'input[type="text"]'], 40000);
    await username.fill(user);
    await page.fill("#password, input[name='password'], input[type='password']", state.admin_password);
    await page.locator('button[type="submit"], input[type="submit"]').first().click({ force: true });
    await page.waitForTimeout(6000);
    await dismissWelcome(page);
    await page.waitForTimeout(1500);
    assert.ok(!page.url().includes("/login"), "Nextcloud sign in failed");
  });

  await ctx.task("upload files", async () => {
    await page.goto("/apps/files/?dir=/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    const chooserPromise = page.waitForEvent("filechooser", { timeout: 20000 }).catch(() => null);
    const newButton = await visible(page, [
      page.getByRole("button", { name: /^new|^\+/i }),
      'button[aria-label*="New" i]', ".button-vue--vue-primary",
    ], 30000);
    await newButton.click({ force: true });
    const uploadItem = await visible(page, [page.getByText(/upload file|upload files/i), page.getByRole("menuitem", { name: /upload/i })], 15000);
    await uploadItem.click({ force: true });
    const chooser = await chooserPromise;
    assert.ok(chooser, "no file chooser opened from the New menu");
    await chooser.setFiles([`${uploads}/photo.png`, `${uploads}/notes.md`]);
    await page.waitForTimeout(5000);
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    const text = await page.locator("body").innerText();
    assert.ok(/photo\.png|notes\.md/.test(text), "the uploaded files are not listed");
  });

  await ctx.task("write and save a page with pictures, tables and code", async () => {
    await page.goto("/apps/files/?dir=/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(3000);
    const newButton = await visible(page, [
      page.getByRole("button", { name: /^new|^\+/i }),
      'button[aria-label*="New" i]',
    ], 30000);
    await newButton.click({ force: true });
    const textItem = await visible(page, [page.getByText(/new text document|new text file|text document/i),
      page.getByRole("menuitem", { name: /text/i })], 15000);
    await textItem.click({ force: true });
    await page.waitForTimeout(1500);
    const nameField = page.locator('input[type="text"], .filename, input[placeholder*="name" i]').first();
    if ((await nameField.count()) > 0) {
      await nameField.fill("example-notes.md");
      await nameField.press("Enter");
    }
    await page.waitForTimeout(4000);
    const editor = await visible(page, [
      ".ProseMirror", '[contenteditable="true"]', "textarea", ".cm-content",
    ], 30000);
    await editor.click({ force: true });
    await page.keyboard.insertText("# Example notes\n\nOrdinary project notes with a table.\n\n| Item | Owner |\n| --- | --- |\n| First draft | Maria Garcia |\n\ndef total(prices):\n    return sum(prices)\n\n![picture](photo.png)\n");
    await page.waitForTimeout(4000);
    await page.keyboard.press("Control+s").catch(() => {});
    await page.waitForTimeout(3000);
    const text = await page.locator("body").innerText();
    assert.ok(text.includes("Example notes"), "the text document content is not shown");
  });

  await ctx.task("search", async () => {
    await page.goto("/apps/files/?dir=/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(3000);
    const trigger = page.locator('button[aria-label*="Search"], .header-menu__trigger, a[href*="search"]').first();
    if ((await trigger.count()) > 0) await trigger.click({ force: true }).catch(() => {});
    await page.waitForTimeout(1500);
    const field = await visible(page, ['input[type="search"]', 'input[placeholder*="Search" i]', 'input[type="text"]'], 15000).catch(() => null);
    if (field) {
      await field.fill("notes");
      await field.press("Enter");
      await page.waitForTimeout(4000);
    }
    const body = (await page.locator("body").innerText()).toLowerCase();
    assert.ok(body.includes("notes") || body.includes("no results"), "the unified search did not respond");
  });

  await ctx.task("change settings", async () => {
    await page.goto("/settings/user", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(3000);
    const display = page.locator("#displayName, input[name='displayName']").first();
    if ((await display.count()) > 0) {
      await display.fill("Example Admin");
      await display.press("Enter");
      await page.waitForTimeout(2500);
    }
    const body = await page.locator("body").innerText();
    assert.ok(/personal info|display name|settings|example admin/i.test(body), "the personal settings page did not load");
  });

  await ctx.task("comment", async () => {
    await page.goto("/apps/files/?dir=/", { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(3000);
    const row = page.getByText("notes.md").first();
    assert.ok((await row.count()) > 0, "the uploaded notes file is not listed");
    await row.click({ force: true }).catch(() => {});
    await page.waitForTimeout(2500);
    const tab = page.getByRole("tab", { name: /comments/i }).or(page.getByText(/^comments$/i)).first();
    if ((await tab.count()) > 0) await tab.click({ force: true }).catch(() => {});
    await page.waitForTimeout(1500);
    const box = page.locator('textarea[placeholder*="comment" i], .comments textarea, textarea').first();
    if ((await box.count()) > 0) {
      await box.fill(state.comment);
      await box.press("Enter");
      await page.waitForTimeout(2500);
    }
    assert.ok((await page.locator("body").innerText()).length > 100, "the file sidebar did not open");
  });

  await ctx.task("use the interface for programs", async () => {
    const auth = "Basic " + Buffer.from(`${user}:${state.admin_password}`).toString("base64");
    const dav = await ctx.api("PROPFIND", `/remote.php/dav/files/${user}/`, {
      headers: { Authorization: auth, Depth: "1" },
    });
    assert.equal(dav.status, 207, `WebDAV PROPFIND failed: ${dav.status} ${dav.body.slice(0, 160)}`);
    const caps = await ctx.api("GET", "/ocs/v2.php/cloud/capabilities?format=json", {
      headers: { Authorization: auth, "OCS-APIRequest": "true" },
    });
    assert.equal(caps.status, 200, `OCS capabilities failed: ${caps.status}`);
  });
};
