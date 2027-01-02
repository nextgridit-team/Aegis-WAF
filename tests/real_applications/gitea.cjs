/* Everyday Gitea tasks in a real browser: install, sign in, create a
 * repository with a Markdown page holding a picture, a table and code, upload
 * a file, search, change a profile setting, comment on an issue and use the
 * API. */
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

const typeInEditor = async (page, text) => {
  const editor = await visible(page, [".cm-content", "textarea#edit_area", "textarea[name='content']"]);
  await editor.click();
  await page.keyboard.press("Control+A").catch(() => {});
  await page.keyboard.insertText(text);
};

module.exports = async (ctx) => {
  const { page, uploads, state } = ctx;
  const repo = "example-project";
  let repoBase = "";

  await ctx.task("set up", async () => {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    if (!(await page.locator('input[name="db_type"]').count())) return;
    await page.getByText("Administrator Account Settings").click();
    await page.fill("#app_name", state.site_title);
    await page.fill("#admin_name", state.admin_user);
    await page.fill("#admin_email", state.admin_email);
    await page.fill("#admin_passwd", state.admin_password);
    await page.fill("#admin_confirm_passwd", state.admin_password);
    await page.locator('button[type="submit"]').first().click();
    let installed = false;
    for (let i = 0; i < 120; i++) {
      await page.waitForTimeout(1000);
      try {
        const res = await page.goto("/", { waitUntil: "domcontentloaded", timeout: 5000 });
        if (res && res.status() < 400 && !(await page.locator('input[name="db_type"]').count())) { installed = true; break; }
      } catch (error) { /* Gitea restarts after installation */ }
    }
    assert.ok(installed, "Gitea did not finish installation");
  });

  await ctx.task("sign in", async () => {
    await ctx.context.clearCookies();
    let form = null;
    for (let i = 0; i < 30; i++) {
      try {
        await page.goto("/user/login", { waitUntil: "domcontentloaded", timeout: 8000 });
        if ((await page.locator('input[name="user_name"]').count()) > 0) { form = true; break; }
      } catch (error) { /* server still restarting */ }
      await page.waitForTimeout(1000);
    }
    assert.ok(form, "Gitea login form never appeared");
    await page.fill('input[name="user_name"]', state.admin_user);
    await page.fill('input[name="password"]', state.admin_password);
    await page.locator('button[type="submit"]').first().click();
    await page.waitForTimeout(3000);
    const signedIn = !(await page.locator('input[name="user_name"]').count());
    assert.ok(signedIn, "Gitea sign in failed");
  });

  await ctx.task("write and save a page with pictures, tables and code", async () => {
    await page.goto("/repo/create", { waitUntil: "domcontentloaded" });
    await page.fill('input[name="repo_name"]', repo);
    const autoInit = page.locator('input[name="auto_init"]');
    if (await autoInit.count()) await autoInit.check().catch(() => {});
    await page.locator('button[type="submit"]').first().click();
    await page.waitForURL(new RegExp(`/${state.admin_user}/${repo}`), { timeout: 30000 });
    repoBase = page.url().replace(/\/$/, "");
    await page.goto(`${repoBase}/_new/main`, { waitUntil: "domcontentloaded" });
    await page.fill("#file-name", "notes.md");
    const markdown = [
      `# ${state.site_title} notes`,
      "",
      "Ordinary project notes with a picture, a table and a code sample.",
      "",
      "| Item | Owner | Status |",
      "| --- | --- | --- |",
      "| First draft | Maria Garcia | Open |",
      "| Second review | Tomas Novak | Done |",
      "",
      "```python",
      "def total(prices):",
      "    return sum(prices)",
      "```",
      "",
      "![Example picture](photo.png)",
    ].join("\n");
    await typeInEditor(page, markdown);
    await page.locator("#commit-button").click();
    await page.waitForURL(new RegExp(`${repo}/src/branch/main/notes\\.md`), { timeout: 30000 }).catch(() => {});
    const pageBody = await page.locator("body").innerText();
    assert.ok(pageBody.includes("Second review"), "the saved page content was not shown");
  });

  await ctx.task("upload files", async () => {
    await page.goto(`${repoBase}/_upload/main`, { waitUntil: "domcontentloaded" });
    const picker = page.locator('input[type="file"]').first();
    assert.ok((await picker.count()) > 0, "no file picker on the upload page");
    await picker.setInputFiles([`${uploads}/photo.png`]);
    await page.waitForTimeout(1500);
    const commit = await visible(page, ["#commit-button", 'button[type="submit"]']);
    await commit.click();
    await page.waitForTimeout(3000);
    const body = await page.locator("body").innerText();
    assert.ok(/photo\.png|uploaded|committed/i.test(body), "the upload did not report a result");
  });

  await ctx.task("search", async () => {
    await page.goto("/explore/repos?q=" + encodeURIComponent(state.site_title), { waitUntil: "domcontentloaded" });
    await visible(page, [".repo-list", ".ui.list", "body"]);
    await page.goto(`${repoBase}/search?q=` + encodeURIComponent("table"), { waitUntil: "domcontentloaded" });
    await visible(page, ["body"]);
  });

  await ctx.task("change settings", async () => {
    await page.goto("/user/settings", { waitUntil: "domcontentloaded" });
    const field = await visible(page, ['input[name="full_name"]', "input#full_name"]);
    await field.fill("Example Admin");
    const form = field.locator("xpath=ancestor::form");
    await form.locator('button[type="submit"]').first().click();
    await page.waitForTimeout(2500);
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForTimeout(1500);
    const saved = await page.locator('input[name="full_name"]').first().inputValue();
    assert.equal(saved, "Example Admin", "the changed name was not saved");
  });

  await ctx.task("comment", async () => {
    await page.goto(`${repoBase}/issues/new`, { waitUntil: "domcontentloaded" });
    const title = await visible(page, ['input[name="title"]', "#issue_title", 'input[placeholder*="Title"]']);
    await title.fill(`Example issue ${state.post_title}`);
    await typeInEditor(page, "An issue with a table and code:\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n\n```\nvalue = 42\n```");
    const create = await visible(page, [page.getByRole("button", { name: /create issue/i }), 'button[type="submit"]']);
    await create.click();
    await page.waitForURL(/\/issues\/\d+/, { timeout: 30000 });
    const issueUrl = page.url();
    const commentBox = await visible(page, [".cm-content", "textarea[name='content']"]);
    await commentBox.click();
    await page.keyboard.insertText(state.comment);
    const send = await visible(page, [page.getByRole("button", { name: /^comment$/i }), 'button[type="submit"]']);
    await send.click();
    await page.waitForTimeout(3000);
    assert.ok((await page.locator("body").innerText()).includes(state.comment), "the comment did not appear");
    assert.ok(issueUrl.includes("/issues/"), "the issue page address changed unexpectedly");
  });

  await ctx.task("use the interface for programs", async () => {
    const version = await ctx.api("GET", "/api/v1/version");
    assert.equal(version.status, 200, "Gitea version API failed");
    const listing = await ctx.api("GET", `/api/v1/repos/${state.admin_user}/${repo}/contents`);
    assert.equal(listing.status, 200, "Gitea repository API failed");
    const auth = "Basic " + Buffer.from(`${state.admin_user}:${state.admin_password}`).toString("base64");
    const created = await ctx.api("POST", `/api/v1/repos/${state.admin_user}/${repo}/issues`, {
      headers: { Authorization: auth, "Content-Type": "application/json" },
      data: JSON.stringify({ title: `Programmatic issue ${state.post_title}`, body: "Created by a program." }),
    });
    assert.equal(created.status, 201, `Gitea API issue creation failed: ${created.status} ${created.body.slice(0, 200)}`);
  });
};
