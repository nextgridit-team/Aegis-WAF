/* Everyday WordPress tasks in a real browser: install, sign in, upload media,
 * write and publish a post with a picture, a table and code in the block
 * editor, search, change a setting, comment and use the REST API. */
const assert = require("node:assert/strict");

const restNonce = async (page) => {
  let nonce = await page.evaluate(() => (window.wpApiSettings && window.wpApiSettings.nonce) || "");
  if (!nonce) {
    await page.goto("/wp-admin/", { waitUntil: "domcontentloaded" });
    nonce = await page.evaluate(() => (window.wpApiSettings && window.wpApiSettings.nonce) || "");
  }
  return nonce;
};

const restGet = async (ctx, page, path, nonce) => {
  const response = await ctx.inPage("GET", path, { headers: nonce ? { "X-WP-Nonce": nonce } : {} });
  let json = null;
  try {
    json = JSON.parse(response.body);
  } catch (error) {
    json = null;
  }
  return { status: response.status, body: response.body, json };
};

const visible = async (page, selectors, timeout = 45000) => {
  const deadline = Date.now() + timeout;
  let last = null;
  while (Date.now() < deadline) {
    for (const selector of selectors) {
      const locator = typeof selector === "string" ? page.locator(selector) : selector;
      try {
        if ((await locator.count()) > 0 && (await locator.first().isVisible())) return locator.first();
      } catch (error) {
        last = error;
      }
    }
    await page.waitForTimeout(300);
  }
  throw new Error(`none visible: ${selectors.map(String).join(" | ")}${last ? ` (${last.message})` : ""}`);
};

module.exports = async (ctx) => {
  const { page, uploads, state } = ctx;
  let mediaUrl = "";
  let postLink = "";
  let postId = 0;

  await ctx.task("set up", async () => {
    await page.goto("/wp-admin/install.php", { waitUntil: "domcontentloaded" });
    const title = await visible(page, ["#weblog_title"]);
    await title.fill(state.site_title);
    await page.fill("#user_login", state.admin_user);
    await page.fill("#pass1", state.admin_password);
    if (await page.locator("#pass2").isVisible().catch(() => false)) {
      await page.fill("#pass2", state.admin_password);
    }
    if (await page.locator("#pw_weak").isVisible().catch(() => false)) {
      await page.check("#pw_weak");
    }
    await page.fill("#admin_email", state.admin_email);
    if (await page.locator("#blog_public").isVisible().catch(() => false)) {
      await page.uncheck("#blog_public").catch(() => {});
    }
    await page.click("#submit");
    await page.getByText("Success!", { exact: false }).first().waitFor({ timeout: 60000, state: "visible" });
  });

  await ctx.task("sign in", async () => {
    await page.goto("/wp-login.php", { waitUntil: "domcontentloaded" });
    if (await page.locator("#wpadminbar").count()) return;
    await page.fill("#user_login", state.admin_user);
    await page.fill("#user_pass", state.admin_password);
    await page.click("#wp-submit");
    await page.waitForURL(/wp-admin/, { timeout: 60000 });
  });

  await ctx.task("upload files", async () => {
    await page.goto("/wp-admin/media-new.php", { waitUntil: "domcontentloaded" });
    const nonce = await restNonce(page);
    if (!page.url().includes("media-new.php")) {
      await page.goto("/wp-admin/media-new.php", { waitUntil: "domcontentloaded" });
    }
    const picker = await visible(page, ['input[type="file"]']);
    await picker.setInputFiles([`${uploads}/photo.png`, `${uploads}/sample.txt`]);
    let items = [];
    const deadline = Date.now() + 90000;
    while (Date.now() < deadline) {
      const list = await restGet(ctx, page, "/index.php?rest_route=/wp/v2/media&per_page=20&media_type=image", nonce);
      if (list.status === 200 && Array.isArray(list.json)) {
        items = list.json;
        if (items.length >= 1) break;
      }
      await page.waitForTimeout(1000);
    }
    assert.ok(Array.isArray(items) && items.length >= 1, "no uploaded image found through the REST API");
    mediaUrl = items[0].source_url;
    assert.ok(mediaUrl.includes("photo"), "unexpected uploaded image URL");
    await page.goto("/wp-admin/upload.php", { waitUntil: "domcontentloaded" });
    await visible(page, [".attachment", ".attachments-browser", "#the-list"]);
  });

  await ctx.task("write and save a page with pictures, tables and code", async () => {
    await page.goto("/wp-admin/post-new.php", { waitUntil: "domcontentloaded" });
    const canvas = page.frameLocator('iframe[name="editor-canvas"]');
    const title = canvas.locator('h1.wp-block-post-title, .editor-post-title__input, [aria-label="Add title"]').first();
    await title.waitFor({ state: "visible", timeout: 90000 });
    for (let attempt = 0; attempt < 20; attempt++) {
      const dialog = page.getByRole("dialog");
      if (await dialog.count()) {
        const close = dialog.getByRole("button", { name: /close/i }).first();
        if (await close.count()) await close.click({ timeout: 5000 }).catch(() => {});
        await page.keyboard.press("Escape").catch(() => {});
      } else if (attempt >= 4) {
        break;
      }
      await page.waitForTimeout(500);
    }
    await title.click();
    await title.fill(state.post_title);
    const paragraph = canvas.locator('[aria-label="Add default block"], p.block-editor-rich-text__editable').first();
    if (await paragraph.count()) {
      await paragraph.click({ timeout: 10000 }).catch(() => {});
      await page.keyboard.type(state.post_body);
    }
    await page.waitForTimeout(1000);
    const options = page.locator('button[aria-haspopup="menu"][aria-label="Options"]').first();
    await options.click({ timeout: 30000 });
    const codeEditor = page.getByRole("menuitem", { name: /code editor/i });
    if (await codeEditor.count()) {
      await codeEditor.first().click();
    } else {
      await page.keyboard.press("Escape");
      await page.keyboard.press("Control+Shift+Alt+M");
    }
    const textarea = await visible(page, ["textarea.editor-post-text-editor", "textarea[aria-label*='code']"], 30000);
    const current = await textarea.inputValue();
    const html = [
      "",
      "<!-- wp:paragraph -->",
      `<p>${state.post_body}. A picture, a table and a code sample live below.</p>`,
      "<!-- /wp:paragraph -->",
      "",
      "<!-- wp:image -->",
      `<figure class="wp-block-image"><img src="${mediaUrl}" alt="Example picture"/></figure>`,
      "<!-- /wp:image -->",
      "",
      "<!-- wp:table -->",
      "<figure class=\"wp-block-table\"><table><thead><tr><th>Item</th><th>Owner</th><th>Status</th></tr></thead>"
        + "<tbody><tr><td>First draft</td><td>Maria Garcia</td><td>Open</td></tr>"
        + "<tr><td>Second review</td><td>Tomas Novak</td><td>Done</td></tr></tbody></table></figure>",
      "<!-- /wp:table -->",
      "",
      "<!-- wp:code -->",
      "<pre class=\"wp-block-code\"><code>def total(prices):\n    return sum(prices)</code></pre>",
      "<!-- /wp:code -->",
      "",
    ].join("\n");
    await textarea.fill(current.replace(/\s*$/, "") + "\n" + html);
    await page.getByRole("button", { name: "Publish", exact: true }).first().click();
    const confirm = page.locator(".editor-post-publish-panel").getByRole("button", { name: "Publish", exact: true });
    await confirm.waitFor({ state: "visible", timeout: 30000 });
    await confirm.click();
    await page.getByText("Your post has been published", { exact: false }).first()
      .waitFor({ state: "visible", timeout: 60000 }).catch(() => {});
    const nonce = await restNonce(page);
    const posts = await restGet(ctx, page, "/index.php?rest_route=/wp/v2/posts&per_page=5&status=publish", nonce);
    assert.equal(posts.status, 200, "REST posts listing failed");
    assert.ok(Array.isArray(posts.json), "REST posts listing returned no JSON list");
    const items = posts.json;
    const found = items.find((item) => item.title && item.title.rendered.includes(state.post_title));
    assert.ok(found, "the published post was not found through the REST API");
    assert.ok(found.content.rendered.includes("<table") && found.content.rendered.includes("<img"),
      "the saved post lost its picture or table");
    postLink = found.link;
    postId = found.id;
    await page.goto(postLink, { waitUntil: "domcontentloaded" });
    await visible(page, ["table", "pre", "img"]);
  });

  await ctx.task("search", async () => {
    await page.goto("/?s=" + encodeURIComponent("Example notes"), { waitUntil: "domcontentloaded" });
    await visible(page, [".search-results, .posts, main, article"]);
    await page.goto("/wp-admin/edit.php?s=" + encodeURIComponent("Example notes"), { waitUntil: "domcontentloaded" });
    await visible(page, ["#the-list", ".wp-list-table", ".no-items"]);
  });

  await ctx.task("change settings", async () => {
    await page.goto("/wp-admin/options-general.php", { waitUntil: "domcontentloaded" });
    await page.fill("#blogdescription", `Example tagline ${Date.now() % 10000}`);
    await page.click("#submit");
    await page.getByText("Settings saved", { exact: false }).first().waitFor({ state: "visible", timeout: 30000 });
    await page.goto("/wp-admin/options-permalink.php", { waitUntil: "domcontentloaded" });
    await page.check("#permalink-input-post-name", { timeout: 15000 }).catch(async () => {
      await page.locator("#permalink-input-post-name").click({ timeout: 15000 });
    });
    await page.click("#submit");
    await page.getByText("Permalink structure updated", { exact: false }).first()
      .waitFor({ state: "visible", timeout: 30000 }).catch(() => {});
    const nonce = await restNonce(page);
    const refreshed = await restGet(ctx, page, `/index.php?rest_route=/wp/v2/posts/${postId}`, nonce);
    assert.equal(refreshed.status, 200, "post lookup after the setting change failed");
    assert.ok(refreshed.json && refreshed.json.link, "post lookup returned no link");
    postLink = refreshed.json.link;
  });

  await ctx.task("comment", async () => {
    await page.goto(postLink, { waitUntil: "domcontentloaded" });
    const box = await visible(page, ["textarea#comment", "textarea[name='comment']"]);
    await box.fill(state.comment);
    await page.locator("#submit").click();
    await page.getByText(state.comment, { exact: false }).first().waitFor({ state: "visible", timeout: 45000 });
  });

  await ctx.task("use the interface for programs", async () => {
    const listed = await ctx.api("GET", "/wp-json/wp/v2/posts?per_page=5");
    assert.equal(listed.status, 200, "REST posts listing failed");
    const searched = await ctx.api("GET", "/wp-json/wp/v2/search?search=" + encodeURIComponent("Example"));
    assert.equal(searched.status, 200, "REST search failed");
    await page.goto("/wp-admin/", { waitUntil: "domcontentloaded" });
    const nonce = await page.evaluate(() => (window.wpApiSettings && window.wpApiSettings.nonce) || "");
    assert.ok(nonce, "no REST nonce on the admin page");
    const created = await ctx.inPage("POST", "/wp-json/wp/v2/posts", {
      headers: { "Content-Type": "application/json", "X-WP-Nonce": nonce },
      body: JSON.stringify({ title: `Programmatic ${state.post_title}`, content: "Created by a program.", status: "publish" }),
    });
    assert.equal(created.status, 201, `REST post creation failed: ${created.status} ${created.body.slice(0, 200)}`);
  });
};
