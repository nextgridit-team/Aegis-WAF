/* aegis-browser-suite: {"name": "honeypot-form"} */
/* Honeypot field markup fixture: verifies the injected input is hidden from
   rendering, keyboard focus and the accessibility tree, and carries the
   autofill-suppression attributes. */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");

const pageHtml = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Contact</title></head><body>
<main>
<form action="/contact" method="post">
<label>Name<input type="text" name="name" autocomplete="name"></label>
<label>Message<textarea name="message"></textarea></label>
<input type="text" name="company_abc123" value="" autocomplete="off" tabindex="-1" aria-hidden="true" hidden>
<button type="submit">Send</button>
</form>
</main>
</body></html>`;

(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
    });
    await page.setContent(pageHtml);
    const field = page.locator('input[name="company_abc123"]');
    assert.equal(await field.count(), 1);
    const state = await field.evaluate((el) => ({
      type: el.type,
      autocomplete: el.autocomplete,
      tabIndex: el.tabIndex,
      ariaHidden: el.getAttribute("aria-hidden"),
      hidden: el.hidden,
      display: getComputedStyle(el).display,
      visibility: el.checkVisibility ? el.checkVisibility() : el.offsetParent !== null,
      rects: el.getClientRects().length,
      matchesAutofill: el.matches(":autofill"),
    }));
    assert.equal(state.type, "text");
    assert.equal(state.autocomplete, "off");
    assert.equal(state.tabIndex, -1);
    assert.equal(state.ariaHidden, "true");
    assert.equal(state.hidden, true);
    assert.equal(state.display, "none");
    assert.equal(state.visibility, false, "hidden field must not be visible or autofillable");
    assert.equal(state.rects, 0);
    assert.equal(state.matchesAutofill, false);
    // Keyboard traversal skips the injected field: Tab moves from Name to
    // Message and never lands on the honeypot input.
    await page.locator('input[name="name"]').focus();
    const visited = [];
    for (let i = 0; i < 4; i++) {
      await page.keyboard.press("Tab");
      visited.push(await page.evaluate(() => document.activeElement?.getAttribute("name") || document.activeElement?.tagName));
    }
    assert.equal(visited.includes("company_abc123"), false, `hidden field received focus: ${visited.join(",")}`);
    assert.deepEqual(visited.slice(0, 2), ["message", "BUTTON"]);
    // The browser's own accessibility snapshot does not expose the field.
    const accessible = await page.locator('input[name="company_abc123"]').evaluate((el) => {
      const label = el.labels && el.labels.length ? el.labels[0].textContent : "";
      return { ariaHidden: el.closest("[aria-hidden='true']") !== null, label };
    });
    assert.equal(accessible.ariaHidden, true);
    assert.equal(accessible.label, "");
  } finally {
    await browser.close();
  }
})();
