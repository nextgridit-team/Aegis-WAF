const assert = require("node:assert/strict");
const path = require("node:path");

module.exports = async function (fixture) {
  const { artifacts, form, page, section } = fixture;
  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({ width, height: 950 });
    await section("Bot & flood protection");
    assert.equal(
      await page
        .locator("#view")
        .evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
      true,
      `editor overflow at ${width}`,
    );
    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
      true,
      `page overflow at ${width}`,
    );
    assert.equal(
      await form()
        .locator("[data-rate-match]")
        .first()
        .evaluate((e) => getComputedStyle(e).textOverflow),
      "ellipsis",
      `endpoint selects ellipsize clipped values at ${width}`,
    );
    if (width <= 850) {
      assert.equal(
        await form()
          .locator(".policy-editor-nav")
          .evaluate((e) => getComputedStyle(e, "::after").position),
        "sticky",
        `stepper shows its scroll affordance at ${width}`,
      );
    }
    await page.screenshot({
      path: path.join(artifacts, `width-${width}.png`),
    });
  }
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.evaluate(() => {
    document.documentElement.dataset.theme = "dark";
    document.documentElement.style.zoom = "2";
  });
  await section("Policy basics");
  assert.equal(
    await page
      .locator("#view")
      .evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
    true,
    "zoomed editor overflow",
  );
  await page.screenshot({ path: path.join(artifacts, "dark-zoom-200.png") });
  await page.evaluate(() => {
    document.documentElement.dataset.theme = "light";
    document.documentElement.style.zoom = "1";
  });
};
