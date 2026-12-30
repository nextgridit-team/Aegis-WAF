const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { page } = fixture;
  // Emergency rules row actions: one quiet visible action, the rest in the
  // row menu with comfortable click targets.
  await page.locator('[aria-label="Emergency rules"] tbody tr').first().waitFor();
  const emergencyActions = await page.evaluate(() => {
    const wrap = document.querySelector('[aria-label="Emergency rules"]');
    if (!wrap) return null;
    return [...wrap.querySelectorAll("tbody tr")].map((row) => ({
      visible: [...row.querySelectorAll("td:last-child .row-action")].map(
        (b) => b.textContent.trim(),
      ),
      menu: [...row.querySelectorAll(".row-menu .row-menu-item")].map((b) =>
        b.textContent.trim(),
      ),
      hasToggle: !!row.querySelector("[data-row-menu]"),
    }));
  });
  assert.ok(emergencyActions, "emergency rules table renders");
  const activeRow = emergencyActions.find((row) =>
    row.menu.includes("Make permanent"),
  );
  assert.ok(activeRow, "active emergency rule offers extend, permanent and cancel");
  assert.deepEqual(activeRow.visible, ["Extend"], "one visible row action");
  assert.deepEqual(activeRow.menu, ["Make permanent", "Cancel"]);
  assert.equal(activeRow.hasToggle, true, "remaining actions sit in a menu");
  const emergencyRow = page
    .locator('[aria-label="Emergency rules"] tbody tr')
    .filter({ hasText: "Virtual patch for CVE-2023-42793" });
  await emergencyRow.locator("[data-row-menu]").click();
  const menuBoxes = await emergencyRow.evaluate((row) =>
    [...row.querySelectorAll(".row-menu .row-menu-item")]
      .filter((b) => {
        const r = b.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      })
      .map((b) => {
        const r = b.getBoundingClientRect();
        return { text: b.textContent.trim(), top: r.top, bottom: r.bottom, left: r.left, right: r.right, height: r.height };
      }),
  );
  assert.deepEqual(menuBoxes.map((b) => b.text), ["Make permanent", "Cancel"]);
  for (const box of menuBoxes) {
    assert.ok(box.height >= 24, `${box.text} menu item is at least 24px`);
    assert.ok(box.left >= 0 && box.right <= 1440, `${box.text} stays in the viewport`);
  }
  assert.ok(
    menuBoxes[1].top >= menuBoxes[0].bottom + 1,
    "menu items do not overlap",
  );
  await page.keyboard.press("Escape");
};
