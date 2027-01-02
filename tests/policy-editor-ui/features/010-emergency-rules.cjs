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
  assert.deepEqual(activeRow.menu, ["Make permanent", "Cancel", "Report"]);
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
  assert.deepEqual(menuBoxes.map((b) => b.text), [
    "Make permanent",
    "Cancel",
    "Report",
  ]);
  for (const box of menuBoxes) {
    assert.ok(box.height >= 24, `${box.text} menu item is at least 24px`);
    assert.ok(box.left >= 0 && box.right <= 1440, `${box.text} stays in the viewport`);
  }
  assert.ok(
    menuBoxes[1].top >= menuBoxes[0].bottom + 1,
    "menu items do not overlap",
  );
  await page.keyboard.press("Escape");
  // Opening Report from a row menu shows the action report dialog beside the
  // action; ended entries keep the same Report action while logs exist.
  await emergencyRow.locator("[data-row-menu]").click();
  await page.getByRole("menuitem", { name: "Report", exact: true }).click();
  await page.waitForFunction(
    () => {
      const open = [...document.querySelectorAll("dialog[open]")];
      const heading = open.length && open[open.length - 1].querySelector("h2");
      return Boolean(heading && heading.textContent.trim() === "Action report");
    },
    null,
    { timeout: 15000 },
  );
  const reportText = await page
    .locator("dialog[open]")
    .last()
    .innerText();
  assert.match(reportText, /Result: Narrow/, "report shows the short result");
  assert.match(
    reportText,
    /Looks like normal visitors/,
    "report uses the looks-like heading",
  );
  assert.match(reportText, /Signed-in session/, "report lists the reason");
  assert.match(
    reportText,
    /Nothing was changed by this report\./,
    "report says nothing changed",
  );
  const reportLayout = await page.locator("dialog[open]").last().evaluate((d) => ({
    scroll: d.scrollWidth - d.clientWidth,
    height: d.querySelector(".badge")?.getBoundingClientRect().height || 0,
  }));
  assert.ok(reportLayout.scroll <= 1, "report dialog has no sideways scroll");
  assert.ok(reportLayout.height >= 18, "report badge stays readable");
  await page.keyboard.press("Escape");
};
