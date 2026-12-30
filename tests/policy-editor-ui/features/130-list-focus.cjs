const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { form, page } = fixture;
  await form().getByRole("button", { name: "Cancel", exact: true }).click();
  await page.waitForFunction(() => location.hash === "#policies");
  await page
    .getByRole("heading", { name: "Policies", exact: true })
    .waitFor();
  await page.waitForFunction(
    () => document.activeElement?.dataset.action === "edit-policy",
    null,
    { timeout: 5000 },
  );
  // A background poll repaints the same list. Mark the current row action,
  // let the poll repaint, and wait until the marked node is replaced.
  await page.evaluate(() => {
    const row = document.querySelector('#view [data-action="edit-policy"]');
    if (row) row.dataset.repaint = "before";
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await page.waitForFunction(
    () =>
      document.querySelector('#view [data-action="edit-policy"]')?.dataset
        .repaint !== "before",
    null,
    { timeout: 5000 },
  );
  await page.waitForTimeout(200);
  assert.equal(
    await page.evaluate(() => document.activeElement?.dataset.action),
    "edit-policy",
    "a background list repaint must not drop the restored row-action focus",
  );
};
