const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { errors, open, page, state } = fixture;
  // Restoring a version opens a styled, labelled dialog; Escape returns
  // focus to the Restore control and only the confirmation rolls back.
  await page
    .getByRole("heading", { name: "Policies", exact: true })
    .waitFor();
  await page
    .locator('[aria-label="Protection policies"] [data-row-menu]')
    .first()
    .click();
  await page.locator('[data-action="policy-history"]').first().click();
  await page
    .locator("#editor[open]")
    .getByRole("heading", { name: /history/ })
    .waitFor();
  const restoreButton = page.locator(
    '[data-action="rollback-policy"][data-version="3"]',
  );
  await restoreButton.click();
  const restoreDialog = page.getByRole("dialog", {
    name: "Restore version 3",
  });
  await restoreDialog
    .getByRole("heading", { name: "Restore version 3" })
    .waitFor();
  assert.deepEqual(
    await restoreDialog.evaluate((dialog) => {
      const heading = dialog.querySelector("h2");
      const body = dialog.querySelector(".confirm-body");
      return {
        styled: dialog.classList.contains("confirm-dialog") && dialog.open,
        labelled: dialog.getAttribute("aria-labelledby") === heading?.id,
        described: dialog.getAttribute("aria-describedby") === body?.id,
        rounded: getComputedStyle(dialog).borderRadius !== "0px",
        parentHidden: document
          .querySelector("#editor")
          .classList.contains("dialog-behind"),
      };
    }),
    {
      styled: true,
      labelled: true,
      described: true,
      rounded: true,
      parentHidden: true,
    },
    "the restore dialog is styled, described and hides the dialog behind it",
  );
  assert.match(
    await restoreDialog.innerText(),
    new RegExp(`Shared by ${state.affectedApplications}\\.`),
  );
  await page.keyboard.press("Escape");
  await restoreDialog.waitFor({ state: "detached" });
  await page.waitForFunction(
    () =>
      document.activeElement?.dataset?.version === "3" &&
      !document.querySelector("#editor").classList.contains("dialog-behind"),
  );
  assert.equal(state.rollbacks.length, 0, "dismissing Restore does not roll back");
  await restoreButton.click();
  await restoreDialog
    .getByRole("button", { name: "Restore version", exact: true })
    .click();
  await page
    .locator("#message")
    .getByText(/Policy version restored/)
    .waitFor();
  assert.equal(state.rollbacks.length, 1);
  assert.deepEqual(state.rollbacks[0], { revision: 4, target_revision: 3 });
  assert.deepEqual(errors, []);
};
