const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { expand, form, open, page, section, state } = fixture;
  // Observe-first save: adding a scoped exception on a Block policy asks
  // before enforcing it, and a cancelled choice leaves the policy untouched.
  await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
  await open();
  await section("Application assignments");
  assert.match(
    await form().locator("[data-save-applications]").textContent(),
    /^Affects 0 applications$/,
    "a new policy with no assignments shows zero affected applications",
  );
  await form()
    .getByRole("button", { name: "Add application", exact: true })
    .click();
  const firstName = await form()
    .locator("[data-policy-assignment]")
    .first()
    .locator("[data-assignment-site]")
    .inputValue();
  const impactLabel = await form()
    .locator("[data-save-applications]")
    .textContent();
  const affectedCount = Number(impactLabel.match(/(\d+)/)[1]);
  assert.equal(affectedCount, 1);
  const affectedApplications = `${affectedCount} application${affectedCount === 1 ? "" : "s"}`;
  state.affectedApplications = affectedApplications;
  await form()
    .getByRole("button", { name: "Add application", exact: true })
    .click();
  const duplicateAssignment = form()
    .locator("[data-policy-assignment]")
    .last();
  await duplicateAssignment
    .getByLabel("Assignment application", { exact: true })
    .selectOption(firstName);
  assert.equal(
    await form().locator("[data-save-applications]").textContent(),
    impactLabel,
    "the count names distinct applications, not assignment rows",
  );
  await duplicateAssignment
    .getByRole("button", { name: "Remove assignment", exact: true })
    .click();
  await section("Policy basics");
  await form()
    .getByRole("radiogroup", { name: "Policy mode", exact: true })
    .getByRole("radio", { name: /^Block/ })
    .click();
  await section("Signature protection");
  await form()
    .locator("[name=signature_mode]")
    .selectOption("block", { force: true });
  await expand("Signature exceptions");
  await form()
    .getByRole("button", { name: "Add scoped exception", exact: true })
    .click();
  const observeRow = form().locator(".policy-exception-row").last();
  await observeRow
    .getByLabel("Signature rule IDs", { exact: true })
    .fill("942100");
  await observeRow
    .getByLabel("Request path prefix", { exact: true })
    .fill("/observe-check");
  const savedBeforeChoice = JSON.stringify(state.saved);
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  const observeDialog = page.getByRole("dialog", {
    name: "Save with Observe first?",
  });
  await observeDialog
    .getByRole("heading", { name: "Save with Observe first?" })
    .waitFor();
  assert.match(
    await observeDialog.innerText(),
    new RegExp(`shared by ${affectedApplications}`),
    "the choice names the affected applications",
  );
  assert.deepEqual(
    await observeDialog
      .getByRole("button")
      .evaluateAll((buttons) =>
        buttons.map((b) => b.getAttribute("aria-label") || b.textContent.trim()),
      ),
    ["Close dialog", "Cancel", "Save in Block mode", "Save in Observe mode"],
  );
  assert.equal(
    await page.locator("dialog.confirm-dialog[open]").count(),
    1,
    "the choice is a styled in-system dialog",
  );
  assert.equal(await form().count(), 1, "the editor stays open behind the choice");
  await page.keyboard.press("Escape");
  await observeDialog.waitFor({ state: "detached" });
  await page.waitForFunction(
    () => document.activeElement?.textContent === "Save policy",
  );
  assert.equal(
    JSON.stringify(state.saved),
    savedBeforeChoice,
    "cancelling the choice saves nothing",
  );
  assert.equal(await form().count(), 1);
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await observeDialog
    .getByRole("button", { name: "Save in Observe mode", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.equal(
    state.saved.spec.mode,
    "observe",
    "Observe-first saves the policy in Observe mode",
  );
  assert.deepEqual(state.saved.spec.managed_signatures.scoped_exclusions.at(-1), {
    rule_ids: [942100],
    path_prefix: "/observe-check",
  });
  await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
  assert.match(
    await page.locator("tbody tr").first().innerText(),
    /Observe/,
    "the policy list reflects the Observe-first save",
  );
};
