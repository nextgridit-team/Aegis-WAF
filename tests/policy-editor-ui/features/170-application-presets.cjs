const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { form, open, page, section, state } = fixture;
  // Application presets: catalogue-driven checkboxes round-trip the selection.
  await open();
  await section("Signature protection");
  const presetBox = form().locator(
    '[name=application_preset][value="wordpress"]',
  );
  assert.equal(await presetBox.isChecked(), false);
  assert.match(
    await form().locator("[data-application-presets]").innerText(),
    /WordPress/,
  );
  await presetBox.check();
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.deepEqual(state.saved.spec.managed_signatures.application_presets, [
    "wordpress",
  ]);
  await open();
  await section("Signature protection");
  assert.equal(await presetBox.isChecked(), true);
  await presetBox.uncheck();
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.equal(
    Object.hasOwn(state.saved.spec.managed_signatures, "application_presets"),
    false,
  );
};
