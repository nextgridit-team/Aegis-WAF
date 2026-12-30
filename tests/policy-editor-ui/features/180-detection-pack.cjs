const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { form, open, page, section, state } = fixture;
  // Detection pack: checkbox round-trips a boolean and stays absent when off.
  await open();
  await section("Signature protection");
  const packBox = form().locator('[name=signature_detection_pack]');
  assert.equal(await packBox.isChecked(), false);
  await packBox.check();
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.equal(state.saved.spec.managed_signatures.detection_pack, true);
  await open();
  await section("Signature protection");
  assert.equal(await packBox.isChecked(), true);
  await packBox.uncheck();
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.equal(
    Object.hasOwn(state.saved.spec.managed_signatures, "detection_pack"),
    false,
  );
};
