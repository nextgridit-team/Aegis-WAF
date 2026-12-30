const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { form, page, section, state } = fixture;
  await section("Application assignments");
  await form()
    .locator("[data-scale-for=assignment_priority]")
    .last()
    .press("ArrowRight");
  assert.equal(
    await form().locator("[data-assignment-priority]").last().inputValue(),
    "102",
  );
  state.failSave = true;
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await page.getByText("Database unavailable", { exact: true }).waitFor();
  assert.equal(await form().count(), 1);
  assert.equal(
    await form().locator("[name=requests_per_second]").inputValue(),
    "39",
  );
  assert.equal(
    await form().locator("[name=signature_argument_limit]").inputValue(),
    "2500",
  );
};
