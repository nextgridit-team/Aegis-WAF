const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { form, open, section } = fixture;
  await open();
  await section("Policy basics");
  const modes = form().getByRole("radiogroup", {
    name: "Policy mode",
    exact: true,
  });
  await modes.getByRole("radio", { checked: true }).press("End");
  assert.equal(await form().locator("[name=mode]").inputValue(), "block");
  await modes.getByRole("radio", { checked: true }).press("Home");
  assert.equal(await form().locator("[name=mode]").inputValue(), "off");
};
