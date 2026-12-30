const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { form, section } = fixture;
  await section("Targeted rules");
  assert.equal(
    await form().locator("[data-group-methods]").inputValue(),
    "PROPFIND, GET",
  );
  await form().getByRole("button", { name: "POST", exact: true }).click();
  assert.match(
    await form().locator("[data-group-methods]").inputValue(),
    /PROPFIND/,
  );
};
