const assert = require("node:assert/strict");
const path = require("node:path");

module.exports = async function (fixture) {
  const { artifacts, form, page, section } = fixture;
  await section("Access & location");
  const blockObjects = form().locator(".policy-checkbox-picker").first();
  await blockObjects
    .getByPlaceholder("Find an object or group")
    .fill("Remote");
  await blockObjects.getByRole("checkbox", { name: /Remote team/ }).check();
  assert.equal(
    await form()
      .locator('[name="network_block_addresses"] option:checked')
      .count(),
    2,
  );
  const countrySearch = form().getByPlaceholder(
    "Find a country by name or code",
  );
  await countrySearch.fill("France");
  await form()
    .getByLabel(/France.*FR/)
    .check();
  assert.deepEqual(
    (await form().locator("[name=network_countries]").inputValue()).split(
      ", ",
    ),
    ["AX", "CA", "FR", "US"],
  );
  await page.screenshot({ path: path.join(artifacts, "access.png") });
};
