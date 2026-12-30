const assert = require("node:assert/strict");
const path = require("node:path");

module.exports = async function (fixture) {
  const { artifacts, form, page, section } = fixture;
  // Explicit community mode survives form submission and reload, even while disabled.
  assert.equal(
    await form().locator("[name=community_mode]").inputValue(),
    "inherit",
  );
  await section("Targeted rules");
  await form().locator("[name=community_enabled]").check();
  await form()
    .locator("[name=community_mode]")
    .selectOption("observe");
  await form().getByLabel("Follow official feed automatically", { exact: true }).check();
  const officialRule = form().locator('[data-community-rule][value="101"]');
  const customRule = form().locator('[data-community-rule][value="102"]');
  const containmentRule = form().locator('[data-community-rule][value="103"]');
  const retiredRule = form().locator('[data-community-rule][value="104"]');
  const selectionField = form().locator("[name=community_selection]");
  // A following policy defaults to the curated Recommended set: the
  // recommended official rule is checked and the other official rule is not.
  assert.equal(await selectionField.inputValue(), "recommended");
  assert.equal(await officialRule.isChecked(), true);
  assert.equal(await officialRule.isDisabled(), true);
  assert.equal(await containmentRule.isChecked(), false);
  assert.equal(await containmentRule.isDisabled(), true);
  // A retired rule is never selected or editable while following.
  assert.equal(await retiredRule.isChecked(), false);
  assert.equal(await retiredRule.isDisabled(), true);
  assert.equal(await customRule.isChecked(), false);
  assert.equal(await customRule.isDisabled(), false);
  await selectionField.selectOption("all");
  assert.equal(await containmentRule.isChecked(), true);
  assert.equal(await retiredRule.isChecked(), false);
  assert.equal(await retiredRule.isDisabled(), true);
  await selectionField.selectOption("recommended");
  assert.equal(await containmentRule.isChecked(), false);
  assert.equal(await officialRule.isChecked(), true);
  await form().getByLabel("Follow official feed automatically", { exact: true }).uncheck();
  assert.equal(await officialRule.isDisabled(), false);
  assert.equal(await retiredRule.isDisabled(), false);
  assert.equal(await retiredRule.isChecked(), false);
  await officialRule.uncheck();
  await form().getByLabel("Follow official feed automatically", { exact: true }).check();
  // Technology selection drives technology-scoped guards; duplicates collapse.
  await form()
    .locator("[name=community_technologies]")
    .fill("php, php");
  await page.screenshot({ path: path.join(artifacts, "community-mode.png") });
  await form().locator("[name=community_enabled]").uncheck();
};
