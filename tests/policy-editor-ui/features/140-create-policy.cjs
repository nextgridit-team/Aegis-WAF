const assert = require("node:assert/strict");
const path = require("node:path");

module.exports = async function (fixture) {
  const { artifacts, expand, form, page } = fixture;
  await page
    .getByRole("button", { name: "Create policy", exact: true })
    .click();
  await form().waitFor();
  assert.equal(
    await page.evaluate(() => location.hash),
    "#policies/new",
    "creating a policy has its own address",
  );
  await page
    .locator("#view")
    .getByRole("heading", { name: "Create policy", exact: true })
    .waitFor();
  await page.reload();
  await form().waitFor();
  assert.equal(
    await page.evaluate(() => location.hash),
    "#policies/new",
    "reloading keeps the create policy address",
  );
  assert.equal(await form().locator("[name=mode]").inputValue(), "observe");
  await expand("Client risk scoring");
  assert.equal(
    await form().locator("[name=client_risk_weight_trap_path]").inputValue(),
    "8",
    "new policies must offer the trap-path default weight of 8",
  );
  assert.equal(
    await form().locator("[name=client_risk_weight_canary_trip]").inputValue(),
    "100",
    "new policies must offer the canary-trip default weight of 100",
  );
  assert.equal(
    await form().locator("[name=signature_threshold]").inputValue(),
    "5",
  );
  assert.equal(
    await form().locator("[name=signature_outbound_threshold]").inputValue(),
    "4",
  );
  assert.equal(
    await form().locator("[name=signature_argument_limit]").inputValue(),
    "1000",
  );
  await page.screenshot({ path: path.join(artifacts, "create.png") });
};
