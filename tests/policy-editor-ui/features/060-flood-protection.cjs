const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { form, section } = fixture;
  await section("Bot & flood protection");
  await form()
    .getByRole("switch", {
      name: "Enable HTTP flood protection",
      exact: true,
    })
    .check();
  const rate = form().locator("[data-scale-for=requests_per_second]");
  await rate.press("ArrowRight");
  assert.equal(
    await form().locator("[name=requests_per_second]").inputValue(),
    "39",
  );
  await form().locator("[name=burst]").fill("1");
  assert.equal(
    await form()
      .locator("[name=burst]")
      .evaluate((e) => e.validity.valid),
    false,
  );
  await form().locator("[name=burst]").fill("120");
  assert.equal(
    await form()
      .locator("[name=burst]")
      .evaluate((e) => e.validity.valid),
    true,
  );
  assert.equal(await form().locator(".policy-endpoint-rate-row").count(), 2);
  await form()
    .getByRole("button", { name: "Add endpoint override", exact: true })
    .click();
  const endpoint = form().locator(".policy-endpoint-rate-row").last();
  assert.equal(
    await endpoint
      .getByLabel("Path pattern", { exact: true })
      .evaluate((e) => e.validity.valid),
    false,
  );
  await endpoint.getByLabel("Path pattern", { exact: true }).fill("login");
  assert.equal(
    await endpoint
      .getByLabel("Path pattern", { exact: true })
      .evaluate((e) => e.validity.valid),
    false,
  );
  await endpoint.getByLabel("Path pattern", { exact: true }).fill("/search");
  await endpoint
    .getByLabel("Endpoint requests / second", { exact: true })
    .fill("12");
  await endpoint.getByLabel("Endpoint burst allowance", { exact: true }).fill("6");
  assert.equal(
    await endpoint
      .getByLabel("Endpoint burst allowance", { exact: true })
      .evaluate((e) => e.validity.valid),
    false,
  );
  await endpoint.getByLabel("Endpoint burst allowance", { exact: true }).fill("30");
  await endpoint.getByLabel("Match", { exact: true }).selectOption("exact");
  await endpoint.getByLabel("Scope", { exact: true }).selectOption("site-wide");
  const ratesJSON = form().locator("[name=endpoint_rates]");
  assert.deepEqual(JSON.parse(await ratesJSON.inputValue()).at(-1), {
    path_pattern: "/search",
    match: "exact",
    requests_per_second: 12,
    burst: 30,
    scope: "site-wide",
  });
  const remove = endpoint.getByRole("button", {
    name: /Remove endpoint override/,
  });
  assert.equal(await remove.isEnabled(), true);
  await remove.click();
  assert.equal(await form().locator(".policy-endpoint-rate-row").count(), 2);
};
