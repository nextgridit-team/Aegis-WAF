const assert = require("node:assert/strict");
const path = require("node:path");

const RANGES = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "fc00::/7",
  "::1/128",
  "fe80::/10",
];

// The policy editor warns when a country rule would refuse private addresses
// that no allow entry covers (issue #1396), and the warning follows the form
// as the allow entries and switches change.
module.exports = async function (fixture) {
  const { artifacts, form, page, section } = fixture;
  if (!(await form().isVisible().catch(() => false))) await fixture.open();
  await section("Access & location");
  // Open the network section if an earlier edit left it closed.
  await page.evaluate((text) => {
    const details = Array.from(
      document.querySelectorAll("#policy-form details"),
    ).find((entry) => entry.querySelector("summary")?.textContent.includes(text));
    if (details) details.open = true;
  }, "CIDR access and Geo blocking");
  const warning = form().locator("[data-private-country-warning]");
  // The stored policy observes geography and allows unknown locations.
  assert.equal(await warning.isHidden(), true);
  const choose = async (group, option) => {
    await form()
      .getByRole("radiogroup", { name: group })
      .getByRole("radio", { name: option })
      .click();
  };
  await choose("Geo mode", /^Block enforce/);
  await choose("Unknown location behavior", /^Block unknown locations/);
  assert.equal(await warning.isVisible(), true);
  let text = await warning.textContent();
  for (const range of RANGES) assert.ok(text.includes(range), text);
  assert.match(text, /Private addresses have no country/);
  await page.screenshot({ path: path.join(artifacts, "private-country-warning.png") });
  // An allow entry covers exactly the private ranges it contains.
  const allow = form().locator('[name="network_allow_cidrs"]');
  await allow.fill("192.0.2.0/24\n10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16");
  text = await warning.textContent();
  for (const range of ["127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128", "fe80::/10"])
    assert.ok(text.includes(range), text);
  for (const range of ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    assert.ok(!text.includes(range), text);
  await allow.fill("192.0.2.0/24\n" + RANGES.join("\n"));
  assert.equal(await warning.isHidden(), true);
  // Allowing unknown locations removes the refusal entirely.
  await allow.fill("192.0.2.0/24");
  assert.equal(await warning.isVisible(), true);
  await choose("Unknown location behavior", /^Allow unknown locations/);
  assert.equal(await warning.isHidden(), true);
  await choose("Unknown location behavior", /^Block unknown locations/);
  assert.equal(await warning.isVisible(), true);
  // A selected address object covers the ranges its value contains, and a
  // selected address group covers every range of its member objects.
  const allowObjects = form().locator(".policy-checkbox-picker").nth(1);
  await allowObjects
    .getByPlaceholder("Find an object or group")
    .fill("Branch");
  await allowObjects
    .getByRole("checkbox", { name: /Branch office/ })
    .check();
  text = await warning.textContent();
  assert.ok(!text.includes("10.0.0.0/8"), text);
  assert.ok(text.includes("192.168.0.0/16"), text);
  await allowObjects
    .getByRole("checkbox", { name: /Branch office/ })
    .uncheck();
  await allowObjects
    .getByPlaceholder("Find an object or group")
    .fill("Owner");
  await allowObjects
    .getByRole("checkbox", { name: /Owner networks/ })
    .check();
  assert.equal(await warning.isHidden(), true);
};
