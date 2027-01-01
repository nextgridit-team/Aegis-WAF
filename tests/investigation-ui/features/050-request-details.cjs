const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { page, state } = fixture;
  // Request details are a routed page: deep-linkable, reload-stable and
  // back navigation returns to the filtered list with focus restored.
  await page
    .getByRole("button", { name: "More filters", exact: true })
    .click();
  await page.getByLabel("Client IP / CIDR", { exact: true }).fill("198.51.100.0/24");
  await page.locator("#access-filters button[type=submit]").click();
  await page.waitForFunction(() => location.hash.includes("client_ip=198.51.100.0"));
  const detailTrigger = page.locator(
    'tr[data-action="request-details"][data-id="11"]',
  );
  await detailTrigger.waitFor();
  await detailTrigger.click();
  await page.waitForFunction(() => location.hash === "#requests/11");
  await page
    .locator("#view")
    .getByRole("heading", { name: "Request #11", exact: true })
    .waitFor();
  await page
    .locator("#view")
    .getByRole("heading", { name: "Blocked", exact: true })
    .waitFor();
  assert.equal(
    await page.title(),
    "Request #11 · Aegis WAF",
    "routed request details set the page title",
  );
  assert.equal(
    await page
      .locator(".topbar strong")
      .textContent()
      .then((text) => text.trim()),
    "Request details",
    "header names the routed request details location",
  );
  assert.equal(
    await page
      .getByRole("navigation", { name: "Main navigation" })
      .getByRole("link", { name: "Investigate", exact: true })
      .getAttribute("aria-current"),
    "true",
    "request details keeps its Investigate group current in the sidebar",
  );
  assert.equal(
    await page
      .locator("nav.group-tabs")
      .getByRole("link", { name: "Audit & requests", exact: true })
      .getAttribute("aria-current"),
    "page",
    "request details marks the Audit & requests tab current",
  );
  assert.equal(
    await page.locator("dialog[open]").count(),
    0,
    "request details render in the document flow, not a modal",
  );
  await page.waitForFunction(() => {
    const active = document.activeElement;
    return active?.tagName === "H1" && active.textContent === "Request #11";
  });
  assert.ok(
    state.detailRequests.includes(11),
    "routed request details load the recorded request: " + JSON.stringify(state.detailRequests),
  );
  await page.reload();
  await page
    .locator("#view")
    .getByRole("heading", { name: "Request #11", exact: true })
    .waitFor();
  assert.equal(
    await page.evaluate(() => location.hash),
    "#requests/11",
    "reloading keeps the request address",
  );
  await page.waitForFunction(() => document.activeElement?.tagName === "H1");
  assert.equal(
    await page.evaluate(
      () => getComputedStyle(document.activeElement).outlineStyle,
    ),
    "solid",
    "the request heading takes the token focus ring, not the user-agent default",
  );
  await page.goBack();
  await page.waitForFunction(() => location.hash.startsWith("#activity?"));
  await page
    .getByRole("heading", { name: "Application requests", exact: true })
    .first()
    .waitFor();
  await page.waitForFunction(
    () =>
      document.activeElement?.dataset.action === "request-details" &&
      document.activeElement?.dataset.id === "11",
    null,
    { timeout: 5000 },
  );
  assert.match(
    decodeURIComponent(page.url()),
    /client_ip=198\.51\.100\.0\/24/,
    "back returns to the originating filtered list",
  );
  // The in-page Back control follows the same history path and restores focus.
  await detailTrigger.click();
  await page.waitForFunction(() => location.hash === "#requests/11");
  await page.locator("#view [data-request-back]").click();
  await page.waitForFunction(() => location.hash.startsWith("#activity?"));
  await page
    .getByRole("heading", { name: "Application requests", exact: true })
    .first()
    .waitFor();
  await page.waitForFunction(
    () =>
      document.activeElement?.dataset.action === "request-details" &&
      document.activeElement?.dataset.id === "11",
    null,
    { timeout: 5000 },
  );
};
