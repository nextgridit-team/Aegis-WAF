const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { page, state } = fixture;
  // Filters land in the URL and the request after Apply.
  // The common filters sit in one visible row; the rest open on demand.
  assert.equal(
    await page.locator("#access-filters-more").isHidden(),
    true,
    "the remaining request filters start closed",
  );
  await page
    .getByRole("button", { name: "More filters", exact: true })
    .click();
  await page.locator("#access-filters-more").waitFor();
  await page.getByLabel("Application", { exact: true }).selectOption("2");
  await page.getByLabel("Decision", { exact: true }).selectOption("true");
  await page.getByLabel("Client IP / CIDR", { exact: true }).fill("198.51.100.0/24");
  const filteredRequest = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return (
      url.pathname === "/api/access-logs" &&
      url.searchParams.get("site_id") === "2" &&
      url.searchParams.get("blocked") === "true" &&
      url.searchParams.get("client_ip") === "198.51.100.0/24"
    );
  });
  await page.locator("#access-filters button[type=submit]").click();
  await filteredRequest;
  await page.waitForFunction(() => location.hash.includes("client_ip="));
  assert.match(
    decodeURIComponent(page.url()),
    /site_id=2/,
    "site filter must survive in the URL",
  );
  await page.waitForFunction(() => document.body.textContent.includes("198.51.100.7"));
  assert.ok(
    state.seenQueries.some((q) => q.includes("site_id=2") && q.includes("blocked=true") && q.includes("client_ip=198.51.100.0%2F24")),
    "filters must reach the API: " + JSON.stringify(state.seenQueries),
  );
  // Load more follows the cursor and appends without losing rows.
  await page.getByRole("button", { name: "Load more" }).click();
  await page.getByText("203.0.113.51").waitFor();
  assert.equal(
    await page
      .getByRole("row", { name: /203\.0\.113\.51/ })
      .locator("td")
      .nth(4)
      .textContent(),
    "—",
    "a row without risk signals must render the em dash in the Risk cell",
  );
  assert.ok(
    await page.getByText("198.51.100.7").first().isVisible(),
    "first page rows must remain after load more",
  );
  assert.ok(
    state.accessPages.some((q) => q.includes("cursor=Y3Vyc29yLXRva2Vu")),
    "load more must send the cursor: " + JSON.stringify(state.accessPages),
  );
  // The filter form survives the partial repaint Load more triggers — the
  // pre-refactor paint() dropped the forms until a reload restored them.
  await page.locator("#access-filters").waitFor();
  assert.equal(
    await page.getByLabel("Client IP / CIDR", { exact: true }).inputValue(),
    "198.51.100.0/24",
    "filter form and values must survive Load more without a reload",
  );
  // The surviving form is still functional: changing a filter and applying
  // drives a fresh first-page request with the cursor reset.
  await page.getByLabel("Client IP / CIDR", { exact: true }).fill("203.0.113.0/24");
  await page.locator("#access-filters button[type=submit]").click();
  await page.waitForFunction(() => location.hash.includes("client_ip=203.0.113.0"));
  // The repaint goes through the workspace shell ("Loading workspace…"),
  // then "Loading activity…", and only then replaces the appended second
  // page with the fresh first page. Absence alone matches the shell
  // state too, so wait for the fresh page's own row content: that is
  // what proves the fresh request round-tripped through the stub.
  await page.waitForFunction(
    () =>
      document.body.textContent.includes("198.51.100.7") &&
      !document.body.textContent.includes("203.0.113.50"),
  );
  assert.ok(
    state.accessPages.some((q) => q.includes("client_ip=203.0.113.0") && !q.includes("cursor=")),
    "a filter applied after Load more must drive a fresh first-page request: " + JSON.stringify(state.accessPages),
  );
};
