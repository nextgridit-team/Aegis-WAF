const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { page, state } = fixture;
  // URL state survives reload: the same filters are re-applied.
  await page.reload();
  await page.locator("#access-filters").waitFor();
  await page.waitForFunction(() => document.body.textContent.includes("192.0.2.7"));
  assert.equal(
    await page.getByLabel("Application", { exact: true }).inputValue(),
    "2",
    "site filter must be restored from the URL",
  );
  assert.equal(
    await page.getByLabel("Decision", { exact: true }).inputValue(),
    "true",
    "decision filter must be restored from the URL",
  );
  // The risk tier filter rides the same Apply flow into the URL, the API
  // request and the export link.
  await page.getByLabel("Risk tier", { exact: true }).selectOption("log");
  const tierRequest = page.waitForResponse(
    (response) =>
      new URL(response.url()).searchParams.get("min_risk_tier") === "log",
  );
  await page.locator("#access-filters button[type=submit]").click();
  await page.waitForFunction(() => location.hash.includes("min_risk_tier=log"));
  await tierRequest;
  assert.ok(
    state.seenQueries.some((q) => q.includes("min_risk_tier=log")),
    "risk tier filter must reach the API: " + JSON.stringify(state.seenQueries),
  );
  // The bounded export link carries the active filters.
  await page.waitForFunction(() => {
    const link = document.querySelector('a[href*="/access-logs/export"]');
    return (link?.getAttribute("href") || "").includes("min_risk_tier=");
  });
  const exportHref = await page
    .getByRole("link", { name: "CSV" })
    .getAttribute("href");
  assert.match(exportHref, /site_id=2/, "export link carries filters");
  assert.match(exportHref, /access-logs\/export/, "export link targets the export route");
  assert.match(
    exportHref,
    /min_risk_tier=/,
    "export link carries the risk tier filter",
  );
  // Clear resets the view. The hash changes before the clear-triggered
  // repaint lands, so wait for the fresh unfiltered page's own rows before
  // typing into the filters: a fill or click against the outgoing form is
  // discarded when the repaint replaces it.
  await page.locator('[data-activity-action="clear"]').first().click();
  await page.waitForFunction(() => location.hash === "#activity");
  await page.waitForFunction(
    () =>
      document.body.textContent.includes("198.51.100.7") &&
      !document.body.textContent.includes("192.0.2.7"),
  );
};
