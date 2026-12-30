const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { page, state } = fixture;
  // A Load more that is still in flight when the filter changes must not
  // land afterwards: its rows belong to the superseded filter and its
  // cursor would send the next Load more into the previous filter's
  // sequence. The stub holds the response until the fresh page has fully
  // rendered, then releases it — the ordering is forced, so this fails
  // deterministically if the dashboard keeps the stale response.
  state.holdCursorResponse = true;
  await page.getByRole("button", { name: "Load more" }).click();
  await page.getByLabel("Client IP / CIDR", { exact: true }).fill("192.0.2.0/24");
  await page.locator("#access-filters button[type=submit]").click();
  await page.waitForFunction(() => location.hash.includes("client_ip=192.0.2.0"));
  // Only this filter's repaint shows the 192.0.2.x rows, so this waits
  // for the fresh page itself, not for a state the previous view already
  // satisfied.
  await page.waitForFunction(() =>
    document.body.textContent.includes("192.0.2.7"),
  );
  // The fresh page is rendered; release the held response from the
  // superseded filter. Give the dashboard a bounded moment to apply it if
  // it still would, then assert neither its rows nor its cursor landed.
  const requestsBeforeRelease = state.accessPages.length;
  state.releaseCursor();
  await page.waitForTimeout(150);
  assert.ok(
    !(await page.evaluate(() => document.body.textContent.includes("203.0.113.50"))),
    "a Load-more response from a superseded filter must not append its rows",
  );
  assert.ok(
    await page.getByRole("button", { name: "Load more" }).isVisible(),
    "the fresh page's cursor must survive a superseded Load-more response",
  );
  // Dropping the superseded response is the whole reaction: no follow-up
  // request may be issued for it either.
  assert.equal(
    state.accessPages.length,
    requestsBeforeRelease,
    "dropping a superseded Load-more response must not issue further requests: " + JSON.stringify(state.accessPages),
  );
};
