const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { errors, page } = fixture;
  // The audit trail is its own addressed view; its rows link to history.
  await page
    .getByRole("navigation", { name: "Activity views" })
    .getByRole("link", { name: "Audit trail", exact: true })
    .click();
  await page.waitForFunction(() => location.hash === "#activity/audit");
  await page.locator("#audit-filters").waitFor();
  const auditTable = page.getByRole("region", { name: "Administrative audit" });
  const historyLink = auditTable.getByRole("link", {
    name: /External policy · revision 4 · history/,
  });
  // The audit link opens the policy's history; closing it drops the query
  // from the address without leaving the page.
  await historyLink.click();
  await page.waitForFunction(() => location.hash === "#policies?history=7");
  const historyDialog = page.locator("dialog[open]");
  await historyDialog.getByRole("heading", { name: "External policy · history", exact: true }).waitFor();
  assert.match(await historyDialog.innerText(), /Block/);
  assert.match(await historyDialog.innerText(), /Changed by/);
  const historyRows = historyDialog.locator("tbody tr");
  assert.match(await historyRows.nth(0).innerText(), /nudge \(key 3\)/);
  assert.match(await historyRows.nth(1).innerText(), /admin/);
  await historyDialog.getByRole("button", { name: "Close dialog", exact: true }).click();
  await page.waitForFunction(() => location.hash === "#policies");
  await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
  const policyList = page.getByRole("region", { name: "Protection policies" });
  await policyList.getByText("External policy").waitFor();
  assert.equal(
    await page.locator('[data-section-state="error"]').count(),
    0,
    "the Policies page renders its protection policies section",
  );
  assert.deepEqual(errors, []);
};
