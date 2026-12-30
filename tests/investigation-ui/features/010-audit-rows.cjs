const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { page } = fixture;
  // The default address is the request search: its filters and rows render
  // without the audit trail beside them.
  await page.locator("#access-filters").waitFor();
  await page
    .getByRole("heading", { name: "Application requests" })
    .first()
    .waitFor();
  await page.getByText("198.51.100.7").first().waitFor();
  assert.equal(
    await page.locator("#audit-filters").count(),
    0,
    "the audit filters belong to the audit trail view",
  );
  assert.equal(
    await page.getByRole("region", { name: "Administrative audit" }).count(),
    0,
    "the audit table is not on the request search view",
  );
  // The Risk column renders each row's client-risk signals: tier signals
  // and the degradation notes, with an em dash for clean rows.
  await page
    .getByRole("columnheader", { name: "Risk", exact: true })
    .waitFor();
  await page.getByText("Elevated", { exact: true }).waitFor();
  await page.getByText("State unavailable", { exact: true }).waitFor();
  // The audit trail is its own addressed view.
  await page
    .getByRole("navigation", { name: "Activity views" })
    .getByRole("link", { name: "Audit trail", exact: true })
    .click();
  await page.waitForFunction(() => location.hash === "#activity/audit");
  await page.locator("#audit-filters").waitFor();
  const auditAction = page.getByText("Policy saved").first();
  await auditAction.waitFor();
  assert.equal(
    await auditAction.getAttribute("title"),
    "policy.saved",
    "audit action is labelled with the raw value in its title",
  );
  // Audit rows name an agent key by its key name with the id in a tooltip,
  // and link a policy change to that policy's history.
  const auditTable = page.getByRole("region", { name: "Administrative audit" });
  const agentActor = auditTable.getByText("nudge (key 3)");
  await agentActor.waitFor();
  assert.equal(await agentActor.getAttribute("title"), "Agent key 3");
  const historyLink = auditTable.getByRole("link", {
    name: /External policy · revision 4 · history/,
  });
  assert.equal(
    await historyLink.getAttribute("href"),
    "#policies?history=7",
    "audit resource links to the policy history",
  );
  // Back to the request search for the filter features that follow.
  await page
    .getByRole("navigation", { name: "Activity views" })
    .getByRole("link", { name: "Requests", exact: true })
    .click();
  await page.waitForFunction(() => location.hash === "#activity");
  await page.locator("#access-filters").waitFor();
};
