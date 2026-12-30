const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { page } = fixture;
  // The investigation filter form renders for both sections.
  await page.locator("#access-filters").waitFor();
  await page.locator("#audit-filters").waitFor();
  await page.getByRole("heading", { name: "Application requests" }).first().waitFor();
  await page.getByText("198.51.100.7").first().waitFor();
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
  // The Risk column renders each row's client-risk signals: tier signals
  // and the degradation notes, with an em dash for clean rows.
  await page
    .getByRole("columnheader", { name: "Risk", exact: true })
    .waitFor();
  await page.getByText("Elevated", { exact: true }).waitFor();
  await page.getByText("State unavailable", { exact: true }).waitFor();
};
