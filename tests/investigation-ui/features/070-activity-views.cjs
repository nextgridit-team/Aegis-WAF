const assert = require("node:assert/strict");

const tabs = (page) =>
  page.getByRole("navigation", { name: "Activity views" });

module.exports = async function (fixture) {
  const { page, state, base } = fixture;
  // Two addressed views: the request search stays the default at #activity,
  // the audit trail has its own address, and the back button moves between.
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(base + "/#activity");
  await page.locator("#access-filters").waitFor();
  assert.equal(
    await tabs(page).getByRole("link", { name: "Requests", exact: true }).getAttribute("aria-current"),
    "page",
    "the request search marks its tab current",
  );
  assert.equal(
    await tabs(page).getByRole("link", { name: "Audit trail", exact: true }).getAttribute("href"),
    "#activity/audit",
    "the audit trail tab names its own address",
  );
  // Common filters sit in one row at desktop width; the rest stay closed.
  const commonTops = await page.evaluate(() =>
    [...document.querySelectorAll("#access-filters > .field-group")].map((group) => ({
      label: group.querySelector("label")?.textContent || "",
      top: Math.round(group.getBoundingClientRect().top),
    })),
  );
  assert.deepEqual(
    commonTops.map((field) => field.label),
    ["Application", "Decision", "From", "To"],
    "the common request filters are the visible row",
  );
  const tops = commonTops.map((field) => field.top);
  assert.ok(
    Math.max(...tops) - Math.min(...tops) <= 12,
    "the common filters sit in one row: " + JSON.stringify(commonTops),
  );
  assert.equal(await page.locator("#access-filters-more").isHidden(), true);
  for (const hidden of ["Status", "Request ID", "Host", "Rule ID", "Policy ID", "Path class", "Risk tier"])
    assert.equal(
      await page.getByLabel(hidden, { exact: true }).isVisible(),
      false,
      `${hidden} filter opens on demand`,
    );
  // The results start in the first screen at 1440x900.
  const firstRow = await page.evaluate(() => {
    const row = document.querySelector("tr[data-action='request-details']");
    if (!row) return null;
    const box = row.getBoundingClientRect();
    return { top: Math.round(box.top), bottom: Math.round(box.bottom) };
  });
  assert.ok(firstRow, "the request table has rows");
  assert.ok(
    firstRow.bottom <= 900,
    `the first request row starts in the first screen at 1440x900: ${JSON.stringify(firstRow)}`,
  );
  // The rest of the filters open on demand and keep their value on Apply.
  const moreButton = page.getByRole("button", { name: "More filters", exact: true });
  await moreButton.click();
  await page.locator("#access-filters-more").waitFor();
  assert.equal(await moreButton.getAttribute("aria-expanded"), "true");
  await moreButton.click();
  assert.equal(
    await page.locator("#access-filters-more").isHidden(),
    true,
    "More filters closes again",
  );
  assert.equal(await moreButton.getAttribute("aria-expanded"), "false");
  await moreButton.click();
  await page.locator("#access-filters-more").waitFor();
  await page.getByLabel("Application", { exact: true }).selectOption("2");
  await page.getByLabel("Decision", { exact: true }).selectOption("true");
  await page.getByLabel("Host", { exact: true }).fill("portal.example.com");
  await page.locator("#access-filters button[type=submit]").click();
  await page.waitForFunction(
    () =>
      location.hash.includes("host=portal.example.com") &&
      location.hash.includes("site_id=2"),
  );
  await page.waitForFunction(() => document.querySelector(".filter-chip"));
  assert.equal(
    await page.locator("#access-filters-more").isVisible(),
    true,
    "an active on-demand filter opens its panel instead of hiding it",
  );
  assert.ok(
    state.seenQueries.some(
      (query) =>
        query.startsWith("access") &&
        query.includes("site_id=2") &&
        query.includes("host=portal.example.com"),
    ),
    "the common and on-demand filters both reach the API: " + JSON.stringify(state.seenQueries),
  );
  // Active filters show as chips; removing one drops only that filter.
  const chipLabels = await page
    .locator(".filter-chip")
    .evaluateAll((chips) => chips.map((chip) => chip.getAttribute("aria-label")));
  assert.deepEqual(
    chipLabels,
    [
      "Remove filter Application: Portal",
      "Remove filter Decision: Blocked only",
      "Remove filter Host: portal.example.com",
    ],
    "each active filter is a removable chip in the operator's wording",
  );
  await page
    .getByRole("button", { name: "Remove filter Decision: Blocked only", exact: true })
    .click();
  await page.waitForFunction(() => !location.hash.includes("blocked="));
  await page.waitForFunction(() => document.querySelectorAll(".filter-chip").length === 2);
  assert.match(
    decodeURIComponent(page.url()),
    /site_id=2/,
    "removing a chip keeps the other filters",
  );
  assert.match(
    decodeURIComponent(page.url()),
    /host=portal\.example\.com/,
    "removing a chip keeps the other filters",
  );
  await page.locator('[data-activity-action="clear"]').first().click();
  await page.waitForFunction(() => location.hash === "#activity");
  await page.waitForFunction(() => document.querySelectorAll(".filter-chip").length === 0);
  // The audit trail keeps its own address and filters; reload and back keep
  // the view the operator chose.
  await tabs(page).getByRole("link", { name: "Audit trail", exact: true }).click();
  await page.waitForFunction(() => location.hash === "#activity/audit");
  await page.locator("#audit-filters").waitFor();
  assert.equal(
    await page.locator("#access-filters").count(),
    0,
    "the request filters are not on the audit trail view",
  );
  // The audit trail's results start in the first screen at 1440x900 too.
  const auditRow = await page.evaluate(() => {
    const row = document.querySelector("#view tbody tr");
    if (!row) return null;
    const box = row.getBoundingClientRect();
    return { top: Math.round(box.top), bottom: Math.round(box.bottom) };
  });
  assert.ok(
    auditRow && auditRow.bottom <= 900,
    `the first audit row starts in the first screen at 1440x900: ${JSON.stringify(auditRow)}`,
  );
  assert.equal(
    await tabs(page).getByRole("link", { name: "Audit trail", exact: true }).getAttribute("aria-current"),
    "page",
    "the audit trail marks its tab current",
  );
  await page.getByLabel("Actor", { exact: true }).fill("admin");
  await page.locator("#audit-filters button[type=submit]").click();
  await page.waitForFunction(() => location.hash === "#activity/audit?actor=admin");
  await page.waitForFunction(() =>
    document
      .querySelector(".filter-chip")
      ?.getAttribute("aria-label") === "Remove filter Actor: admin",
  );
  assert.ok(
    state.seenQueries.some((query) => query === "audit?actor=admin"),
    "the audit filter reaches the audit API in the audit view: " + JSON.stringify(state.seenQueries),
  );
  await page.reload();
  await page.locator("#audit-filters").waitFor();
  assert.equal(
    await page.getByLabel("Actor", { exact: true }).inputValue(),
    "admin",
    "reloading keeps the audit view and its filter",
  );
  await page
    .getByRole("button", { name: "Remove filter Actor: admin", exact: true })
    .click();
  await page.waitForFunction(() => location.hash === "#activity/audit");
  await page.waitForFunction(() => document.querySelectorAll(".filter-chip").length === 0);
  await page.goBack();
  await page.waitForFunction(() => location.hash === "#activity/audit?actor=admin");
  await page.locator("#audit-filters").waitFor();
  assert.equal(
    await page.getByLabel("Actor", { exact: true }).inputValue(),
    "admin",
    "back returns to the filtered audit view",
  );
  await page.goBack();
  await page.waitForFunction(() => location.hash === "#activity/audit");
  await page.goBack();
  await page.waitForFunction(() => location.hash === "#activity");
  await page.locator("#access-filters").waitFor();
  await page.setViewportSize({ width: 1440, height: 1000 });
};
