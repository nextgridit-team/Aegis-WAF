const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { form, open, page } = fixture;
  await open();
  const saveAction = page.getByRole("button", {
    name: "Save policy",
    exact: true,
  });
  const saveImpact = form().locator("[data-save-applications]");
  assert.equal(
    await saveImpact.textContent(),
    "Shared by 2 applications",
    "the save action names the affected application count",
  );
  assert.equal(
    await saveImpact.evaluate(
      (el) =>
        el.nextElementSibling ===
        el.parentElement?.querySelector('button[type="submit"]'),
    ),
    true,
    "the affected-application count sits beside the save button",
  );
  // Policy editing is a routed page, deep-linkable and reload-stable, with
  // focus moved into the view instead of a modal.
  assert.equal(
    await page.evaluate(() => location.hash),
    "#policies/1/edit",
    "policy editor has its own address",
  );
  assert.equal(
    await page.locator("dialog[open]").count(),
    0,
    "policy editor renders in the document flow, not a modal",
  );
  await page
    .locator("#view")
    .getByRole("heading", { name: "Edit policy", exact: true })
    .waitFor();
  assert.equal(
    await page.title(),
    "Edit policy · Aegis WAF",
    "routed policy editor sets the page title",
  );
  const capacityCaption = await form()
    .locator("[data-policy-capacity]")
    .innerText();
  assert.match(
    capacityCaption,
    /1 distinct configuration \(~300 MiB estimated of 512 MiB budget\), 1 resident, 2 evictions, 1 recompile on this replica/,
    "managed-signature caption renders the capacity report",
  );
  assert.doesNotMatch(
    capacityCaption,
    /NaN|undefined/,
    "managed-signature caption has no placeholder values",
  );
  assert.equal(
    await page
      .locator(".topbar strong")
      .textContent()
      .then((text) => text.trim()),
    "Policy editor",
    "header names the routed policy editor location",
  );
  assert.equal(
    await page
      .getByRole("navigation", { name: "Main navigation" })
      .getByRole("link", { name: "Policies", exact: true })
      .getAttribute("aria-current"),
    "page",
    "policy editor keeps the Policies group current in the sidebar",
  );
  assert.equal(
    await page
      .locator("nav.group-tabs")
      .getByRole("link", { name: "Policies", exact: true })
      .getAttribute("aria-current"),
    "page",
    "policy editor marks the Policies tab current",
  );
  await page.waitForFunction(() => {
    const active = document.activeElement;
    return active?.tagName === "H1" && active.textContent === "Edit policy";
  });
  await page.reload();
  await form().waitFor();
  assert.equal(
    await page.evaluate(() => location.hash),
    "#policies/1/edit",
    "reloading keeps the policy editor address",
  );
  await page.waitForFunction(() => document.activeElement?.tagName === "H1");
  assert.equal(
    await page.evaluate(
      () => getComputedStyle(document.activeElement).outlineStyle,
    ),
    "solid",
    "the routed heading takes the token focus ring, not the user-agent default",
  );
  assert.equal(await form().locator(".policy-editor-nav button").count(), 6);
  assert.match(
    await form().locator(".policy-live-summary").innerText(),
    /capped to Observe/,
  );
};
