const assert = require("node:assert/strict");
const path = require("node:path");

module.exports = async function (fixture) {
  const { artifacts, expand, form, original, page, section } = fixture;
  await section("Signature protection");
  assert.match(
    await form().locator("[data-sensitivity-label]").innerText(),
    /Custom/,
  );
  await expand("Advanced signature tuning");
  await expand("Body and response inspection");
  const sensitivity = form().getByLabel("Signature sensitivity", {exact:true});
  await sensitivity.press("End");
  await form().locator("[name=signature_outbound_threshold]").fill("6");
  await sensitivity.evaluate(el=>el.scrollIntoView({block:"center",behavior:"instant"}));
  const sensitivityBox = await sensitivity.boundingBox();
  await sensitivity.click({position:{x:sensitivityBox.width-8,y:sensitivityBox.height/2}});
  assert.equal(await form().locator("[data-sensitivity-label]").textContent(), "Custom");
  for (const [name,value] of [["signature_paranoia","2"],["signature_threshold","7"],["signature_outbound_threshold","6"]]) {
    const field=form().locator(`[name=${name}]`);
    if (name==="signature_paranoia") await field.selectOption(value); else await field.fill(value);
  }
  assert.equal(
    await form().locator("[name=signature_body_kib]").inputValue(),
    "64.0625",
  );
  await form().locator("[data-scale-for=signature_body_kib]").press("End");
  assert.equal(
    await form().locator("[name=signature_body_kib]").inputValue(),
    "1024",
  );
  assert.equal(
    await form().locator("[name=signature_argument_limit]").inputValue(),
    "1000",
  );
  await form().locator("[name=signature_argument_limit]").fill("2500");
  await expand("Signature exceptions");
  assert.equal(await form().locator(".policy-exception-row").count(), 2);
  await form()
    .getByRole("button", { name: "Add scoped exception", exact: true })
    .click();
  const row = form().locator(".policy-exception-row").last();
  await row.getByLabel("Signature rule IDs", { exact: true }).fill("942100");
  assert.equal(
    await row
      .getByLabel("Request path prefix", { exact: true })
      .evaluate((e) => e.validity.valid),
    false,
  );
  await row.getByLabel("Request path prefix", { exact: true }).fill("/api");
  const raw = form().locator("[name=signature_scoped_exclusions]");
  assert.deepEqual(JSON.parse(await raw.inputValue()).at(-1), {
    rule_ids: [942100],
    path_prefix: "/api",
  });
  // The GraphQL preset fills the #119 shape in one click: the two rules that
  // read query syntax as an attack, scoped to the query argument on a path.
  await form()
    .getByRole("button", { name: "Add GraphQL exception", exact: true })
    .click();
  const graphqlRow = form().locator(".policy-exception-row").last();
  assert.deepEqual(JSON.parse(await raw.inputValue()).at(-1), {
    rule_ids: [942190, 932235],
    path_prefix: "/graphql",
    parameters: ["query", "json.query"],
  });
  assert.match(
    await form().locator("[data-exception-status]").textContent(),
    /GraphQL exception added/,
  );
  await graphqlRow
    .getByLabel("Request path prefix", { exact: true })
    .fill("/api/graphql");
  assert.equal(
    JSON.parse(await raw.inputValue()).at(-1).path_prefix,
    "/api/graphql",
  );
  await graphqlRow
    .getByRole("button", { name: "Remove exception 4", exact: true })
    .click();
  const firstRow = form().locator(".policy-exception-row").first();
  await firstRow
    .getByRole("button", { name: "Choose rules", exact: true })
    .click();
  const picker = firstRow.locator("[data-exception-browser]");
  await picker
    .getByLabel("Category", { exact: true })
    .selectOption("First twenty");
  await picker
    .getByRole("button", { name: "Select matching", exact: true })
    .click();
  assert.equal(JSON.parse(await raw.inputValue())[0].rule_ids.length, 20);
  await picker
    .getByLabel("Category", { exact: true })
    .selectOption("Remaining");
  await picker
    .getByRole("button", { name: "Select matching", exact: true })
    .click();
  assert.match(
    await picker.locator("[data-signature-count]").innerText(),
    /at most 20/,
  );
  await picker.getByLabel("Include rule 942120", { exact: true }).click();
  assert.equal(
    await picker
      .getByLabel("Include rule 942120", { exact: true })
      .isChecked(),
    false,
  );
  assert.equal(JSON.parse(await raw.inputValue())[0].rule_ids.length, 20);
  // Changing even to an empty set clears stale inventory and preserves typed exceptions.
  const beforeSetChange = await raw.inputValue();
  await form().locator("[name=signature_set]").selectOption("");
  assert.equal(await picker.innerHTML(), "");
  assert.equal(await raw.inputValue(), beforeSetChange);
  await form().locator("[name=signature_set]").selectOption("crs-fixture");
  await expand("Edit scoped exclusions as JSON");
  await raw.fill("{broken");
  assert.equal(await raw.evaluate((e) => e.validity.valid), false);
  await raw.fill(
    JSON.stringify(original.managed_signatures.scoped_exclusions),
  );
  assert.equal(await raw.evaluate((e) => e.validity.valid), true);
  assert.equal(
    await form().locator(".policy-exception-row:disabled").count(),
    0,
  );
  await page.screenshot({ path: path.join(artifacts, "signatures.png") });
};
