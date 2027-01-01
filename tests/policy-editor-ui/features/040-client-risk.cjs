const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { expand, form, open, original, page, state } = fixture;
  // Client risk scoring: the saved tuning round-trips through the editor,
  // editing a field lands in the payload, and Off omits the object —
  // absence means off, so the spec must not carry a tombstone.
  await open();
  await expand("Client risk scoring");
  assert.equal(
    await form().locator("[name=client_risk_mode]").inputValue(),
    "observe",
    "saved mode must be restored",
  );
  assert.equal(
    await form().locator("[name=client_risk_weight_managed_rule_hit]").inputValue(),
    "4",
    "saved weight must be restored",
  );
  assert.equal(
    await form().locator("[name=client_risk_weight_trap_path]").inputValue(),
    "6",
    "saved trap-path weight must be restored",
  );
  assert.equal(
    await form().locator("[name=client_risk_weight_robots_ignored]").inputValue(),
    "4",
    "saved robots-ignored weight must be restored",
  );
  assert.equal(
    await form().locator("[name=client_risk_weight_canary_trip]").inputValue(),
    "95",
    "saved canary-trip weight must be restored",
  );
  assert.equal(
    await form().locator("[name=client_risk_weight_honeypot_field]").inputValue(),
    "7",
    "saved honeypot-field weight must be restored",
  );
  assert.equal(
    await form().locator("[data-client-risk] input[type=number]").count(),
    9,
    "the scorer accumulates nine signals, so nine weight fields are offered",
  );
  for (const name of [
    "client_risk_weight_trap_path",
    "client_risk_weight_canary_trip",
  ]) {
    const field = form().locator(`[name=${name}]`);
    assert.equal(await field.getAttribute("min"), "0", `${name} minimum`);
    assert.equal(await field.getAttribute("max"), "100", `${name} maximum`);
  }
  assert.match(
    await form()
      .locator("details")
      .filter({
        has: page.locator(":scope > summary", {
          hasText: "Client risk scoring",
        }),
      })
      .locator("p.muted")
      .innerText(),
    /robots\.txt-disallowed paths, canary-credential trips and honeypot-field submissions/,
    "help text must name all nine signal classes",
  );
  assert.equal(
    await form().locator("[name=client_risk_threshold_log]").inputValue(),
    "12",
    "saved threshold must be restored",
  );
  await form().locator("[name=client_risk_half_life_s]").fill("7200");
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.equal(
    state.saved.spec.client_risk.half_life_s,
    7200,
    "edited half-life must land in the saved spec",
  );
  assert.deepEqual(
    { ...state.saved.spec.client_risk, half_life_s: 3600 },
    structuredClone(original.client_risk),
    "edited client_risk must save with every field intact",
  );
  await open();
  await expand("Client risk scoring");
  // A zero weight is the documented way to disable a signal's contribution;
  // a custom weight on the two newest signals must survive the save.
  await form().locator("[name=client_risk_weight_trap_path]").fill("0");
  await form().locator("[name=client_risk_weight_canary_trip]").fill("55");
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.equal(
    state.saved.spec.client_risk.weights.trap_path,
    0,
    "a zero trap-path weight must round-trip through the spec",
  );
  assert.equal(
    state.saved.spec.client_risk.weights.canary_trip,
    55,
    "an edited canary-trip weight must land in the saved spec",
  );
  await open();
  await expand("Client risk scoring");
  assert.equal(
    await form().locator("[name=client_risk_weight_trap_path]").inputValue(),
    "0",
    "a saved zero trap-path weight must be shown on reload",
  );
  assert.equal(
    await form().locator("[name=client_risk_weight_canary_trip]").inputValue(),
    "55",
    "a saved custom canary-trip weight must be shown on reload",
  );
  await form().locator("[name=client_risk_mode]").selectOption("off");
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.equal(
    state.saved.spec.client_risk,
    undefined,
    "off must omit client_risk from the spec",
  );
};
