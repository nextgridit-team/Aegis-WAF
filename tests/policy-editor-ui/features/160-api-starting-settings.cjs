const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { expand, form, open, page, section, state } = fixture;
  // Policy-owned API starting values and connection controls round-trip explicitly.
  await section("Signature protection");
  await form()
    .getByRole("button", { name: "Use API starting settings", exact: true })
    .click();
  assert.equal(
    await form().locator("[name=signature_body_kib]").inputValue(),
    "1024",
  );
  assert.equal(
    await form().locator("[name=signature_response_mode]").inputValue(),
    "off",
  );
  assert.equal(await form().locator("[name=bot_enabled]").isChecked(), false);
  await expand("API methods and stream inspection");
  assert.equal(
    await form().locator("[name=signature_methods_auto]").isChecked(),
    false,
  );
  assert.deepEqual(
    new Set(
      (
        await form().locator("[name=signature_allowed_methods]").inputValue()
      ).split(/[, ]+/),
    ),
    new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]),
  );
  await form().locator("[name=signature_types_auto]").uncheck();
  await form()
    .locator("[name=signature_allowed_content_types]")
    .fill("application/x-ndjson, application/x-protobuf");
  await form().locator("[name=signature_stream_window_kib]").fill("16");
  await expand("Signature exceptions");
  // Field declarations moved to the application (#301); the policy keeps
  // only the honour switch, which round-trips through the saved spec.
  await form()
    .locator("[name=signature_declarations]")
    .selectOption("off");
  await form()
    .locator("[name=signature_declaration_content_types]")
    .fill("rich-text, sql");
  await section("Bot & flood protection");
  await expand("Connection and stream limits");
  await form()
    .getByLabel("Enable connection and stream limits", { exact: true })
    .check();
  await form().locator("[name=connection_client_max]").fill("2");
  await form().locator("[name=connection_max]").fill("5");
  await form().locator("[name=connection_duration]").fill("90");
  await form().locator("[name=connection_idle]").fill("30");
  await form().locator("[name=name]").fill("API starting policy");
  state.failSave = false;
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  await page.waitForFunction(() => location.hash === "#policies");
  assert.equal(state.saved.spec.managed_signatures.stream_window_bytes, 16384);
  assert.deepEqual(state.saved.spec.managed_signatures.allowed_content_types, [
    "application/x-ndjson",
    "application/x-protobuf",
  ]);
  assert.equal(state.saved.spec.mode, "observe");
  assert.equal(state.saved.spec.community_mitigations.mode, "observe");
  assert.equal(state.saved.spec.community_mitigations.update_mode, "follow");
  assert.equal(state.saved.spec.community_mitigations.selection, "recommended");
  assert.deepEqual(state.saved.spec.community_mitigations.rule_ids, [101]);
  assert.deepEqual(state.saved.spec.community_mitigations.technologies, ["php"]);
  assert.equal(state.saved.spec.managed_signatures.body_limit_bytes, 1048576);
  assert.equal(state.saved.spec.managed_signatures.argument_limit, 1000);
  assert.equal(state.saved.spec.managed_signatures.declarations, "off");
  assert.deepEqual(state.saved.spec.managed_signatures.declaration_content_types, [
    "rich-text",
    "sql",
  ]);
  assert.deepEqual(state.saved.spec.connection_limits, {
    enabled: true,
    max_concurrent: 5,
    max_per_client: 2,
    max_duration_seconds: 90,
    idle_timeout_seconds: 30,
  });
  const savedAPI = structuredClone(state.saved.spec);
  await open();
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  assert.deepEqual(state.saved.spec, savedAPI);
};
