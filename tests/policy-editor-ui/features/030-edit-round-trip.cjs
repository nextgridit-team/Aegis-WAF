const assert = require("node:assert/strict");

module.exports = async function (fixture) {
  const { applications, form, original, page, state } = fixture;
  // Untouched edit must preserve exact values, including fractional KiB and dormant settings.
  await page
    .getByRole("button", { name: "Save policy", exact: true })
    .click();
  await form().waitFor({ state: "detached" });
  const expected = structuredClone(original);
  expected.community_mitigations = {
    enabled: false,
    mode: "observe",
    update_mode: "pinned",
    technologies: [],
    rule_ids: [],
  };
  expected.endpoint_rates = original.endpoint_rates.map((rate) => ({
    match: "prefix",
    scope: "per-client",
    ...rate,
  }));
  expected.deception = {
    traps: [
      { path_pattern: "/.env", match: "prefix" },
      { path_pattern: "/gone", match: "exact", method: "POST" },
    ],
    decoy_response: "content",
    decoy_content: "<!doctype html><html><body>gone</body></html>",
    hidden_link: {
      routes: [{ path_pattern: "/docs/", match: "prefix" }],
    },
    honeypot_field: {
      routes: [{ path_pattern: "/contact", match: "exact" }],
    },
  };
  expected.groups = original.groups.map(({ rules, ...g }) => ({
    ...g,
    rule_ids: [],
  }));
  assert.deepEqual(state.saved.spec, expected);
  assert.deepEqual(state.saved.applications, applications);
  assert.equal(state.saved.refresh_rules, false);
  assert.deepEqual(state.saved.refresh_rule_ids, []);
};
