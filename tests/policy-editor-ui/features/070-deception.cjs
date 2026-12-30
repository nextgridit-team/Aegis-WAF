const assert = require("node:assert/strict");
const path = require("node:path");

module.exports = async function (fixture) {
  const { artifacts, expand, form, page } = fixture;
  // Deception traps: the structured editor drives the JSON field.
  await form().getByRole("button", { name: "Add trap" }).click();
  const trapRow = form().locator(".policy-deception-trap-row").last();
  await trapRow.getByLabel("Path pattern", { exact: true }).fill("/.git/");
  await trapRow.getByLabel("Method", { exact: true }).selectOption("POST");
  const trapsJSON = form().locator("[name=deception]");
  assert.equal(JSON.parse(await trapsJSON.inputValue()).traps.length, 3);
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).traps.at(-1), {
    path_pattern: "/.git/",
    match: "prefix",
    method: "POST",
  });
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).decoy_content, "<!doctype html><html><body>gone</body></html>");
  await form()
    .getByRole("button", { name: "Load suggested starter list" })
    .click();
  assert.equal(await form().locator(".policy-deception-trap-row").count(), 11);
  assert.equal(
    JSON.parse(await trapsJSON.inputValue()).traps[0].path_pattern,
    "/.env",
  );
  await form().locator("#deception-decoy-response").selectOption("not_found");
  assert.equal(
    "decoy_response" in JSON.parse(await trapsJSON.inputValue()),
    false,
  );
  await form()
    .locator(".policy-deception-trap-row")
    .last()
    .getByRole("button", { name: "Remove trap" })
    .click();
  assert.equal(await form().locator(".policy-deception-trap-row").count(), 10);
  // Application robots.txt controls: on, a non-default interval in both
  // directions, then off. The rebuild stays quiet and the JSON omits robots_txt.
  const robotsEnabled = form().locator("[data-robots-enabled]");
  const robotsRefresh = form().locator("[data-robots-refresh]");
  assert.equal(await robotsEnabled.inputValue(), "false");
  assert.equal(await robotsRefresh.isDisabled(), true);
  await robotsEnabled.selectOption("true");
  assert.equal(await robotsRefresh.isDisabled(), false);
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
    enabled: true,
    refresh_seconds: 3600,
  });
  await robotsRefresh.fill("7200");
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
    enabled: true,
    refresh_seconds: 7200,
  });
  await robotsRefresh.fill("1800");
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
    enabled: true,
    refresh_seconds: 1800,
  });
  await robotsEnabled.selectOption("false");
  assert.equal(
    await page.evaluate(() => 1),
    1,
    "the editor still answers after turning robots.txt off with a custom interval",
  );
  assert.equal(
    "robots_txt" in JSON.parse(await trapsJSON.inputValue()),
    false,
  );
  assert.equal(await robotsRefresh.isDisabled(), true);
  assert.equal(
    await form().locator(".policy-deception-trap-row").count(),
    10,
    "turning robots.txt off keeps the trap rows",
  );
  // Hidden link injection: on by default from the saved fixture, route rows
  // drive hidden_link.routes, removing the last route turns the option off,
  // and a raw JSON paste restores both the toggle and the rows.
  const hiddenEnabled = form().locator("[data-hidden-link-enabled]");
  const hiddenRoutes = form().locator(".policy-hidden-link-row");
  assert.equal(await hiddenEnabled.inputValue(), "true");
  assert.equal(await hiddenRoutes.count(), 1);
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).hidden_link, {
    routes: [{ path_pattern: "/docs/", match: "prefix" }],
  });
  const honeypotEnabled = form().locator("[data-honeypot-enabled]");
  const honeypotRoutes = form().locator(".policy-honeypot-field-row");
  assert.equal(await honeypotEnabled.inputValue(), "true");
  assert.equal(await honeypotRoutes.count(), 1);
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).honeypot_field, {
    routes: [{ path_pattern: "/contact", match: "exact" }],
  });
  await form().getByRole("button", { name: "Add hidden link route", exact: true }).click();
  const hiddenRow = hiddenRoutes.last();
  await hiddenRow.getByLabel("Path pattern", { exact: true }).fill("/blog");
  await hiddenRow.getByLabel("Match", { exact: true }).selectOption("exact");
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).hidden_link, {
    routes: [
      { path_pattern: "/docs/", match: "prefix" },
      { path_pattern: "/blog", match: "exact" },
    ],
  });
  await hiddenRow.getByLabel("Match", { exact: true }).selectOption("prefix");
  await hiddenRow.getByLabel("Path pattern", { exact: true }).fill("/");
  assert.equal(
    await hiddenRow
      .getByLabel("Path pattern", { exact: true })
      .evaluate((el) => el.validity.valid),
    false,
    "a prefix route of / must not match every page",
  );
  await hiddenRow.getByLabel("Path pattern", { exact: true }).fill("/blog");
  await hiddenRow
    .getByRole("button", { name: /Remove hidden link route 2/ })
    .click();
  assert.equal(await hiddenRoutes.count(), 1);
  await hiddenRoutes
    .first()
    .getByRole("button", { name: /Remove hidden link route 1/ })
    .click();
  assert.equal(await hiddenEnabled.inputValue(), "false");
  assert.equal("hidden_link" in JSON.parse(await trapsJSON.inputValue()), false);
  await hiddenEnabled.selectOption("true");
  assert.equal(await hiddenRoutes.count(), 1);
  await hiddenRoutes
    .first()
    .getByLabel("Path pattern", { exact: true })
    .fill("/docs/");
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).hidden_link, {
    routes: [{ path_pattern: "/docs/", match: "prefix" }],
  });
  // Honeypot field routes: add one, reject an all-pages prefix, remove the
  // last route to turn the option off, and toggle it back on.
  await form()
    .getByRole("button", { name: "Add honeypot field route", exact: true })
    .click();
  const honeypotRow = honeypotRoutes.last();
  await honeypotRow.getByLabel("Path pattern", { exact: true }).fill("/support");
  await honeypotRow.getByLabel("Match", { exact: true }).selectOption("prefix");
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).honeypot_field, {
    routes: [
      { path_pattern: "/contact", match: "exact" },
      { path_pattern: "/support", match: "prefix" },
    ],
  });
  await honeypotRow.getByLabel("Path pattern", { exact: true }).fill("/");
  assert.equal(
    await honeypotRow
      .getByLabel("Path pattern", { exact: true })
      .evaluate((el) => el.validity.valid),
    false,
    "a prefix honeypot route of / must not match every page",
  );
  await honeypotRow.getByLabel("Path pattern", { exact: true }).fill("/support");
  await honeypotRow
    .getByRole("button", { name: /Remove honeypot field route 2/ })
    .click();
  assert.equal(await honeypotRoutes.count(), 1);
  await honeypotRoutes
    .first()
    .getByRole("button", { name: /Remove honeypot field route 1/ })
    .click();
  assert.equal(await honeypotEnabled.inputValue(), "false");
  assert.equal("honeypot_field" in JSON.parse(await trapsJSON.inputValue()), false);
  await honeypotEnabled.selectOption("true");
  assert.equal(await honeypotRoutes.count(), 1);
  await honeypotRoutes
    .first()
    .getByLabel("Path pattern", { exact: true })
    .fill("/checkout");
  await honeypotRoutes
    .first()
    .getByLabel("Match", { exact: true })
    .selectOption("exact");
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).honeypot_field, {
    routes: [{ path_pattern: "/checkout", match: "exact" }],
  });
  // Raw JSON paste path: an external change carrying robots_txt must leave
  // the structured controls and the serialized JSON in agreement, and later
  // change events must not flip the toggle against the saved value.
  await expand("Edit deception as JSON");
  await trapsJSON.fill(
    JSON.stringify({
      traps: [{ path_pattern: "/probe-a" }, { path_pattern: "/probe-b" }],
      robots_txt: { enabled: true, refresh_seconds: 7200 },
    }),
  );
  await trapsJSON.dispatchEvent("change");
  assert.equal(await form().locator(".policy-deception-trap-row").count(), 2);
  assert.equal(await robotsEnabled.inputValue(), "true");
  assert.equal(await robotsRefresh.inputValue(), "7200");
  assert.equal(await robotsRefresh.isDisabled(), false);
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
    enabled: true,
    refresh_seconds: 7200,
  });
  await trapsJSON.blur();
  await trapsJSON.dispatchEvent("change");
  assert.equal(await robotsEnabled.inputValue(), "true");
  assert.equal(await robotsRefresh.inputValue(), "7200");
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).robots_txt, {
    enabled: true,
    refresh_seconds: 7200,
  });
  // A paste that omits robots.txt turns the controls off and keeps the JSON
  // free of robots_txt across later change events, despite a non-default
  // interval left in the refresh input.
  await trapsJSON.fill(
    JSON.stringify({ traps: [{ path_pattern: "/probe-a" }] }),
  );
  await trapsJSON.dispatchEvent("change");
  assert.equal(await robotsEnabled.inputValue(), "false");
  assert.equal(await robotsRefresh.isDisabled(), true);
  assert.equal(
    "robots_txt" in JSON.parse(await trapsJSON.inputValue()),
    false,
  );
  await trapsJSON.blur();
  await trapsJSON.dispatchEvent("change");
  assert.equal(await robotsEnabled.inputValue(), "false");
  assert.equal(
    "robots_txt" in JSON.parse(await trapsJSON.inputValue()),
    false,
  );
  // A raw JSON paste carrying hidden_link restores the toggle and routes,
  // and one without it clears both without touching the trap rows.
  await trapsJSON.fill(
    JSON.stringify({
      traps: [{ path_pattern: "/probe-a" }],
      hidden_link: { routes: [{ path_pattern: "/landing", match: "exact" }] },
    }),
  );
  await trapsJSON.dispatchEvent("change");
  assert.equal(await hiddenEnabled.inputValue(), "true");
  assert.equal(await hiddenRoutes.count(), 1);
  assert.deepEqual(
    JSON.parse(await trapsJSON.inputValue()).hidden_link,
    { routes: [{ path_pattern: "/landing", match: "exact" }] },
  );
  await trapsJSON.fill(JSON.stringify({ traps: [{ path_pattern: "/probe-a" }] }));
  await trapsJSON.dispatchEvent("change");
  assert.equal(await hiddenEnabled.inputValue(), "false");
  assert.equal("hidden_link" in JSON.parse(await trapsJSON.inputValue()), false);
  assert.equal(await honeypotEnabled.inputValue(), "false");
  assert.equal("honeypot_field" in JSON.parse(await trapsJSON.inputValue()), false);
  assert.equal(await form().locator(".policy-deception-trap-row").count(), 1);
  await trapsJSON.fill(
    JSON.stringify({
      traps: [{ path_pattern: "/probe-a" }],
      honeypot_field: { routes: [{ path_pattern: "/order", match: "prefix" }] },
    }),
  );
  await trapsJSON.dispatchEvent("change");
  assert.equal(await honeypotEnabled.inputValue(), "true");
  assert.equal(await honeypotRoutes.count(), 1);
  assert.deepEqual(JSON.parse(await trapsJSON.inputValue()).honeypot_field, {
    routes: [{ path_pattern: "/order", match: "prefix" }],
  });
  await page.screenshot({ path: path.join(artifacts, "deception.png") });
  await page.screenshot({ path: path.join(artifacts, "traffic.png") });
};
