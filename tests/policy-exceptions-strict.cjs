/* aegis-browser-suite: {"name": "exceptions"} */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-exceptions-strict";
  fs.mkdirSync(artifacts, { recursive: true });
  const server = http.createServer((req, res) => {
    const file = path.join(
      __dirname,
      "../internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]),
    );
    if (!fs.existsSync(file)) return res.writeHead(404).end();
    res.setHeader(
      "Content-Type",
      file.endsWith(".js")
        ? "application/javascript"
        : file.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'",
    );
    res.end(fs.readFileSync(file));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const original = {
      name: "Exceptions policy",
      description: "",
      mode: "block",
      flood_enabled: false,
      bot_enabled: false,
      block_empty_user_agent: false,
      requests_per_second: 100,
      burst: 200,
      site_requests_per_second: 100,
      site_burst: 200,
      managed_signatures: {
        set_id: "crs-fixture",
        mode: "block",
        paranoia_level: 1,
        inbound_threshold: 5,
        outbound_threshold: 5,
        body_limit_bytes: 65600,
        body_limit_action: "process_partial",
        response_mode: "off",
        response_body_limit_bytes: 50000,
        response_body_limit_action: "process_partial",
        excluded_rule_ids: [],
        scoped_exclusions: [
          { rule_ids: [942100], path_prefix: "/search" },
        ],
      },
      groups: [],
    };
    const applications = [{ site_id: 1, source_cidrs: [], priority: 10000 }];
    let policies = [
      { id: 1, revision: 3, spec: structuredClone(original), applications },
    ];
    const saves = [];
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const p = new URL(request.url()).pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "exceptions-test", csrf: "fixture" };
      if (p === "/api/status")
        json = { database_available: true, configuration_version: 1 };
      if (p === "/api/sites") json = [{ id: 1, name: "Public app", policies: [] }];
      if (p === "/api/address-objects") json = [];
      if (p === "/api/address-groups") json = [];
      if (p === "/api/signature-sets")
        json = [
          {
            id: "crs-fixture",
            name: "OWASP CRS",
            version: "4.30.0",
            rule_count: 627,
            digest: "a".repeat(64),
          },
        ];
      if (p === "/api/rule-catalog") json = [];
      if (p === "/api/policy-capacity")
        json = {
          memory_budget: 536870912,
          estimated_bytes: 314572800,
          distinct: 1,
          engines: 1,
          evictions: 2,
          recompiles: 1,
          community_rules: {
            limit: 2000,
            stored: 102,
            remaining: 1898,
            per_source_limit: 2000,
            sources: 1,
          },
          configurations: [],
        };
      if (p === "/api/policies") json = policies;
      if (
        p === "/api/policies/1" &&
        ["POST", "PUT"].includes(request.method())
      ) {
        const body = request.postDataJSON();
        saves.push(body);
        const community = body.spec.community_mitigations || {};
        const spec = {
          ...body.spec,
          groups: (body.spec.groups || []).map((g) => ({ ...g, rules: [] })),
          community_mitigations: {
            enabled: community.enabled || false,
            mode: community.mode || "observe",
            update_mode: community.update_mode || "pinned",
            technologies: community.technologies || [],
            rule_ids: community.rule_ids || [],
            rules: [],
          },
        };
        policies = [
          {
            id: 1,
            revision: policies[0].revision + 1,
            spec,
            applications: body.applications,
          },
        ];
        json = { id: 1 };
      }
      await route.fulfill({ status, json });
    });
    const form = () => page.locator("#policy-form");
    await page.goto(`http://127.0.0.1:${server.address().port}/#policies`);
    await page.locator('[data-action="edit-policy"]').first().click();
    await form().waitFor();
    const section = async (text) => {
      await page
        .getByRole("navigation", { name: "Policy sections" })
        .getByRole("button", { name: text })
        .click();
    };
    const expand = async (text) => {
      const d = form()
        .locator("details")
        .filter({ has: page.locator(":scope > summary", { hasText: text }) });
      if (!(await d.getAttribute("open")))
        await d.locator(":scope > summary").click();
    };
    await section("Signature protection");
    await expand("Signature exceptions");
    await expand("Edit scoped exclusions as JSON");
    const raw = form().locator("[name=signature_scoped_exclusions]");
    const status = form().locator("[data-exception-status]");
    // A misspelled scope key must fail editor validation naming the key.
    await raw.fill(
      JSON.stringify([
        {
          rule_ids: [942100],
          path_prefix: "/search",
          client_cidr: ["10.0.0.0/8"],
        },
      ]),
    );
    assert.equal(
      await raw.evaluate((e) => e.validity.valid),
      false,
      "unknown key accepted by editor validation",
    );
    assert.match(
      await status.innerText(),
      /client_cidr/,
      "editor error does not name the unknown key",
    );
    // Known keys still validate.
    await raw.fill(
      JSON.stringify([
        {
          rule_ids: [942100],
          path_prefix: "/search",
          parameters: ["q"],
          client_cidrs: ["10.0.0.0/8"],
        },
      ]),
    );
    assert.equal(await raw.evaluate((e) => e.validity.valid), true);
    assert.equal(await form().locator(".policy-exception-row:disabled").count(), 0);
    await page.screenshot({ path: path.join(artifacts, "exceptions.png") });
    // Saving a changed scoped exception on a Block policy offers Observe
    // first: Cancel saves nothing, Block keeps enforcing, and Observe-first
    // saves the same exception with the policy switched to Observe.
    assert.equal(
      await form().locator("[data-save-applications]").textContent(),
      "Shared by 1 application",
      "the save action names the affected application count",
    );
    await form()
      .getByRole("button", { name: "Add scoped exception", exact: true })
      .click();
    const newRow = form().locator(".policy-exception-row").last();
    await newRow
      .getByLabel("Signature rule IDs", { exact: true })
      .fill("942100");
    await newRow
      .getByLabel("Request path prefix", { exact: true })
      .fill("/strict-check");
    const savePolicy = page.getByRole("button", {
      name: "Save policy",
      exact: true,
    });
    const choiceDialog = page.getByRole("dialog", {
      name: "Save with Observe first?",
    });
    await savePolicy.click();
    await choiceDialog
      .getByRole("heading", { name: "Save with Observe first?" })
      .waitFor();
    const choiceText = await choiceDialog.innerText();
    assert.match(choiceText, /Exceptions policy/);
    assert.match(choiceText, /shared by 1 application\b/);
    assert.match(
      choiceText,
      /The scoped-exception change takes effect as soon as you save\./,
      "the dialog copy stays neutral for additions and removals",
    );
    assert.equal(
      await choiceDialog
        .getByRole("button", { name: "Save in Observe mode", exact: true })
        .count(),
      1,
      "the Observe-first choice is offered",
    );
    await choiceDialog
      .getByRole("button", { name: "Cancel", exact: true })
      .click();
    await choiceDialog.waitFor({ state: "detached" });
    assert.equal(saves.length, 0, "cancelling the choice saves nothing");
    assert.equal(await form().count(), 1);
    await savePolicy.click();
    await choiceDialog
      .getByRole("button", { name: "Save in Block mode", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(saves.length, 1);
    assert.equal(saves[0].spec.mode, "block", "Block mode is kept when chosen");
    assert.deepEqual(saves[0].spec.managed_signatures.scoped_exclusions.at(-1), {
      rule_ids: [942100],
      path_prefix: "/strict-check",
    });
    // The Observe-first choice is keyboard reachable and switches the mode.
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    await page.locator('[data-action="edit-policy"]').first().click();
    await form().waitFor();
    await section("Signature protection");
    await expand("Signature exceptions");
    await form()
      .getByRole("button", { name: "Add scoped exception", exact: true })
      .click();
    const secondRow = form().locator(".policy-exception-row").last();
    await secondRow
      .getByLabel("Signature rule IDs", { exact: true })
      .fill("942190");
    await secondRow
      .getByLabel("Request path prefix", { exact: true })
      .fill("/graphql");
    await savePolicy.click();
    await choiceDialog
      .getByRole("heading", { name: "Save with Observe first?" })
      .waitFor();
    assert.equal(
      await page.evaluate(() => document.activeElement?.textContent?.trim()),
      "Save in Observe mode",
      "the Observe-first choice receives initial focus",
    );
    await page.keyboard.press("Enter");
    await form().waitFor({ state: "detached" });
    assert.equal(saves.length, 2);
    assert.equal(
      saves[1].spec.mode,
      "observe",
      "Observe-first saves the policy in Observe mode",
    );
    assert.deepEqual(saves[1].spec.managed_signatures.scoped_exclusions.at(-1), {
      rule_ids: [942190],
      path_prefix: "/graphql",
    });
    // A Block save without a scoped-exception change does not prompt.
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    assert.match(
      await page.locator("tbody tr").first().innerText(),
      /Observe/,
      "the policy list reflects the Observe-first save",
    );
    await page.locator('[data-action="edit-policy"]').first().click();
    await form().waitFor();
    await section("Policy basics");
    await form()
      .getByRole("radiogroup", { name: "Policy mode", exact: true })
      .getByRole("radio", { name: /^Block/ })
      .click();
    await savePolicy.click();
    await form().waitFor({ state: "detached" });
    assert.equal(saves.length, 3);
    assert.equal(saves[2].spec.mode, "block");
    // Removing the last scoped exception on a Block/Block policy still asks
    // before blocking resumes, and an unchanged empty list does not prompt.
    await page
      .getByRole("heading", { name: "Policies", exact: true })
      .waitFor();
    await page.locator('[data-action="edit-policy"]').first().click();
    await form().waitFor();
    await section("Signature protection");
    await expand("Signature exceptions");
    for (let remaining = 3; remaining > 0; remaining--)
      await form()
        .getByRole("button", { name: "Remove exception 1", exact: true })
        .click();
    assert.equal(
      await form().locator("[name=signature_scoped_exclusions]").inputValue(),
      "[]",
      "removing every row leaves an empty scoped exception list",
    );
    await savePolicy.click();
    await choiceDialog
      .getByRole("heading", { name: "Save with Observe first?" })
      .waitFor();
    await choiceDialog
      .getByRole("button", { name: "Cancel", exact: true })
      .click();
    await choiceDialog.waitFor({ state: "detached" });
    assert.equal(saves.length, 3, "cancelling the removal saves nothing");
    await savePolicy.click();
    await choiceDialog
      .getByRole("button", { name: "Save in Block mode", exact: true })
      .click();
    await form().waitFor({ state: "detached" });
    assert.equal(saves.length, 4);
    assert.equal(saves[3].spec.mode, "block");
    assert.deepEqual(saves[3].spec.managed_signatures.scoped_exclusions, []);
    await page
      .getByRole("heading", { name: "Policies", exact: true })
      .waitFor();
    await page.locator('[data-action="edit-policy"]').first().click();
    await form().waitFor();
    await savePolicy.click();
    await form().waitFor({ state: "detached" });
    assert.equal(saves.length, 5);
    assert.deepEqual(saves[4].spec.managed_signatures.scoped_exclusions, []);
    assert.deepEqual(errors, []);
    console.log(
      "PASS: unknown scoped-exclusion keys rejected with the key named; known keys still validate; Block saves offer Observe-first for added and removed exceptions, Cancel saves nothing, Block keeps blocking, and unchanged saves skip the choice",
    );
  } finally {
    await browser.close();
    server.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
