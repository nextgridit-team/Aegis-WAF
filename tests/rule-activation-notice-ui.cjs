/* aegis-browser-suite: {"name": "rule-activation-notice"} */
/* Rule activation notice fixture: production bundle, stubbed API.
   Run BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/rule-activation-notice-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-rule-activation-notice";
  fs.mkdirSync(artifacts, { recursive: true });
  const server = http.createServer((req, res) => {
    const f = path.join(
      __dirname,
      "../internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]),
    );
    if (!fs.existsSync(f)) return res.writeHead(404).end();
    res.setHeader(
      "Content-Type",
      f.endsWith(".js")
        ? "application/javascript"
        : f.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'",
    );
    res.end(fs.readFileSync(f));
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
    // The verdicts below are the shapes POST /api/rules/{id}/activate emits:
    // a policy-bound rule is not in effect (assigned_policy replaces it), a
    // standalone rule on an application without a policy is in effect for
    // every client and carries no message.
    const baseline = {
      id: 7,
      name: "Baseline protection (Observe)",
      mode: "observe",
      source_cidrs: [],
      uses_rule: false,
    };
    const rules = [
      {
        id: 1,
        site_id: 1,
        spec: {
          schema_version: 1,
          name: "Policy-bound probe",
          scope: { site_id: 1 },
          all: [{ field: "path", op: "matches", value: "/.env" }],
          action: "block",
          ttl_seconds: 600,
        },
        enabled: false,
        expires_at: null,
        revision: 1,
        status: "draft",
        effective: false,
        effective_scope: "none",
        effective_source: "assigned_policy",
        effective_reason: "assigned_policy",
        effective_policies: [baseline],
      },
      {
        id: 2,
        site_id: 2,
        spec: {
          schema_version: 1,
          name: "Standalone probe",
          scope: { site_id: 2 },
          all: [{ field: "path", op: "matches", value: "/.env" }],
          action: "block",
          ttl_seconds: 600,
        },
        enabled: false,
        expires_at: null,
        revision: 1,
        status: "draft",
        effective: false,
        effective_scope: "none",
        effective_source: "standalone_rule",
        effective_reason: "not_activated",
        effective_policies: [],
      },
    ];
    const activations = [];
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const p = new URL(request.url()).pathname;
      let json = [],
        status = 200;
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/login/sso") json = { enabled: false };
      if (p === "/api/me")
        json = { username: "notice-test", csrf: "fixture", role: "owner" };
      if (p === "/api/status")
        json = {
          database_available: true,
          configuration_version: 1,
          management_plaintext_non_loopback: false,
        };
      if (p === "/api/sites")
        json = [
          {
            id: 1,
            name: "Policy-bound app",
            hostnames: ["bound.example.com"],
          },
          { id: 2, name: "Open app", hostnames: ["open.example.com"] },
        ];
      if (
        p === "/api/certificates" ||
        p === "/api/acme/accounts" ||
        p === "/api/acme/jobs" ||
        p === "/api/dns/credentials" ||
        p === "/api/address-objects" ||
        p === "/api/address-groups"
      )
        json = [];
      if (p === "/api/rules" && request.method() === "GET") json = rules;
      if (p === "/api/rules/1/activate" && request.method() === "POST") {
        activations.push(request.postDataJSON());
        json = {
          activated: true,
          action: "observe",
          in_effect: false,
          policy_bound: true,
          effective: false,
          effective_scope: "none",
          effective_source: "assigned_policy",
          effective_reason: "assigned_policy",
          effective_policies: [baseline],
          message:
            "Not in use: the application uses the policy Baseline protection (Observe), which replaces standalone rule activation, so this rule is not applied to its traffic. Add the rule to the policy or attach it as an emergency rule instead.",
        };
      }
      if (p === "/api/rules/2/activate" && request.method() === "POST") {
        activations.push(request.postDataJSON());
        json = {
          activated: true,
          action: "observe",
          in_effect: true,
          policy_bound: false,
          effective: true,
          effective_scope: "all",
          effective_source: "standalone_rule",
          effective_reason: "",
          effective_policies: [],
        };
      }
      await route.fulfill({ status, json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#rules`);
    await page.getByRole("heading", { name: "Rules", exact: true }).waitFor();
    const notice = () => page.locator("#message .notice");
    const row = (name) =>
      page
        .getByRole("region", { name: "Rules", exact: true })
        .locator("tbody tr")
        .filter({ hasText: name });
    // The list already reports the policy replacement before activation.
    await row("Policy-bound probe")
      .getByText(
        "Not in use: Policy-bound app uses the policy Baseline protection (Observe).",
        { exact: true },
      )
      .waitFor();

    // A rule the assigned policy replaces answers with the warning style.
    await row("Policy-bound probe")
      .getByRole("button", { name: "Observe", exact: true })
      .click();
    const warning = notice();
    await warning.waitFor();
    assert.ok(
      ((await warning.getAttribute("class")) || "").includes("warning"),
      "the not-in-use activation notice uses the warning style",
    );
    assert.equal(
      await warning.getAttribute("role"),
      "status",
      "the warning stays a status message for screen readers",
    );
    assert.equal(
      await warning.locator("svg").count(),
      0,
      "the warning carries no success check mark",
    );
    assert.match(
      await warning.innerText(),
      /Not in use: the application uses the policy Baseline protection \(Observe\), which replaces standalone rule activation/,
    );

    // Light and dark, 1440 and 390: the warning notice renders without overflow.
    const warningBackgrounds = {};
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 });
      for (const theme of ["light", "dark"]) {
        await page.evaluate(async (next) => {
          document.documentElement.dataset.theme = next;
          // Let the colour transition finish before the screenshot.
          await new Promise((resolve) => requestAnimationFrame(resolve));
          const running = document
            .getAnimations()
            .filter((animation) => animation.playState === "running");
          await Promise.all(
            running.map((animation) =>
              animation.finished.catch(() => undefined),
            ),
          );
        }, theme);
        assert.equal(
          await warning.count(),
          1,
          "warning notice remains visible while checking layout",
        );
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth > window.innerWidth + 1,
        );
        assert.equal(overflow, false, `no overflow at ${width}px ${theme}`);
        warningBackgrounds[theme] = await warning.evaluate((el) =>
          getComputedStyle(el).backgroundColor,
        );
        await page.screenshot({
          path: path.join(artifacts, `warning-${theme}-${width}.png`),
          fullPage: true,
        });
      }
    }

    // A rule that takes effect for every client keeps the success style.
    await page.setViewportSize({ width: 1440, height: 1000 });
    await row("Standalone probe")
      .getByRole("button", { name: "Observe", exact: true })
      .click();
    const success = page
      .locator("#message .notice")
      .filter({ hasText: "Observation activated" });
    await success.waitFor();
    assert.ok(
      !((await success.getAttribute("class")) || "").includes("warning"),
      "an activation that takes effect for every client keeps the success style",
    );
    assert.equal(
      await success.getAttribute("role"),
      "status",
      "the success notice is a status message",
    );
    assert.equal(
      await success.locator("svg").count(),
      1,
      "the success notice keeps its check mark",
    );
    assert.match(
      await success.innerText(),
      /Observation activated\. Matching traffic will continue to the upstream\./,
    );

    // The two notices are visually distinct in both themes.
    const successBackgrounds = {};
    for (const theme of ["light", "dark"]) {
      await page.evaluate(async (next) => {
        document.documentElement.dataset.theme = next;
        await new Promise((resolve) => requestAnimationFrame(resolve));
        const running = document
          .getAnimations()
          .filter((animation) => animation.playState === "running");
        await Promise.all(
          running.map((animation) =>
            animation.finished.catch(() => undefined),
          ),
        );
      }, theme);
      successBackgrounds[theme] = await success.evaluate((el) =>
        getComputedStyle(el).backgroundColor,
      );
      await page.screenshot({
        path: path.join(artifacts, `success-${theme}-1440.png`),
      });
    }
    for (const theme of ["light", "dark"]) {
      assert.notEqual(
        successBackgrounds[theme],
        warningBackgrounds[theme],
        `success and warning notices differ in ${theme} mode`,
      );
    }
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });

    assert.deepEqual(
      activations.map((body) => body.action),
      ["observe", "observe"],
      "both rows activated through the real handler",
    );
    assert.deepEqual(activations[0], { action: "observe", ttl_seconds: 600 });
    assert.deepEqual(errors, [], "no page errors");
    console.log("rule activation notice UI fixture passed");
  } finally {
    await browser.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});