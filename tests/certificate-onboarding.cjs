/* aegis-browser-suite: {"name": "onboarding"} */
/* API-intercepted UX tests. No external CA registration or DNS changes. */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
(async () => {
  const assets = path.join(__dirname, "../internal/app/assets");
  const server = http.createServer((req, res) => {
    const name = req.url === "/" ? "index.html" : req.url.slice(1);
    if (!["index.html", "app.js", "style.css"].includes(name)) {
      res.writeHead(404);
      res.end();
      return;
    }
    res.setHeader(
      "Content-Type",
      name.endsWith(".js")
        ? "text/javascript"
        : name.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.end(fs.readFileSync(path.join(assets, name)));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = "http://127.0.0.1:" + server.address().port;
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    for (const scenario of [
      "first request",
      "credential retry",
      "issuance retry",
      "saved setup",
      "registration recovery",
      "close during registration",
    ]) {
      const context = await browser.newContext();
      const page = await context.newPage();
      const errors = [];
      page.on("pageerror", (e) => errors.push(e.message));
      const calls = { account: [], credential: [], certificate: [] };
      let accounts =
        scenario === "saved setup"
          ? [
              {
                id: 1,
                directory: "https://acme-v02.api.letsencrypt.org/directory",
                email: "owner@example.test",
                tos_accepted_at: new Date().toISOString(),
              },
            ]
          : [];
      let credentials =
        scenario === "saved setup"
          ? [{ id: 2, name: "Saved Cloudflare", provider: "cloudflare" }]
          : [];
      let certificates = [];
      let failed = false;
      let releaseRegistration;
      await page.route("**/api/**", async (route) => {
        const request = route.request(),
          url = new URL(request.url());
        let data = [],
          status = 200;
        if (url.pathname === "/api/setup") data = { setup_required: false };
        if (url.pathname === "/api/me")
          data = { username: "test-admin", csrf: "test-csrf" };
        if (url.pathname === "/api/status")
          data = {
            configuration_version: 1,
            database_available: true,
            propagation_seconds: 2,
            dropped_access_logs: 0,
          };
        if (url.pathname === "/api/acme/directory")
          data = { terms_url: "https://example.test/terms" };
        if (url.pathname === "/api/acme/accounts") {
          if (request.method() === "POST") {
            const body = request.postDataJSON();
            calls.account.push(body);
            if (scenario === "close during registration")
              await new Promise((resolve) => {
                releaseRegistration = resolve;
              });
            accounts = [
              {
                id: 1,
                directory: "https://acme-v02.api.letsencrypt.org/directory",
                email: body.email,
                tos_accepted_at: new Date().toISOString(),
              },
            ];
            data = { id: 1 };
            status = 201;
            if (scenario === "registration recovery" && !failed) {
              failed = true;
              status = 503;
              data = { error: "Response lost after registration" };
            }
          } else data = accounts;
        }
        if (url.pathname === "/api/dns/credentials") {
          if (request.method() === "POST") {
            const body = request.postDataJSON();
            calls.credential.push(body);
            if (scenario === "credential retry" && !failed) {
              failed = true;
              status = 503;
              data = { error: "Temporary credential store failure" };
            } else {
              credentials = [
                { id: 2, name: body.name, provider: "cloudflare" },
              ];
              data = { id: 2 };
            }
          } else data = credentials;
        }
        if (
          url.pathname === "/api/acme/certificates" &&
          request.method() === "POST"
        ) {
          const body = request.postDataJSON();
          calls.certificate.push(body);
          if (scenario === "issuance retry" && !failed) {
            failed = true;
            status = 503;
            data = { error: "Temporary queue failure" };
          } else {
            data = { id: 3 };
            status = 202;
            certificates = [
              {
                id: 3,
                name: body.name,
                domains: body.domains,
                origin: "acme",
                validity: "pending",
                not_before: null,
                not_after: null,
                issuer: "",
                assigned_sites: [],
                account_id: 1,
                challenge_type: "dns-01",
              },
            ];
          }
        }
        if (url.pathname === "/api/certificates") data = certificates;
        await route.fulfill({ status, json: data });
      });
      await page.goto(base+"/#certificates");
      await page
        .getByRole("heading", { name: "Certificates", exact: true })
        .waitFor();
      await page
        .getByText("Connect an application", { exact: true })
        .waitFor();
      assert.doesNotMatch(
        await page.locator("#view").innerText(),
        /proxy host/i,
      );
      await page
        .getByRole("button", { name: "Request certificate", exact: true })
        .click();
      const dialog = page.getByRole("dialog");
      await dialog
        .getByRole("heading", { name: "Request a certificate", exact: true })
        .waitFor({ timeout: 5000 });
      await dialog
        .getByLabel("Domains", { exact: true })
        .fill("example.test, *.example.test");
      assert.equal(
        await dialog.locator("[name=challenge_type]").inputValue(),
        "dns-01",
      );
      assert.equal(
        await dialog
          .getByLabel("Certificate authority", { exact: true })
          .isVisible(),
        false,
      );
      assert.equal(
        await dialog.locator("[name=directory]").inputValue(),
        "production",
      );
      assert.equal(calls.account.length, 0);
      if (scenario !== "saved setup") {
        await dialog
          .getByLabel("Account email", { exact: true })
          .fill("owner@example.test");
        await dialog
          .getByLabel("Cloudflare API token", { exact: true })
          .fill("cloudflare_test_" + "t".repeat(32));
      } else {
        assert.equal(
          await dialog
            .getByLabel("Account email", { exact: true })
            .inputValue(),
          "owner@example.test",
        );
        assert.equal(
          await dialog
            .getByLabel("Account email", { exact: true })
            .getAttribute("readonly"),
          "",
        );
        assert.equal(
          await dialog
            .getByLabel("Cloudflare API token", { exact: true })
            .isVisible(),
          false,
        );
      }
      await page.waitForFunction(
        () => !document.querySelector("[name=accept_terms]").disabled,
      );
      await dialog
        .getByRole("button", { name: "Request certificate", exact: true })
        .click();
      assert.equal(
        calls.account.length +
          calls.credential.length +
          calls.certificate.length,
        0,
        "unchecked terms must prevent all setup side effects",
      );
      await dialog
        .getByLabel("I accept this authority’s terms of service.", {
          exact: true,
        })
        .check();
      if (scenario === "first request") {
        await dialog
          .getByLabel("Cloudflare API token", { exact: true })
          .fill("bad");
        await dialog
          .getByRole("button", { name: "Request certificate", exact: true })
          .click();
        await dialog.getByRole("alert").waitFor();
        assert.equal(
          calls.account.length,
          0,
          "invalid token syntax must not create an account",
        );
        await dialog
          .getByLabel("Cloudflare API token", { exact: true })
          .fill("cloudflare_test_" + "t".repeat(32));
        for (const width of [320, 390, 1440]) {
          await page.setViewportSize({ width, height: 900 });
          assert.equal(
            await page.evaluate(
              () => document.documentElement.scrollWidth > innerWidth,
            ),
            false,
          );
        }
        const artifacts =
          process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-onboarding-review";
        fs.mkdirSync(artifacts, { recursive: true });
        await page.screenshot({
          path: path.join(artifacts, "single-form.png"),
          fullPage: true,
        });
      }
      await dialog
        .getByRole("button", { name: "Request certificate", exact: true })
        .click();
      if (scenario === "close during registration") {
        for (let i = 0; !releaseRegistration && i < 100; i++)
          await page.waitForTimeout(10);
        assert.ok(releaseRegistration);
        await dialog
          .getByRole("button", { name: "Cancel", exact: true })
          .click();
        releaseRegistration();
        await page.waitForTimeout(600);
        assert.equal(calls.account.length, 1);
        assert.equal(calls.credential.length, 0);
        assert.equal(calls.certificate.length, 0);
        assert.deepEqual(errors, []);
        await context.close();
        console.log(
          "PASS: close during registration stops subsequent credential/issuance steps",
        );
        continue;
      }
      if (scenario === "credential retry" || scenario === "issuance retry") {
        await dialog.getByRole("alert").waitFor();
        assert.equal(
          await dialog.getByLabel("Domains", { exact: true }).inputValue(),
          "example.test, *.example.test",
        );
        assert.equal(
          await dialog
            .getByLabel("Account email", { exact: true })
            .inputValue(),
          "owner@example.test",
        );
        if (scenario === "issuance retry")
          assert.equal(
            await dialog
              .getByLabel("Cloudflare API token", { exact: true })
              .isVisible(),
            false,
            "confirmed credentials must be reused after a queue failure",
          );
        await dialog
          .getByRole("button", { name: "Request certificate", exact: true })
          .click();
      }
      await dialog.waitFor({ state: "detached" });
      assert.equal(
        calls.account.length,
        scenario === "saved setup" ? 0 : 1,
        "confirmed accounts must not be recreated on retry",
      );
      assert.equal(
        calls.credential.length,
        scenario === "saved setup"
          ? 0
          : scenario === "credential retry"
            ? 2
            : 1,
        "confirmed credentials must not be recreated on retry",
      );
      const certificate = calls.certificate.at(-1);
      assert.deepEqual(certificate.domains, ["example.test", "*.example.test"]);
      assert.equal(certificate.account_id, 1);
      assert.equal(certificate.dns_credential_id, 2);
      assert.equal(certificate.challenge_type, "dns-01");
      assert.equal(certificate.name, "example.test");
      assert.ok(!JSON.stringify(certificate).includes("cloudflare_test_"));
      assert.deepEqual(errors, []);
      await context.close();
      console.log("PASS: " + scenario);
    }
    // Application onboarding: keyboard-only create and policy assignment in one flow.
    {
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const page = await context.newPage();
      const errors = [];
      page.on("pageerror", (e) => errors.push(e.message));
      const writes = [];
      const policies = [
        {
          id: 3,
          revision: 1,
          built_in: true,
          built_in_key: "baseline-protection-observe",
          spec: { name: "Baseline protection (Observe)", mode: "observe" },
          applications: [],
        },
      ];
      const local = {
        mode: "off",
        bot_mode: "off",
        requests_per_second: 20,
        burst: 60,
        site_requests_per_second: 1000,
        site_burst: 2000,
        trusted_proxies: [],
        flood_exempt_cidrs: [],
        bot_exempt_cidrs: [],
      };
      let sites = [];
      await page.route("**/api/**", async (route) => {
        const req = route.request(),
          url = new URL(req.url()),
          p = url.pathname;
        let json = [],
          status = 200;
        if (p === "/api/setup") json = { setup_required: false };
        if (p === "/api/me") json = { username: "onboarding-test", csrf: "fixture", role: "owner" };
        if (p === "/api/status") json = { database_available: true, configuration_version: 1 };
        if (p === "/api/policies") json = policies;
        if (p === "/api/sites" && req.method() === "POST") {
          const body = req.postDataJSON();
          writes.push({ p, body });
          const policy = policies.find((item) => item.id === body.initial_policy_id);
          const site = {
            id: 7,
            name: body.name,
            hostnames: body.hostnames,
            upstream: body.upstream,
            enabled: body.enabled,
            certificate_id: body.certificate_id,
            preserve_host: body.preserve_host,
            redirect_https: body.redirect_https,
            protection: local,
            traffic_profile: body.traffic_profile,
            protection_status: policy
              ? {
                  state: "watching",
                  reason: "Request inspection records matches and allows traffic for every client.",
                  scopes: [
                    {
                      addresses: [],
                      level: "watching",
                      reason: "Request inspection is in Observe mode.",
                      policies: [
                        {
                          id: policy.id,
                          name: policy.spec.name,
                          revision: policy.revision,
                          mode: policy.spec.mode,
                          priority: 10000,
                        },
                      ],
                    },
                  ],
                }
              : { state: "unprotected", reason: "No policy is assigned.", scopes: [] },
          };
          sites.push(site);
          if (policy) policy.applications.push({ site_id: 7, source_cidrs: [], priority: 10000 });
          json = { id: 7 };
        }
        if (p === "/api/sites" && req.method() === "GET") {
          const rows = sites.map((s) => ({
            ...s,
            policies: policies.flatMap((policy) =>
              policy.applications
                .filter((a) => a.site_id === s.id)
                .map((a) => ({
                  id: policy.id,
                  name: policy.spec.name,
                  mode: policy.spec.mode,
                  revision: policy.revision,
                  source_cidrs: a.source_cidrs,
                  priority: a.priority,
                })),
            ),
          }));
          json = url.searchParams.get("include_totals")
            ? {
                applications: rows,
                protection_totals: {
                  protected: 0,
                  watching: rows.length,
                  partial: 0,
                  unprotected: 0,
                  off: 0,
                },
              }
            : rows;
        }
        if (p === "/api/dashboard")
          json = {
            minutes: 15,
            site_id: Number(url.searchParams.get("site_id")) || 0,
            at: new Date().toISOString(),
            dropped_logs: 0,
            reporting_replicas: 1,
            connections: 0,
            inflight: 0,
            systems: [],
            geo_updated_at: null,
            totals: {
              requests: 0,
              blocked: 0,
              flagged: 0,
              exempt: 0,
              errors: 0,
              rps: 0,
              clients: 0,
              mean_duration_ms: 0,
            },
            series: [],
            countries: [],
            statuses: [],
            response_statuses: [],
            signals: [],
            recent: [],
          };
        if (p === "/api/application-declarations/7")
          json = { site_id: 7, revision: 0, declarations: [] };
        if (p === "/api/protection-settings")
          json = sites.map((site) => ({ site_id: site.id, settings: local }));
        await route.fulfill({ status, json });
      });
      await page.goto(base + "/#applications");
      await page.getByRole("heading", { name: "Applications", exact: true }).waitFor();
      await page
        .getByRole("heading", { name: "Connect it. Choose protection. Verify traffic.", exact: true })
        .waitFor();
      const focused = (selector) =>
        page.evaluate((sel) => Boolean(document.activeElement?.matches(sel)), selector);
      const tabTo = async (selector, attempts = 180) => {
        for (let i = 0; i < attempts; i++) {
          await page.keyboard.press("Tab");
          if (await focused(selector)) return true;
        }
        return false;
      };
      assert.ok(await tabTo('button[data-action="new-site"]'), "keyboard reaches Add application");
      await page.keyboard.press("Enter");
      await page.locator("#site-form").waitFor();
      assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("name")), "name");
      await page.keyboard.type("Keyboard app");
      const tabToName = async (name, attempts = 80) => {
        for (let i = 0; i < attempts; i++) {
          await page.keyboard.press("Tab");
          if (
            await page.evaluate(
              (value) => document.activeElement?.getAttribute("name") === value,
              name,
            )
          )
            return true;
        }
        return false;
      };
      assert.ok(await tabToName("hostnames"), "keyboard reaches Domains");
      await page.keyboard.type("keyboard.example.test");
      assert.ok(await tabToName("upstream"), "keyboard reaches Upstream URL");
      await page.keyboard.type("http://192.0.2.10:8080");
      assert.ok(await tabTo('button[data-site-step-next]'), "keyboard reaches Continue");
      await page.keyboard.press("Enter");
      await page.locator('[data-site-step="protection"]').waitFor();
      assert.equal(
        await page.evaluate(() => document.activeElement?.getAttribute("name")),
        "initial_policy_id",
      );
      assert.equal(await page.getByLabel("Initial protection policy").inputValue(), "3");
      assert.match(
        await page.locator("[data-initial-policy-summary]").innerText(),
        /New applications start with Baseline protection \(Observe\): matches are recorded without blocking\./,
      );
      assert.ok(await tabTo('button[type="submit"]'), "keyboard reaches Save application");
      await page.keyboard.press("Enter");
      await page.waitForFunction(() => !document.querySelector("#editor")?.open);
      await page.locator("#application-list tr").filter({ hasText: "Keyboard app" }).waitFor();
      assert.equal(writes.length, 1);
      assert.equal(writes[0].body.name, "Keyboard app");
      assert.deepEqual(writes[0].body.hostnames, ["keyboard.example.test"]);
      assert.equal(writes[0].body.initial_policy_id, 3);
      await page.goto(base + "/#applications/7");
      await page.getByRole("heading", { name: "Recent traffic", exact: true }).waitFor();
      const assigned = await page.locator("#application-protection").innerText();
      assert.match(assigned, /Baseline protection \(Observe\)/);
      assert.doesNotMatch(assigned, /Local application settings/);
      assert.deepEqual(errors, []);
      await context.close();
      console.log("PASS: keyboard-only application onboarding assigns the Observe baseline in one flow");
    }
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
