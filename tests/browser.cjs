/* aegis-browser-suite: {"skip": "full certificate-to-proxy flow run by tests/acme-browser.py"} */
/* Uses a dedicated test deployment. `python3 tests/acme-browser.py` provisions
   an isolated deployment and a real ACME test authority for the complete flow. */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const alertRuleLabels = require("./alert-rule-labels.cjs");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const https = require("node:https");
const { execFileSync } = require("node:child_process");
(async () => {
  const state = JSON.parse(
    fs.readFileSync(process.env.BROWSER_CREDENTIALS_FILE, "utf8"),
  );
  const base = process.env.BROWSER_BASE_URL || "http://127.0.0.1:19090";
  const out = process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-ui-review";
  fs.mkdirSync(out, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "aegis-browser-cert-"));
  const upstream = process.env.BROWSER_UPSTREAM_URL || "http://upstream:8000";
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--host-resolver-rules=MAP manual.example.test 127.0.0.1"],
  });
  const page = await browser.newPage({
    viewport: { width: 1440, height: 1000 },
    reducedMotion: "reduce",
  });
  const exceptions = [];
  page.on("pageerror", (e) => exceptions.push(e.message));
  const dialogs = [];
  const unexpectedDialogs = [];
  page.on("dialog", (d) => {
    unexpectedDialogs.push(`${d.type()}: ${d.message()}`);
    d.dismiss();
  });
  // confirmDialog answers one in-system question: it records the dialog text
  // for the checks at the end and clicks the button that names the action.
  const answerConfirm = async (title, action) => {
    const modal = page.getByRole("dialog", { name: title });
    await modal.getByRole("heading", { name: title }).waitFor();
    const text = await modal.innerText();
    dialogs.push(text);
    await modal.getByRole("button", { name: action, exact: true }).click();
    await modal.waitFor({ state: "detached" });
    return text;
  };
  const screenshot = async (name) =>
    page.screenshot({
      path: path.join(out, name + ".png"),
      fullPage: process.env.BROWSER_SCREENSHOT_FULL_PAGE !== "false",
    });
  const message = (text) => page.getByRole("status").filter({ hasText: text });
  const dialog = () => page.getByRole("dialog");
  const continueSiteForm = async () => {
    const form = dialog().locator("#site-form");
    if (!(await form.count())) return;
    if (await form.locator('[data-site-step="connection"]').isVisible()) {
      await form.getByRole("button", { name: "Continue", exact: true }).click();
      await form.locator('[data-site-step="protection"]').waitFor();
    }
  };
  const saveApplication = async () => {
    await continueSiteForm();
    await dialog().getByRole("button", { name: "Save application", exact: true }).click();
  };
  const policyEditor = () => page.locator("#policy-form");
  // Saving a policy may ask about a new or over-budget managed-signature
  // configuration in an in-system dialog; answer it and let the save finish.
  const savePolicy = async () => {
    await policyEditor()
      .getByRole("button", { name: "Save policy", exact: true })
      .click();
    const modal = page.locator("dialog.confirm-dialog[open]");
    const outcome = await Promise.race([
      modal.waitFor({ state: "visible" }).then(() => "dialog"),
      policyEditor().waitFor({ state: "detached" }).then(() => "saved"),
    ]);
    if (outcome === "saved") return;
    dialogs.push(await modal.innerText());
    await modal
      .getByRole("button", { name: "Save anyway", exact: true })
      .click();
    await modal.waitFor({ state: "detached" });
  };
  const requestDetails = () => page.locator("#view");
  const mainNav = () => page.getByRole("navigation", { name: "Main navigation" });
  const openPhoneMenu = async () => {
    const toggle = page.getByRole("button", { name: "Open menu", exact: true });
    if (!(await toggle.count()) || !(await toggle.isVisible())) return false;
    if ((await toggle.getAttribute("aria-expanded")) === "false")
      await toggle.click();
    return true;
  };
  const groupTabs = () => page.locator("nav.group-tabs");
  const navTab = (group, label) => ({
    click: async () => {
      await mainNav().getByRole("link", { name: group, exact: true }).click();
      await groupTabs().getByRole("link", { name: label, exact: true }).click();
    },
  });
  const desktopNav = async (label) => {
    const primaryGroups = {
      Dashboard: "Overview",
      Traffic: "Investigate",
      "Address objects": "Access",
    };
    if (primaryGroups[label])
      return mainNav()
        .getByRole("link", { name: primaryGroups[label], exact: true })
        .click();
    const tabGroups = {
      "Audit & requests": "Investigate",
      Rules: "Policies",
      "Agent access": "Access",
      "Certificate authorities": "Certificates",
      Proposals: "Access",
    };
    if (tabGroups[label]) return navTab(tabGroups[label], label).click();
    return mainNav().getByRole("link", { name: label, exact: true }).click();
  };
  const nav = (label) => ({
    click: async () => {
      const phone = await openPhoneMenu();
      if (label === "Rule feeds" || label === "Signature sets") {
        if (phone)
          await mainNav()
            .getByRole("link", { name: "Rules", exact: true })
            .click();
        else await desktopNav("Rules");
        await page
          .getByRole("navigation", { name: "Rule workspace" })
          .getByRole("link", { name: label, exact: true })
          .click();
        return;
      }
      if (phone) {
        await mainNav()
          .getByRole("link", { name: label, exact: true })
          .click();
        return;
      }
      await desktopNav(label);
    },
  });
  const certificate = (host, name) => {
    const chain = path.join(tmp, name + ".pem"),
      key = path.join(tmp, name + ".key");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        key,
        "-out",
        chain,
        "-days",
        "90",
        "-subj",
        "/CN=" + host,
        "-addext",
        "subjectAltName=DNS:" + host,
        "-addext",
        "basicConstraints=critical,CA:FALSE",
      ],
      { stdio: "pipe" },
    );
    return {
      chain: fs.readFileSync(chain, "utf8"),
      key: fs.readFileSync(key, "utf8"),
    };
  };
  const httpsRequest = (port, host, ca, requestPath = "/", extraHeaders = {}, includeHeaders = false) =>
    new Promise((resolve, reject) => {
      const req = https.get(
        {
          hostname: "127.0.0.1",
          port,
          servername: host,
          path: requestPath,
          headers: { Host: host, ...extraHeaders },
          ca,
          rejectUnauthorized: Boolean(ca),
        },
        (res) => {
          let body = "";
          const authorized = res.socket.authorized;
          res.on("data", (c) => (body += c));
          res.on("end", () =>
            resolve({ status: res.statusCode, body, authorized, ...(includeHeaders ? {headers: res.headers} : {}) }),
          );
        },
      );
      req.on("error", reject);
    });
  const tlsFingerprint=(port,host,ca)=>new Promise((resolve,reject)=>{
    const socket=require('node:tls').connect({host:'127.0.0.1',port:Number(port),servername:host,ca,rejectUnauthorized:true},()=>{const fingerprint=socket.getPeerCertificate().fingerprint256;socket.end();resolve(fingerprint);});socket.on('error',reject);
  });
  const eventually = async (fn) => {
    let last;
    for (let i = 0; i < 30; i++) {
      try {
        return await fn();
      } catch (e) {
        last = e;
        await page.waitForTimeout(500);
      }
    }
    throw last;
  };
  const waitForFeedSync = async (row, resultText) => {
    const success = row.getByText(resultText, { exact: true });
    const rowError = row.locator(".error-text");
    const actionError = page.locator('#message [role="alert"]');
    for (let attempt = 0; attempt < 450; attempt++) {
      if ((await success.count()) && (await success.first().isVisible())) return;
      for (const failure of [rowError, actionError]) {
        if ((await failure.count()) && (await failure.first().isVisible())) {
          throw new Error(
            `Rule feed sync failed: ${(await failure.first().innerText()).trim()}`,
          );
        }
      }
      await page.waitForTimeout(100);
    }
    throw new Error(`Timed out waiting for rule feed result "${resultText}"`);
  };
  try {
    await page.goto(base);
    await page.getByRole("heading", { name: "Set up your gateway" }).waitFor();
    await screenshot("setup-desktop");
    await page.emulateMedia({ colorScheme: "dark" });
    await page.waitForFunction(
      () => document.documentElement.dataset.theme === "dark",
    );
    await screenshot("setup-dark");
    await page
      .getByRole("button", { name: "Switch color theme", exact: true })
      .click();
    assert.equal(
      await page.evaluate(() => document.documentElement.dataset.theme),
      "light",
    );
    await page.reload();
    await page
      .getByRole("heading", { name: "Set up your gateway", exact: true })
      .waitFor();
    assert.equal(
      await page.evaluate(() => document.documentElement.dataset.theme),
      "light",
    );

    await page
      .getByLabel("Bootstrap secret", { exact: true })
      .fill("  " + state.secret + "  ");
    await page.getByLabel("Username", { exact: true }).fill("browser-admin");
    await page.getByLabel("Password", { exact: true }).fill(state.password);
    await page
      .getByRole("button", { name: "Create administrator", exact: true })
      .click();
    await page.getByRole("heading", { name: "Welcome back" }).waitFor();
    await page.getByLabel("Username", { exact: true }).fill("browser-admin");
    await page.getByLabel("Password", { exact: true }).fill(state.password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page
      .getByRole("heading", { name: "Dashboard", exact: true })
      .waitFor();
    await page
      .getByText("No traffic in this time range.", { exact: false })
      .waitFor();
    await page
      .getByText("Add an application to see protection status.", { exact: false })
      .waitFor();
    assert.doesNotMatch(
      await page.locator("#view").innerText(),
      /proxy host/i,
    );
    await screenshot("dashboard-empty");
    await nav("Certificates").click();
    await page
      .getByRole("heading", { name: "Certificates", exact: true })
      .waitFor();
    await page
      .getByText("Certificates you request or upload appear here", {
        exact: false,
      })
      .waitFor();
    await page
      .getByText("Connect an application", { exact: true })
      .waitFor();
    await screenshot("certificates-empty-desktop");
    // ACME-first onboarding creates the real account and then a real certificate.
    if (process.env.BROWSER_ACME_DIRECTORY) {
      await page
        .getByRole("button", { name: "Request certificate", exact: true })
        .click();
      await dialog()
        .getByRole("heading", { name: "Request a certificate", exact: true })
        .waitFor();
      await dialog()
        .getByLabel("Domains", { exact: true })
        .fill("app.example.test");
      await dialog()
        .getByLabel("Account email", { exact: true })
        .fill("browser@example.test");
      await dialog().getByText("Advanced options", { exact: true }).click();
      await dialog()
        .getByLabel("Certificate authority", { exact: true })
        .selectOption("custom");
      await dialog()
        .getByLabel("Directory URL", { exact: true })
        .fill(process.env.BROWSER_ACME_DIRECTORY);
      await dialog()
        .getByLabel("Domain verification", { exact: true })
        .selectOption("http-01");
      await dialog()
        .getByRole("button", { name: "Reload terms", exact: true })
        .click();
      await page.waitForFunction(
        () => !document.querySelector("[name=accept_terms]").disabled,
      );
      await dialog()
        .getByLabel("Certificate name (optional)", { exact: true })
        .fill("Application TLS");
      await dialog()
        .getByLabel("My DNS and port 80 forwarding are ready.", { exact: true })
        .check();
      // The only submit provisions the account and queues issuance; terms stay explicit.
      await dialog()
        .getByRole("button", { name: "Request certificate", exact: true })
        .click();
      assert.equal(
        await dialog()
          .getByRole("heading", { name: "Request a certificate", exact: true })
          .count(),
        1,
      );
      await dialog()
        .getByLabel("I accept this authority’s terms of service.", {
          exact: true,
        })
        .check();
      await screenshot("acme-request");
      await dialog()
        .getByRole("button", { name: "Request certificate", exact: true })
        .click();
      await message("Certificate requested.").waitFor();
      const row = page
        .locator("#certificate-list tbody tr")
        .filter({ hasText: "Application TLS" });
      await row
        .locator(".badge")
        .filter({ hasText: "Valid" })
        .waitFor({ timeout: 120000 });
      await page
        .locator(".job-row")
        .filter({ hasText: "Application TLS" })
        .getByText("Issued", { exact: true })
        .waitFor();
      await screenshot("certificates-issued-desktop");
      await row
        .getByRole("button", { name: "Connect application", exact: true })
        .click();
      await dialog()
        .getByRole("heading", { name: "Connect an application" })
        .waitFor();
      assert.equal(
        await dialog().getByLabel("Domains", { exact: true }).inputValue(),
        "app.example.test",
      );
      await dialog().getByLabel("Upstream URL", { exact: true }).fill(upstream);
      await continueSiteForm();
      await dialog()
        .getByLabel("HTTP flood protection", { exact: true })
        .selectOption("observe");
      await dialog()
        .getByLabel("Requests / second per client", { exact: true })
        .fill("35");
      await dialog()
        .getByLabel("Client burst allowance", { exact: true })
        .fill("70");
      await dialog()
        .getByLabel("Anti-bot protection", { exact: true })
        .selectOption("observe");
      await screenshot("connect-proxy");
      await saveApplication();
      await message("Application saved.").waitFor();
      await page.reload();
      await page
        .getByRole("heading", { name: "Applications", exact: true })
        .waitFor();
      const root = fs.readFileSync(process.env.BROWSER_ISSUER_ROOT, "utf8");
      for (const port of [
        process.env.BROWSER_HTTPS_PORT,
        process.env.BROWSER_ALT_HTTPS_PORT,
      ]) {
        if (!port) continue;
        await eventually(async () => {
          const response = await httpsRequest(port, "app.example.test", root);
          assert.deepEqual(response, {
            status: 200,
            body: "ACME verified application",
            authorized: true,
          });
        });
      }
      const rotationPorts=[process.env.BROWSER_HTTPS_PORT,process.env.BROWSER_ALT_HTTPS_PORT].filter(Boolean);
      const fingerprints=await Promise.all(rotationPorts.map(port=>tlsFingerprint(port,'app.example.test',root)));
      await nav('Certificates').click();
      const managedRow=page.locator('#certificate-list tbody tr').filter({hasText:'Application TLS'});
      await managedRow.getByRole('button',{name:'Details',exact:true}).click();
      await dialog().getByRole('button',{name:'Renew now',exact:true}).click();
      await message('Renewal queued.').waitFor();
      for(let index=0;index<rotationPorts.length;index++){
        // The existing certificate remains usable throughout queued reissuance.
        assert.equal((await httpsRequest(rotationPorts[index],'app.example.test',root)).status,200);
        await eventually(async()=>assert.notEqual(await tlsFingerprint(rotationPorts[index],'app.example.test',root),fingerprints[index]));
      }
      await nav('Applications').click();
      await screenshot("proxy-hosts-desktop");
    }
    // Upload and failed replacement preserve the working certificate and inputs.
    const valid = certificate("manual.example.test", "valid"),
      wrong = certificate("wrong.example.test", "wrong");
    await nav("Certificates").click();
    await page.getByRole("button", { name: "Upload PEM", exact: true }).click();
    await dialog()
      .getByLabel("Certificate name", { exact: true })
      .fill("Manual TLS");
    await dialog()
      .getByLabel("PEM certificate chain", { exact: true })
      .fill(valid.chain);
    await dialog()
      .getByLabel("PEM private key", { exact: true })
      .fill(valid.key);
    await dialog()
      .getByRole("button", { name: "Upload certificate", exact: true })
      .click();
    await message("Certificate saved.").waitFor();
    assert.ok(!(await page.content()).includes("BEGIN PRIVATE KEY"));
    let manual = page
      .locator("#certificate-list tbody tr")
      .filter({ hasText: "Manual TLS" });
    await manual
      .getByRole("button", { name: "Connect application", exact: true })
      .click();
    await dialog().getByLabel("Upstream URL", { exact: true }).fill(upstream);
    await continueSiteForm();
    await dialog()
      .getByLabel("Initial protection policy", { exact: true })
      .selectOption("0");
    await saveApplication();
    await message("Application saved.").waitFor();
    await nav("Certificates").click();
    manual = page
      .locator("#certificate-list tbody tr")
      .filter({ hasText: "Manual TLS" });
    await manual.getByRole("button", { name: "Details", exact: true }).click();
    await dialog()
      .getByRole("heading", { name: "Manual TLS", exact: true })
      .waitFor();
    assert.equal(await dialog().getByRole('button',{name:'Renew now',exact:true}).count(),0,'uploaded certificates must not offer ACME renewal');
    await dialog()
      .getByRole("button", { name: "Replace PEM", exact: true })
      .click();
    await dialog()
      .getByLabel("PEM certificate chain", { exact: true })
      .fill(wrong.chain);
    await dialog()
      .getByLabel("PEM private key", { exact: true })
      .fill(wrong.key);
    await dialog()
      .getByRole("button", { name: "Replace certificate", exact: true })
      .click();
    await dialog()
      .getByRole("alert")
      .filter({ hasText: "does not cover manual.example.test" })
      .waitFor();
    assert.equal(
      await dialog()
        .getByLabel("PEM certificate chain", { exact: true })
        .inputValue(),
      wrong.chain,
    );
    await page.keyboard.press("Escape");
    assert.equal(await dialog().count(), 0);
    // Keyboard focus and modal input must survive background status polling.
    const upload = page.getByRole("button", {
      name: "Upload PEM",
      exact: true,
    });
    await upload.focus();
    await upload.click();
    await dialog()
      .getByLabel("Certificate name", { exact: true })
      .fill("Keep my input");
    await page.waitForTimeout(4500);
    assert.equal(
      await dialog()
        .getByLabel("Certificate name", { exact: true })
        .inputValue(),
      "Keep my input",
    );
    await page.keyboard.press("Escape");
    assert.equal(
      await upload.evaluate((el) => el === document.activeElement),
      true,
    );
    // Configure opt-in evidence, draft a rule, replay it, then enforce on both replicas.
    // Cloudflare credentials are managed in the browser; never returned by reads.
    await nav("Certificate authorities").click();
    await page
      .getByRole("heading", { name: "Certificate authorities", exact: true })
      .waitFor();
    await page
      .getByRole("button", { name: "Connect Cloudflare", exact: true })
      .click();
    await dialog()
      .getByLabel("Credential name", { exact: true })
      .fill("Cloudflare browser test");
    await dialog()
      .getByLabel("Cloudflare API token", { exact: true })
      .fill("invalid");
    await dialog()
      .getByRole("button", { name: "Save Cloudflare credential", exact: true })
      .click();
    await dialog().getByRole("alert").waitFor();
    const mockToken = "browser_test_" + "c".repeat(32);
    await dialog()
      .getByLabel("Cloudflare API token", { exact: true })
      .fill(mockToken);
    await dialog()
      .getByRole("button", { name: "Save Cloudflare credential", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    const dnsMetadata = await (
      await page.request.get(base + "/api/dns/credentials")
    ).text();
    assert.ok(!dnsMetadata.includes(mockToken));
    await nav("Certificates").click();
    await page
      .getByRole("button", { name: "Request certificate", exact: true })
      .click();
    assert.equal(
      await dialog().locator("[name=challenge_type]").inputValue(),
      "dns-01",
    );
    await dialog()
      .getByLabel("Cloudflare credential", { exact: true })
      .selectOption({ label: "Cloudflare browser test" });
    assert.equal(await dialog().locator("[name=dns_ready]").isEnabled(), false);
    await dialog()
      .getByLabel("Domains", { exact: true })
      .fill("*.example.test");
    await screenshot("cloudflare-dns-form");
    await dialog()
      .getByLabel("Cloudflare credential", { exact: true })
      .selectOption("new");
    await dialog()
      .getByLabel("Cloudflare API token", { exact: true })
      .fill(mockToken);
    assert.equal(
      await dialog().getByLabel("Domains", { exact: true }).inputValue(),
      "*.example.test",
    );
    await screenshot("cloudflare-single-form");
    await page.keyboard.press("Escape");
    await page
      .getByRole("button", { name: "Switch color theme", exact: true })
      .click();
    assert.notEqual(
      await page
        .locator(".inventory")
        .evaluate((el) => getComputedStyle(el).backgroundColor),
      "rgb(255, 255, 255)",
    );
    await screenshot("certificates-dark");
    await page.reload();
    await page
      .getByRole("heading", { name: "Certificates", exact: true })
      .waitFor();
    assert.equal(
      await page.evaluate(() => document.documentElement.dataset.theme),
      "dark",
    );
    await nav("Traffic").click();
    await page
      .getByRole("heading", { name: "Traffic", exact: true })
      .waitFor();
    const captureRow = page
      .getByRole("region", { name: "Traffic capture settings", exact: true })
      .locator("tbody tr")
      .filter({ hasText: "Manual TLS" });
    await captureRow
      .getByRole("button", { name: "Configure", exact: true })
      .click();
    await dialog()
      .getByLabel("Enable bounded traffic sampling", { exact: true })
      .check();
    await dialog()
      .getByLabel("Capture paths with common token/identifier redaction", {
        exact: true,
      })
      .check();
    await dialog()
      .getByLabel("Query keys (up to four)", { exact: true })
      .fill("q");
    await dialog().getByLabel("Additional redaction patterns (one regex per line)",{exact:true}).fill("private-sample");
    await dialog()
      .getByRole("button", { name: "Save capture settings", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    await page.waitForTimeout(2500);
    const ports = [
      process.env.BROWSER_HTTPS_PORT,
      process.env.BROWSER_ALT_HTTPS_PORT,
    ].filter(Boolean);
    for (const port of ports) {
      assert.equal(
        (
          await httpsRequest(
            port,
            "manual.example.test",
            null,
            "/.env?q=Bearer+private-sample&password=never-persist",
          )
        ).status,
        200,
      );
    }
    await page.waitForTimeout(1500);
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await page
      .getByRole("button", { name: "Inspect", exact: true })
      .first()
      .waitFor();
    await page
      .getByRole("button", { name: "Inspect", exact: true })
      .first()
      .click();
    const evidenceText = await dialog().textContent();
    assert.ok(evidenceText.includes("redacted"));
    assert.ok(
      !evidenceText.includes("private-sample") &&
        !evidenceText.includes("never-persist"),
    );
    await page.keyboard.press("Escape");
    await nav("Rules").click();
    await page.getByRole("heading", { name: "Rules", exact: true }).waitFor();
    await page
      .getByRole("button", { name: "Create rule", exact: true })
      .click();
    await dialog()
      .getByLabel("Rule name", { exact: true })
      .fill("Environment file probes");
    await dialog()
      .getByLabel("Application", { exact: true })
      .selectOption({ label: "Manual TLS · manual.example.test" });
    await dialog().getByLabel("Value", { exact: true }).fill("/.env");
    await dialog()
      .getByLabel("Active lifetime (seconds)", { exact: true })
      .fill("60");
    await dialog()
      .getByRole("button", { name: "Save draft", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    const ruleRow = () =>
      page
        .getByRole("region", { name: "Rules", exact: true })
        .locator("tbody tr")
        .filter({ hasText: "Environment file probes" });
    await ruleRow().getByText("Draft", { exact: true }).waitFor();
    assert.equal(
      (await httpsRequest(ports[0], "manual.example.test", null, "/.env"))
        .status,
      200,
    );
    await ruleRow()
      .getByRole("button", { name: "Observe", exact: true })
      .click();
    await ruleRow().getByText("Observe", { exact: true }).waitFor();
    await page.waitForTimeout(2500);
    for (const port of ports)
      assert.equal(
        (await httpsRequest(port, "manual.example.test", null, "/.env")).status,
        200,
      );
    await ruleRow().getByRole("button", { name: "Test", exact: true }).click();
    await dialog()
      .getByRole("button", { name: "Evaluate locally", exact: true })
      .click();
    await dialog()
      .getByRole("status")
      .filter({ hasText: "No live requests sent" })
      .waitFor();
    assert.ok(
      (await dialog().getByRole("status").textContent()).includes("0 unknown"),
    );
    await page.keyboard.press("Escape");
    await ruleRow()
      .getByRole("button", { name: "Details", exact: true })
      .click();
    await dialog()
      .getByRole("button", { name: "Enforce blocking", exact: true })
      .click();
    await answerConfirm("Enforce blocking", "Enforce blocking");
    await dialog().waitFor({ state: "detached" });
    for (const port of ports)
      await eventually(async () =>
        assert.equal(
          (await httpsRequest(port, "manual.example.test", null, "/.env"))
            .status,
          403,
        ),
      );
    for (const port of ports)
      assert.equal(
        (await httpsRequest(port, "manual.example.test", null, "/safe")).status,
        200,
      );
    await screenshot("rules-desktop");
    await ruleRow()
      .getByRole("button", { name: "Disable", exact: true })
      .click();
    for (const port of ports)
      await eventually(async () =>
        assert.equal(
          (await httpsRequest(port, "manual.example.test", null, "/.env"))
            .status,
          200,
        ),
      );
    await ruleRow()
      .getByRole("button", { name: "Details", exact: true })
      .click();
    await dialog()
      .getByRole("button", { name: "Rollback previous", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    for (const port of ports)
      await eventually(async () =>
        assert.equal(
          (await httpsRequest(port, "manual.example.test", null, "/.env"))
            .status,
          403,
        ),
      );
    await ruleRow()
      .getByRole("button", { name: "Details", exact: true })
      .click();
    await dialog()
      .getByRole("button", { name: "Edit draft", exact: true })
      .click();
    await dialog()
      .getByRole("button", { name: "Save draft", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    await ruleRow().getByText("Draft", { exact: true }).waitFor();
    for (const port of ports)
      await eventually(async () =>
        assert.equal(
          (await httpsRequest(port, "manual.example.test", null, "/.env"))
            .status,
          200,
        ),
      );
    // JSON proposals remain drafts; invalid input stays editable, exports round-trip.
    await ruleRow()
      .getByRole("button", { name: "Details", exact: true })
      .click();
    const downloaded = page.waitForEvent("download");
    await dialog()
      .getByRole("button", { name: "Export JSON", exact: true })
      .click();
    const download = await downloaded;
    const exported = JSON.parse(fs.readFileSync(await download.path(), "utf8"));
    assert.equal(exported.all[0].value, "/.env");
    await page.keyboard.press("Escape");
    await page
      .getByRole("button", { name: "Import JSON", exact: true })
      .click();
    await dialog().getByLabel("Rule JSON", { exact: true }).fill("{bad");
    await dialog()
      .getByRole("button", { name: "Import draft", exact: true })
      .click();
    await dialog()
      .getByRole("alert")
      .filter({ hasText: "not valid JSON" })
      .waitFor();
    assert.equal(
      await dialog().getByLabel("Rule JSON", { exact: true }).inputValue(),
      "{bad",
    );
    exported.name = "Imported <img src=x> probe draft";
    await dialog()
      .getByLabel("Rule JSON", { exact: true })
      .fill(JSON.stringify(exported));
    await dialog()
      .getByRole("button", { name: "Import draft", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    await page
      .getByRole("region", { name: "Rules", exact: true })
      .locator("tbody tr")
      .filter({ hasText: "Imported <img src=x> probe draft" })
      .getByText("Draft", { exact: true })
      .waitFor();
    const importedRow = page
      .getByRole("region", { name: "Rules", exact: true })
      .locator("tbody tr")
      .filter({ hasText: exported.name });
    await importedRow
      .getByRole("button", { name: "Details", exact: true })
      .click();
    await dialog()
      .getByRole("heading", { name: exported.name, exact: true })
      .waitFor();
    assert.equal(await dialog().locator("img").count(), 0);
    await page.keyboard.press("Escape");
    // An application with an assigned policy reports the standalone rule as not in use.
    await nav("Applications").click();
    await page
      .getByRole("heading", { name: "Applications", exact: true })
      .waitFor();
    await page
      .getByRole("button", { name: "Add application", exact: true })
      .click();
    await dialog().getByLabel("Name", { exact: true }).fill("Policy-bound app");
    await dialog()
      .getByLabel("Domains", { exact: true })
      .fill("policy.example.test");
    await dialog().getByLabel("Upstream URL", { exact: true }).fill(upstream);
    await continueSiteForm();
    await dialog()
      .getByLabel("Initial protection policy", { exact: true })
      .selectOption({ label: "Baseline protection (Observe) · observe" });
    await saveApplication();
    await message("Application saved.").waitFor();
    await nav("Rules").click();
    await page.getByRole("heading", { name: "Rules", exact: true }).waitFor();
    await page
      .getByRole("button", { name: "Create rule", exact: true })
      .click();
    await dialog()
      .getByLabel("Rule name", { exact: true })
      .fill("Policy-bound probe");
    await dialog()
      .getByLabel("Application", { exact: true })
      .selectOption({ label: "Policy-bound app · policy.example.test" });
    await dialog().getByLabel("Value", { exact: true }).fill("/.env");
    await dialog()
      .getByRole("button", { name: "Save draft", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    const policyRuleRow = () =>
      page
        .getByRole("region", { name: "Rules", exact: true })
        .locator("tbody tr")
        .filter({ hasText: "Policy-bound probe" });
    await policyRuleRow()
      .getByText(
        "Not in use: Policy-bound app uses the policy Baseline protection (Observe).",
        { exact: true },
      )
      .waitFor();
    await policyRuleRow()
      .getByRole("button", { name: "Details", exact: true })
      .click();
    const policyDialogText = await dialog().textContent();
    assert.ok(
      policyDialogText.includes(
        "Not in use: Policy-bound app uses the policy Baseline protection (Observe).",
      ),
    );
    assert.ok(
      policyDialogText.includes(
        "Add the rule to the policy or attach it as an emergency rule under Policies → Emergency rules.",
      ),
    );
    await dialog()
      .getByRole("button", { name: "Enforce blocking", exact: true })
      .click();
    await answerConfirm("Enforce blocking", "Enforce blocking");
    await dialog().waitFor({ state: "detached" });
    await message(
      "Not in use: the application uses the policy Baseline protection (Observe), which replaces standalone rule activation",
    ).waitFor();
    await screenshot("rules-policy-bound");
    await eventually(async () => {
      const boundResponse = await page.request.get(
        process.env.BROWSER_PROXY_URL + "/.env",
        { headers: { Host: "policy.example.test", "User-Agent": "browser" } },
      );
      assert.equal(boundResponse.status(), 200);
    });
    await nav("Audit & requests").click();
    await page
      .getByRole("region", { name: "Application requests", exact: true })
      .getByText(/#\d+ · Observed · matched/)
      .first()
      .waitFor();
    // Dashboard and browser-managed protection operate on the real test proxy.
    await nav("Dashboard").click();
    await page
      .getByRole("heading", { name: "Incoming traffic", exact: true })
      .waitFor();
    await page
      .getByRole("combobox", { name: "Application", exact: true })
      .selectOption({ label: "Manual TLS" });
    await page.getByLabel("Time range", { exact: true }).selectOption("5");
    await page
      .getByRole("button", { name: "Protection settings", exact: true })
      .click();
    await dialog()
      .getByLabel("Application", { exact: true })
      .selectOption({ label: "Manual TLS" });
    await dialog()
      .getByLabel("Flood mode", { exact: true })
      .selectOption("observe");
    await dialog()
      .getByLabel("Bot mode", { exact: true })
      .selectOption("observe");
    await dialog()
      .getByRole("button", { name: "Save protection", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    await page
      .getByRole("status")
      .filter({ hasText: "Protection saved" })
      .waitFor();
    await page.waitForTimeout(2500);
    const botRequest = () =>
      new Promise((resolve, reject) => {
        const req = https.get(
          {
            hostname: "127.0.0.1",
            port: ports[0],
            servername: "manual.example.test",
            rejectUnauthorized: false,
            headers: {
              Host: "manual.example.test",
              "User-Agent": "sqlmap/test",
            },
          },
          (res) => {
            res.resume();
            res.on("end", () => resolve(res.statusCode));
          },
        );
        req.on("error", reject);
      });
    assert.equal(await botRequest(), 200);
    await page
      .getByRole("button", { name: "Protection settings", exact: true })
      .click();
    await dialog()
      .getByLabel("Bot mode", { exact: true })
      .selectOption("block");
    await dialog()
      .getByRole("button", { name: "Save protection", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    await eventually(async () => assert.equal(await botRequest(), 403));
    await page.locator("#dashboard-site").selectOption("");
    await page.waitForTimeout(4500);
    await page
      .getByRole("heading", { name: "Bot & flood signals", exact: true })
      .waitFor();
    await screenshot("dashboard-desktop");
    await page
      .getByRole("button", { name: "Switch color theme", exact: true })
      .click();
    await screenshot("dashboard-dark");
    await page
      .getByRole("button", { name: "Switch color theme", exact: true })
      .click();
    await page
      .getByRole("button", { name: "Enable map locations", exact: true })
      .click();
    await dialog()
      .getByRole("heading", { name: "Enable country locations", exact: true })
      .waitFor();
    await dialog().getByRole("checkbox").check();
    await dialog()
      .getByRole("button", { name: "Download country database", exact: true })
      .click();
    await dialog().waitFor({ state: "detached", timeout: 90000 });
    await page
      .getByRole("button", { name: "Update database", exact: true })
      .waitFor();
    const dashboardReport = await (
      await page.request.get(base + "/api/dashboard")
    ).json();
    const peer = dashboardReport.recent[0].peer;
    await page
      .getByRole("button", { name: "Protection settings", exact: true })
      .click();
    await dialog()
      .getByLabel("Application", { exact: true })
      .selectOption({ label: "Manual TLS" });
    await dialog()
      .getByLabel("Trusted proxy CIDRs", { exact: true })
      .fill(peer + (peer.includes(":") ? "/128" : "/32"));
    await dialog()
      .getByRole("button", { name: "Save protection", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    await page.waitForTimeout(2500);
    assert.equal(
      (
        await httpsRequest(ports[0], "manual.example.test", null, "/", {
          // A US address carried by the checked-in GeoIP test database.
          "X-Forwarded-For": "216.160.83.56",
          "User-Agent": "ordinary-browser",
        })
      ).status,
      200,
    );
    await eventually(async () => {
      const report = await (
        await page.request.get(base + "/api/dashboard")
      ).json();
      assert.ok(
        report.countries.some((c) => c.country === "US" && c.requests > 0),
      );
    });
    await page.waitForTimeout(4500);
    await screenshot("dashboard-desktop");
    // App-scoped client-IP sources, component exemptions and custom headers.
    await page
      .getByRole("button", { name: "Protection settings", exact: true })
      .click();
    await dialog()
      .getByLabel("Application", { exact: true })
      .selectOption({ label: "Manual TLS" });
    await dialog()
      .getByLabel("Flood mode", { exact: true })
      .selectOption("block");
    await dialog()
      .getByLabel("Requests / second per client", { exact: true })
      .fill("1");
    await dialog()
      .getByLabel("Client burst allowance", { exact: true })
      .fill("1");
    await dialog()
      .getByLabel("Client IP header", { exact: true })
      .selectOption("x-real-ip");
    await dialog()
      .getByLabel("HTTP flood exempt IPs / CIDRs", { exact: true })
      .fill("8.8.8.8/32");
    await dialog()
      .getByLabel("Anti-bot exempt IPs / CIDRs", { exact: true })
      .fill("8.8.8.8/32");
    await dialog()
      .getByRole("button", { name: "Save protection", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    await nav("Applications").click();
    const headerSite = () =>
      page.locator("#application-list tbody tr").filter({ hasText: "Manual TLS" });
    await headerSite()
      .getByRole("button", { name: "Edit", exact: true })
      .click();
    // The dialog opens on Connection; Continue reaches the Protection step,
    // where the client identity settings live.
    await continueSiteForm();
    await dialog().getByText("Client identity, trusted proxies and bypass list", { exact: true }).click();
    assert.equal(
      await dialog()
        .getByLabel("Client IP header", { exact: true })
        .inputValue(),
      "x-real-ip",
    );
    assert.equal(
      await dialog()
        .getByLabel("HTTP flood exempt IPs / CIDRs", { exact: true })
        .inputValue(),
      "8.8.8.8/32",
    );

    // HTTPS and proxy header settings stay on the Connection step.
    await dialog()
      .getByRole("button", { name: "Back", exact: true })
      .click();
    await dialog().getByText("HTTPS security", { exact: true }).click();
    await dialog().getByLabel("Enforce HSTS", { exact: true }).check();
    await dialog().getByLabel("HSTS max age (seconds)", { exact: true }).fill("86400");
    await dialog().getByLabel("Include subdomains in HSTS", { exact: true }).check();
    await dialog().getByText("Proxy headers", { exact: true }).click();
    const addHeader = async (side, name, value, op = "set") => {
      await dialog()
        .getByRole("button", { name: `Add ${side} header`, exact: true })
        .click();
      const row = dialog()
        .locator(`[data-header-side="${side}"] [data-header-row]`)
        .last();
      await row
        .getByLabel(
          `${side === "request" ? "Request" : "Response"} header name`,
          { exact: true },
        )
        .fill(name);
      await row.getByRole("combobox").selectOption(op);
      if (op === "set") await row.getByRole("textbox").last().fill(value);
    };
    await addHeader("request", "X-Aegis-Test", "configured");
    await addHeader("request", "X-Strip-Me", "", "remove");
    await addHeader("response", "X-Aegis-Response", "protected");
    await addHeader("response", "Server", "", "remove");
    await addHeader("request", "x-aegis-test", "duplicate");
    await saveApplication();
    await dialog()
      .getByRole("alert")
      .filter({ hasText: "unique name" })
      .waitFor();
    // The failed save stays on the Protection step; go back to the header
    // editor on the Connection step to remove the duplicate row.
    await dialog()
      .getByRole("button", { name: "Back", exact: true })
      .click();
    await dialog()
      .locator('[data-header-side="request"] [data-header-row]')
      .last()
      .getByRole("button")
      .click();
    await screenshot("proxy-header-settings");
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.equal(
        await dialog().evaluate((el) => el.scrollWidth > el.clientWidth),
        false,
        `header editor overflow ${width}`,
      );
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await saveApplication();
    await dialog().waitFor({ state: "detached" });
    await page.waitForTimeout(2500);
    const headerProbe = (ip = "8.8.8.8", ua = "sqlmap/test") =>
      new Promise((resolve, reject) => {
        const req = https.get(
          {
            hostname: "127.0.0.1",
            port: ports[0],
            servername: "manual.example.test",
            rejectUnauthorized: false,
            headers: {
              Host: "manual.example.test",
              "X-Real-IP": ip,
              "X-Forwarded-For": "192.168.1.9",
              "X-Strip-Me": "remove-me",
              "User-Agent": ua,
            },
          },
          (res) => {
            res.resume();
            res.on("end", () =>
              resolve({ status: res.statusCode, headers: res.headers }),
            );
          },
        );
        req.on("error", reject);
      });
    for (let i = 0; i < 5; i++) {
      const result = await headerProbe();
      assert.equal(result.status, 200);
      assert.equal(result.headers["x-seen-client-ip"], "8.8.8.8");
      assert.equal(result.headers["x-seen-test-header"], "configured");
      assert.equal(result.headers["x-seen-stripped-header"], "");
      assert.equal(result.headers["x-aegis-response"], "protected");
      assert.equal(result.headers.server, undefined);
    }
    assert.equal(
      (await headerProbe("1.1.1.1", "ordinary-browser")).status,
      200,
    );
    const limited = await headerProbe("1.1.1.1", "ordinary-browser");
    assert.equal(limited.status, 429);
    assert.equal(limited.headers["x-aegis-response"], "protected");
    await headerSite()
      .getByRole("button", { name: "Edit", exact: true })
      .click();
    await dialog().getByText("Proxy headers", { exact: true }).click();
    assert.equal(await dialog().getByLabel("Enforce HSTS", { exact: true }).isChecked(), true);
    assert.equal(await dialog().getByLabel("HSTS max age (seconds)", { exact: true }).inputValue(), "86400");
    await dialog()
      .getByLabel("Forward validated client headers to the upstream", {
        exact: true,
      })
      .uncheck();
    await saveApplication();
    await dialog().waitFor({ state: "detached" });
    await page.waitForTimeout(2500);
    const noForward = await headerProbe();
    assert.equal(noForward.status, 200);
    assert.equal(noForward.headers["x-seen-client-ip"], "");
    assert.equal(noForward.headers["x-seen-test-header"], "configured");
    await nav("Dashboard").click();
    await page.waitForTimeout(4500);
    await page
      .getByText(/HTTP flood exempt/)
      .first()
      .waitFor();
    // Legacy custom-source compatibility: real local download and draft import.
    await nav("Rule feeds").click();
    const addFeedSource = async (name, url) => {
      await page
        .getByRole("button", { name: "Add source", exact: true })
        .click();
      await dialog().getByLabel("Name", { exact: true }).fill(name);
      await dialog().getByLabel("Feed URL", { exact: true }).fill(url);
      await dialog()
        .getByLabel("Application", { exact: true })
        .selectOption({ label: "Manual TLS · legacy v1" });
      await dialog()
        .getByRole("button", { name: "Add source", exact: true })
        .click();
      await dialog().waitFor({ state: "detached" });
    };
    await addFeedSource(
      "Unavailable starter rules",
      "https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/missing.json",
    );
    const unavailableRow = page
      .locator("tbody tr")
      .filter({ hasText: "Unavailable starter rules" });
    const failedSyncStarted = Date.now();
    await unavailableRow
      .getByRole("button", { name: "Sync now", exact: true })
      .click();
    await assert.rejects(
      waitForFeedSync(unavailableRow, "never"),
      (error) => /feed server returned HTTP 404/.test(error.message),
    );
    assert.ok(
      Date.now() - failedSyncStarted < 15000,
      "a failed feed sync must end at once and name the page error",
    );
    await unavailableRow.getByRole("button", { name: "Remove", exact: true }).click();
    await answerConfirm("Remove rule source", "Remove source");
    await unavailableRow.waitFor({ state: "detached" });
    await addFeedSource(
      "Aegis starter rules",
      "https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/starter.json",
    );
    const starterRow = page
      .locator("tbody tr")
      .filter({ hasText: "Aegis starter rules" });
    await starterRow.getByRole("button", { name: "Sync now", exact: true }).click();
    await waitForFeedSync(starterRow, "3 pending import");
    await starterRow.getByRole("button", { name: "Review", exact: true }).click();
    await dialog()
      .getByText("Exposed configuration probes", { exact: true })
      .waitFor();
    await dialog()
      .getByRole("button", { name: "Import pending as drafts", exact: true })
      .click();
    await dialog().waitFor({ state: "detached" });
    await page
      .getByRole("status")
      .filter({ hasText: "3 draft rules imported" })
      .waitFor();
    await screenshot("rule-feeds-live");
    await nav("Signature sets").click();
    await page.getByRole("region",{name:"Available signature sets",exact:true}).getByRole("button",{name:"View signatures",exact:true}).click();
    await dialog().getByLabel("Search signatures",{exact:true}).fill("942100");
    await dialog().getByRole("region",{name:"Signature inventory",exact:true}).getByText(/SQL Injection Attack Detected/i).waitFor();
    await dialog().getByLabel("Search signatures",{exact:true}).fill("");
    await dialog().getByRole("button",{name:"Next",exact:true}).click();
    await dialog().getByText(/Page 2 of/).waitFor();
    await dialog().getByRole("button",{name:"Previous",exact:true}).click();
    await dialog().getByLabel("Entry type",{exact:true}).selectOption("response");
    assert.ok(await dialog().getByRole("region",{name:"Signature inventory",exact:true}).getByText("Response · optional",{exact:true}).count());
    await dialog().getByLabel("Entry type",{exact:true}).selectOption("request");
    for(const width of [320,390,768,1440]){
      await page.setViewportSize({width,height:1000});
      assert.ok(await dialog().evaluate(el=>el.scrollWidth<=el.clientWidth+1),"signature browser overflows dialog");
      await dialog().evaluate(el=>{el.scrollTop=0});
      await screenshot("signature-browser-"+width);
    }
    await dialog().getByRole("button",{name:"Close",exact:true}).click();

    await page.getByRole("region",{name:"Loaded signature sets",exact:true}).getByText("OWASP Core Rule Set",{exact:true}).waitFor();
    assert.equal(await page.getByRole("navigation",{name:"Rule workspace",exact:true}).evaluate(el=>getComputedStyle(el).flexDirection),"row","rule workspace tabs should stay horizontal");
    await screenshot("signature-set-loaded");
    // Address objects and MCP access are managed entirely in the dashboard.
    await nav("Address objects").click();
    await page.getByRole("button",{name:"New object",exact:true}).click();
    await dialog().getByLabel("Name",{exact:true}).fill("Agent localhost");
    await dialog().getByLabel("IP address or subnet",{exact:true}).fill("127.0.0.1");
    await dialog().getByRole("button",{name:"Save object",exact:true}).click();
    await message("Address entry saved").waitFor();
    await page.getByRole("button",{name:"New group",exact:true}).click();
    await dialog().getByLabel("Name",{exact:true}).fill("Automation sources");
    await dialog().getByLabel("Agent localhost · 127.0.0.1",{exact:true}).check();
    await dialog().getByRole("button",{name:"Save group",exact:true}).click();
    await message("Address entry saved").waitFor();
    await screenshot("address-objects");
    await nav("Agent access").click();
    await page.getByRole("heading", { name: "Agent access", exact: true }).waitFor();
    assert.equal(await page.getByRole("switch").isChecked(),false);
    const skillDownload=page.waitForEvent("download");
    await page.getByRole("link",{name:"Download agent skill",exact:true}).click();
    const downloadedSkill=await skillDownload;
    assert.equal(downloadedSkill.suggestedFilename(),"aegis-waf.zip");
    await downloadedSkill.saveAs(path.join(out,"aegis-waf.zip"));
    await page.getByRole("button",{name:"Create API key",exact:true}).click();
    await dialog().getByLabel("Key name",{exact:true}).fill("Browser review agent");
    await dialog().getByLabel("Allowed source objects / groups",{exact:true}).selectOption({label:"Automation sources · 1 objects"});
    await dialog().getByRole("button",{name:"Generate key",exact:true}).click();
    await dialog().getByRole("heading",{name:"Save your API key",exact:true}).waitFor();
    assert.ok((await dialog().getByLabel("API key",{exact:true}).inputValue()).startsWith("aegis_mcp_"));
    await dialog().getByRole("button",{name:"Done",exact:true}).click();
    await screenshot("agent-access");
    await nav("Signature sets").click();
    await page.getByRole("region",{name:"Loaded signature sets",exact:true}).getByRole("button",{name:"Apply to policy",exact:true}).click();
    await dialog().getByLabel("Policy",{exact:true}).selectOption("");
    await dialog().getByRole("button",{name:"Configure policy",exact:true}).click();
    assert.equal(await policyEditor().locator('select[name="signature_mode"]').inputValue(),"observe");
    assert.ok(await policyEditor().getByLabel("Signature set",{exact:true}).inputValue());
    await policyEditor().getByLabel("Policy name",{exact:true}).fill("External test policy");
    await policyEditor().locator('select[name="mode"]').selectOption("block",{force:true});
    await policyEditor().getByLabel("Enable anti-bot signals",{exact:true}).check();
    await policyEditor().locator('select[name="signature_mode"]').selectOption("observe",{force:true});
    await policyEditor().getByLabel("Signature set",{exact:true}).selectOption({index:1});
    for (const title of ["Advanced signature tuning", "Body and response inspection", "Signature exceptions"]) {
      const summary = policyEditor().getByText(title,{exact:true});
      if (!(await summary.locator("..").evaluate(el => el.open))) await summary.click();
    }
    await policyEditor().getByLabel("Oversized request action",{exact:true}).selectOption("process_partial");
    await policyEditor().locator('select[name="signature_response_mode"]').selectOption("observe",{force:true});
    await policyEditor().getByLabel("Response inspection limit (KiB)",{exact:true}).fill("128");
    await policyEditor().getByLabel("CRS outbound anomaly threshold",{exact:true}).fill("6");
    await policyEditor().getByLabel("Oversized response action",{exact:true}).selectOption("process_partial");
    await policyEditor().getByRole("button",{name:"Add rule group",exact:true}).click();
    await policyEditor().getByLabel("Group name",{exact:true}).fill("Imported signatures");
    await policyEditor().getByRole("group",{name:"Group signatures",exact:true}).getByRole("checkbox").first().check();
    await policyEditor().getByRole("button",{name:"Add application",exact:true}).click();
    await policyEditor().getByLabel("Assignment application",{exact:true}).selectOption({label:"Manual TLS"});
    await savePolicy();
    await policyEditor().waitFor({state:"detached"});
    await nav("Policies").click();
    await page.getByRole("heading",{name:"Policies",exact:true}).waitFor();
    await screenshot("policies-assigned");
    await eventually(async()=>assert.equal((await httpsRequest(Number(process.env.BROWSER_HTTPS_PORT),"manual.example.test",null,"/",{"User-Agent":"sqlmap"})).status,403));
    const managedAttack="/search?q="+encodeURIComponent("1' UNION SELECT password FROM users --");
    const managedHeaders={"User-Agent":"browser","Accept":"text/html"};
    await eventually(async()=>assert.equal((await httpsRequest(Number(process.env.BROWSER_HTTPS_PORT),"manual.example.test",null,managedAttack,managedHeaders)).status,200));
    const policyRow=page.locator("tbody tr").filter({hasText:"External test policy"}).filter({has:page.getByRole("button",{name:"Edit",exact:true})});
    await nav("Signature sets").click();
    await page.getByRole("region",{name:"Loaded signature sets",exact:true}).getByRole("button",{name:"Apply to policy",exact:true}).click();
    await dialog().getByLabel("Policy",{exact:true}).selectOption({label:"External test policy"});
    await dialog().getByRole("button",{name:"Configure policy",exact:true}).click();
    assert.equal(await policyEditor().getByLabel("Policy name",{exact:true}).inputValue(),"External test policy");
    assert.equal(await policyEditor().getByLabel("Group name",{exact:true}).inputValue(),"Imported signatures");
    assert.equal(await policyEditor().getByLabel("Oversized request action",{exact:true}).inputValue(),"process_partial");
    assert.equal(await policyEditor().locator('select[name="signature_response_mode"]').inputValue(),"observe");
    assert.equal(await policyEditor().getByLabel("Response inspection limit (KiB)",{exact:true}).inputValue(),"128");
    assert.equal(await policyEditor().getByLabel("CRS outbound anomaly threshold",{exact:true}).inputValue(),"6");
    assert.equal(await policyEditor().getByLabel("Oversized response action",{exact:true}).inputValue(),"process_partial");
    for (const title of ["Advanced signature tuning", "Body and response inspection", "Signature exceptions"]) {
      const summary = policyEditor().getByText(title,{exact:true});
      if (!(await summary.locator("..").evaluate(el => el.open))) await summary.click();
    }
    await screenshot("response-inspection-policy");
    assert.equal(await policyEditor().getByLabel("Assignment application",{exact:true}).locator("option:checked").textContent(),"Manual TLS");
    await policyEditor().getByRole("button",{name:"Browse signatures and exclusions",exact:true}).click();
    await policyEditor().getByLabel("Search signatures",{exact:true}).fill("942100");
    await policyEditor().getByLabel("Exclude rule 942100",{exact:true}).check();
    assert.equal(await policyEditor().getByLabel("Excluded CRS rule IDs",{exact:true}).inputValue(),"942100");
    await screenshot("policy-signature-exclusions");
    await policyEditor().getByLabel("Exclude rule 942100",{exact:true}).uncheck();
    assert.equal(await policyEditor().getByLabel("Excluded CRS rule IDs",{exact:true}).inputValue(),"");
    await policyEditor().locator('select[name="signature_mode"]').selectOption("block",{force:true});
    await savePolicy();
    await policyEditor().waitFor({state:"detached"});
    for(const port of [process.env.BROWSER_HTTPS_PORT,process.env.BROWSER_ALT_HTTPS_PORT]){
      await eventually(async()=>assert.equal((await httpsRequest(Number(port),"manual.example.test",null,managedAttack,managedHeaders)).status,403));
    }
    const hstsProbe = await httpsRequest(Number(process.env.BROWSER_HTTPS_PORT), "manual.example.test", null, "/", managedHeaders, true);
    assert.equal(hstsProbe.headers["strict-transport-security"], "max-age=86400; includeSubDomains");
    await nav("Policies").click();
    await screenshot("managed-signature-policy");
    await nav("Policies").click();
    await policyRow.getByRole("button",{name:"Edit",exact:true}).click();
    await policyEditor().getByLabel("Enable community mitigations",{exact:true}).check();
    await policyEditor().locator('select[name="signature_mode"]').selectOption("off",{force:true});
    await policyEditor().getByLabel("All available mitigations",{exact:true}).check();
    assert.ok(await policyEditor().locator("[data-community-rule]:checked").count()>=2);
    await policyEditor().getByLabel("All available mitigations",{exact:true}).uncheck();
    await policyEditor().getByRole("checkbox",{name:/Node.js Brotli request guard/}).check();
    await policyEditor().getByLabel("Application technologies",{exact:true}).fill("nodejs");
    assert.equal(await policyEditor().getByLabel("All available mitigations",{exact:true}).isChecked(),false);
    await policyEditor().getByLabel("Find community mitigations",{exact:true}).fill("CVE-2026-111497");
    assert.equal(await policyEditor().locator("[data-community-item]:visible").count(),1);
    await policyEditor().getByLabel("Find community mitigations",{exact:true}).fill("");
    await policyEditor().locator("[data-community]").scrollIntoViewIfNeeded();
    await screenshot("rule-catalogue");
    assert.equal(await policyEditor().getByLabel("Assignment application",{exact:true}).locator("option:checked").textContent(),"Manual TLS");
    assert.equal(await policyEditor().getByLabel("Group name",{exact:true}).inputValue(),"Imported signatures");
    await savePolicy();
    await policyEditor().waitFor({state:"detached"});
    for(const port of [process.env.BROWSER_HTTPS_PORT,process.env.BROWSER_ALT_HTTPS_PORT]){
      await eventually(async()=>assert.equal((await httpsRequest(Number(port),"manual.example.test",null,"/",{...managedHeaders,"Content-Encoding":"br"})).status,403));
      assert.equal((await httpsRequest(Number(port),"manual.example.test",null,"/",{...managedHeaders,"Accept-Encoding":"br"})).status,200);
    }
    await policyRow.getByRole("button",{name:"Edit",exact:true}).click();
    await policyEditor().getByLabel("Enable community mitigations",{exact:true}).uncheck();
    await savePolicy();
    await policyEditor().waitFor({state:"detached"});
    for(const port of [process.env.BROWSER_HTTPS_PORT,process.env.BROWSER_ALT_HTTPS_PORT]){
      await eventually(async()=>assert.equal((await httpsRequest(Number(port),"manual.example.test",null,"/",{...managedHeaders,"Content-Encoding":"br"})).status,200));
    }
    await policyRow.getByRole("button",{name:"Edit",exact:true}).click();
    await policyEditor().getByLabel("Enable community mitigations",{exact:true}).check();
    assert.equal(await policyEditor().locator("[data-community-rule]:checked").count(),1);
    await policyEditor().locator('select[name="signature_mode"]').selectOption("block",{force:true});
    await savePolicy();
    await policyEditor().waitFor({state:"detached"});
    await nav("Rule feeds").click();
    await page.getByRole("button", {name:"Use Aegis community feed",exact:true}).click();
    await dialog().waitFor();
    assert.equal(await dialog().getByRole("button",{name:"Apply selected to policy",exact:true}).count(),0);
    await dialog().getByRole("button",{name:"Close",exact:true}).click();
    await nav("Dashboard").click();
    const resources=page.locator("section").filter({has:page.getByRole("heading",{name:"System performance",exact:true})});
    await resources.waitFor();
    await resources.getByText("Per-replica resources",{exact:true}).click();
    await page.waitForTimeout(4500);
    assert.equal(await resources.locator("details").evaluate(el=>el.open),true,"resource details closed during refresh");
    assert.equal(await resources.locator("tbody tr").count(),2,"missing replica resource rows");
    assert.match(await resources.innerText(), /MiB|GiB/);
    await screenshot("system-performance");
    await page.getByRole("region",{name:"Recent requests",exact:true}).getByRole("button",{name:"View details",exact:true}).first().click();
    await page.waitForFunction(()=>location.hash.startsWith("#requests/"));
    await requestDetails().getByRole("heading",{name:/Request #/}).waitFor();
    await requestDetails().getByRole("heading",{name:"Retained request evidence",exact:true}).waitFor();
    assert.equal(await page.locator("dialog[open]").count(),0,"request details render as a routed page");
    for(const width of [320,390,768,1440]){
      await page.setViewportSize({width,height:1000});
      assert.ok(await requestDetails().evaluate(el=>el.scrollWidth<=el.clientWidth+1),"request details overflow view");
      await page.evaluate(()=>scrollTo(0,0));
      await screenshot("request-details-"+width);
    }
    await requestDetails().getByRole("button",{name:"Back",exact:true}).click();
    await page.waitForFunction(()=>location.hash.startsWith("#dashboard"));
    await nav("Audit & requests").click();
    const logged=(await (await page.request.get(base+"/api/access-logs")).json()).rows;
    // The documented request outcomes, in the precedence the shared classifier
    // applies: bot verification, block decision, server error, would-block
    // (watched), matched signal, then plain allowed.
    const outcomeOf=(event)=>event.bot?.decision==="challenge"?"Verification required":event.blocked?"Blocked":event.bot?.decision==="passed"?"Verification passed":event.status>=500?(event.response_source==="gateway_error"?"Gateway error":"Upstream error"):event.observed?"Watched only":(event.signals||[]).length>0||(event.rule_results||[]).some(r=>r.result==="matched"&&r.action==="observe")?"Flagged · allowed":"Allowed";
    for(const outcome of ["Allowed","Flagged · allowed","Watched only","Blocked"]){
      const entry=logged.find(event=>outcomeOf(event)===outcome);
      assert.ok(entry,"missing "+outcome+" fixture request");
      await page.locator(`button[data-action="request-details"][data-id="${entry.id}"]`).click();
      await page.waitForFunction((id)=>location.hash==="#requests/"+id,entry.id);
      await requestDetails().getByRole("heading",{name:"Request #"+entry.id,exact:true}).waitFor();
      await requestDetails().getByRole("heading",{name:outcome,exact:true}).waitFor();
      await requestDetails().getByRole("button",{name:"Back",exact:true}).click();
      await page.waitForFunction(()=>location.hash.startsWith("#activity"));
    }

    await nav("Address objects").click();
    await page.getByRole("button",{name:"Set local network location",exact:true}).click();
    const originalReference=(await (await page.request.get(base+"/api/geolocation/local")).json()).public_ip;
    let detectionCalls=0;
    await page.route("**/api/geolocation/local/detect",async route=>{
      detectionCalls++;
      await route.fulfill(detectionCalls===1?{json:{public_ip:"8.8.8.8",source:"replica_egress",provider:"ipify"}}:{status:503,json:{error:"Public IP detection unavailable. Enter the address manually or try again.",operator_message:true}});
    });
    await dialog().getByRole("button",{name:"Detect public IP",exact:true}).click();
    await dialog().getByText("Detected outbound IP. Review the address, then save to apply.",{exact:true}).waitFor();
    assert.equal(await dialog().getByLabel("Gateway public IP",{exact:true}).inputValue(),"8.8.8.8");
    assert.equal((await (await page.request.get(base+"/api/geolocation/local")).json()).public_ip,originalReference,"detection must not save settings");
    await dialog().getByLabel("Gateway public IP",{exact:true}).fill("216.160.83.56");
    await dialog().getByRole("button",{name:"Detect public IP",exact:true}).click();
    await dialog().getByText(/Public IP detection unavailable/).waitFor();
    assert.equal(await dialog().getByLabel("Gateway public IP",{exact:true}).inputValue(),"216.160.83.56");
    assert.equal(await dialog().getByRole("button",{name:"Save local location",exact:true}).isEnabled(),true);
    await page.unroute("**/api/geolocation/local/detect");
    await screenshot("detect-gateway-public-ip");
    await dialog().getByRole("button",{name:"Save local location",exact:true}).click();
    await message("Local location saved").waitFor();
    assert.equal((await (await page.request.get(base+"/api/geolocation/local")).json()).public_ip,"216.160.83.56");
    const loggedPeer=await page.evaluate(async()=>{const response=await fetch('/api/access-logs');return (await response.json()).rows[0].peer;});
    await nav("Address objects").click();
    await page.getByRole("button",{name:"New object",exact:true}).click();
    await dialog().getByLabel("Name",{exact:true}).fill("Recorded client");
    await dialog().getByRole("checkbox",{name:/Local network/}).check();
    await dialog().getByLabel("IP address or subnet",{exact:true}).fill(loggedPeer);
    await dialog().getByRole("button",{name:"Save object",exact:true}).click();
    await message("Address entry saved").waitFor();
    await page.waitForTimeout(2200); // Configuration refresh applies local flags to future logs.
    await nav("Dashboard").click();
    await page.getByRole("combobox",{name:"Application",exact:true}).selectOption("");
    const namedRow=page.getByRole("region",{name:"Recent requests",exact:true}).getByRole("row").filter({hasText:"Recorded client"}).first();
    await namedRow.waitFor();
    await namedRow.getByRole("button",{name:"View details",exact:true}).click();
    await page.waitForFunction(()=>location.hash.startsWith("#requests/"));
    await requestDetails().getByText("Current IP objects",{exact:true}).waitFor();
    await requestDetails().getByText(loggedPeer,{exact:true}).first().waitFor();
    await requestDetails().getByRole("button",{name:"Back",exact:true}).click();
    await page.waitForFunction(()=>location.hash.startsWith("#dashboard"));
    const responseBreakdown=page.getByRole("region",{name:"Response status breakdown",exact:true});
    await responseBreakdown.waitFor();
    for(const column of ["Application","Response source","HTTP status","Requests","Share of selected traffic"]){await responseBreakdown.getByRole("columnheader",{name:column,exact:true}).waitFor();}
    await responseBreakdown.getByText("Upstream application",{exact:true}).first().waitFor();
    assert.ok(await responseBreakdown.evaluate(el=>el.scrollWidth<=el.clientWidth+1),"desktop response status columns should all fit");
    await responseBreakdown.locator("..").screenshot({path:path.join(out,"response-status-breakdown.png")});
    const liveRequests=[];
    await page.route("**/api/live-traffic**",async route=>{
      liveRequests.push(route.request().url());
      const response=await route.fetch();const data=await response.json();
      if(data.gateway_location?.country==='US')data.gateway_location.map_point={latitude:47,longitude:-122};
      for(const event of data.events||[])if(event.country==='US'&&event.location_source==='local_reference')event.map_point={latitude:47,longitude:-122};
      await route.fulfill({response,json:data});
    });
    await page.getByRole("button",{name:"Live traffic",exact:true}).click();
    await page.getByRole("heading",{name:"Aegis live",exact:true}).waitFor();
    await page.locator("#live-vh").filter({hasText:/.+/}).waitFor();
    await page.locator("#live-pins .live-pin").first().waitFor({timeout:10000});
    await page.locator("#live-tbody tr").first().waitFor({timeout:10000});
    assert.equal(await page.locator(".live-hub").count(),1,"the map marks Aegis");
    assert.equal(
      await page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: "Live traffic map", exact: true })
        .count(),
      0,
      "live page should not add a sidebar item",
    );
    await page.locator(".live-app").first().click();
    await page.locator("#live-chips").filter({hasText:/App:/}).waitFor();
    assert.ok(liveRequests.some(url=>url.includes("/api/live-traffic/summary")&&url.includes("site_id=")),"filtering an application reaches the shared summary");
    await page.keyboard.press("Escape");
    await page.locator("#live-chips").waitFor({state:"hidden"});
    await page.getByRole("button",{name:"Pause",exact:true}).click();
    await page.getByRole("button",{name:"Resume",exact:true}).waitFor();
    await page.waitForTimeout(1200);
    await page.getByRole("button",{name:"Resume",exact:true}).click();
    await page.getByRole("button",{name:"Pause",exact:true}).waitFor();
    await page.emulateMedia({reducedMotion:"reduce"});
    await page.waitForTimeout(400);
    await screenshot("live-page");
    for(const width of [320,390,768,1440]){await page.setViewportSize({width,height:900});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'live page overflows at '+width);await screenshot('live-page-'+width);}
    await page.setViewportSize({width:1440,height:1000});
    await nav("Dashboard").click();
    await page.getByRole('checkbox',{name:'Hide LAN traffic on maps',exact:true}).waitFor();
    await page.unroute("**/api/live-traffic**");
    // Map interaction uses synthetic regional aggregates; database enrichment is
    // independently verified with a real MMDB fixture in Go integration tests.
    await page.route("**/api/dashboard/regions?**",async route=>{
      const target=new URL(route.request().url());
      await route.fulfill({json:{country:"US",region:target.searchParams.get("region")||"",minutes:15,site_id:0,regions:[{region_code:"WA",region_name:"Washington",requests:7,blocked:2}],recent:[]}});
    });
    await nav("Dashboard").click();
    await page.locator('[data-map-country="US"]').click();
    await page.getByRole("heading",{name:"United States · regions",exact:true}).waitFor();
    await page.getByRole("button",{name:"View Washington requests",exact:true}).click();
    await page.getByRole("heading",{name:"Washington · recent requests",exact:true}).waitFor();
    const regionRecentEmpty=page
      .locator("[data-empty-state][data-empty-kind='filtered']")
      .filter({hasText:"Adjust the application or time range to see requests for this region."});
    await regionRecentEmpty.waitFor();
    assert.equal(
      await regionRecentEmpty
        .getByRole("heading",{name:"No match for these filters",exact:true})
        .count(),
      1,
      "empty region recent requests use the shared filtered empty state",
    );
    await screenshot("regional-map");
    await page.getByRole("button",{name:"Back to world",exact:true}).click();
    await page.locator('[data-map-country="US"]').waitFor();
    await page.unroute("**/api/dashboard/regions?**");
    await page.route("**/api/dashboard/regions?**",async route=>{
      await route.fulfill({json:{country:"US",region:"",minutes:15,site_id:0,regions:[],recent:[]}});
    });
    await page.locator('[data-map-country="US"]').click();
    await page.getByRole("heading",{name:"United States · regions",exact:true}).waitFor();
    const regionCountsEmpty=page
      .locator("[data-empty-state][data-empty-kind='filtered']")
      .filter({hasText:"Adjust the scope to see regional request records."});
    await regionCountsEmpty.waitFor();
    assert.equal(
      await regionCountsEmpty
        .getByRole("heading",{name:"No match for these filters",exact:true})
        .count(),
      1,
      "empty region counts use the shared filtered empty state",
    );
    await page.getByRole("button",{name:"Back to world",exact:true}).click();
    await page.locator('[data-map-country="US"]').waitFor();
    await page.unroute("**/api/dashboard/regions?**");
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      for (const label of [
        "Dashboard",
        "Certificates",
        "Applications",
        "Audit & requests",
        "Certificate authorities",
        "Rules",
        "Rule feeds",
        "Signature sets",
        "Traffic",
        "Policies",
        "Address objects",
        "Agent access",
      ]) {
        await nav(label).click();
        await page
          .getByRole("heading", {
            name: (label === "Rule feeds" || label === "Signature sets") ? "Rules" : label,
            exact: true,
          })
          .waitFor();
        await page.waitForFunction(
          () =>
            !document.querySelector("#view .loading") &&
            document.querySelector("#dashboard-data")?.getAttribute("aria-busy") !== "true",
        );
        assert.equal(
          await page.evaluate(
            () => document.documentElement.scrollWidth > innerWidth,
          ),
          false,
          `${label} overflows at ${width}`,
        );
      }
      await nav("Dashboard").click();
      await page
        .getByRole("heading", { name: "Incoming traffic", exact: true })
        .waitFor();
      await screenshot(`dashboard-${width}`);
      await nav("Certificates").click();
      await page
        .getByRole("heading", { name: "Certificates", exact: true })
        .waitFor();
      await screenshot(`certificates-${width}`);
      await nav("Applications").click();
      await page
        .getByRole("heading", { name: "Applications", exact: true })
        .waitFor();
      await screenshot(`proxy-hosts-${width}`);
      for (const label of ["Rules", "Traffic", "System"]) {
        await nav(label).click();
        await page
          .getByRole("heading", {
            name: (label === "Rule feeds" || label === "Signature sets") ? "Rules" : label,
            exact: true,
          })
          .waitFor();
        await screenshot(`${label.toLowerCase()}-${width}`);
      }
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await nav("Certificates").click();
    await page
      .getByRole("heading", { name: "Certificates", exact: true })
      .waitFor();
    await screenshot("certificates-desktop");
    // Shared state is configured in the browser; failed checks do not activate a backend.
    await nav("System").click();
    await page.getByRole("heading",{name:"System",exact:true}).waitFor();
    const rateForm=page.locator("#rate-state-form");
    await rateForm.getByLabel("Counter backend",{exact:true}).selectOption("redis");
    await rateForm.getByLabel("Server address",{exact:true}).fill("127.0.0.1:1");
    await rateForm.getByRole("button",{name:"Test connection",exact:true}).click();
    await page.getByRole("alert").filter({hasText:"could not connect/authenticate"}).waitFor();
    await rateForm.getByLabel("Counter backend",{exact:true}).selectOption("memory");
    await rateForm.getByRole("button",{name:"Save rate state",exact:true}).click();
    await page.getByText("Rate-state settings saved. Replicas normally refresh within two seconds.",{exact:true}).waitFor();
    const scrape=await page.evaluate(async()=>{const r=await fetch("/metrics");return {status:r.status,body:await r.text()};});
    assert.equal(scrape.status,200);assert.ok(scrape.body.includes("aegis_requests_total"));assert.ok(scrape.body.includes("aegis_inspection_duration_seconds_bucket"));
    // The shipped baseline can be selected atomically while creating a host.
    await nav("Applications").click();
    await page.getByRole("button",{name:"Add application",exact:true}).click();
    await dialog().getByLabel("Name",{exact:true}).fill("Baseline-protected app");
    await dialog().getByLabel("Domains",{exact:true}).fill("baseline.example.test");
    await dialog().getByLabel("Upstream URL",{exact:true}).fill(upstream);
    await dialog().getByLabel("Endpoint type",{exact:true}).selectOption("streaming");
    await dialog().getByText(/Streaming inspection windows and connection limits are configured in the assigned policy/).waitFor();
    await continueSiteForm();
    await dialog().getByLabel("Initial protection policy",{exact:true}).selectOption({label:"Baseline protection · block"});
    await screenshot("baseline-application-policy");
    await saveApplication();
    await dialog().waitFor({state:"detached"});
    await eventually(async()=>{
      const response=await page.request.get(process.env.BROWSER_PROXY_URL+"/search?q="+encodeURIComponent("1' UNION SELECT password FROM users --"),{headers:{Host:"baseline.example.test","User-Agent":"browser",Accept:"text/html"}});
      assert.equal(response.status(),403);
    });
    // A streaming host can be changed to API, persisted, and still enforce CRS.
    await page.locator("tbody tr").filter({hasText:"Baseline-protected app"}).getByRole("button",{name:"Edit",exact:true}).click();
    await dialog().getByLabel("Endpoint type",{exact:true}).selectOption("api");
    await saveApplication();
    await dialog().waitFor({state:"detached"});
    await page.locator("tbody tr").filter({hasText:"Baseline-protected app"}).getByText("API", {exact:true}).waitFor();
    await eventually(async()=>{
      const response=await page.request.get(process.env.BROWSER_PROXY_URL+"/search?q="+encodeURIComponent("1' UNION SELECT password FROM users --"),{headers:{Host:"baseline.example.test","User-Agent":"browser",Accept:"text/html"}});
      assert.equal(response.status(),403);
      assert.equal((await response.json()).error,"managed_signature_rejected");
    });
    // Notification destinations, threshold rules and acknowledgement are browser-managed.
    await nav("Alerts").click();
    await page.getByRole("heading",{name:"Alerts",exact:true}).waitFor();
    await page.getByRole("link",{name:"Destinations",exact:true}).click();
    await page.getByRole("button",{name:"Add destination",exact:true}).click();
    await dialog().getByLabel("Name",{exact:true}).fill("Fixture agent receiver");
    await dialog().getByLabel("Provider",{exact:true}).selectOption("automation");
    await dialog().getByLabel("Destination URL (write only)",{exact:true}).fill(upstream+"/alerts");
    await dialog().getByLabel("Signing secret / token (write only)",{exact:true}).fill("isolated-browser-fixture-signing-secret-123456");
    await dialog().getByLabel("Allow private-network destination (HTTP allowed only to private/loopback addresses)",{exact:true}).check();
    await dialog().getByRole("button",{name:"Save destination",exact:true}).click();
    await dialog().waitFor({state:"detached"});
    await page.locator("tbody tr").filter({hasText:"Fixture agent receiver"}).getByRole("button",{name:"Send test",exact:true}).click();
    await page.getByText("Test notification delivered.",{exact:true}).waitFor();
    await page.getByRole("link",{name:"Trigger rules",exact:true}).click();
    await page.getByRole("button",{name:"Add alert rule",exact:true}).click();
    await dialog().getByLabel("Name",{exact:true}).fill("Investigate fixture blocks");
    await dialog().getByLabel("Application",{exact:true}).selectOption({label:"Baseline-protected app"});
    await dialog().getByLabel(alertRuleLabels.threshold).fill("1");
    await dialog().getByLabel("Fixture agent receiver",{exact:true}).check();
    await dialog().getByRole("button",{name:"Save alert rule",exact:true}).click();
    await dialog().waitFor({state:"detached"});
    await page.request.get(process.env.BROWSER_PROXY_URL+"/search?q="+encodeURIComponent("1' UNION SELECT password FROM users --"),{headers:{Host:"baseline.example.test","User-Agent":"browser",Accept:"application/json"}});
    await page.getByRole("link",{name:/^Inbox/}).click();
    await page.getByRole("heading",{name:"Alert inbox",exact:true}).waitFor();
    await eventually(async()=>{await page.getByRole("button",{name:"Refresh",exact:true}).click();await page.getByRole("heading",{name:"Alert inbox",exact:true}).waitFor();assert.equal(await page.locator("tbody tr").filter({hasText:"Investigate fixture blocks"}).getByRole("button",{name:"Acknowledge",exact:true}).count(),1)});
    await page.locator("tbody tr").filter({hasText:"Investigate fixture blocks"}).getByRole("button",{name:"Acknowledge",exact:true}).click();
    await page.locator("tbody tr").filter({hasText:"Investigate fixture blocks"}).getByRole("cell",{name:/^Acknowledged/}).waitFor();
    for(const width of [390,1440]){await page.setViewportSize({width,height:1000});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));await page.screenshot({path:path.join(out,`alerts-${width}.png`)});}
    await nav("Applications").click();
    // Fully self-hosted selective CAPTCHA: no provider keys or test bypass route.
    if (process.env.BROWSER_CAPTCHA_DATABASE_CONTAINER) {
      await nav("Policies").click();
      await page.locator("tbody tr").filter({hasText:"External test policy"}).getByRole("button",{name:"Edit",exact:true}).click();
      await policyEditor().locator('select[name="signature_mode"]').selectOption("off",{force:true});
      await policyEditor().getByText("Selective bot verification",{exact:true}).click();
      await policyEditor().getByLabel("Challenge suspected bots with self-hosted CAPTCHA",{exact:true}).check();
      await savePolicy();
      await policyEditor().waitFor({state:"detached"});
      await page.waitForTimeout(2500);
      const captchaURL=`https://manual.example.test:${process.env.BROWSER_HTTPS_PORT}/captcha-browser`;
      const ordinary=await browser.newContext({ignoreHTTPSErrors:true,userAgent:"Mozilla/5.0 Chrome/144.0 ordinary",extraHTTPHeaders:{"X-Real-IP":"198.51.100.58"}});
      const normalPage=await ordinary.newPage();
      assert.equal((await normalPage.goto(captchaURL)).status(),200);
      assert.equal((await ordinary.cookies()).filter(c=>c.name.startsWith("__Host-aegis_")).length,0);
      await ordinary.close();
      const suspect=await browser.newContext({ignoreHTTPSErrors:true,userAgent:"Mozilla/5.0 HeadlessChrome/144.0 suspicious",extraHTTPHeaders:{"X-Real-IP":"198.51.100.58"}});
      const challenge=await suspect.newPage();
      assert.equal((await challenge.goto(captchaURL)).status(),403);
      await challenge.getByRole("heading",{name:"Verify your request",exact:true}).waitFor();
      const image=challenge.locator("img");await image.waitFor();await challenge.waitForFunction(el=>el.complete&&el.naturalWidth===240,await image.elementHandle());
      for(const width of [390,1440]) {await challenge.setViewportSize({width,height:1000});assert.ok(await challenge.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));await challenge.screenshot({path:path.join(out,`captcha-${width}.png`)});}
      const pending=(await suspect.cookies()).find(c=>c.name==="__Host-aegis_challenge");assert.ok(pending.secure&&pending.httpOnly);
      const key=Buffer.from(fs.readFileSync(process.env.BROWSER_TEST_ENCRYPTION_KEY_FILE,"utf8").trim(),"base64");
      const decrypt=(encoded,aad)=>{const raw=Buffer.from(encoded,"base64url");const d=require("node:crypto").createDecipheriv("aes-256-gcm",key,raw.subarray(0,12));d.setAAD(Buffer.from(aad));d.setAuthTag(raw.subarray(-16));return Buffer.concat([d.update(raw.subarray(12,-16)),d.final()]);};
      const claims=JSON.parse(decrypt(pending.value,"primary:bot-cookie-v1"));assert.match(claims.i,/^[A-Za-z0-9_-]{43}$/);
      // Fixture-only DB access reads the encrypted solution; production has no
      // answer-reading endpoint and no hard-coded passing CAPTCHA answer.
      const row=execFileSync("docker",["exec",process.env.BROWSER_CAPTCHA_DATABASE_CONTAINER,"psql","-XAt","-U","aegis_waf","-d","aegis_waf","-c",`SELECT key_id,encode(answer_cipher,'base64') FROM bot_challenges WHERE id='${claims.i}'`],{encoding:"utf8"}).trim();
      const split=row.indexOf("|");const answer=decrypt(row.slice(split+1).replace(/\s/g,""),row.slice(0,split)+":bot-answer:"+claims.i+":"+claims.s).map(d=>d+48).toString();
      await challenge.getByLabel("Enter the six digits",{exact:true}).fill(answer);
      await Promise.all([challenge.waitForURL(captchaURL),challenge.getByRole("button",{name:"Verify and continue",exact:true}).click()]);
      await challenge.getByText("ACME verified application",{exact:true}).waitFor();
      assert.equal(await challenge.locator("body").innerText(),"ACME verified application");
      assert.ok((await suspect.cookies()).some(c=>c.name==="__Host-aegis_clearance"&&c.httpOnly&&c.secure));
      assert.equal((await challenge.goto(`https://manual.example.test:${process.env.BROWSER_ALT_HTTPS_PORT}/captcha-browser`)).status(),200);
      await suspect.close();
    }
    // Curated artifacts and sensitivity round-trip through the real management UI.
    await nav("Policies").click();
    await page.getByRole("button",{name:"Create policy",exact:true}).click();
    assert.equal(await policyEditor().locator('select[name="mode"]').inputValue(),"observe");
    assert.equal(await policyEditor().locator('select[name="signature_mode"]').inputValue(),"observe");
    assert.ok(await policyEditor().getByLabel("Signature set",{exact:true}).inputValue());
    assert.equal(await policyEditor().locator("[data-sensitivity-label]").textContent(),"2 · Standard");
    await policyEditor().getByRole("button",{name:"Cancel",exact:true}).click();
    await page.waitForFunction(()=>location.hash==="#policies");
    await nav("Signature sets").click();
    await page.getByRole("button",{name:"Create curated set",exact:true}).click();
    await dialog().getByLabel("Set name",{exact:true}).fill("SQL request guard");
    const sourceSet=await dialog().getByLabel("Source signature set",{exact:true}).inputValue();
    await dialog().getByLabel("Search signatures",{exact:true}).fill("942100");
    await dialog().getByLabel("Include rule 942100",{exact:true}).check();
    await dialog().getByLabel("Search signatures",{exact:true}).fill("941100");
    assert.equal(await dialog().getByLabel("Include rule 941100",{exact:true}).isChecked(),false);
    await dialog().getByLabel("Search signatures",{exact:true}).fill("942100");
    assert.equal(await dialog().getByLabel("Include rule 942100",{exact:true}).isChecked(),true);
    for(const width of [390,1440]){await page.setViewportSize({width,height:1000});assert.ok(await dialog().evaluate(el=>el.scrollWidth<=el.clientWidth+1));await screenshot("curated-set-builder-"+width);}
    await dialog().getByRole("button",{name:"Save curated set",exact:true}).click();
    await dialog().waitFor({state:"detached"});
    const setList=await (await page.request.get(base+"/api/signature-sets")).json();
    const curatedSet=setList.find(s=>s.name==="SQL request guard");
    assert.deepEqual(curatedSet.curation.selected_rule_ids,[942100]);assert.equal(curatedSet.curation.source_set_id,sourceSet);
    const curatedRow=page.getByRole("region",{name:"Loaded signature sets",exact:true}).locator("tbody tr").filter({hasText:"SQL request guard"});
    await curatedRow.getByRole("button",{name:"Review upstream",exact:true}).click();
    await message("No newer source is available").waitFor();
    await curatedRow.getByRole("button",{name:"Apply to policy",exact:true}).click();
    await dialog().getByLabel("Policy",{exact:true}).selectOption({label:"External test policy"});
    await dialog().getByRole("button",{name:"Configure policy",exact:true}).click();
    assert.equal(await policyEditor().getByLabel("Signature set",{exact:true}).inputValue(),curatedSet.id);
    assert.equal(await policyEditor().locator('select[name="signature_mode"]').inputValue(),"observe");
    for (const title of ["Advanced signature tuning", "Body and response inspection", "Signature exceptions"]) {
      const summary = policyEditor().getByText(title,{exact:true});
      if (!(await summary.locator("..").evaluate(el => el.open))) await summary.click();
    }
    assert.equal(await policyEditor().getByLabel("Oversized request action",{exact:true}).inputValue(),"process_partial");
    assert.equal(await policyEditor().locator('select[name="signature_response_mode"]').inputValue(),"observe");
    assert.equal(await policyEditor().getByLabel("Response inspection limit (KiB)",{exact:true}).inputValue(),"128");
    assert.equal(await policyEditor().getByLabel("CRS outbound anomaly threshold",{exact:true}).inputValue(),"6");
    const bodyBefore=await policyEditor().getByLabel("Inspected body limit (KiB)",{exact:true}).inputValue();
    const sensitivity=policyEditor().getByLabel("Signature sensitivity",{exact:true});
    await sensitivity.focus();await sensitivity.press("End");
    assert.equal(await policyEditor().getByLabel("CRS paranoia level",{exact:true}).inputValue(),"4");
    assert.equal(await policyEditor().getByLabel("CRS inbound anomaly threshold",{exact:true}).inputValue(),"2");
    assert.equal(await policyEditor().getByLabel("CRS outbound anomaly threshold",{exact:true}).inputValue(),"2");
    await policyEditor().getByLabel("CRS outbound anomaly threshold",{exact:true}).fill("6");
    assert.equal(await policyEditor().locator("[data-sensitivity-label]").textContent(),"Custom");
    const customSliderValue=await sensitivity.inputValue();
    // Center within the scrollable modal so its sticky heading cannot cover the slider.
    await sensitivity.evaluate(el=>el.scrollIntoView({block:"center",behavior:"instant"}));
    const sensitivityBox=await sensitivity.boundingBox();
    await sensitivity.click({position:{x:sensitivityBox.width-8,y:sensitivityBox.height/2}});
    assert.equal(await sensitivity.inputValue(),customSliderValue);
    assert.equal(await policyEditor().locator("[data-sensitivity-label]").textContent(),"Custom");
    assert.equal(await policyEditor().getByLabel("CRS paranoia level",{exact:true}).inputValue(),"4");
    assert.equal(await policyEditor().getByLabel("CRS inbound anomaly threshold",{exact:true}).inputValue(),"2");
    assert.equal(await policyEditor().getByLabel("CRS outbound anomaly threshold",{exact:true}).inputValue(),"6");
    await sensitivity.focus();await sensitivity.press("Home");await sensitivity.press("ArrowRight");
    assert.equal(await policyEditor().locator("[data-sensitivity-label]").textContent(),"2 · Standard");
    assert.equal(await policyEditor().getByLabel("CRS outbound anomaly threshold",{exact:true}).inputValue(),"4");
    assert.equal(await policyEditor().getByLabel("Inspected body limit (KiB)",{exact:true}).inputValue(),bodyBefore);
    assert.equal(await policyEditor().locator('select[name="signature_mode"]').inputValue(),"observe");
    await policyEditor().getByLabel("CRS inbound anomaly threshold",{exact:true}).fill("7");
    assert.equal(await policyEditor().locator("[data-sensitivity-label]").textContent(),"Custom");
    await screenshot("policy-sensitivity-custom");
    await savePolicy();
    await policyEditor().waitFor({state:"detached"});
    await nav("Policies").click();
    await policyRow.getByRole("button",{name:"Edit",exact:true}).click();
    assert.equal(await policyEditor().locator("[data-sensitivity-label]").textContent(),"Custom");
    for (const title of ["Advanced signature tuning", "Body and response inspection", "Signature exceptions"]) {
      const summary = policyEditor().getByText(title,{exact:true});
      if (!(await summary.locator("..").evaluate(el => el.open))) await summary.click();
    }
    assert.equal(await policyEditor().getByLabel("CRS inbound anomaly threshold",{exact:true}).inputValue(),"7");
    await sensitivity.focus();await sensitivity.press("Home");await sensitivity.press("ArrowRight");
    await screenshot("policy-sensitivity-standard");
    await policyEditor().locator('select[name="signature_mode"]').selectOption("block",{force:true});
    await savePolicy();
    await policyEditor().waitFor({state:"detached"});
    for(const port of [process.env.BROWSER_HTTPS_PORT,process.env.BROWSER_ALT_HTTPS_PORT]){
      await eventually(async()=>assert.equal((await httpsRequest(Number(port),"manual.example.test",null,managedAttack,managedHeaders)).status,403));
      assert.equal((await httpsRequest(Number(port),"manual.example.test",null,"/search?q="+encodeURIComponent("<script>alert(1)</script>"),managedHeaders)).status,200);
    }
    // A mutation failure keeps the form editable and does not claim success.
    await nav("Applications").click();
    const manualSite = page
      .locator("#application-list tbody tr")
      .filter({ hasText: "Manual TLS" });
    await manualSite.getByRole("button", { name: "Edit", exact: true }).click();
    await dialog()
      .getByLabel("Domains", { exact: true })
      .fill("uncovered.example.test");
    await saveApplication();
    await dialog()
      .getByRole("alert")
      .filter({ hasText: "does not cover" })
      .waitFor();
    assert.equal(
      await dialog().getByLabel("Domains", { exact: true }).inputValue(),
      "uncovered.example.test",
    );
    await dialog().getByRole("button", { name: "Cancel", exact: true }).click();
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await page.getByRole("heading", { name: "Welcome back" }).waitFor();
    assert.ok(
      dialogs.some((text) => /Activate HTTP 403 blocking for /.test(text)),
      "expected the rule activation confirmation",
    );
    assert.ok(
      dialogs.some(
        (text) =>
          /Activate HTTP 403 blocking for /.test(text) &&
          text.includes(
            "Not in use: Policy-bound app uses the policy Baseline protection (Observe).",
          ),
      ),
      "expected the policy-bound activation confirmation to report that the rule is not in use",
    );
    assert.ok(
      dialogs.some((text) =>
        /This policy starts managed-signature configuration \d+/.test(text),
      ),
      "expected the managed-signature capacity confirmation",
    );
    assert.deepEqual(unexpectedDialogs, []);
    assert.deepEqual(exceptions, []);
    console.log(
      (process.env.BROWSER_ACME_DIRECTORY
        ? "PASS: guided ACME account/issuance, automatic updates, certificate-to-proxy handoff and trusted HTTPS through both replicas; "
        : "PASS (ACME integration skipped: no BROWSER_ACME_DIRECTORY): ") +
        "setup/login, PEM errors, form preservation, keyboard focus, rules draft/observe/block/disable/rollback, bounded redacted evidence, offline replay, responsive layouts, shared rate-state controls, streaming profiles, authenticated management metrics, CPU/RAM replica telemetry, scoped agent keys, address objects, regional drill-down and policy assignment, traffic dashboard/app filters, real country download/lookup, and bot observe/block and logout.",
    );
  } catch (error) {
    await screenshot("failure");
    throw error;
  } finally {
    await browser.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
