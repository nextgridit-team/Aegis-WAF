/* aegis-browser-suite: {"skip": "first-start path run by tests/new_user_path.py"} */
/* First-start path of a new user in a browser against a real installation.
   Driven by tests/new_user_path.py, which installs Aegis with the guide's
   one-line command and passes the dashboard address, the setup code, the
   example domain, the synthetic upstream and a self-signed certificate in the
   environment. It creates the administrator with the setup code, uploads the
   certificate, adds the first application, sends an ordinary and the README's
   marked test request while the application is watching, chooses Start
   blocking, and sends both requests again. Nothing here contacts a public
   host: the dashboard and the application are the harness's own deployment. */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const required = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`new_user_path.cjs needs ${name} in the environment`);
  return value;
};

const base = required("NUP_BASE_URL");
const setupCode = required("NUP_SETUP_CODE");
const username = required("NUP_USERNAME");
const password = required("NUP_PASSWORD");
const hostname = required("NUP_HOSTNAME");
const upstream = required("NUP_UPSTREAM_URL");
const upstreamBody = required("NUP_UPSTREAM_BODY");
const certificateChain = fs.readFileSync(required("NUP_CERT_FILE"), "utf8");
const privateKey = fs.readFileSync(required("NUP_KEY_FILE"), "utf8");
const proxyUrl = required("NUP_HTTP_URL");
const testPath = required("NUP_TEST_PATH");
const artifactDir = process.env.NUP_ARTIFACT_DIR || "/tmp/aegis-new-user-path";
const reportFile = process.env.NUP_REPORT_FILE || "";

(async () => {
  fs.mkdirSync(artifactDir, { recursive: true });
  const checks = [];
  const verify = (name, condition = true, detail = "") => {
    if (!condition) throw new Error(`${name}${detail ? `: ${detail}` : ""}`);
    checks.push(name);
    console.log(`PASS: ${name}`);
  };
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1440, height: 1000 },
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  const mainNav = () => page.getByRole("navigation", { name: "Main navigation" });
  const dialog = () => page.getByRole("dialog");
  const message = (text) => page.getByRole("status").filter({ hasText: text });
  const screenshot = async (name) =>
    page.screenshot({ path: path.join(artifactDir, `${name}.png`), fullPage: true });
  const eventually = async (probe, description) => {
    let last = "";
    for (let attempt = 0; attempt < 120; attempt++) {
      try {
        await probe();
        return;
      } catch (error) {
        last = error.message;
        await page.waitForTimeout(500);
      }
    }
    throw new Error(`${description} did not happen: ${last}`);
  };
  const visitor = async (target) => {
    const response = await page.request.get(target, {
      headers: { Host: hostname, "User-Agent": "Aegis-new-user-path" },
    });
    return { status: response.status(), body: await response.text() };
  };
  const ordinaryRequest = () =>
    eventually(async () => {
      const reply = await visitor(`${proxyUrl}/`);
      assert.equal(reply.status, 200, `HTTP ${reply.status}`);
      assert.ok(reply.body.includes(upstreamBody), "the upstream answer is missing");
    }, "an ordinary request reaches the application");
  const watchingTestRequest = () =>
    eventually(async () => {
      const reply = await visitor(`${proxyUrl}${testPath}`);
      assert.equal(reply.status, 200, `HTTP ${reply.status}`);
    }, "the marked test request is recorded and allowed while watching");
  const blockedTestRequest = () =>
    eventually(async () => {
      const reply = await visitor(`${proxyUrl}${testPath}`);
      assert.equal(reply.status, 403, `HTTP ${reply.status}`);
      assert.ok(reply.body.includes("Request ID:"), "the block page has no request ID");
    }, "the marked test request gets the Aegis block page");

  try {
    await page.goto(base);
    await page.getByRole("heading", { name: "Set up your gateway" }).waitFor();
    await screenshot("01-setup");
    await page.getByLabel("Setup code", { exact: true }).fill(setupCode);
    await page.getByLabel("Username", { exact: true }).fill(username);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator", exact: true }).click();
    await page.getByRole("heading", { name: "Welcome back" }).waitFor();
    await page.getByLabel("Username", { exact: true }).fill(username);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    await page.getByRole("heading", { name: "Add your first application", exact: true }).waitFor();
    verify("the setup code creates the administrator and the first dashboard asks for an application");
    await screenshot("02-dashboard-empty");

    await mainNav().getByRole("link", { name: "Certificates", exact: true }).click();
    await page.getByRole("heading", { name: "Certificates", exact: true }).waitFor();
    await page.getByRole("button", { name: "Upload PEM", exact: true }).click();
    await dialog().getByRole("heading", { name: "Upload a PEM certificate", exact: true }).waitFor();
    await dialog().getByLabel("Certificate name", { exact: true }).fill("First certificate");
    await dialog().getByLabel("PEM certificate chain", { exact: true }).fill(certificateChain);
    await dialog().getByLabel("PEM private key", { exact: true }).fill(privateKey);
    await dialog().getByRole("button", { name: "Upload certificate", exact: true }).click();
    await message("Certificate saved.").waitFor();
    const certificateRow = page
      .locator("#certificate-list tbody tr")
      .filter({ hasText: "First certificate" });
    await certificateRow.locator(".badge").filter({ hasText: "Valid" }).waitFor();
    verify("the first certificate is uploaded and shown as valid");
    assert.ok(!(await page.content()).includes("BEGIN PRIVATE KEY"), "the private key is shown back");
    await screenshot("03-certificate-uploaded");

    await certificateRow.getByRole("button", { name: "Connect application", exact: true }).click();
    await dialog().getByRole("heading", { name: "Connect an application" }).waitFor();
    assert.equal(
      await dialog().getByLabel("Domains", { exact: true }).inputValue(),
      hostname,
      "the application form did not carry the certificate's domain",
    );
    await dialog().getByLabel("Name", { exact: true }).fill("First application");
    await dialog().getByLabel("Upstream URL", { exact: true }).fill(upstream);
    await dialog().getByRole("button", { name: "Test upstream", exact: true }).click();
    await dialog().locator("[data-upstream-test-result].success-text").waitFor();
    verify("Test upstream reaches the application from the gateway");
    const redirect = dialog().getByLabel("Redirect HTTP to HTTPS", { exact: true });
    // The form turns this on when a certificate is chosen; the test sends plain
    // HTTP requests to the application host, so it turns the redirect off.
    if (await redirect.isChecked()) await redirect.uncheck();
    await dialog().getByRole("button", { name: "Continue", exact: true }).click();
    await dialog().locator('[data-site-step="protection"]').waitFor();
    const initialPolicy = await dialog()
      .getByLabel("Initial protection policy", { exact: true })
      .evaluate((select) => select.selectedOptions[0].textContent.trim());
    verify(
      "a new application starts on the Observe baseline",
      /Baseline protection \(Observe\) · observe/.test(initialPolicy),
      initialPolicy,
    );
    await dialog().getByRole("button", { name: "Save application", exact: true }).click();
    await message("Application saved.").waitFor();
    await screenshot("04-application-saved");

    await mainNav().getByRole("link", { name: "Applications", exact: true }).click();
    await page.getByRole("heading", { name: "Applications", exact: true }).waitFor();
    const applicationRow = page
      .locator("#application-list tr")
      .filter({ hasText: "First application" });
    await applicationRow.getByText("Watching", { exact: true }).waitFor();
    verify("the first application is added and watches before blocking");
    await ordinaryRequest();
    verify("an ordinary request is answered while the application watches");
    await watchingTestRequest();
    verify("the marked test request is recorded and allowed while watching");

    await applicationRow.getByRole("button", { name: "Start blocking", exact: true }).click();
    await dialog().getByRole("heading", { name: "Start blocking" }).waitFor();
    await dialog().getByRole("button", { name: "Start blocking", exact: true }).click();
    await dialog().waitFor({ state: "detached" });
    await applicationRow.getByText("Protected", { exact: true }).waitFor();
    verify("Start blocking moves the first application to Protected");
    await screenshot("05-protected");
    await blockedTestRequest();
    verify("the marked test request gets the Aegis block page after blocking is turned on");
    await ordinaryRequest();
    verify("an ordinary request is still answered after blocking is turned on");
    verify("the browser reported no page errors", pageErrors.length === 0, pageErrors.join("; "));
    if (reportFile) {
      fs.writeFileSync(reportFile, JSON.stringify({ checks }, null, 2));
    }
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(`new_user_path.cjs: ${error.message}`);
  process.exit(1);
});
