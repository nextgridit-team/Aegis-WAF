/* aegis-browser-suite: {"skip": "demo clip browser driver run by tests/demo_clip.py"} */
/* Demo clip browser driver, called by tests/demo_clip.py against a throwaway
 * installation with a made-up shop application and documentation addresses.
 *
 *   node tests/demo_clip.cjs setup          create the administrator, upload the
 *                                           certificate, add the application and
 *                                           start blocking (headless, no recording)
 *   node tests/demo_clip.cjs record light   record the clip in the light theme
 *   node tests/demo_clip.cjs record dark    record the clip in the dark theme
 *
 * The recording phase runs a headed Chromium window on the X display named by
 * DEMO_DISPLAY (tests/demo_clip.py starts Xvfb for it) and captures that
 * display with ffmpeg, so the address bar is part of the clip. Every step is
 * checked: an ordinary request must answer 200, the marked test request must
 * answer 403 with the block page, and the dashboard must list the stopped
 * request with its reason before the run succeeds. The browser's automatic
 * favicon request is answered locally with 204 so the clip shows one stopped
 * request and not the browser's own follow-up. The visitor act and the
 * dashboard act are captured separately; tests/demo_clip.py crops and enlarges
 * the dashboard recording to the table region so the reason and matched rules
 * stay readable at phone width (DEMO_DASH_CROP names that crop as x,y,width,height). */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const required = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`demo_clip.cjs needs ${name} in the environment`);
  return value;
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const mgmt = process.env.DEMO_MGMT_URL || "http://localhost:9090";
const site = process.env.DEMO_SITE_URL || "https://shop.example.com";
const hostname = process.env.DEMO_HOSTNAME || "shop.example.com";
const username = process.env.DEMO_USERNAME || "admin";
const password = required("DEMO_PASSWORD");
const width = Number(process.env.DEMO_WIDTH || 800);
const height = Number(process.env.DEMO_HEIGHT || 512);
const launchOptions = (extra) => ({
  ...(process.env.BROWSER_EXECUTABLE ? { executablePath: process.env.BROWSER_EXECUTABLE } : {}),
  args: ["--no-sandbox", "--disable-dev-shm-usage"],
  ...extra,
});
const passed = (name) => console.log(`PASS: ${name}`);

async function setup() {
  const setupCode = required("DEMO_SETUP_CODE");
  const upstream = required("DEMO_UPSTREAM_URL");
  const certificateChain = fs.readFileSync(required("DEMO_CERT_FILE"), "utf8");
  const privateKey = fs.readFileSync(required("DEMO_KEY_FILE"), "utf8");
  const instance = await chromium.launch(launchOptions({ headless: true }));
  const pageErrors = [];
  try {
    const context = await instance.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 1000 } });
    const page = await context.newPage();
    page.on("pageerror", (error) => pageErrors.push(error.message));
    const dialog = () => page.getByRole("dialog");
    const message = (text) => page.getByRole("status").filter({ hasText: text });

    await page.goto(mgmt);
    await page.getByRole("heading", { name: "Set up your gateway" }).waitFor();
    await page.getByLabel("Setup code", { exact: true }).fill(setupCode);
    await page.getByLabel("Username", { exact: true }).fill(username);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator", exact: true }).click();
    await page.getByRole("heading", { name: "Welcome back" }).waitFor();
    await page.getByLabel("Username", { exact: true }).fill(username);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    passed("the setup code creates the administrator");

    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Certificates", exact: true }).click();
    await page.getByRole("heading", { name: "Certificates", exact: true }).waitFor();
    await page.getByRole("button", { name: "Upload PEM", exact: true }).click();
    await dialog().getByRole("heading", { name: "Upload a PEM certificate", exact: true }).waitFor();
    await dialog().getByLabel("Certificate name", { exact: true }).fill("Example shop certificate");
    await dialog().getByLabel("PEM certificate chain", { exact: true }).fill(certificateChain);
    await dialog().getByLabel("PEM private key", { exact: true }).fill(privateKey);
    await dialog().getByRole("button", { name: "Upload certificate", exact: true }).click();
    await message("Certificate saved.").waitFor();
    const certificateRow = page.locator("#certificate-list tbody tr").filter({ hasText: "Example shop certificate" });
    await certificateRow.locator(".badge").filter({ hasText: "Valid" }).waitFor();
    passed("the certificate for the example domain is uploaded and valid");

    await certificateRow.getByRole("button", { name: "Connect application", exact: true }).click();
    await dialog().getByRole("heading", { name: "Connect an application" }).waitFor();
    assert.equal(await dialog().getByLabel("Domains", { exact: true }).inputValue(), hostname, "the form did not carry the certificate domain");
    await dialog().getByLabel("Name", { exact: true }).fill("Example Shop");
    await dialog().getByLabel("Upstream URL", { exact: true }).fill(upstream);
    await dialog().getByRole("button", { name: "Test upstream", exact: true }).click();
    await dialog().locator("[data-upstream-test-result].success-text").waitFor();
    await dialog().getByRole("button", { name: "Continue", exact: true }).click();
    await dialog().locator('[data-site-step="protection"]').waitFor();
    await dialog().getByRole("button", { name: "Save application", exact: true }).click();
    await message("Application saved.").waitFor();
    passed("the Example Shop application is added");

    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Applications", exact: true }).click();
    await page.getByRole("heading", { name: "Applications", exact: true }).waitFor();
    const applicationRow = page.locator("#application-list tr").filter({ hasText: "Example Shop" });
    await applicationRow.getByText("Watching", { exact: true }).waitFor();
    await applicationRow.getByRole("button", { name: "Start blocking", exact: true }).click();
    await dialog().getByRole("heading", { name: "Start blocking" }).waitFor();
    await dialog().getByRole("button", { name: "Start blocking", exact: true }).click();
    await dialog().waitFor({ state: "detached" });
    await applicationRow.getByText("Protected", { exact: true }).waitFor();
    passed("the Example Shop application is protected");
    assert.deepEqual(pageErrors, [], `the setup page reported errors: ${pageErrors.join("; ")}`);
  } finally {
    await instance.close();
  }
}

function startCapture(raw) {
  const display = required("DEMO_DISPLAY");
  const child = spawn(
    "ffmpeg",
    [
      "-hide_banner", "-loglevel", "error", "-nostats", "-progress", "pipe:1", "-stdin",
      "-f", "x11grab", "-draw_mouse", "1",
      "-video_size", `${width}x${height}`, "-framerate", "12", "-i", display,
      "-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency", "-crf", "15",
      "-pix_fmt", "yuv420p", "-y", raw,
    ],
    { stdio: ["pipe", "pipe", "pipe"] },
  );
  let errors = "";
  let partial = "";
  let captured = false;
  let resolveReady;
  let rejectReady;
  const ready = new Promise((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });
  child.stderr.on("data", (chunk) => { errors += chunk; });
  child.stdout.on("data", (chunk) => {
    partial += chunk;
    let index;
    while ((index = partial.indexOf("\n")) >= 0) {
      const line = partial.slice(0, index).trim();
      partial = partial.slice(index + 1);
      if (!captured && line.startsWith("frame=")) {
        captured = true;
        resolveReady();
      }
    }
  });
  child.on("error", (error) => rejectReady(error));
  child.on("close", (code) => {
    if (!captured) rejectReady(new Error(`ffmpeg exited with status ${code} before capturing: ${errors.trim().slice(-300)}`));
  });
  return { child, errors: () => errors.trim(), ready };
}

async function waitForCapture(capture) {
  let timer;
  const timeout = new Promise((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error("ffmpeg did not start capturing within 15 seconds")), 15000);
  });
  try {
    await Promise.race([capture.ready, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

function stopCapture(capture) {
  return new Promise((resolve) => {
    if (capture.child.exitCode !== null || capture.child.signalCode !== null) return resolve();
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      clearTimeout(interrupt);
      clearTimeout(kill);
      resolve();
    };
    const interrupt = setTimeout(() => { capture.child.kill("SIGINT"); }, 1500);
    const kill = setTimeout(() => { capture.child.kill("SIGKILL"); finish(); }, 4000);
    capture.child.once("close", finish);
    capture.child.stdin.on("error", finish);
    capture.child.stdin.write("q");
  });
}

async function viewportSize(page) {
  return page.evaluate(() => ({ width: window.innerWidth, height: window.innerHeight }));
}

async function wheelBy(page, distance) {
  if (Math.abs(distance) < 2) return;
  const steps = Math.min(12, Math.max(2, Math.ceil(Math.abs(distance) / 120)));
  const size = await viewportSize(page);
  await page.mouse.move(Math.round(size.width / 2), Math.round(size.height / 2));
  for (let step = 0; step < steps; step++) {
    await page.mouse.wheel(0, Math.round(distance / steps));
    await sleep(70);
  }
  await sleep(250);
}

async function scrollElementTo(page, selector, viewportTop) {
  const target = await page.evaluate(
    ([sel, top]) => {
      const element = document.querySelector(sel);
      if (!element) return null;
      return Math.max(0, Math.round(window.scrollY + element.getBoundingClientRect().top - top));
    },
    [selector, viewportTop],
  );
  assert.notEqual(target, null, `the page has no ${selector}`);
  const start = await page.evaluate(() => window.scrollY);
  await wheelBy(page, target - start);
}

function dashCrop() {
  const values = required("DEMO_DASH_CROP").split(",").map(Number);
  assert.equal(values.length, 4, "DEMO_DASH_CROP must hold x,y,width,height");
  assert.ok(values.every((value) => Number.isFinite(value)), "DEMO_DASH_CROP must hold numbers");
  return { x: values[0], y: values[1], width: values[2], height: values[3] };
}

async function visitSite(page, url, expectedStatus) {
  let lastError = new Error(`${url} was not requested`);
  for (let attempt = 0; attempt < 12; attempt++) {
    try {
      const response = await page.goto(url, { waitUntil: "load" });
      if (response && response.status() === expectedStatus) return response;
      lastError = new Error(`${url} answered ${response ? response.status() : "no response"}`);
    } catch (error) {
      lastError = error;
    }
    await sleep(500);
  }
  throw lastError;
}

async function record(theme) {
  const display = required("DEMO_DISPLAY");
  const spki = required("DEMO_CERT_SPKI");
  const outDir = required("DEMO_OUT_DIR");
  fs.mkdirSync(outDir, { recursive: true });
  const crop = dashCrop();
  const mainRaw = path.join(outDir, `rec-${theme}-main.mkv`);
  const dashRaw = path.join(outDir, `rec-${theme}-dash.mkv`);
  const instance = await chromium.launch(launchOptions({
    headless: false,
    ignoreDefaultArgs: ["--enable-automation"],
    args: [
      "--no-sandbox", "--disable-dev-shm-usage",
      `--window-size=${width},${height}`, "--window-position=0,0",
      `--host-resolver-rules=MAP ${hostname} 127.0.0.1`,
      "--no-first-run", "--no-default-browser-check",
      "--force-device-scale-factor=1", "--force-color-profile=srgb",
      `--ignore-certificate-errors-spki-list=${spki}`,
      "--disable-features=Translate,MediaRouter",
    ],
    env: { ...process.env, DISPLAY: display, GTK_THEME: theme === "dark" ? "Adwaita:dark" : "Adwaita:light" },
  }));
  let capture = null;
  try {
    const context = await instance.newContext({
      viewport: null,
      ignoreHTTPSErrors: true,
      colorScheme: theme === "dark" ? "dark" : "light",
      locale: "en-US",
    });
    await context.addInitScript((value) => {
      try {
        localStorage.setItem("aegis-theme", value);
      } catch {}
    }, theme);
    const login = await context.request.post(`${mgmt}/api/login`, {
      headers: { "X-Requested-With": "aegis-waf" },
      data: { username, password },
    });
    assert.equal(login.status(), 200, `sign-in answered ${login.status()}`);
    const pageErrors = [];
    const visitor = await context.newPage();
    const dashboard = await context.newPage();
    for (const page of [visitor, dashboard]) page.on("pageerror", (error) => pageErrors.push(error.message));
    await visitor.route("**/favicon.ico", (route) => route.fulfill({ status: 204, body: "" }));

    // The everyday request answers from the application before the capture starts.
    const ordinary = await visitSite(visitor, `${site}/`, 200);
    assert.equal(ordinary.status(), 200, `the ordinary request answered ${ordinary.status()}`);
    assert.ok((await visitor.content()).includes("Welcome to the shop"), "the application page is missing");
    passed(`${theme}: an ordinary request reaches the application`);

    await dashboard.goto(`${mgmt}/#live-map`);
    await dashboard.waitForFunction(
      () => /request/i.test(document.querySelector("#live-log-state")?.textContent || ""),
      null,
      { timeout: 30000 },
    );
    await visitor.bringToFront();
    await sleep(600);

    capture = startCapture(mainRaw);
    await waitForCapture(capture);
    await sleep(300);
    await sleep(1500);

    const stopped = await visitor.goto(`${site}/?test=<script>alert(1)</script>`, { waitUntil: "load" });
    assert.equal(stopped.status(), 403, `the marked test request answered ${stopped.status()}`);
    await visitor.getByText("Request blocked").waitFor({ timeout: 15000 });
    passed(`${theme}: the marked test request gets the Aegis block page`);
    await sleep(2600);

    await stopCapture(capture);
    capture = null;

    await dashboard.bringToFront();
    await dashboard.waitForFunction(() => {
      const body = document.querySelector("#live-tbody");
      const text = body ? body.textContent || "" : "";
      return /Script injection/.test(text) && /Blocked/.test(text);
    }, null, { timeout: 25000 });
    const verdict = await dashboard.locator("#live-vp").innerText();
    assert.match(verdict, /blocked/i, "the live status does not name the blocked request");
    passed(`${theme}: the dashboard lists the blocked request with its reason`);

    const chrome = await dashboard.evaluate(() => window.outerHeight - window.innerHeight);
    assert.ok(chrome >= 0 && chrome < height / 3, `unexpected browser chrome height ${chrome}`);
    const cropTop = crop.y - chrome;
    const view = await viewportSize(dashboard);
    assert.ok(cropTop >= 0 && cropTop + crop.height <= view.height, `the dashboard crop ${JSON.stringify(crop)} lies outside the page`);
    await scrollElementTo(dashboard, "#live-log", cropTop + 2);
    await sleep(300);

    capture = startCapture(dashRaw);
    await waitForCapture(capture);
    await sleep(300);
    await sleep(1100);

    const row = dashboard.locator("#live-tbody tr").filter({ hasText: "Script injection" }).first();
    await row.locator("button[data-row-toggle]").click();
    const detail = dashboard.locator(".live-det");
    await detail.waitFor({ timeout: 5000 });
    const detailText = await detail.innerText();
    assert.match(detailText, /Aegis stopped it before it reached the app\./, "the open row does not explain the stop");
    assert.match(detailText, /Script injection/, "the open row does not name the reason");
    await sleep(700);
    await scrollElementTo(dashboard, ".live-det", cropTop + 1);
    await sleep(500);
    await dashboard.mouse.move(Math.round(view.width - 12), 12);
    passed(`${theme}: the blocked row opens with the reason and the matched rules`);
    await sleep(2200);

    await stopCapture(capture);
    capture = null;
    assert.deepEqual(pageErrors, [], `the recorded pages reported errors: ${pageErrors.join("; ")}`);
    for (const file of [mainRaw, dashRaw]) {
      assert.ok(fs.existsSync(file) && fs.statSync(file).size > 0, `the capture file ${path.basename(file)} is empty`);
      console.log(`RECORDED: ${file}`);
    }
  } finally {
    if (capture) await stopCapture(capture);
    await instance.close();
  }
}

(async () => {
  const [phase, theme] = process.argv.slice(2);
  if (phase === "setup") return setup();
  if (phase === "record" && (theme === "light" || theme === "dark")) return record(theme);
  throw new Error("usage: node tests/demo_clip.cjs setup | record light | record dark");
})().catch((error) => {
  console.error(`demo_clip.cjs: ${error.message}`);
  process.exit(1);
});
