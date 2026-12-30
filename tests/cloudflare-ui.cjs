/* aegis-browser-suite: {"name": "cloudflare"} */
/* Cloudflare automatic blocks section: the connected page with watch mode
   entries, the mode form saving through the API, the warning and the layout
   at desktop and phone widths in light and dark. It uses the built bundle and
   stubbed API responses; no Cloudflare request is made. */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const repo = path.join(__dirname, "..");
const outDir = process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-cloudflare-ui";
fs.mkdirSync(outDir, { recursive: true });

let autoMode = "watch";
let underAttackOn = false;
const underAttackView = () => ({
  zone_id: "zone0000000000000000000000000001",
  zone_name: "example.com",
  previous_level: "medium",
  confirmed: true,
  started_at: "2026-12-22T15:04:00Z",
  started_by: "cloudflare-test",
  expires_at: "2026-12-22T16:04:00Z",
  error: "",
});
const connectedView = () => ({
  configured: true,
  account_id: "acct0000000000000000000000000001",
  account_name: "Example account",
  token_status: "active",
  token_expires_on: null,
  verified_at: "2026-12-22T15:04:00Z",
  revision: 2,
  application_ids: [1],
  applications: [
    {
      site_id: 1,
      name: "Portal",
      hostnames: ["portal.example.com"],
      proxied: true,
      zone_id: "zone0000000000000000000000000001",
      zone_name: "example.com",
    },
  ],
  required_permissions: [
    { key: "zone_read", name: "Zone → Zone → Read", purpose: "Find the Cloudflare zones that hold your applications." },
    { key: "dns_read", name: "Zone → DNS → Read", purpose: "Tell whether an application hostname is proxied by Cloudflare." },
    { key: "zone_waf_edit", name: "Zone → Zone WAF → Edit", purpose: "Write the block rule Aegis creates in each zone." },
    { key: "zone_settings_edit", name: "Zone → Zone Settings → Edit", purpose: "Turn on Under Attack mode for a zone in an emergency." },
    { key: "filter_lists_edit", name: "Account → Account Filter Lists → Edit", purpose: "Create and maintain the Aegis blocklist." },
  ],
  create_token_url: "https://dash.cloudflare.com/profile/api-tokens",
  block_group_ids: [1],
  allow_group_ids: [],
  allowlist_only: false,
  blocklist_entry_count: 1,
  blocklist_synced_at: "2026-12-22T15:04:00Z",
  blocklist_sync_error: "",
  address_groups: [{ id: 1, name: "Blocked group", description: "", object_count: 1 }],
  auto_block_mode: autoMode,
  auto_blocks: [
    {
      address: "203.0.113.50",
      reason: "temporary_block",
      sent: autoMode === "on",
      expires_at: "2026-12-22T15:14:00Z",
      created_at: "2026-12-22T15:04:00Z",
    },
  ],
  auto_block_active_count: 1,
  auto_block_hourly_count: 1,
  auto_block_max_active: 1000,
  auto_block_max_per_hour: 60,
  auto_block_warning:
    "An IP address can be shared by many people, for example on a mobile network. Blocking it at Cloudflare blocks everyone using that address.",
  under_attack: underAttackOn ? [underAttackView()] : [],
  under_attack_warning:
    "Under Attack mode applies to the whole zone, including every site and API client in it, and can block ordinary visitors. Aegis restores the previous security level at the end time.",
});

const report = () => ({
  ok: true,
  token_status: "active",
  token_expires_on: null,
  account: { id: "acct0000000000000000000000000001", name: "Example account" },
  permissions: [
    { key: "zone_read", name: "Zone → Zone → Read", purpose: "Find the zones.", status: "ok" },
    { key: "dns_read", name: "Zone → DNS → Read", purpose: "Proxied state.", status: "ok" },
    { key: "zone_waf_edit", name: "Zone → Zone WAF → Edit", purpose: "Write the rule.", status: "ok" },
    { key: "zone_settings_edit", name: "Zone → Zone Settings → Edit", purpose: "Under Attack mode.", status: "ok" },
    { key: "filter_lists_edit", name: "Account → Account Filter Lists → Edit", purpose: "Maintain the list.", status: "ok" },
  ],
  applications: [
    {
      site_id: 1,
      name: "Portal",
      hostnames: ["portal.example.com"],
      selected: true,
      proxied: true,
      zone_id: "zone0000000000000000000000000001",
      zone_name: "example.com",
      status: "proxied",
      hosts: [{ hostname: "portal.example.com", proxied: true, status: "proxied" }],
    },
  ],
  problems: [],
  create_token_url: "https://dash.cloudflare.com/profile/api-tokens",
});

const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/login/sso": { enabled: false },
  "/api/me": { username: "cloudflare-test", csrf: "test-csrf", role: "owner", mfa_enabled: false },
  "/api/status": {
    configuration_version: 1,
    database_available: true,
    propagation_seconds: 2,
    dropped_access_logs: 0,
    management_plaintext_non_loopback: false,
  },
  "/api/sites": [{ id: 1, name: "Portal", hostnames: ["portal.example.com"], enabled: true, upstream: "http://127.0.0.1:9" }],
  "/api/certificates": [],
  "/api/acme/accounts": [],
  "/api/acme/jobs": [],
  "/api/dns/credentials": [],
  "/api/address-objects": [{ id: 1, name: "Blocked object", value: "198.51.100.0/30" }],
  "/api/address-groups": [{ id: 1, name: "Blocked group", description: "", object_ids: [1] }],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/cloudflare/test": report(),
};

const auditLayout = () => {
  const problems = [];
  const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
  if (overflow > 0) problems.push(`page overflows horizontally by ${overflow} px`);
  const panel = [...document.querySelectorAll(".dashboard-panel")].find((item) =>
    item.querySelector("h2")?.textContent.includes("Automatic blocks"),
  );
  if (!panel) return { problems: ["automatic blocks panel is missing"], text: "" };
  const heading = panel.querySelector("h2");
  const titleRange = document.createRange();
  titleRange.selectNodeContents(heading);
  const titleLines = new Set([...titleRange.getClientRects()].map((r) => Math.round(r.top))).size;
  if (titleLines > 1) problems.push(`panel title wraps to ${titleLines} lines`);
  for (const el of panel.querySelectorAll("select, button")) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    if (r.height < 24 || r.width < 24)
      problems.push(`${el.tagName} target is ${Math.round(r.width)}x${Math.round(r.height)} px`);
  }
  const text = panel.innerText;
  if (!text.includes("203.0.113.50")) problems.push("automatic block address is missing");
  if (!text.includes("Temporary block")) problems.push("automatic block reason is missing");
  if (!text.includes("An IP address can be shared by many people")) problems.push("shared address warning is missing");
  const select = panel.querySelector("select[name=auto_block_mode]");
  if (!select || select.options.length !== 3) problems.push("mode select does not offer three modes");
  const emergency = [...document.querySelectorAll(".dashboard-panel")].find((item) =>
    item.querySelector("h2")?.textContent.includes("Under Attack mode"),
  );
  if (!emergency) return { problems: [...problems, "under attack panel is missing"], text };
  const title = emergency.querySelector("h2");
  const emergencyRange = document.createRange();
  emergencyRange.selectNodeContents(title);
  const emergencyTitleLines = new Set([...emergencyRange.getClientRects()].map((r) => Math.round(r.top))).size;
  if (emergencyTitleLines > 1) problems.push(`under attack title wraps to ${emergencyTitleLines} lines`);
  for (const el of emergency.querySelectorAll("select, input, button")) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    if (r.height < 24 || r.width < 24)
      problems.push(`${el.tagName} target is ${Math.round(r.width)}x${Math.round(r.height)} px`);
  }
  const emergencyText = emergency.innerText;
  if (!emergencyText.includes("Under Attack mode applies to the whole zone")) problems.push("whole-zone warning is missing");
  if (!document.body.innerText.includes("Zone → Zone Settings → Edit")) problems.push("zone settings permission text is missing");
  return { problems, text };
};

(async () => {
  const server = http.createServer((req, res) => {
    const file = path.join(
      repo,
      "internal/app/assets",
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]),
    );
    if (!fs.existsSync(file)) return res.writeHead(404).end();
    res.setHeader(
      "Content-Type",
      file.endsWith(".js") ? "application/javascript" : file.endsWith(".css") ? "text/css" : "text/html",
    );
    res.end(fs.readFileSync(file));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  const failures = [];
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, reducedMotion: "reduce" });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message.slice(0, 200)));
    let saved = null;
    let savedUnderAttack = null;
    let cancelledUnderAttack = null;
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const p = "/api" + url.pathname.slice(4);
      if (p === "/api/cloudflare" && request.method() === "GET") {
        return route.fulfill({ json: connectedView() });
      }
      if (p === "/api/cloudflare/auto-blocks" && request.method() === "PUT") {
        saved = request.postDataJSON();
        autoMode = saved.mode;
        return route.fulfill({ json: connectedView() });
      }
      if (p === "/api/cloudflare/under-attack" && request.method() === "PUT") {
        savedUnderAttack = request.postDataJSON();
        underAttackOn = true;
        return route.fulfill({ json: connectedView() });
      }
      if (p === "/api/cloudflare/under-attack" && request.method() === "DELETE") {
        cancelledUnderAttack = request.postDataJSON();
        underAttackOn = false;
        return route.fulfill({ json: connectedView() });
      }
      if (p === "/api/cloudflare" && request.method() === "PUT") {
        return route.fulfill({ json: connectedView() });
      }
      const json = fixtures[p] ?? [];
      return route.fulfill({ json });
    });
    await page.goto(base + "/#cloudflare");
    await page.getByRole("heading", { name: "Automatic blocks", exact: true }).waitFor({ timeout: 15000 });
    await page.waitForTimeout(500);
    for (const theme of ["light", "dark"]) {
      for (const viewport of [{ width: 1440, height: 1000 }, { width: 390, height: 844 }]) {
        await page.setViewportSize(viewport);
        await page.evaluate((value) => {
          document.documentElement.dataset.theme = value;
        }, theme);
        await page.waitForTimeout(150);
        const result = await page.evaluate(auditLayout);
        for (const problem of result.problems) failures.push(`${viewport.width}px ${theme}: ${problem}`);
        await page.screenshot({
          path: path.join(outDir, `cloudflare-auto-${viewport.width}-${theme}.png`),
          fullPage: true,
        });
      }
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.evaluate(() => {
      document.documentElement.dataset.theme = "light";
    });
    const select = page.locator("#cloudflare-auto-blocks-form select[name=auto_block_mode]");
    assert.equal(await select.inputValue(), "watch");
    await select.selectOption("on");
    await page.locator("#cloudflare-auto-blocks-form button[type=submit]").click();
    await page.waitForTimeout(500);
    assert.deepEqual(saved, { mode: "on", revision: 2 });
    await page.getByText("Automatic blocks saved.").waitFor({ timeout: 5000 });
    const ttl = page.locator("#cloudflare-under-attack-form input[name=ttl_seconds]");
    await ttl.fill("900");
    await page.locator("#cloudflare-under-attack-form button[type=submit]").click();
    await page.waitForTimeout(500);
    assert.deepEqual(savedUnderAttack, {
      zone_id: "zone0000000000000000000000000001",
      ttl_seconds: 900,
      revision: 2,
    });
    await page.getByText("Under Attack mode is on for the zone").waitFor({ timeout: 5000 });
    const restore = page.getByRole("button", { name: "Restore now", exact: true });
    await restore.waitFor({ timeout: 5000 });
    await page.setViewportSize({ width: 390, height: 844 });
    const activeCheck = await page.evaluate(auditLayout);
    for (const problem of activeCheck.problems) failures.push(`390px active: ${problem}`);
    await page.screenshot({ path: path.join(outDir, "cloudflare-under-attack-active-390.png"), fullPage: true });
    await page.setViewportSize({ width: 1440, height: 1000 });
    await restore.click();
    await page.locator("#cloudflare-under-attack-cancel-form button[type=submit]").click();
    await page.waitForTimeout(500);
    assert.deepEqual(cancelledUnderAttack, {
      zone_id: "zone0000000000000000000000000001",
      revision: 2,
    });
    await page.getByText("Under Attack mode is off and the earlier security level was restored.").waitFor({ timeout: 5000 });
    if (errors.length) failures.push(`page errors: ${errors.join("; ")}`);
  } finally {
    if (browser) await browser.close();
    server.close();
  }
  if (failures.length) {
    console.error("cloudflare-ui failures:\n" + failures.join("\n"));
    process.exit(1);
  }
  console.log("cloudflare-ui: ok (1440/390 light/dark, watch fixture, mode save)");
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
