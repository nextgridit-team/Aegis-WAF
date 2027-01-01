/* aegis-browser-suite: {"name": "private-country-notice"} */
/* Private-address refusal notice fixture (issue #1396): the production
   dashboard bundle against synthetic management API responses. The Live page
   shows the notice for devices on the owner's network refused by a country
   rule, and one confirmed click adds the network to the policy's allow
   entries. The confirmation says first what allow entries do in that policy.
   Run: BROWSER_EXECUTABLE=/path/to/chromium node tests/private-country-notice-ui.cjs
   Screenshots go to BROWSER_ARTIFACT_DIR (default /tmp/aegis-private-country-notice). */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const out =
  process.env.BROWSER_ARTIFACT_DIR ||
  path.join(os.tmpdir(), "aegis-private-country-notice");
fs.mkdirSync(out, { recursive: true });
const NOW = new Date().toISOString();
const OLD = new Date(Date.now() - 30000).toISOString();
const REMEDY_TEXT =
  "Private addresses have no country, so a policy that refuses unknown locations blocks them. Add the network to the policy's allow entries, or allow unknown locations.";
const UNRELIABLE_REMEDY_TEXT =
  "The client address came from an unusable forwarding chain, so the decision used the proxy's own address and allow entries cannot apply. Fix the forwarding header or the trusted proxy configuration, or allow unknown locations.";

const counts = (requests, allowed, blocked, observed) => ({
  requests,
  allowed,
  blocked,
  observed,
});
const empty = () => counts(0, 0, 0, 0);

let saved = false;
const posted = [];
let noticePath = [];

function notice(network, name, count, allowScope, policy) {
  return {
    network,
    ...(name ? { name } : {}),
    site_id: 1,
    site_name: "Docs",
    count,
    first_seen: OLD,
    last_seen: NOW,
    reason: "private_address_country_block",
    remedy: {
      code: "allow_local_network",
      text: REMEDY_TEXT,
      operation: "POST /api/policies/allow-private-network",
      allow_scope: allowScope,
      policies: [policy],
      addable: true,
    },
  };
}

function summary(minutes) {
  const steps = Math.min(60, Math.max(2, minutes * 2));
  const timeline = (total) => {
    const values = Array(steps).fill(0);
    values[steps - 1] = total;
    return values;
  };
  const lan = counts(12, 10, 2, 0);
  const body = {
    minutes,
    filters: {},
    status: {
      state: "quiet",
      code: "quiet",
      headline: "All quiet",
      message: "12 requests in the last 1 minute: 2 blocked, 0 watched only. Nothing unusual.",
      got_through: 0,
      advice: { code: "none", text: "No action needed." },
    },
    incidents: { items: [], omitted: 0 },
    totals: { ...counts(12, 10, 2, 0), internet: empty(), lan },
    applications: {
      items: [
        {
          site_id: 1,
          name: "Docs",
          status: "normal",
          usual: 1,
          ...counts(12, 10, 2, 0),
          internet: empty(),
          lan,
          trend_blocked: Array(30).fill(0),
          trend_lan_blocked: Array(30).fill(0),
          trend_requests: Array(30).fill(0),
        },
      ],
      omitted: 0,
      idle: [],
      idle_omitted: 0,
    },
    sources: {
      gateway: { public_ip: "", country: "", region: "" },
      countries: [],
      omitted: 0,
      lan,
      unknown: empty(),
    },
    timeline: {
      step_seconds: 30,
      from: new Date(Date.now() - minutes * 60000).toISOString(),
      to: NOW,
      allowed: timeline(10),
      blocked: timeline(2),
      observed: Array(steps).fill(0),
    },
    top: {
      kinds: [],
      kinds_omitted: 0,
      stopped_addresses: [],
      stopped_addresses_omitted: 0,
      rules: [],
      rules_omitted: 0,
      countries: [],
      countries_omitted: 0,
    },
    coverage: {
      at: NOW,
      from: new Date(Date.now() - minutes * 60000).toISOString(),
      to: NOW,
      complete: true,
      lost_events: 0,
      lost_by_cause: { queue_full: 0, database_unavailable: 0, crash_recovery: 0 },
      retained_hours: 24,
      retention_limited: false,
      truncated: false,
    },
  };
  if (!saved) {
    body.private_refusals = {
      items: [
        notice("192.168.10.0/24", "Office LAN", 3, "geo", {
          id: 7,
          revision: 3,
          name: "Docs policy",
        }),
        notice("10.0.0.0/8", undefined, 1, "all", {
          id: 8,
          revision: 4,
          name: "Trusted policy",
        }),
        {
          network: "10.0.0.1/32",
          site_id: 1,
          site_name: "Docs",
          count: 5,
          first_seen: OLD,
          last_seen: NOW,
          reason: "private_address_country_block",
          remedy: {
            code: "allow_local_network",
            text: UNRELIABLE_REMEDY_TEXT,
          },
        },
      ],
    };
  }
  return body;
}

(async () => {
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
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const p = url.pathname;
    noticePath.push(url.pathname + url.search);
    let json = [];
    if (p === "/api/setup") json = { setup_required: false };
    else if (p === "/api/login/sso") json = { enabled: false };
    else if (p === "/api/me") json = { username: "notice-test", csrf: "fixture", role: "owner" };
    else if (p === "/api/status")
      json = {
        database_available: true,
        configuration_version: 1,
        management_plaintext_non_loopback: false,
      };
    else if (p === "/api/sites")
      json = {
        applications: [{ id: 1, name: "Docs", hostnames: ["docs.example.com"], enabled: true }],
        protection_totals: { protected: 1, watching: 0, partial: 0, unprotected: 0, off: 0 },
      };
    else if (p === "/api/geolocation/local") json = { public_ip: "", country: "", region: "" };
    else if (p === "/api/live-traffic/summary")
      json = summary(Number(url.searchParams.get("minutes") || 5));
    else if (p === "/api/live-traffic") {
      json = {
        at: NOW,
        limit: 200,
        window_seconds: 60,
        refresh_seconds: 1,
        gateway_location: { public_ip: "", country: "", region: "" },
        events: [],
      };
    } else if (p === "/api/policies/allow-private-network" && request.method() === "POST") {
      posted.push(request.postDataJSON());
      saved = true;
      json = {
        network: request.postDataJSON().network,
        policies: request.postDataJSON().policies.map((policy) => ({
          id: policy.id,
          revision: policy.revision + 1,
          changed: true,
        })),
      };
    }
    await route.fulfill({ json });
  });
  try {
    await page.goto(base + "/#live-map");
    await page.getByRole("heading", { name: "Aegis live", exact: true }).waitFor();
    const notices = page.locator("#live-notices");
    await notices.locator(".live-notice").first().waitFor();
    assert.equal(await notices.locator(".live-notice").count(), 3);
    const first = await notices.locator(".live-notice").first().textContent();
    assert.match(first, /3 requests from 192\.168\.10\.0\/24 \(Office LAN\) to Docs refused by a country rule/);
    assert.match(first, /Add 192\.168\.10\.0\/24 to allow entries/);
    // A refusal decided on an unreliable identity names the forwarding chain
    // and offers no allow-network button.
    const unreliable = await notices.locator(".live-notice").nth(2).textContent();
    assert.match(unreliable, /5 requests from 10\.0\.0\.1\/32 to Docs refused by a country rule/);
    assert.match(unreliable, /allow entries cannot apply/);
    assert.equal(
      await notices.locator('button[data-allow-network="2"]').count(),
      0,
    );
    await page.screenshot({ path: path.join(out, "notice.png"), fullPage: true });

    // The all-protections allow scope is named in the confirmation first.
    await notices.locator('button[data-allow-network="1"]').click();
    const dialog = page.locator("dialog.confirm-dialog");
    await dialog.waitFor();
    assert.match(await dialog.textContent(), /bypass every WAF protection/);
    assert.match(await dialog.textContent(), /Trusted policy/);
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await dialog.waitFor({ state: "detached" });
    assert.equal(posted.length, 0, "cancelling adds nothing");

    // The Geo-only scope says so, and confirming sends the exact plan.
    await notices.locator('button[data-allow-network="0"]').click();
    await dialog.waitFor();
    assert.match(await dialog.locator("h2").textContent(), /Add 192\.168\.10\.0\/24 to the allow entries\?/);
    assert.match(await dialog.textContent(), /skip only the country rule/);
    await dialog.getByRole("button", { name: "Add to allow entries" }).click();
    await dialog.waitFor({ state: "detached" });
    const deadline = Date.now() + 5000;
    while (!posted.length && Date.now() < deadline)
      await new Promise((resolve) => setTimeout(resolve, 25));
    assert.deepEqual(posted, [
      {
        site_id: 1,
        network: "192.168.10.0/24",
        policies: [{ id: 7, revision: 3 }],
      },
    ]);
    await page
      .locator("#live-notices:not([hidden])")
      .waitFor({ state: "detached", timeout: 5000 });
    assert.equal(await notices.isHidden(), true);
    await page.screenshot({ path: path.join(out, "after-allow.png"), fullPage: true });
    assert.deepEqual(errors, []);
    console.log("PASS: private-address refusal notice, confirmation and allow action");
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
