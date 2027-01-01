/* aegis-browser-suite: {"name": "sidebar-routes"} */
/* Sidebar route fixture: production bundle, stubbed API.
   The sidebar is grouped by task from the design document: nine group
   entries, related pages as tabs inside their group, every current address
   still opening its page. The header names the current location without the
   fixed word Workspace, the theme switch is an icon button, the footer drops
   the old product tagline, the sidebar fits 1440x800, and at phone width one
   menu button opens a drawer listing every entry.
   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/sidebar-routes-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const report = {
  minutes: 15,
  site_id: 0,
  at: "2026-12-22T15:04:00Z",
  connections: 0,
  inflight: 0,
  reporting_replicas: 1,
  geo_updated_at: null,
  dropped_logs: 0,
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
  systems: [],
};

const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/login/sso": { enabled: false },
  "/api/me": {
    username: "route-test",
    csrf: "test-csrf",
    role: "owner",
    mfa_enabled: false,
  },
  "/api/status": {
    configuration_version: 1,
    database_available: true,
    propagation_seconds: 2,
    dropped_access_logs: 0,
    management_plaintext_non_loopback: false,
  },
  "/api/sites": [],
  "/api/certificates": [],
  "/api/acme/accounts": [],
  "/api/acme/jobs": [],
  "/api/dns/credentials": [],
  "/api/cloudflare": {
    configured: false,
    account_id: "",
    account_name: "",
    token_status: "",
    token_expires_on: null,
    verified_at: null,
    revision: 0,
    application_ids: [],
    applications: [],
    required_permissions: [],
    create_token_url: "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_settings%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=Aegis",
  },
  "/api/address-objects": [],
  "/api/address-groups": [],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/saved-searches": [],
  "/api/audit": { rows: [], next_cursor: "" },
  "/api/access-logs": { rows: [], next_cursor: "" },
  "/api/notification-channels": [],
  "/api/alert-rules": [],
  "/api/alert-setup": { default_rule_offer: false, default_rule: { name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 4, window_minutes: 5, cooldown_minutes: 15, channel_ids: [] }, certificate_rules_offer: false, certificate_rules: [] },
  "/api/alerts": [],
  "/api/alert-deliveries": [],
  "/api/identity-providers": [],
  "/api/identity-providers/presets": [],
  "/api/application-access": [],
  "/api/application-sessions": [],
  "/api/application-presets": [],
  "/api/policies": [],
  "/api/rules": [],
  "/api/rule-catalog": [],
  "/api/policy-capacity": {
    memory_budget: 536870912,
    estimated_bytes: 0,
    distinct: 0,
    engines: 0,
    evictions: 0,
    recompiles: 0,
    community_rules: {
      limit: 2000,
      stored: 0,
      remaining: 2000,
      per_source_limit: 2000,
      sources: 0,
    },
    configurations: [],
  },
  "/api/rule-feeds": [],
  "/api/signature-sets": [],
  "/api/signature-sets/catalogue": [],
  "/api/traffic-settings": [],
  "/api/traffic-events": [],
  "/api/agent-access": { enabled: false },
  "/api/agent-keys": [],
  "/api/rate-state": {
    settings: {
      backend: "memory",
      address: "redis:6379",
      username: "",
      tls: false,
      timeout_ms: 120,
    },
    revision: 1,
    loaded_revision: 1,
    has_password: false,
    backend_failures: 0,
  },
  "/api/log-settings": {
    retention_hours: 336,
    audit_retention_hours: 720,
    revision: 1,
    last_cleanup_at: null,
    last_export_at: null,
    cleanup_error: "",
    export_error: "",
    access_deleted: 0,
    audit_deleted: 0,
    evidence_deleted: 0,
    pending_access_export: false,
    pending_audit_export: false,
    unexported_access_logs: 0,
    unexported_audit_events: 0,
    log_storage_bytes: 0,
    dropped_stdout_logs: 0,
    dropped_database_logs: 0,
  },
  "/api/sessions": [],
  "/api/administrators": [],
  "/api/dashboard": report,
  "/api/protection-settings": [],
};

// The design document's information-architecture groups.
const groups = [
  { label: "Overview", pages: [["dashboard", "Dashboard"]] },
  {
    label: "Applications",
    pages: [
      ["applications", "Applications"],
      ["cloudflare", "Cloudflare"],
    ],
  },
  {
    label: "Investigate",
    pages: [
      ["traffic", "Traffic"],
      ["activity", "Audit & requests"],
    ],
  },
  {
    label: "Policies",
    pages: [
      ["policies", "Policies"],
      ["rules", "Rules"],
    ],
  },
  {
    label: "Access",
    pages: [
      ["address-objects", "Address objects"],
      ["application-access", "Application access"],
      ["ai", "Agent access"],
      ["proposals", "Proposals"],
    ],
  },
  {
    label: "Certificates",
    pages: [
      ["certificates", "Certificates"],
      ["authorities", "Certificate authorities"],
    ],
  },
  {
    label: "Alerts",
    pages: [
      ["alerts", "Alerts"],
      ["suggestions", "Suggestions"],
    ],
  },
  { label: "System", pages: [["system", "System"]] },
  { label: "Account", pages: [["account", "Account"]] },
];
const groupOf = (id) =>
  groups.find((g) => g.pages.some(([pageId]) => pageId === id));
const groupCurrentValue = (group, id) =>
  group.pages[0][0] === id ? "page" : "true";

(async () => {
  const server = http.createServer((req, res) => {
    const file =
      req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]);
    const target = path.join(__dirname, "../internal/app/assets", file);
    if (!fs.existsSync(target)) {
      res.writeHead(404).end();
      return;
    }
    res.setHeader(
      "Content-Type",
      file.endsWith(".js")
        ? "application/javascript"
        : file.endsWith(".css")
          ? "text/css"
          : "text/html",
    );
    res.end(fs.readFileSync(target));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
      reducedMotion: "reduce",
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.route("**/api/**", async (route) => {
      const { pathname } = new URL(route.request().url());
      const json = fixtures[pathname] ?? [];
      await route.fulfill({ json });
    });
    const mainNav = page.getByRole("navigation", { name: "Main navigation" });
    const groupLink = (label) =>
      mainNav.getByRole("link", { name: label, exact: true });
    const groupTabs = () => page.locator("nav.group-tabs");
    const stripGap = () =>
      page.evaluate(() => {
        const strip = document.querySelector("nav.group-tabs");
        const view = document.querySelector("#view");
        const first = [...view.children].find((child) => {
          const rect = child.getBoundingClientRect();
          return rect.width > 0 && rect.height > 0;
        });
        return {
          gap: first.getBoundingClientRect().top - strip.getBoundingClientRect().bottom,
          scale: parseFloat(
            getComputedStyle(document.documentElement).getPropertyValue("--space-5"),
          ),
        };
      });
    const locationPage = () =>
      page.locator(".topbar strong").textContent().then((t) => t.trim());

    // #account opens the Account page with its sidebar group marked current.
    await page.goto(base + "/#account");
    await page.getByRole("heading", { name: "Account", exact: true }).waitFor();
    assert.equal(await page.title(), "Account · Aegis WAF", "title says Account");
    assert.equal(
      await groupLink("Account").getAttribute("aria-current"),
      "page",
      "sidebar marks the Account group as the current page",
    );

    // The sidebar lists the nine task groups from the design document.
    const groupLabels = await mainNav
      .locator(".nav-group-link")
      .evaluateAll((nodes) =>
        nodes.map((a) => (a.textContent || "").trim()),
      );
    assert.deepEqual(
      groupLabels,
      groups.map((g) => g.label),
      "sidebar lists the nine task groups in order",
    );
    assert.equal(
      await mainNav.locator(":scope > a").count(),
      0,
      "the flat list of page links is gone from the sidebar",
    );

    // Every page opens from its group, with related pages as tabs inside it.
    for (const group of groups) {
      const [firstId, firstLabel] = group.pages[0];
      await groupLink(group.label).click();
      await page
        .getByRole("heading", { name: firstLabel, exact: true })
        .waitFor();
      await page.waitForFunction(
        () =>
          !document.querySelector("#view .loading") &&
          document.querySelector("#dashboard-data")?.getAttribute("aria-busy") !== "true",
      );
      for (const [id, label] of group.pages) {
        if (id !== firstId) {
          await groupTabs()
            .getByRole("link", { name: label, exact: true })
            .click();
          await page
            .getByRole("heading", { name: label, exact: true })
            .waitFor();
          await page.waitForFunction(
            () =>
              !document.querySelector("#view .loading") &&
              document.querySelector("#dashboard-data")?.getAttribute("aria-busy") !== "true",
          );
        }
        assert.equal(
          await page.evaluate(() => location.hash),
          `#${id}`,
          `#${id} is followed`,
        );
        assert.equal(
          await page.title(),
          `${label} · Aegis WAF`,
          `#${id} sets the page title`,
        );
        assert.equal(await locationPage(), label, `#${id} names the page in the header`);
        assert.equal(
          await groupLink(group.label).getAttribute("aria-current"),
          groupCurrentValue(group, id),
          `#${id} marks its sidebar group current`,
        );
        if (group.pages.length > 1) {
          assert.equal(
            await groupTabs().count(),
            1,
            `#${id} sits in one group tab strip`,
          );
          assert.equal(
            await groupTabs().getAttribute("aria-label"),
            `${group.label} pages`,
            `#${id} tab strip is labelled by its group`,
          );
          const tabs = await groupTabs()
            .getByRole("link")
            .evaluateAll((nodes) =>
              nodes.map((a) => ({ label: a.textContent.trim(), href: a.getAttribute("href") })),
            );
          assert.deepEqual(
            tabs,
            group.pages.map(([pid, plabel]) => ({ label: plabel, href: `#${pid}` })),
            `#${id} tab strip lists its related pages`,
          );
          assert.equal(
            await groupTabs()
              .getByRole("link", { name: label, exact: true })
              .getAttribute("aria-current"),
            "page",
            `#${id} marks its tab current`,
          );
          const wideGap = await stripGap();
          assert.ok(
            wideGap.scale >= 12 && Math.abs(wideGap.gap - wideGap.scale) <= 1,
            `#${id} group tabs leave ${wideGap.scale} px above the page content (measured ${wideGap.gap})`,
          );
        } else {
          assert.equal(
            await groupTabs().count(),
            0,
            `#${id} has no tab strip for a single-page group`,
          );
        }
        assert.doesNotMatch(
          await page.locator("#content").innerText(),
          /proxy host/i,
          `#${id} uses application wording`,
        );
      }
    }

    // Every current address still opens the same page, including aliases.
    const addresses = [
      ["#overview", "Dashboard"],
      ["#sites", "Applications"],
      ["#proxy-hosts", "Applications"],
      ["#acme", "Certificate authorities"],
      ["#rule-feeds", "Rules"],
      ["#signature-sets", "Rules"],
      ["#live-map", "Live traffic"],
      ["#dashboard", "Dashboard"],
      ["#applications", "Applications"],
      ["#cloudflare", "Cloudflare"],
      ["#application-access", "Application access"],
      ["#certificates", "Certificates"],
      ["#authorities", "Certificate authorities"],
      ["#address-objects", "Address objects"],
      ["#rules", "Rules"],
      ["#policies", "Policies"],
      ["#ai", "Agent access"],
      ["#proposals", "Proposals"],
      ["#traffic", "Traffic"],
      ["#activity", "Audit & requests"],
      ["#activity/audit", "Audit & requests"],
      ["#alerts", "Alerts"],
      ["#suggestions", "Suggestions"],
      ["#system", "System"],
      ["#account", "Account"],
    ];
    for (const [hash, label] of addresses) {
      await page.goto(base + "/" + hash);
      await page.waitForFunction(
        (expected) => document.title === expected,
        `${label} · Aegis WAF`,
      );
      assert.equal(await locationPage(), label, `${hash} names the page in the header`);
      const alias = {
        "#overview": "dashboard",
        "#sites": "applications",
        "#proxy-hosts": "applications",
        "#acme": "authorities",
        "#rule-feeds": "rules",
        "#signature-sets": "rules",
        "#live-map": "dashboard",
        "#activity/audit": "activity",
      };
      const expectedPage = alias[hash] ?? hash.slice(1);
      const expectedGroup = groupOf(expectedPage);
      assert.ok(expectedGroup, `${hash} belongs to a task group`);
      assert.equal(
        await groupLink(expectedGroup.label).getAttribute("aria-current"),
        hash === "#live-map" ? "true" : groupCurrentValue(expectedGroup, expectedPage),
        `${hash} marks its ${expectedGroup.label} group current`,
      );
      if (expectedGroup.pages.length > 1 && hash !== "#live-map") {
        assert.equal(
          await groupTabs()
            .getByRole("link", { name: label, exact: true })
            .getAttribute("aria-current"),
          "page",
          `${hash} marks its ${label} tab current`,
        );
      }
    }

    // An unknown address opens the Dashboard, not Certificates.
    await page.goto(base + "/#not-a-page");
    await page.reload();
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    assert.equal(
      await groupLink("Overview").getAttribute("aria-current"),
      "page",
      "unknown address marks the Overview group as current",
    );
    assert.equal(
      await page.title(),
      "Dashboard · Aegis WAF",
      "unknown address sets the Dashboard title",
    );

    // The logo links to the Dashboard from any page.
    assert.equal(
      await page.locator("aside.sidebar a.brand").getAttribute("href"),
      "#dashboard",
      "the signed-in logo links to the Dashboard",
    );
    await groupLink("Account").click();
    await page.getByRole("heading", { name: "Account", exact: true }).waitFor();
    await page.locator("aside.sidebar a.brand").click();
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    assert.equal(
      await groupLink("Overview").getAttribute("aria-current"),
      "page",
      "the logo opens the Dashboard",
    );

    // The header shows the location without the fixed word Workspace.
    await groupLink("Investigate").click();
    await page.getByRole("heading", { name: "Traffic", exact: true }).waitFor();
    const topbarText = await page.locator(".topbar").innerText();
    assert.doesNotMatch(topbarText, /workspace/i, "header drops the fixed word Workspace");
    assert.match(topbarText, /Investigate/, "header names the current group");
    assert.equal(await locationPage(), "Traffic", "header names the current page");

    // The theme switch is an icon button with a screen-reader label.
    const themeButton = page.getByRole("button", {
      name: "Switch color theme",
      exact: true,
    });
    assert.equal(await themeButton.count(), 1, "theme button is found by its label");
    assert.equal(
      (await themeButton.innerText()).trim(),
      "",
      "theme button shows an icon, not text",
    );
    assert.equal(
      await themeButton.locator("svg").count(),
      1,
      "theme button carries an icon",
    );
    assert.ok(
      await themeButton.getAttribute("aria-label"),
      "theme button has a screen-reader label",
    );
    const before = await page.evaluate(() => document.documentElement.dataset.theme);
    await themeButton.click();
    const after = await page.evaluate(() => document.documentElement.dataset.theme);
    assert.notEqual(before, after, "theme button switches the theme");

    // The footer no longer calls the product Certificate management & reverse proxy.
    const footerText = await page.locator(".workspace-footer").innerText();
    assert.doesNotMatch(
      footerText,
      /certificate management|reverse proxy/i,
      "footer drops the old product tagline",
    );

    // The sidebar fits 1440x800 without scrolling or squeezing the user box.
    await page.setViewportSize({ width: 1440, height: 800 });
    await page.goto(base + "/#dashboard");
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    const fit = await page.evaluate(() => {
      const sidebar = document.querySelector("aside.sidebar").getBoundingClientRect();
      const footer = document.querySelector(".sidebar-footer").getBoundingClientRect();
      const links = Array.from(document.querySelectorAll(".nav-group-link")).map((a) =>
        a.getBoundingClientRect(),
      );
      return {
        innerHeight,
        sidebar: { top: sidebar.top, bottom: sidebar.bottom, scrollHeight: document.querySelector("aside.sidebar").scrollHeight },
        footer: { top: footer.top, bottom: footer.bottom },
        lastLinkBottom: Math.max(...links.map((r) => r.bottom)),
        links: links.length,
      };
    });
    assert.equal(fit.links, groups.length, "every group link is present at 1440x800");
    assert.equal(
      fit.sidebar.scrollHeight <= fit.innerHeight,
      true,
      `sidebar fits 800 px without scrolling (scrollHeight ${fit.sidebar.scrollHeight})`,
    );
    assert.ok(
      fit.footer.bottom <= fit.innerHeight,
      `sidebar user box stays inside 800 px (bottom ${fit.footer.bottom})`,
    );
    assert.ok(
      fit.lastLinkBottom <= fit.footer.top,
      `last group link does not touch the user box (${fit.lastLinkBottom} <= ${fit.footer.top})`,
    );

    // At phone width one menu button opens a drawer showing every entry.
    assert.equal(
      await page.getByRole("button", { name: "Close menu", exact: true }).count(),
      0,
      "the drawer close button stays hidden on the wide layout",
    );
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(base + "/#dashboard");
    await page.getByRole("heading", { name: "Dashboard", exact: true }).waitFor();
    const menuButton = page.getByRole("button", { name: "Open menu", exact: true });
    assert.equal(await menuButton.isVisible(), true, "menu button is visible at 390");
    assert.equal(
      await menuButton.getAttribute("aria-expanded"),
      "false",
      "menu starts closed",
    );
    assert.equal(
      await page.locator("aside.sidebar").isVisible(),
      false,
      "sidebar drawer stays closed until the menu button is used",
    );
    // The drawer has its own labelled close control, reachable by pointer,
    // and does not repeat the label of a single-page group.
    await menuButton.click();
    await page.locator("aside.sidebar").waitFor({ state: "visible" });
    assert.equal(
      await menuButton.getAttribute("aria-expanded"),
      "true",
      "menu button reports the open drawer",
    );
    const closeButton = page.getByRole("button", { name: "Close menu", exact: true });
    assert.equal(await closeButton.count(), 1, "the open drawer has one close button");
    assert.equal(await closeButton.isVisible(), true, "the open drawer shows its close button");
    const closeButtonHit = await closeButton.evaluate((button) => {
      const rect = button.getBoundingClientRect();
      const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
      return hit === button || button.contains(hit);
    });
    assert.equal(closeButtonHit, true, "the drawer close button is reachable by pointer");
    const drawerLabels = await mainNav.locator(".nav-group-label").evaluateAll((nodes) =>
      nodes.filter((n) => n.checkVisibility()).map((n) => (n.textContent || "").trim()),
    );
    assert.deepEqual(
      drawerLabels,
      groups
        .filter((group) => !(group.pages.length === 1 && group.pages[0][1] === group.label))
        .map((group) => group.label),
      "the phone menu shows a group label only where it adds meaning",
    );
    await closeButton.click();
    await page.locator("aside.sidebar").waitFor({ state: "hidden" });
    assert.equal(
      await menuButton.getAttribute("aria-expanded"),
      "false",
      "the drawer close button closes the phone menu",
    );
    await menuButton.click();
    await page.locator("aside.sidebar").waitFor({ state: "visible" });
    const entries = groups.flatMap((group) =>
      group.pages.map(([id, label]) => ({ group: group.label, id, label })),
    );
    assert.ok(entries.length >= 15, "the phone menu lists every entry");
    const box = page.viewportSize();
    for (const entry of entries) {
      const link = mainNav
        .locator(".nav-page-link")
        .filter({ hasText: new RegExp(`^${entry.label}$`) });
      assert.equal(await link.count(), 1, `${entry.label} is listed once in the phone menu`);
      assert.equal(
        await link.getAttribute("href"),
        `#${entry.id}`,
        `${entry.label} keeps its address`,
      );
      assert.equal(await link.isVisible(), true, `${entry.label} is visible in the open menu`);
      const rect = await link.boundingBox();
      assert.ok(rect, `${entry.label} has a box in the open menu`);
      assert.ok(
        rect.y >= 0 && rect.y + rect.height <= box.height,
        `${entry.label} sits inside the 390x844 viewport`,
      );
    }
    const drawer = await page.evaluate(() => {
      const sidebar = document.querySelector("aside.sidebar");
      return { scrollHeight: sidebar.scrollHeight, innerHeight };
    });
    assert.equal(
      drawer.scrollHeight <= drawer.innerHeight,
      true,
      `phone menu shows every entry without scrolling (${drawer.scrollHeight} <= ${drawer.innerHeight})`,
    );
    await mainNav.getByRole("link", { name: "Traffic", exact: true }).click();
    await page.getByRole("heading", { name: "Traffic", exact: true }).waitFor();
    assert.equal(
      await page.locator("aside.sidebar").isVisible(),
      false,
      "choosing a page closes the phone menu",
    );
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
      false,
      "traffic page does not overflow at 390",
    );
    const phoneGap = await stripGap();
    assert.ok(
      phoneGap.scale >= 12 && Math.abs(phoneGap.gap - phoneGap.scale) <= 1,
      `group tabs keep their separation at 390 (measured ${phoneGap.gap})`,
    );

    // The sign-in shell logo links to the Dashboard and drops the old tagline.
    const signedOut = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
    });
    await signedOut.route("**/api/**", async (route) => {
      const { pathname } = new URL(route.request().url());
      if (pathname === "/api/me")
        return route.fulfill({ status: 401, json: { error: "Unauthorized" } });
      await route.fulfill({ json: fixtures[pathname] ?? [] });
    });
    await signedOut.goto(base + "/");
    await signedOut
      .getByRole("heading", { name: "Welcome back", exact: true })
      .waitFor();
    assert.equal(
      await signedOut.locator(".auth-story a.brand").getAttribute("href"),
      "#dashboard",
      "the sign-in logo links to the Dashboard",
    );
    const signInText = await signedOut.locator("body").innerText();
    assert.match(
      signInText,
      /manage certificates and applications/,
      "the sign-in page uses application wording",
    );
    assert.doesNotMatch(signInText, /proxy host/i);
    assert.doesNotMatch(
      signInText,
      /certificate management|reverse proxy/i,
      "the sign-in page drops the old product tagline",
    );
    await signedOut.close();

    assert.deepEqual(errors, []);
    console.log(
      "PASS: grouped sidebar with group tabs, every address working, header location, icon theme button, footer wording, 1440x800 fit and a phone menu listing every entry.",
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
