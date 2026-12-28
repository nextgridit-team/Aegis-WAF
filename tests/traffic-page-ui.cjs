/* aegis-browser-suite: {"name": "traffic-page"} */
/* Traffic-page fixture: production bundle, stubbed API.
   The Traffic page must not show the Rules workspace tabs, and sidebar,
   breadcrumb, heading and page title must all say "Traffic". The three
   Rules pages keep their tabs. Run:
   BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/traffic-page-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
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
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      let json = [];
      if (url.pathname === "/api/setup") json = { setup_required: false };
      if (url.pathname === "/api/me")
        json = { username: "traffic-test", csrf: "test-csrf", role: "owner" };
      if (url.pathname === "/api/status")
        json = {
          configuration_version: 1,
          database_available: true,
          propagation_seconds: 2,
          dropped_access_logs: 0,
        };
      if (url.pathname === "/api/sites")
        json = [
          {
            id: 1,
            name: "Example app",
            hostnames: ["example.test"],
            enabled: true,
          },
        ];
      await route.fulfill({ json });
    });
    const base = `http://127.0.0.1:${server.address().port}`;
    const mainNav = () =>
      page.getByRole("navigation", { name: "Main navigation" });
    const nav = (label) => mainNav().getByRole("link", { name: label, exact: true });
    const rulesTabs = () =>
      page.getByRole("navigation", { name: "Rule workspace" });
    const groupTabs = () => page.locator("nav.group-tabs");

    // Traffic page: named "Traffic" everywhere and free of Rules tabs.
    await page.goto(base + "/#traffic");
    await page.getByRole("heading", { name: "Traffic", exact: true }).waitFor();
    assert.equal(
      await rulesTabs().count(),
      0,
      "the Traffic page must not show the Rules workspace tabs",
    );
    assert.equal(
      await nav("Investigate").getAttribute("aria-current"),
      "page",
      "sidebar marks the Investigate group as current on Traffic",
    );
    assert.equal(
      await groupTabs()
        .getByRole("link", { name: "Traffic", exact: true })
        .getAttribute("aria-current"),
      "page",
      "the Investigate tab strip marks Traffic as the current page",
    );
    assert.equal(
      (await page.locator(".topbar .breadcrumb + strong").textContent())?.trim(),
      "Traffic",
      "breadcrumb says Traffic",
    );
    assert.equal(
      await page.title(),
      "Traffic · Aegis WAF",
      "page title says Traffic",
    );
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth > innerWidth,
      ),
      false,
      "traffic overflows at 390",
    );
    await page.setViewportSize({ width: 1440, height: 1000 });

    // The three Rules pages keep their tabs, each marking its own view.
    for (const [
      hash,
      current,
      marker,
    ] of [
      ["rules", "Signatures", "Import JSON"],
      ["rule-feeds", "Rule feeds", "Add source"],
      ["signature-sets", "Signature sets", "Create curated set"],
    ]) {
      await nav("Policies").click();
      await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
      await groupTabs()
        .getByRole("link", { name: "Rules", exact: true })
        .click();
      await page.getByRole("heading", { name: "Rules", exact: true }).waitFor();
      if (hash !== "rules") {
        await rulesTabs()
          .getByRole("link", { name: current, exact: true })
          .click();
        await page.waitForFunction((h) => location.hash === "#" + h, hash);
      }
      await page
        .getByRole("button", { name: marker, exact: true })
        .first()
        .waitFor();
      assert.equal(
        await rulesTabs()
          .getByRole("link", { name: current, exact: true })
          .getAttribute("aria-current"),
        "page",
        `${hash} marks ${current} as current`,
      );
      // Traffic stays reachable from the sidebar while a Rules page is open.
      assert.equal(
        await nav("Investigate").getAttribute("href"),
        "#traffic",
        "sidebar Investigate link points at the Traffic page on Rules pages",
      );
      assert.equal(
        await nav("Investigate").isVisible(),
        true,
        "sidebar Investigate link is visible on Rules pages",
      );
    }
    assert.deepEqual(errors, []);
    console.log(
      "PASS: Traffic page has no Rules tabs, one shared page name and no mobile overflow; Rules pages keep their tabs.",
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
