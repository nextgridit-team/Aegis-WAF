/* aegis-browser-suite: {"name": "agent-access"} */
/* Agent access fixture: production bundle, stubbed API. The keys table keeps
   Status for the key's own state and Revoke as its row action, and the MCP
   endpoint names the management address it is reached on.
   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/agent-access-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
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
    res.end(fs.readFileSync(file));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [],
      writes = [];
    page.on("pageerror", (error) => errors.push(error.message));
    const keys = [
      {
        id: 3,
        name: "nudge",
        prefix: "ae_live_9f2c",
        scopes: ["read", "enforce"],
        allowed_addresses: { object_ids: [1], group_ids: [] },
        expires_at: "2027-06-01T00:00:00Z",
        revoked_at: null,
      },
      {
        id: 4,
        name: "old reporter",
        prefix: "ae_live_1a2b",
        scopes: ["read"],
        allowed_addresses: { object_ids: [], group_ids: [2] },
        expires_at: "2020-01-01T00:00:00Z",
        revoked_at: null,
      },
      {
        id: 5,
        name: "retired",
        prefix: "ae_live_3c4d",
        scopes: ["read"],
        allowed_addresses: { object_ids: [1], group_ids: [] },
        expires_at: "2027-01-01T00:00:00Z",
        revoked_at: "2026-12-01T00:00:00Z",
      },
    ];
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const p = url.pathname;
      if (request.method() !== "GET") writes.push(p);
      let json = [];
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "agent-review", csrf: "fixture", role: "owner" };
      if (p === "/api/status")
        json = { database_available: true, configuration_version: 1 };
      if (p === "/api/agent-access") json = { enabled: true, endpoint: "/mcp" };
      if (p === "/api/agent-keys") json = keys;
      if (p === "/api/address-objects")
        json = [{ id: 1, name: "Office egress", description: "", value: "198.51.100.0/24" }];
      if (p === "/api/address-groups")
        json = [{ id: 2, name: "Automation", description: "", object_ids: [1] }];
      await route.fulfill({ json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#ai`);
    await page.getByRole("heading", { name: "Agent access", exact: true }).waitFor();
    // One primary action per view; the MCP card has its own heading.
    assert.equal(
      await page.locator("#view button.primary").count(),
      1,
      "one primary action per view",
    );
    await page.getByRole("heading", { name: "MCP endpoint", exact: true }).waitFor();
    const table = page.locator(".dashboard-panel table").last();
    await table.waitFor();
    const headers = await table
      .locator("thead th")
      .evaluateAll((cells) =>
        cells.map((cell) => cell.getAttribute("aria-label") || cell.textContent.trim()),
      );
    assert.deepEqual(
      headers,
      ["Name", "Permissions", "Allowed addresses", "Expires", "Status", ""],
      "the table ends with Status and an unlabeled action column",
    );
    assert.equal(
      await table.locator("thead th").last().evaluate((th) => th.classList.contains("table-actions")),
      true,
      "the last column is the right-aligned row action column",
    );
    const row = (name) => table.locator("tbody tr").filter({ hasText: name });
    assert.match(await row("nudge").innerText(), /Active/);
    assert.equal(
      await row("nudge").locator("[data-row-menu]").count(),
      1,
      "an active key offers a row menu",
    );
    await row("nudge").locator("[data-row-menu]").click();
    assert.equal(
      await row("nudge").getByRole("menuitem", { name: "Revoke", exact: true }).count(),
      1,
      "an active key offers Revoke in its row menu",
    );
    assert.match(await row("old reporter").innerText(), /Expired/);
    assert.equal(
      await row("old reporter").locator("[data-row-menu]").count(),
      0,
      "an expired key shows its state without a row menu",
    );
    assert.match(await row("retired").innerText(), /Revoked/);
    assert.equal(
      await row("retired").locator("[data-row-menu]").count(),
      0,
      "a revoked key shows its state without a row menu",
    );
    const statusCell = row("nudge").locator("td").nth(4);
    assert.equal(
      (await statusCell.innerText()).trim(),
      "Active",
      "the status column carries the state, not the action",
    );
    // Revoke asks for confirmation before any request is sent.
    await row("nudge").getByRole("menuitem", { name: "Revoke", exact: true }).click();
    const dialog = page.locator("dialog[open]");
    await dialog.getByRole("heading", { name: "Revoke agent key", exact: true }).waitFor();
    assert.deepEqual(writes, [], "opening the confirmation sends no request");
    await dialog.getByRole("button", { name: "Close dialog", exact: true }).click();
    await page.waitForFunction(() => !document.querySelector("dialog[open]"));

    // The endpoint names the address the console is served on and qualifies
    // a loopback plain HTTP address instead of presenting it as an HTTPS URL.
    const settings = page.locator(".dashboard-panel").first();
    await settings.locator("code").first().waitFor();
    const settingsText = await settings.innerText();
    assert.match(settingsText, /http:\/\/127\.0\.0\.1:\d+\/mcp/);
    assert.match(
      settingsText,
      /This address is loopback only; native management TLS is required for remote access\./,
    );
    assert.match(settingsText, /Streamable HTTP with a bearer API key\./);
    const pageText = await page.locator("#view").innerText();
    assert.doesNotMatch(
      pageText,
      /Configure your client with this HTTPS URL/,
      "the copy no longer calls a loopback HTTP address an HTTPS URL",
    );
    assert.deepEqual(errors, []);
    console.log(
      "PASS: agent keys show state with Revoke as their action; the MCP endpoint names its address and qualifies loopback plain HTTP.",
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
