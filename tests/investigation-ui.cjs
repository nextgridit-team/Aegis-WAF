/* aegis-browser-suite: {"name": "investigation"} */
/* Activity investigation fixture: production bundle, stubbed API.
   Run BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/investigation-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");
(async () => {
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
    res.end(fs.readFileSync(f));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const accessPages = [];
    const seenQueries = [];
    const detailRequests = [];
    // Holds a cursor response when the race section asks for it; released
    // once the overlapping filter change has fully re-rendered.
    let holdCursorResponse = false;
    let releaseCursor;
    const cursorReleased = new Promise((resolve) => {
      releaseCursor = resolve;
    });
    const row = (id, over = {}) => ({
      id,
      at: "2026-11-17T12:00:00Z",
      site_id: 2,
      method: "POST",
      status: 403,
      duration_ms: 4,
      peer: "198.51.100.7",
      blocked: true,
      request_id: "fix-" + id,
      rule_results: [],
      ...over,
    });
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const p = url.pathname;
      let json = [];
      if (p === "/api/setup") json = { setup_required: false };
      if (p === "/api/me") json = { username: "test", csrf: "fixture" };
      if (p === "/api/status")
        json = {
          database_available: true,
          configuration_version: 1,
          management_plaintext_non_loopback: false,
        };
      if (p === "/api/sites")
        json = [
          { id: 2, name: "Portal", hostnames: ["portal.example.com"] },
          { id: 3, name: "Admin", hostnames: ["admin.example.com"] },
        ];
      if (p === "/api/certificates" || p === "/api/acme/accounts" || p === "/api/dns/credentials" || p === "/api/address-objects" || p === "/api/address-groups")
        json = [];
      if (p === "/api/jobs") json = [];
      if (p === "/api/audit") {
        seenQueries.push("audit" + url.search);
        json = {
          rows: [
            { id: 6, at: "2026-11-17T12:00:03Z", actor: "agent-key:3", action: "policy.saved", resource: "7" },
            { id: 5, at: "2026-11-17T12:00:02Z", actor: "admin", action: "policy.saved", resource: "policy:7 revision 4" },
          ],
          next_cursor: "",
        };
      }
      if (p === "/api/agent-keys")
        json = [
          { id: 3, name: "nudge", prefix: "ae_live_fixture", scopes: ["read"], allowed_addresses: { object_ids: [], group_ids: [] }, expires_at: "2027-06-01T00:00:00Z", revoked_at: null },
        ];
      if (p === "/api/policies")
        json = [
          {
            id: 7,
            revision: 2,
            spec: {
              name: "External policy",
              description: "",
              mode: "block",
              flood_enabled: false,
              bot_enabled: false,
              block_empty_user_agent: false,
              requests_per_second: 20,
              burst: 60,
              site_requests_per_second: 1000,
              site_burst: 2000,
              groups: [],
              managed_signatures: {
                set_id: "crs-fixture",
                mode: "block",
                paranoia_level: 1,
                inbound_threshold: 5,
                body_limit_bytes: 1048576,
                body_limit_action: "reject",
                response_mode: "block",
                response_body_limit_bytes: 262144,
                response_body_limit_action: "reject",
                outbound_threshold: 4,
                excluded_rule_ids: [],
                scoped_exclusions: [],
              },
              network_access: {
                block_cidrs: [],
                allow_cidrs: [],
                allow_scope: "all",
                geo_mode: "off",
                geo_strategy: "block_selected",
                countries: [],
                unknown_country: "allow",
              },
              community_mitigations: { enabled: false, rules: [] },
            },
            applications: [],
          },
        ];
      if (p === "/api/policies/7/history")
        json = [
          { revision: 2, at: "2026-11-17T12:00:03Z", actor: "agent-key:3", summary: "Tune exclusion", spec: { name: "External policy", mode: "block" } },
          { revision: 1, at: "2026-11-16T09:00:00Z", actor: "admin", summary: "Create policy", spec: { name: "External policy", mode: "observe" } },
        ];
      if (p === "/api/access-logs") {
        seenQueries.push("access" + url.search);
        const cursor = url.searchParams.get("cursor");
        const pageIndex = accessPages.length;
        accessPages.push(url.search);
        // The race section below holds one cursor response until the filter
        // change that overlaps it has fully re-rendered, so the stale
        // response is released onto the fresh page — deterministically,
        // not by racing a timer.
        if (cursor && holdCursorResponse) await cursorReleased;
        // The 192.0.2.0/24 filter gets its own first page so the race can
        // observe exactly that filter's repaint, not one identical to the
        // previous view.
        const firstPage = url.searchParams.get("client_ip") === "192.0.2.0/24"
          ? {
              rows: [row(21, { peer: "192.0.2.7" }), row(22, { peer: "192.0.2.8" })],
              next_cursor: "Y3Vyc29yLXRva2Vu",
            }
          : {
              rows: [row(11, { signals: ["risk_elevated"] }), row(12, { signals: ["risk_state_unavailable"] })],
              next_cursor: "Y3Vyc29yLXRva2Vu",
            };
        json = cursor
          ? {
              rows: [row(41, { peer: "203.0.113.50", status: 451 }), row(42, { peer: "203.0.113.51", status: 452 })],
              next_cursor: "",
            }
          : firstPage;
      }
      const detail = /^\/api\/access-logs\/(\d+)$/.exec(p);
      if (detail) {
        const id = Number(detail[1]);
        detailRequests.push(id);
        const event = row(id, {
          country: "US",
          signals: id === 12 ? ["risk_state_unavailable"] : ["risk_elevated"],
          policy_id: 7,
          policy_name: "External",
          policy_revision: 2,
          managed_signatures: { set_id: "crs-fixture", version: "4.30.0", mode: "block", rule_ids: [], matched_count: 0 },
        });
        json = {
          event,
          application: { name: "Portal", current_hostnames: ["portal.example.com"] },
          policy_snapshot: null,
          custom_rules: [],
          managed_rules: [],
          managed_metadata: "available",
          evidence_state: "not_captured",
          evidence_expires_at: null,
          evidence: null,
        };
      }
      await route.fulfill({ json });
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/#activity`);
    // The investigation filter form renders for both sections.
    await page.locator("#access-filters").waitFor();
    await page.locator("#audit-filters").waitFor();
    await page.getByRole("heading", { name: "Application requests" }).first().waitFor();
    await page.getByText("198.51.100.7").first().waitFor();
    const auditAction = page.getByText("Policy saved").first();
    await auditAction.waitFor();
    assert.equal(
      await auditAction.getAttribute("title"),
      "policy.saved",
      "audit action is labelled with the raw value in its title",
    );
    // Audit rows name an agent key by its key name with the id in a tooltip,
    // and link a policy change to that policy's history.
    const auditTable = page.getByRole("region", { name: "Administrative audit" });
    const agentActor = auditTable.getByText("nudge (key 3)");
    await agentActor.waitFor();
    assert.equal(await agentActor.getAttribute("title"), "Agent key 3");
    const historyLink = auditTable.getByRole("link", {
      name: /External policy · revision 4 · history/,
    });
    assert.equal(
      await historyLink.getAttribute("href"),
      "#policies?history=7",
      "audit resource links to the policy history",
    );
    // The Risk column renders each row's client-risk signals: tier signals
    // and the degradation notes, with an em dash for clean rows.
    await page
      .getByRole("columnheader", { name: "Risk", exact: true })
      .waitFor();
    await page.getByText("Elevated", { exact: true }).waitFor();
    await page.getByText("State unavailable", { exact: true }).waitFor();
    // Filters land in the URL and the request after Apply.
    await page.getByLabel("Application", { exact: true }).selectOption("2");
    await page.getByLabel("Decision", { exact: true }).selectOption("true");
    await page.getByLabel("Client IP / CIDR", { exact: true }).fill("198.51.100.0/24");
    const filteredRequest = page.waitForResponse((response) => {
      const url = new URL(response.url());
      return (
        url.pathname === "/api/access-logs" &&
        url.searchParams.get("site_id") === "2" &&
        url.searchParams.get("blocked") === "true" &&
        url.searchParams.get("client_ip") === "198.51.100.0/24"
      );
    });
    await page.locator("#access-filters button[type=submit]").click();
    await filteredRequest;
    await page.waitForFunction(() => location.hash.includes("client_ip="));
    assert.match(
      decodeURIComponent(page.url()),
      /site_id=2/,
      "site filter must survive in the URL",
    );
    await page.waitForFunction(() => document.body.textContent.includes("198.51.100.7"));
    assert.ok(
      seenQueries.some((q) => q.includes("site_id=2") && q.includes("blocked=true") && q.includes("client_ip=198.51.100.0%2F24")),
      "filters must reach the API: " + JSON.stringify(seenQueries),
    );
    // Load more follows the cursor and appends without losing rows.
    await page.getByRole("button", { name: "Load more" }).click();
    await page.getByText("203.0.113.51").waitFor();
    assert.equal(
      await page
        .getByRole("row", { name: /203\.0\.113\.51/ })
        .locator("td")
        .nth(4)
        .textContent(),
      "—",
      "a row without risk signals must render the em dash in the Risk cell",
    );
    assert.ok(
      await page.getByText("198.51.100.7").first().isVisible(),
      "first page rows must remain after load more",
    );
    assert.ok(
      accessPages.some((q) => q.includes("cursor=Y3Vyc29yLXRva2Vu")),
      "load more must send the cursor: " + JSON.stringify(accessPages),
    );
    // The filter form survives the partial repaint Load more triggers — the
    // pre-refactor paint() dropped the forms until a reload restored them.
    await page.locator("#access-filters").waitFor();
    assert.equal(
      await page.getByLabel("Client IP / CIDR", { exact: true }).inputValue(),
      "198.51.100.0/24",
      "filter form and values must survive Load more without a reload",
    );
    // The surviving form is still functional: changing a filter and applying
    // drives a fresh first-page request with the cursor reset.
    await page.getByLabel("Client IP / CIDR", { exact: true }).fill("203.0.113.0/24");
    await page.locator("#access-filters button[type=submit]").click();
    await page.waitForFunction(() => location.hash.includes("client_ip=203.0.113.0"));
    // The repaint goes through the workspace shell ("Loading workspace…"),
    // then "Loading activity…", and only then replaces the appended second
    // page with the fresh first page. Absence alone matches the shell
    // state too, so wait for the fresh page's own row content: that is
    // what proves the fresh request round-tripped through the stub.
    await page.waitForFunction(
      () =>
        document.body.textContent.includes("198.51.100.7") &&
        !document.body.textContent.includes("203.0.113.50"),
    );
    assert.ok(
      accessPages.some((q) => q.includes("client_ip=203.0.113.0") && !q.includes("cursor=")),
      "a filter applied after Load more must drive a fresh first-page request: " + JSON.stringify(accessPages),
    );
    // A Load more that is still in flight when the filter changes must not
    // land afterwards: its rows belong to the superseded filter and its
    // cursor would send the next Load more into the previous filter's
    // sequence. The stub holds the response until the fresh page has fully
    // rendered, then releases it — the ordering is forced, so this fails
    // deterministically if the dashboard keeps the stale response.
    holdCursorResponse = true;
    await page.getByRole("button", { name: "Load more" }).click();
    await page.getByLabel("Client IP / CIDR", { exact: true }).fill("192.0.2.0/24");
    await page.locator("#access-filters button[type=submit]").click();
    await page.waitForFunction(() => location.hash.includes("client_ip=192.0.2.0"));
    // Only this filter's repaint shows the 192.0.2.x rows, so this waits
    // for the fresh page itself, not for a state the previous view already
    // satisfied.
    await page.waitForFunction(() =>
      document.body.textContent.includes("192.0.2.7"),
    );
    // The fresh page is rendered; release the held response from the
    // superseded filter. Give the dashboard a bounded moment to apply it if
    // it still would, then assert neither its rows nor its cursor landed.
    const requestsBeforeRelease = accessPages.length;
    releaseCursor();
    await page.waitForTimeout(150);
    assert.ok(
      !(await page.evaluate(() => document.body.textContent.includes("203.0.113.50"))),
      "a Load-more response from a superseded filter must not append its rows",
    );
    assert.ok(
      await page.getByRole("button", { name: "Load more" }).isVisible(),
      "the fresh page's cursor must survive a superseded Load-more response",
    );
    // Dropping the superseded response is the whole reaction: no follow-up
    // request may be issued for it either.
    assert.equal(
      accessPages.length,
      requestsBeforeRelease,
      "dropping a superseded Load-more response must not issue further requests: " + JSON.stringify(accessPages),
    );
    // URL state survives reload: the same filters are re-applied.
    await page.reload();
    await page.locator("#access-filters").waitFor();
    await page.waitForFunction(() => document.body.textContent.includes("192.0.2.7"));
    assert.equal(
      await page.getByLabel("Application", { exact: true }).inputValue(),
      "2",
      "site filter must be restored from the URL",
    );
    assert.equal(
      await page.getByLabel("Decision", { exact: true }).inputValue(),
      "true",
      "decision filter must be restored from the URL",
    );
    // The risk tier filter rides the same Apply flow into the URL, the API
    // request and the export link.
    await page.getByLabel("Risk tier", { exact: true }).selectOption("log");
    const tierRequest = page.waitForResponse(
      (response) =>
        new URL(response.url()).searchParams.get("min_risk_tier") === "log",
    );
    await page.locator("#access-filters button[type=submit]").click();
    await page.waitForFunction(() => location.hash.includes("min_risk_tier=log"));
    await tierRequest;
    assert.ok(
      seenQueries.some((q) => q.includes("min_risk_tier=log")),
      "risk tier filter must reach the API: " + JSON.stringify(seenQueries),
    );
    // The bounded export link carries the active filters.
    await page.waitForFunction(() => {
      const link = document.querySelector('a[href*="/access-logs/export"]');
      return (link?.getAttribute("href") || "").includes("min_risk_tier=");
    });
    const exportHref = await page
      .getByRole("link", { name: "CSV" })
      .getAttribute("href");
    assert.match(exportHref, /site_id=2/, "export link carries filters");
    assert.match(exportHref, /access-logs\/export/, "export link targets the export route");
    assert.match(
      exportHref,
      /min_risk_tier=/,
      "export link carries the risk tier filter",
    );
    // Clear resets the view. The hash changes before the clear-triggered
    // repaint lands, so wait for the fresh unfiltered page's own rows before
    // typing into the filters: a fill or click against the outgoing form is
    // discarded when the repaint replaces it.
    await page.locator('[data-activity-action="clear"]').first().click();
    await page.waitForFunction(() => location.hash === "#activity");
    await page.waitForFunction(
      () =>
        document.body.textContent.includes("198.51.100.7") &&
        !document.body.textContent.includes("192.0.2.7"),
    );
    // Request details are a routed page: deep-linkable, reload-stable and
    // back navigation returns to the filtered list with focus restored.
    await page.getByLabel("Client IP / CIDR", { exact: true }).fill("198.51.100.0/24");
    await page.locator("#access-filters button[type=submit]").click();
    await page.waitForFunction(() => location.hash.includes("client_ip=198.51.100.0"));
    const detailTrigger = page.locator(
      'button[data-action="request-details"][data-id="11"]',
    );
    await detailTrigger.waitFor();
    await detailTrigger.click();
    await page.waitForFunction(() => location.hash === "#requests/11");
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #11", exact: true })
      .waitFor();
    await page
      .locator("#view")
      .getByRole("heading", { name: "Blocked", exact: true })
      .waitFor();
    assert.equal(
      await page.title(),
      "Request #11 · Aegis WAF",
      "routed request details set the page title",
    );
    assert.equal(
      await page
        .locator(".topbar strong")
        .textContent()
        .then((text) => text.trim()),
      "Request details",
      "header names the routed request details location",
    );
    assert.equal(
      await page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: "Investigate", exact: true })
        .getAttribute("aria-current"),
      "true",
      "request details keeps its Investigate group current in the sidebar",
    );
    assert.equal(
      await page
        .locator("nav.group-tabs")
        .getByRole("link", { name: "Audit & requests", exact: true })
        .getAttribute("aria-current"),
      "page",
      "request details marks the Audit & requests tab current",
    );
    assert.equal(
      await page.locator("dialog[open]").count(),
      0,
      "request details render in the document flow, not a modal",
    );
    await page.waitForFunction(() => {
      const active = document.activeElement;
      return active?.tagName === "H1" && active.textContent === "Request #11";
    });
    assert.ok(
      detailRequests.includes(11),
      "routed request details load the recorded request: " + JSON.stringify(detailRequests),
    );
    await page.reload();
    await page
      .locator("#view")
      .getByRole("heading", { name: "Request #11", exact: true })
      .waitFor();
    assert.equal(
      await page.evaluate(() => location.hash),
      "#requests/11",
      "reloading keeps the request address",
    );
    await page.waitForFunction(() => document.activeElement?.tagName === "H1");
    assert.equal(
      await page.evaluate(
        () => getComputedStyle(document.activeElement).outlineStyle,
      ),
      "solid",
      "the request heading takes the token focus ring, not the user-agent default",
    );
    await page.goBack();
    await page.waitForFunction(() => location.hash.startsWith("#activity?"));
    await page
      .getByRole("heading", { name: "Application requests", exact: true })
      .first()
      .waitFor();
    await page.waitForFunction(
      () =>
        document.activeElement?.dataset.action === "request-details" &&
        document.activeElement?.dataset.id === "11",
      null,
      { timeout: 5000 },
    );
    assert.match(
      decodeURIComponent(page.url()),
      /client_ip=198\.51\.100\.0\/24/,
      "back returns to the originating filtered list",
    );
    // The in-page Back control follows the same history path and restores focus.
    await detailTrigger.click();
    await page.waitForFunction(() => location.hash === "#requests/11");
    await page.locator("#view [data-request-back]").click();
    await page.waitForFunction(() => location.hash.startsWith("#activity?"));
    await page
      .getByRole("heading", { name: "Application requests", exact: true })
      .first()
      .waitFor();
    await page.waitForFunction(
      () =>
        document.activeElement?.dataset.action === "request-details" &&
        document.activeElement?.dataset.id === "11",
      null,
      { timeout: 5000 },
    );
    // The audit link opens the policy's history; closing it drops the query
    // from the address without leaving the page.
    await historyLink.click();
    await page.waitForFunction(() => location.hash === "#policies?history=7");
    const historyDialog = page.locator("dialog[open]");
    await historyDialog.getByRole("heading", { name: "External policy · history", exact: true }).waitFor();
    assert.match(await historyDialog.innerText(), /Block/);
    assert.match(await historyDialog.innerText(), /Changed by/);
    const historyRows = historyDialog.locator("tbody tr");
    assert.match(await historyRows.nth(0).innerText(), /nudge \(key 3\)/);
    assert.match(await historyRows.nth(1).innerText(), /admin/);
    await historyDialog.getByRole("button", { name: "Close dialog", exact: true }).click();
    await page.waitForFunction(() => location.hash === "#policies");
    await page.getByRole("heading", { name: "Policies", exact: true }).waitFor();
    const policyList = page.getByRole("region", { name: "Protection policies" });
    await policyList.getByText("External policy").waitFor();
    assert.equal(
      await page.locator('[data-section-state="error"]').count(),
      0,
      "the Policies page renders its protection policies section",
    );
    assert.deepEqual(errors, []);
    console.log("investigation activity filters and routed request details: PASS");
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
