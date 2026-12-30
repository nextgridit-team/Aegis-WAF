const { chromium } = require("playwright");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

async function openFixture() {
  const server = http.createServer((req, res) => {
    const f = path.join(
      __dirname,
      "../../internal/app/assets",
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
  browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  // Holds a cursor response when the race section asks for it; released
  // once the overlapping filter change has fully re-rendered.
  const state = {
    accessPages: [],
    seenQueries: [],
    detailRequests: [],
    holdCursorResponse: false,
    releaseCursor: undefined,
  };
  const cursorReleased = new Promise((resolve) => {
    state.releaseCursor = resolve;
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
      state.seenQueries.push("audit" + url.search);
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
      state.seenQueries.push("access" + url.search);
      const cursor = url.searchParams.get("cursor");
      const pageIndex = state.accessPages.length;
      state.accessPages.push(url.search);
      // The race section below holds one cursor response until the filter
      // change that overlaps it has fully re-rendered, so the stale
      // response is released onto the fresh page — deterministically,
      // not by racing a timer.
      if (cursor && state.holdCursorResponse) await cursorReleased;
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
      state.detailRequests.push(id);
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
  const base = `http://127.0.0.1:${server.address().port}`;
  await page.goto(`${base}/#activity`);
  async function close() {
    await browser?.close();
    server.close();
  }
  return { page, state, errors, base, close };
}

module.exports = { openFixture };
