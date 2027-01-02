const { chromium } = require("playwright");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

async function openFixture() {
  const artifacts =
    process.env.BROWSER_ARTIFACT_DIR || "/tmp/aegis-policy-editor-ui";
  fs.mkdirSync(artifacts, { recursive: true });
  const server = http.createServer((req, res) => {
    const file = path.join(
      __dirname,
      "../../internal/app/assets",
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
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });

  const page = await browser.newPage({
    viewport: { width: 1440, height: 1000 },
  });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const original = {
    name: "Custom exact policy",
    description: "Preserve every configured value",
    mode: "observe",
    flood_enabled: false,
    bot_enabled: true,
    block_empty_user_agent: true,
    requests_per_second: 37,
    burst: 111,
    site_requests_per_second: 12345,
    site_burst: 54321,
    endpoint_rates: [
      { path_pattern: "/login", requests_per_second: 5, burst: 9 },
      {
        path_pattern: "/api/",
        match: "exact",
        requests_per_second: 40,
        burst: 80,
        scope: "site-wide",
      },
    ],
    deception: {
      traps: [
        { path_pattern: "/.env" },
        { path_pattern: "/gone", match: "exact", method: "POST" },
      ],
      decoy_response: "content",
      decoy_content: "<!doctype html><html><body>gone</body></html>",
      hidden_link: {
        routes: [{ path_pattern: "/docs/", match: "prefix" }],
      },
      honeypot_field: {
        routes: [{ path_pattern: "/contact", match: "exact" }],
      },
    },
    bot_challenge: {
      enabled: false,
      score_threshold: 73,
      clearance_minutes: 47,
      risk_requests_per_second: 61,
      risk_burst: 211,
    },
    client_risk: {
      mode: "observe",
      weights: {
        managed_rule_hit: 4,
        scanner_path: 2,
        upstream_4xx: 1,
        challenge_failure: 9,
        rate_denial: 3,
        trap_path: 6,
        robots_ignored: 4,
        honeypot_field: 7,
        canary_trip: 95,
      },
      half_life_s: 3600,
      thresholds: { log: 12, challenge: 30, block: 60, long_block: 120 },
      block_minutes: 20,
      escalation_factor: 3,
    },
    managed_signatures: {
      set_id: "crs-fixture",
      mode: "block",
      paranoia_level: 2,
      inbound_threshold: 7,
      outbound_threshold: 6,
      body_limit_bytes: 65600,
      body_limit_action: "process_partial",
      argument_limit: 1000,
      response_mode: "observe",
      response_body_limit_bytes: 50000,
      response_body_limit_action: "process_partial",
      excluded_rule_ids: [941100],
      application_presets: ["wordpress"],
      scoped_exclusions: [
        { rule_ids: [942100], path_prefix: "//search" },
        {
          rule_ids: [941100],
          parameters: ["q"],
          client_cidrs: ["192.0.2.0/24"],
        },
      ],
    },
    network_access: {
      block_addresses: { object_ids: [1], group_ids: [] },
      allow_addresses: { object_ids: [], group_ids: [1] },
      block_cidrs: ["198.51.100.0/24"],
      allow_cidrs: ["192.0.2.0/24"],
      allow_scope: "geo",
      geo_mode: "observe",
      geo_strategy: "block_selected",
      countries: ["US", "CA", "AX"],
      unknown_country: "allow",
    },
    community_mitigations: { enabled: false, mode: "observe", rules: [] },
    groups: [
      {
        name: "WebDAV",
        path_prefix: "/dav",
        methods: ["PROPFIND", "GET"],
        rules: [],
      },
    ],
  };
  const applications = [
    { site_id: 1, source_cidrs: [], priority: 10000 },
    { site_id: 2, source_cidrs: ["10.0.0.0/8"], priority: 101 },
  ];
  const state = {
    policies: [
      { id: 1, revision: 3, spec: structuredClone(original), applications },
    ],
    saved: undefined,
    failSave: false,
    rollbacks: [],
  };
  await page.route("**/api/**", async (route) => {
    const request = route.request(),
      p = new URL(request.url()).pathname;
    let json = [],
      status = 200;
    if (p === "/api/setup") json = { setup_required: false };
    if (p === "/api/me") json = { username: "policy-test", csrf: "fixture" };
    if (p === "/api/status")
      json = { database_available: true, configuration_version: 1 };
    if (p === "/api/sites")
      json = [
        { id: 1, name: "Public app", policies: [] },
        { id: 2, name: "Internal app", policies: [] },
      ];
    if (p === "/api/address-objects")
      json = [
        { id: 1, name: "Office", value: "192.0.2.0/24" },
        { id: 2, name: "Remote team", value: "203.0.113.0/24" },
        { id: 3, name: "Branch office", value: "10.0.0.0/8" },
        { id: 4, name: "Office LAN", value: "172.16.0.0/12" },
        { id: 5, name: "Lab LAN", value: "192.168.0.0/16" },
        { id: 6, name: "Local IPv4 loopback", value: "127.0.0.0/8" },
        { id: 7, name: "Local IPv4 link", value: "169.254.0.0/16" },
        { id: 8, name: "Local IPv6 unique", value: "fc00::/7" },
        { id: 9, name: "Local IPv6 loopback", value: "::1/128" },
        { id: 10, name: "Local IPv6 link", value: "fe80::/10" },
      ];
    if (p === "/api/address-groups")
      json = [
        { id: 1, name: "Trusted team", object_ids: [1, 2] },
        { id: 2, name: "Owner networks", object_ids: [3, 4, 5, 6, 7, 8, 9, 10] },
      ];
    if (p === "/api/signature-sets")
      json = [
        {
          id: "crs-fixture",
          name: "OWASP CRS",
          version: "4.30.0",
          rule_count: 627,
          digest: "a".repeat(64),
        },
      ];
    if (p === "/api/signature-sets/crs-fixture/rules")
      json = {
        rules: Array.from({ length: 30 }, (_, i) => ({
          id: 942100 + i,
          name: `Fixture detector ${i}`,
          category: i < 20 ? "First twenty" : "Remaining",
          scope: "request",
          selectable: true,
          tags: [],
          severity: "CRITICAL",
          phase: 2,
          paranoia_level: 1,
          source: "fixture.conf",
        })),
      };
    if (p === "/api/rule-catalog") json = [
      {id: 101, official: true, recommended: true, revision: 1, spec: {name: "Official guard"}},
      {id: 102, official: false, revision: 1, spec: {name: "Custom guard"}},
      {id: 103, official: true, revision: 1, spec: {name: "Containment guard"}},
      {id: 104, official: true, retired: true, replaced_by: "Official guard", revision: 1, spec: {name: "Retired guard"}},
    ];
    if (p === "/api/policy-capacity")
      json = {
        memory_budget: 536870912,
        estimated_bytes: 314572800,
        distinct: 1,
        engines: 1,
        evictions: 2,
        recompiles: 1,
        community_rules: {
          limit: 2000,
          stored: 102,
          remaining: 1898,
          per_source_limit: 2000,
          sources: 1,
        },
        configurations: [],
      };
    if (p === "/api/application-presets")
      json = [
        {
          id: "wordpress",
          name: "WordPress",
          description: "Block-editor saves and posts",
          exclusions: [
            {
              rule_ids: [941180],
              path_prefix: "/wp-json/wp/v2/",
              parameters: ["json.content"],
            },
          ],
        },
      ];
    if (p === "/api/policies") json = state.policies;
    if (p === "/api/policies/1/history")
      json = [
        { revision: 4, at: "2026-12-28T10:00:00Z", actor: "operator", spec: state.policies[0].spec },
        { revision: 3, at: "2026-12-27T10:00:00Z", actor: "operator", spec: structuredClone(original) },
      ];
    if (p === "/api/policies/1/rollback" && request.method() === "POST") {
      state.rollbacks.push(request.postDataJSON());
      json = {};
    }
    if (p === "/api/action-report")
      json = {
        action: {
          kind: "emergency_rule",
          id: 1,
          site_id: 1,
          site_name: "Public app",
          status: "active",
          started_at: "2026-12-25T14:20:00Z",
          ended_at: null,
          reason: "Virtual patch while the CVE is unpatched",
          rule_id: 44,
          rule_name: "Virtual patch for CVE-2023-42793",
          rule_action: "block",
        },
        refused: {
          requests: 12,
          addresses: 2,
          first_at: "2026-12-25T14:21:00Z",
          last_at: "2026-12-25T14:40:00Z",
          paths: [{ path_class: "/api/{id}", requests: 12 }],
          paths_truncated: false,
          applications: [
            { site_id: 1, name: "Public app", refused_requests: 12 },
          ],
        },
        looks_like_normal_visitors: {
          addresses: 1,
          refused_requests: 2,
          reasons: {
            signed_in_session: 1,
            passed_challenge: 0,
            ordinary_use_before: 1,
          },
          samples: [
            {
              address: "203.0.113.50",
              refused_requests: 2,
              reasons: ["signed_in_session", "ordinary_use_before"],
            },
          ],
          analysed_addresses: 2,
          truncated: false,
        },
        came_back: {
          while_active_addresses: 1,
          after_end_addresses: 0,
          samples: [
            {
              address: "203.0.113.50",
              refused_requests: 2,
              while_active: true,
              after_end: false,
            },
          ],
        },
        logs_coverage: {
          period_from: "2026-12-25T14:20:00Z",
          period_to: "2026-12-25T15:20:00Z",
          logs_from: "2026-12-25T00:00:00Z",
          logs_to: "2026-12-25T15:04:00Z",
          complete: true,
          note: "Access logs cover the whole period.",
        },
        result: {
          decision: "narrow",
          summary:
            "Refused 12 requests from 2 addresses. 1 of 2 analysed addresses look like normal visitors and account for 2 refused requests.",
        },
      };
    if (p === "/api/emergency-rules")
      json = [
        {
          id: 1,
          site_id: 1,
          rule_id: 44,
          rule_name: "Virtual patch for CVE-2023-42793",
          rule_action: "block",
          reason: "Virtual patch while the CVE is unpatched",
          created_by: "agent-key:3",
          created_at: "2026-12-25T14:20:00Z",
          expires_at: "2026-12-25T15:20:00Z",
          permanent: false,
          status: "active",
          remaining_seconds: 600,
          warning: true,
        },
        {
          id: 2,
          site_id: 2,
          rule_id: 46,
          rule_name: "Block scanner source",
          rule_action: "block",
          reason: "Live attack campaign",
          created_by: "operator",
          created_at: "2026-12-20T09:00:00Z",
          permanent: true,
          status: "permanent",
          remaining_seconds: 0,
          warning: false,
        },
      ];
    if (
      /\/api\/policies(?:\/1)?$/.test(p) &&
      ["POST", "PUT"].includes(request.method())
    ) {
      state.saved = request.postDataJSON();
      if (state.failSave) {
        status = 503;
        json = { error: "Database unavailable", operator_message: true };
      } else {
        state.policies = [
          {
            id: 1,
            revision: 4,
            spec: {
              ...state.saved.spec,
              groups: state.saved.spec.groups.map((g) => ({ ...g, rules: [] })),
              community_mitigations: {
                enabled: state.saved.spec.community_mitigations.enabled,
                mode: state.saved.spec.community_mitigations.mode,
                update_mode: state.saved.spec.community_mitigations.update_mode,
                ...(state.saved.spec.community_mitigations.selection
                  ? { selection: state.saved.spec.community_mitigations.selection }
                  : {}),
                technologies:
                  state.saved.spec.community_mitigations.technologies || [],
                rules: [],
              },
            },
            applications: state.saved.applications,
          },
        ];
        json = { id: 1 };
      }
    }
    await route.fulfill({ status, json });
  });
  const form = () => page.locator("#policy-form");
  const open = async () => {
    await page.locator('[data-action="edit-policy"]').first().click();
    await form().waitFor();
  };
  const section = async (text) => {
    await page
      .getByRole("navigation", { name: "Policy sections" })
      .getByRole("button", { name: text })
      .click();
  };
  const expand = async (text) => {
    const d = form()
      .locator("details")
      .filter({ has: page.locator(":scope > summary", { hasText: text }) });
    if (!(await d.getAttribute("open")))
      await d.locator(":scope > summary").click();
  };
  await page.goto(`http://127.0.0.1:${server.address().port}/#policies`);
  async function close() {
    await browser.close();
    await new Promise((r) => server.close(r));
  }
  return { page, artifacts, state, original, applications, errors, form, open, section, expand, close };
}

module.exports = { openFixture };
