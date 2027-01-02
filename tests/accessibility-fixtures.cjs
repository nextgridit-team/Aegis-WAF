/* Shared synthetic management API fixtures for the accessibility suites (issue #349).
   Every example uses RFC 2606/5737 reserved names and addresses and never contacts a
   real target. The keyboard flow and contrast/axe suites both load this module. */

function protectionStatus(state, reason, scopes) {
  return {
    state,
    reason,
    scopes: scopes || [{
      addresses: [],
      level: state === "off" ? "unprotected" : state === "partial" ? "watching" : state,
      reason,
      policies: [],
    }],
  };
}

function createFixtures() {
  const now = "2026-12-22T15:04:00Z";
  const policySpec = {
    name: "External traffic baseline",
    description: "Shared protection for public applications",
    mode: "block",
    flood_enabled: true, bot_enabled: true, block_empty_user_agent: false,
    requests_per_second: 20, burst: 60, site_requests_per_second: 200, site_burst: 600,
    endpoint_rates: [{ path_pattern: "/login", requests_per_second: 5, burst: 9 }],
    bot_challenge: { enabled: true, score_threshold: 65, clearance_minutes: 30, risk_requests_per_second: 30, risk_burst: 90 },
    managed_signatures: {
      set_id: "crs-fixture", mode: "block", paranoia_level: 2, inbound_threshold: 7, outbound_threshold: 6,
      body_limit_bytes: 65600, body_limit_action: "process_partial", argument_limit: 1000,
      response_mode: "off", response_body_limit_bytes: 50000, response_body_limit_action: "process_partial",
      excluded_rule_ids: [], application_presets: [], detection_pack: true,
      scoped_exclusions: [{ rule_ids: [942100], path_prefix: "/search", parameters: ["q"] }],
    },
    network_access: {
      block_addresses: { object_ids: [], group_ids: [] },
      allow_addresses: { object_ids: [1], group_ids: [] },
      block_cidrs: ["198.51.100.0/24"], allow_cidrs: [], allow_scope: "geo",
      geo_mode: "off", geo_strategy: "block_selected", countries: [], unknown_country: "allow",
    },
    community_mitigations: { enabled: true, mode: "block", update_mode: "follow_official", rules: [] },
    groups: [{ name: "Legacy export guard", path_prefix: "/legacy", methods: ["GET", "POST"], rules: [] }],
  };
  const policy = {
    id: 7, revision: 12, spec: policySpec,
    applications: [
      { site_id: 2, source_cidrs: [], priority: 10000 },
      { site_id: 3, source_cidrs: [], priority: 10000 },
      { site_id: 4, source_cidrs: [], priority: 10000 },
    ],
  };
  const sitePolicySummary = { id: 7, name: "External traffic baseline", mode: "block", revision: 12, priority: 10000, source_cidrs: [] };
  const protection = {
    mode: "block", requests_per_second: 20, burst: 60, site_requests_per_second: 200, site_burst: 600,
    bot_mode: "observe", bot_challenge: { enabled: true, score_threshold: 65, clearance_minutes: 30, risk_requests_per_second: 30, risk_burst: 90 },
  };
  const defaultSettings = {
    mode: "off", requests_per_second: 20, burst: 60, site_requests_per_second: 1000, site_burst: 2000,
    bot_mode: "off", block_empty_user_agent: false, trusted_proxies: [], flood_exempt_cidrs: [], bot_exempt_cidrs: [],
    client_ip_header: "x-forwarded-for",
  };
  const protectedScope = (addresses, policies) => ({
    addresses,
    level: "protected",
    reason: "Request inspection blocks attacks.",
    policies,
  });
  const sites = [
    {
      id: 2, name: "Portal", hostnames: ["portal.example.com"], upstream: "http://10.0.0.10:8080", enabled: true, redirect_https: true, preserve_host: true, protection,
      protection_status: protectionStatus("protected", "Request inspection blocks attacks for every client.", [
        protectedScope([], [{ id: 7, name: "External traffic baseline", revision: 12, mode: "block", priority: 10000 }]),
        protectedScope(["192.0.2.0/24"], [{ id: 8, name: "Office VPN bypass", revision: 4, mode: "block", priority: 100 }]),
      ]),
      policies: [sitePolicySummary], headers: { response_set: {}, response_remove: [], request_set: {} },
    },
    {
      id: 3, name: "Admin", hostnames: ["admin.example.com"], upstream: "http://10.0.0.11:8080", enabled: true, redirect_https: true, preserve_host: false, protection,
      protection_status: protectionStatus("protected", "Request inspection blocks attacks for every client.", [
        protectedScope([], [{ id: 7, name: "External traffic baseline", revision: 12, mode: "block", priority: 10000 }]),
      ]),
      policies: [sitePolicySummary], headers: { response_set: {}, response_remove: [], request_set: {} },
    },
    {
      id: 4, name: "Payments API", hostnames: ["api.example.com"], upstream: "http://10.0.0.12:8080", enabled: true, redirect_https: true, preserve_host: true, protection,
      protection_status: protectionStatus("protected", "Request inspection blocks attacks for every client.", [
        protectedScope([], [{ id: 7, name: "External traffic baseline", revision: 12, mode: "block", priority: 10000 }]),
      ]),
      policies: [sitePolicySummary], headers: { response_set: {}, response_remove: [], request_set: {} },
    },
  ];
  const accessRow = (id, over = {}) => ({
    id, at: now, site_id: 2, method: "GET", status: 200, duration_ms: 12,
    peer: "198.51.100.7", blocked: false, request_id: "req-" + id,
    path: "/index.html", rule_results: [], signals: [], ...over,
  });
  const blockedRow = accessRow(31, {
    method: "POST", status: 403, blocked: true, path: "/search",
    peer: "203.0.113.44", duration_ms: 6, policy_id: 7, policy_name: "External traffic baseline", policy_revision: 12,
    country: "BR", region_name: "São Paulo", request_id: "req-31",
    response_source: "waf", client_fingerprint: "fp-2a91", client_objects: ["Office VPN"],
    signals: ["managed_signature"],
    managed_signatures: { set_id: "crs-fixture", version: "4.30.0", mode: "block", rule_ids: [942100, 942320], matched_count: 2, inspection: "complete" },
    bot: { decision: "challenge", score: 82, threshold: 65, reasons: ["missing_accept_header", "html_headless"] },
    network_access: { decision: "allow", mode: "policy", geo_checked: false },
    rule_results: [
      { rule_id: "crs:942100", message: "SQL Injection Attack Detected via libinjection", action: "block", result: "matched" },
    ],
  });
  const detail = {
    event: { ...blockedRow, protection_exemptions: [] },
    custom_rules: [
      { rule_id: 44, name: "Block /legacy/export", action: "block", result: "not_matched", group: "Legacy export guard", definition_source: "current_library", definition: { match: { path: "/legacy/export" } } },
    ],
    managed_rules: [
      { id: 942100, name: "SQL Injection Attack Detected via libinjection", category: "SQLi", severity: "critical", phase: 2, paranoia_level: 1, tags: ["paranoia-level-1", "language-sql"], has_message: true },
      { id: 942320, name: "Detects MySQL SQL benchmark and sleep injection attempts", category: "SQLi", severity: "critical", phase: 2, paranoia_level: 2, tags: ["paranoia-level-2"], has_message: true },
      { id: 911100, name: "Request content type is not allowed by policy", category: "configure", severity: "warning", phase: 1, tags: [], has_message: false },
    ],
    application: { name: "Portal", current_hostnames: ["portal.example.com"] },
    managed_metadata: "available",
    evidence: {
      content_type: "application/x-www-form-urlencoded", body_length: 34,
      facts: {
        "form:q": { state: "captured", values: ["' OR 1=1--"] },
        "query:debug": { state: "captured", values: ["1"] },
        "user-agent": { state: "captured", values: ["python-requests/2.32"] },
      },
    },
    evidence_state: "captured",
    evidence_expires_at: "2026-12-29T15:04:00Z",
    policy_snapshot: null,
  };
  const auditRows = {
    rows: [
      { id: 90, at: "2026-12-22T14:58:10Z", actor: "agent-key:3", action: "policy.saved", resource: "policy:7 revision 12" },
      { id: 89, at: "2026-12-22T14:58:09Z", actor: "agent-key:3", action: "rule.activated", resource: "rule:44 (Block /legacy/export)" },
      { id: 88, at: "2026-12-22T14:57:55Z", actor: "agent-key:3", action: "management.simulation", resource: "policy:7 draft" },
      { id: 87, at: "2026-12-22T13:12:00Z", actor: "operator", action: "policy.saved", resource: "policy:7 revision 11" },
      { id: 86, at: "2026-12-22T12:40:00Z", actor: "operator", action: "site.created", resource: "site:4 Payments API" },
    ],
    next_cursor: "",
  };

  const vpnPolicy = {
    id: 8, revision: 4,
    spec: {
      ...JSON.parse(JSON.stringify(policySpec)),
      name: "Office VPN bypass",
      description: "Trusted office network scope for Portal",
      network_access: {
        ...JSON.parse(JSON.stringify(policySpec.network_access)),
        allow_addresses: { object_ids: [1], group_ids: [] },
        allow_scope: "all",
      },
    },
    applications: [{ site_id: 2, source_cidrs: ["192.0.2.0/24"], priority: 100 }],
  };
  const baselinePolicy = {
    id: 9, revision: 1, built_in: true, built_in_key: "baseline-protection-observe",
    spec: {
      ...JSON.parse(JSON.stringify(policySpec)),
      name: "Baseline protection",
      description: "Observe matching traffic without blocking",
      mode: "observe",
      flood_enabled: false,
      bot_enabled: false,
      managed_signatures: {
        ...JSON.parse(JSON.stringify(policySpec.managed_signatures)),
        mode: "observe",
      },
    },
    applications: [],
  };
  sites[0].policies = [
    sitePolicySummary,
    { id: 8, name: "Office VPN bypass", mode: "block", revision: 4, priority: 100, source_cidrs: ["192.0.2.0/24"] },
  ];
  const proposals = [
    {
      id: 7, key_id: 3, key_name: "Review agent", status: "open", method: "POST",
      path: "/api/rules/44/activate", operation: "POST /api/rules/{id}/activate",
      reason: "Activate the temporary rule after the campaign was reviewed.",
      diff: [
        { field: "enabled", before: "false", after: "true" },
        { field: "action", before: "observe", after: "block" },
      ],
      simulation: {
        eligible_for_enforcement: true, sampled_requests: 12, sample_truncated: false,
        previously_allowed: 10, newly_blocked: 1, newly_unblocked: 0, unknown: 1,
        test_results: [{ index: 0, evaluable: true, outcome: "block", passed: true }],
        warnings: ["Recorded allowed requests are not verified legitimate traffic."],
      },
      config_version: 12, created_at: "2026-12-22T09:00:00Z", expires_at: "2027-12-27T09:00:00Z",
      can_approve: true, can_reject: true,
    },
  ];
  const fixtures = {
    "/api/setup": { setup_required: false },
    "/api/me": { username: "operator", csrf: "fixture" },
    "/api/status": { database_available: true, configuration_version: 41, management_plaintext_non_loopback: false },
    "/api/sites": sites,
    "/api/certificates": [], "/api/acme/accounts": [], "/api/acme/jobs": [], "/api/dns/credentials": [],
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
    "/api/address-objects": [
      { id: 1, name: "Office VPN", value: "192.0.2.0/24" },
      { id: 2, name: "Remote team", value: "203.0.113.0/24" },
    ],
    "/api/address-groups": [{ id: 1, name: "Trusted internal", object_ids: [1, 2] }],
    "/api/geolocation/local": { public_ip: "", country: "", region: "" },
    "/api/jobs": [], "/api/rules": [], "/api/saved-searches": [], "/api/kb/articles": [],
    "/api/identity-providers": [], "/api/application-presets": [
      { id: "wordpress", name: "WordPress", description: "Block-editor saves and posts", exclusions: [] },
    ],
    "/api/notification-channels": [],
    "/api/alerts": [], "/api/alert-rules": [], "/api/alert-deliveries": [],
    "/api/alert-setup": { default_rule_offer: false, default_rule: { name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 4, window_minutes: 5, cooldown_minutes: 15, channel_ids: [] } },
    "/api/rule-feeds": [], "/api/signature-sets": [
      { id: "crs-fixture", name: "OWASP CRS", version: "4.30.0", rule_count: 627, digest: "a".repeat(64) },
    ],
    "/api/signature-sets/crs-fixture/rules": { rules: Array.from({ length: 30 }, (_, i) => ({ id: 942100 + i, name: `Fixture detector ${i}`, category: "SQLi", scope: "request", selectable: true, tags: [], severity: "CRITICAL", phase: 2, paranoia_level: 1, source: "fixture.conf" })) },
    "/api/rule-catalog": [
      { id: 101, official: true, revision: 1, spec: { name: "Official guard" } },
      { id: 102, official: false, revision: 1, spec: { name: "Custom guard" } },
    ],
    "/api/policy-capacity": {
      memory_budget: 536870912, estimated_bytes: 314572800, distinct: 1, engines: 1, evictions: 2, recompiles: 1,
      limit: 8, remaining: 7, community_rules: { limit: 2000, stored: 102, remaining: 1898, per_source_limit: 2000, sources: 1 }, configurations: [],
    },
    "/api/policies": [policy, vpnPolicy, baselinePolicy],
    "/api/policies/7": policy,
    "/api/policies/8": vpnPolicy,
    "/api/policies/9": baselinePolicy,
    "/api/policies/7/history": [
      { revision: 12, at: "2026-12-22T14:58:10Z", actor: "agent-key:3", summary: "Activate rule 44" },
      { revision: 11, at: "2026-12-22T13:12:00Z", actor: "operator", summary: "Tune exception for /search" },
      { revision: 10, at: "2026-12-21T09:00:00Z", actor: "operator", summary: "Initial baseline" },
    ],
    "/api/emergency-rules": [
      { id: 1, site_id: 2, rule_id: 44, rule_name: "Virtual patch for CVE-2023-42793", rule_action: "block", reason: "Virtual patch while the CVE is unpatched", created_by: "agent-key:3", created_at: "2026-12-22T14:40:00Z", expires_at: "2026-12-22T15:10:00Z", permanent: false, status: "active", remaining_seconds: 300, warning: true },
      { id: 2, site_id: 3, rule_id: 46, rule_name: "Block scanner source", rule_action: "block", reason: "Live attack campaign", created_by: "operator", created_at: "2026-12-20T09:00:00Z", permanent: true, made_permanent_at: "2026-12-21T09:00:00Z", made_permanent_by: "operator", status: "permanent", remaining_seconds: 0, warning: false },
    ],
    "/api/temporary-blocks": [
      { id: 1, site_id: 2, source_cidrs: ["203.0.113.44"], path_prefix: "", reason: "Live attack from scanner", created_by: "operator", created_at: "2026-12-22T14:50:00Z", expires_at: "2026-12-22T15:19:00Z", status: "active", remaining_seconds: 900 },
      { id: 2, site_id: 4, source_cidrs: [], path_prefix: "/login", reason: "Credential stuffing wave", created_by: "agent-key:3", created_at: "2026-12-22T13:00:00Z", expires_at: "2026-12-22T13:30:00Z", cancelled_at: "2026-12-22T13:20:00Z", cancelled_by: "operator", status: "cancelled", remaining_seconds: 0 },
    ],
    "/api/agent-access": { enabled: true, mcp_url: "https://aegis.example.com/api/mcp" },
    "/api/agent-keys": [{ id: 3, name: "nudge", prefix: "ae_live_9f2c", scopes: ["investigate", "enforce"], allowed_addresses: { object_ids: [1], group_ids: [] }, expires_at: "2027-06-01T00:00:00Z", revoked_at: null }],
    "/api/ai/provider": { base_url: "https://api.example.com/v1", has_api_key: true },
    "/api/rate-state": { settings: { backend: "memory", address: "redis:6379", username: "", tls: false, timeout_ms: 120 }, revision: 6, loaded_revision: 6, has_password: false, backend_failures: 0 },
    "/api/log-settings": {
      retention_hours: 336, audit_retention_hours: 720, revision: 4,
      last_cleanup_at: "2026-12-22T14:40:00Z", last_export_at: "2026-12-22T15:03:00Z",
      cleanup_error: "", export_error: "",
      access_deleted: 4120, audit_deleted: 36, evidence_deleted: 18,
      pending_access_export: false, pending_audit_export: false,
      unexported_access_logs: 0, unexported_audit_events: 0,
      log_storage_bytes: 629145600, dropped_stdout_logs: 0, dropped_database_logs: 0,
    },
    "/api/protection-settings": sites.map((s, i) => ({ site_id: s.id, name: s.name, settings: i === sites.length - 1 ? defaultSettings : protection, default: i === sites.length - 1 })),
    "/api/traffic-settings": [],
    "/api/endpoint-costs": {
      site_id: 2, hours: 1,
      endpoints: [
        { path_class: "/search", requests: 812, blocked: 96, forwarded: 716, total_p50_ms: 14, total_p95_ms: 88, added_p50_ms: 3, added_p95_ms: 9, top_rules: [{ rule_id: 942100, group: "SQLi", count: 96 }] },
        { path_class: "/v1/", requests: 4102, blocked: 0, forwarded: 4102, total_p50_ms: 21, total_p95_ms: 120, added_p50_ms: 2, added_p95_ms: 7, top_rules: [] },
      ],
    },
    "/api/dashboard": {
      minutes: 15, site_id: 0, connections: 34, inflight: 3, reporting_replicas: 2,
      geo_updated_at: now, dropped_logs: 0, at: now,
      totals: { requests: 18432, blocked: 96, flagged: 210, exempt: 4, errors: 12, rps: 20.4, clients: 2811, mean_duration_ms: 18 },
      series: Array.from({ length: 90 }, (_, i) => ({ at: new Date(Date.parse(now) - (89 - i) * 10000).toISOString(), requests: 180 + Math.round(40 * Math.sin(i / 7)), blocked: i % 9 === 0 ? 4 : 1 })),
      countries: [
        { country: "US", requests: 9200, blocked: 41 }, { country: "DE", requests: 4100, blocked: 12 }, { country: "BR", requests: 1900, blocked: 9 },
      ],
      statuses: [{ status: 200, requests: 18120 }, { status: 403, requests: 91 }, { status: 429, requests: 5 }, { status: 502, requests: 6 }],
      response_statuses: [
        { site_id: 2, site_name: "Portal", hostnames: ["portal.example.com"], response_source: "upstream", status: 200, requests: 8800 },
        { site_id: 2, site_name: "Portal", hostnames: ["portal.example.com"], response_source: "waf", status: 403, requests: 80 },
        { site_id: 4, site_name: "Payments API", hostnames: ["api.example.com"], response_source: "upstream", status: 200, requests: 4100 },
      ],
      signals: [{ signal: "flood", requests: 5 }, { signal: "bot", requests: 41 }],
      recent: [
        blockedRow,
        accessRow(32, { site_id: 4, peer: "192.0.2.9", path: "/v1/charge", country: "US" }),
        accessRow(33, { status: 429, blocked: true, path: "/login", peer: "203.0.113.9", signals: ["flood"], rule_results: [{ rule_id: "flood", message: "Client rate exceeded", action: "block" }] }),
        accessRow(34, { status: 502, path: "/api/export", country: "DE" }),
      ],
      systems: [
        { id: "aegis-1", cpu_percent: 22.5, cpu_cores: 8, memory_bytes: 512 * 1048576, memory_limit_bytes: 2 * 1073741824, source: "cgroup" },
        { id: "aegis-2", cpu_percent: 18.1, cpu_cores: 8, memory_bytes: 480 * 1048576, memory_limit_bytes: 2 * 1073741824, source: "cgroup" },
      ],
    },
    "/api/agent-proposals": proposals,
    "/api/access-logs": { rows: [blockedRow, accessRow(32, { site_id: 4 })], next_cursor: "" },
    "/api/access-logs/31": detail,
    "/api/audit": auditRows,
    "/api/traffic-events": [],
    "/api/live-traffic": { events: [], application_totals: [], application_status: [] },
    "/api/attackers": { minutes: 30, at: "2026-12-22T15:05:00Z", from: "2026-12-22T14:35:00Z", complete: true, incomplete_reasons: [], groups: [], groups_omitted: 0, addresses_considered: 0 },
  };

  for (const version of fixtures["/api/policies/7/history"])
    version.spec = JSON.parse(JSON.stringify(policySpec));
  const state = { fixtures, writes: [], sites, policies: [policy, vpnPolicy, baselinePolicy], proposals };
  return state;
}

function readBody(request) {
  const text = request.postData();
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

async function handleApi(route, state) {
  const request = route.request();
  const url = new URL(request.url());
  const pathname = url.pathname;
  const method = request.method();
  const body = readBody(request);
  if (method !== "GET") state.writes.push({ method, path: pathname, body });
  if (method === "POST" && pathname === "/api/policy-capacity/check") {
    return route.fulfill({
      json: { would_create_new: false, blocked: false, distinct: 1, distinct_after: 1,
        estimated_bytes: 1, candidate_bytes: 1, memory_budget: 536870912, nearest_policy: "",
        differing_fields: [] },
    });
  }
  if (method === "POST" && pathname === "/api/sites") {
    const policyId = Number(body?.initial_policy_id) || 0;
    const assigned = state.policies.find((p) => p.id === policyId);
    const id = Math.max(0, ...state.sites.map((site) => site.id)) + 1;
    const created = {
      id, name: body?.name || "", hostnames: body?.hostnames || [], upstream: body?.upstream || "",
      enabled: body?.enabled !== false, redirect_https: Boolean(body?.redirect_https),
      preserve_host: Boolean(body?.preserve_host), certificate_id: body?.certificate_id ?? null,
      protection: body?.protection || protection,
      protection_status: assigned
        ? protectionStatus(assigned.spec.mode === "observe" ? "watching" : "protected",
          assigned.spec.mode === "observe"
            ? "Request inspection records matches and allows traffic for every client."
            : "Request inspection blocks attacks for every client.",
          [{
            addresses: [], level: assigned.spec.mode === "observe" ? "watching" : "protected",
            reason: assigned.spec.mode === "observe"
              ? "Request inspection is in Observe mode."
              : "Request inspection blocks attacks.",
            policies: [{ id: assigned.id, name: assigned.spec.name, revision: assigned.revision, mode: assigned.spec.mode, priority: 10000 }],
          }])
        : protectionStatus("unprotected", "No policy is assigned; rate limits and bot checks do not inspect requests.", [{
          addresses: [], level: "unprotected",
          reason: "No policy is assigned; rate limits and bot checks do not inspect requests.", policies: [],
        }]),
      policies: assigned ? [{
        id: assigned.id, name: assigned.spec.name, mode: assigned.spec.mode,
        revision: assigned.revision, priority: 10000, source_cidrs: [],
      }] : [],
      headers: body?.headers || { response_set: {}, response_remove: [], request_set: {} },
    };
    state.sites.push(created);
    return route.fulfill({ json: created });
  }
  if (method === "PUT" && /^\/api\/policies\/\d+$/.test(pathname)) {
    const id = Number(pathname.split("/").pop());
    const policy = state.policies.find((p) => p.id === id);
    if (!policy) return route.fulfill({ status: 404, json: { error: "Policy not found" } });
    return route.fulfill({ json: policy });
  }
  if (method === "POST" && /^\/api\/policies\/\d+\/rollback$/.test(pathname)) {
    const id = Number(pathname.split("/")[3]);
    const policy = state.policies.find((p) => p.id === id);
    if (!policy) return route.fulfill({ status: 404, json: { error: "Policy not found" } });
    return route.fulfill({ json: policy });
  }
  if (method === "POST" && /^\/api\/agent-proposals\/\d+\/(approve|reject)$/.test(pathname)) {
    const id = Number(pathname.split("/")[3]);
    const decision = pathname.endsWith("/approve") ? "approved" : "rejected";
    const proposal = state.proposals.find((p) => p.id === id);
    if (proposal) {
      proposal.status = decision;
      proposal.decided_at = "2026-12-22T15:05:00Z";
      proposal.decided_by = "operator";
      proposal.can_approve = false;
      proposal.can_reject = false;
    }
    return route.fulfill({ json: decision === "approved"
      ? { applied: true, outcome: "applied", status: "approved" }
      : { rejected: true, status: "rejected" } });
  }
  let json = state.fixtures[pathname + url.search];
  if (json === undefined) json = state.fixtures[pathname];
  if (json === undefined) json = [];
  return route.fulfill({ json });
}

async function attachApi(page, state) {
  await page.route("**/api/**", async (route) => handleApi(route, state));
}

module.exports = { createFixtures, attachApi };
