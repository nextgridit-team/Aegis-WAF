/* Dashboard text and form-control fixture: production bundle, stubbed API.
   Walks every page in the main navigation, the rule workspace tabs, the live
   map views and the routed request-details page at 1440 and 390 px in light
   and dark, and fails when any rendered text is below 12 px, when an input,
   select or text area is not normal weight at 14 px or more, when a
   placeholder is not lighter than the value beside it or misses 4.5:1, or
   when monospace is used outside addresses, IDs, paths and code, or when a
   text area whose label or name marks CIDR or JSON content is not monospace.
   The audit covers the whole document, including the shared footer and
   authority cards, not only the page container. Each view waits for its
   heading and the content its own data renders (the pageShows table), and
   fails by name when a sidebar page has no entry there or reads an API route
   with no fixture in the fixtures table.
   Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/dashboard-text-ui.cjs */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const now = "2026-12-22T15:04:00Z";
const report = {
  minutes: 15,
  site_id: 0,
  at: now,
  connections: 3,
  inflight: 1,
  reporting_replicas: 1,
  geo_updated_at: now,
  dropped_logs: 0,
  totals: {
    requests: 120,
    blocked: 4,
    flagged: 2,
    exempt: 0,
    errors: 0,
    rps: 1.5,
    clients: 12,
    mean_duration_ms: 18,
  },
  series: [],
  countries: [],
  statuses: [],
  response_statuses: [],
  signals: [],
  recent: [],
  systems: [],
};

const policySpec = {
  name: "External traffic baseline",
  description: "Shared protection for public applications",
  mode: "block",
  flood_enabled: true,
  bot_enabled: true,
  block_empty_user_agent: false,
  requests_per_second: 20,
  burst: 60,
  site_requests_per_second: 200,
  site_burst: 600,
  endpoint_rates: [{ path_pattern: "/login", requests_per_second: 5, burst: 9 }],
  deception: {
    traps: [{ path_pattern: "/.env" }],
    decoy_response: "not_found",
    decoy_content: "",
  },
  bot_challenge: {
    enabled: true,
    score_threshold: 65,
    clearance_minutes: 30,
    risk_requests_per_second: 30,
    risk_burst: 90,
  },
  client_risk: {
    mode: "observe",
    weights: {
      managed_rule_hit: 4,
      scanner_path: 2,
      upstream_4xx: 1,
      challenge_failure: 9,
      rate_denial: 3,
      trap_path: 8,
      robots_ignored: 4,
      canary_trip: 100,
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
    response_mode: "off",
    response_body_limit_bytes: 50000,
    response_body_limit_action: "process_partial",
    excluded_rule_ids: [],
    application_presets: [],
    detection_pack: true,
    scoped_exclusions: [],
  },
  network_access: {
    block_addresses: { object_ids: [], group_ids: [] },
    allow_addresses: { object_ids: [1], group_ids: [] },
    block_cidrs: ["198.51.100.0/24"],
    allow_cidrs: [],
    allow_scope: "geo",
    geo_mode: "off",
    geo_strategy: "block_selected",
    countries: [],
    unknown_country: "allow",
  },
  community_mitigations: {
    enabled: true,
    mode: "block",
    update_mode: "follow_official",
    rules: [],
  },
  groups: [{ name: "Legacy export guard", path_prefix: "/legacy", methods: ["GET", "POST"], rules: [] }],
};

const protection = {
  mode: "observe",
  bot_mode: "observe",
  requests_per_second: 20,
  burst: 60,
  site_requests_per_second: 1000,
  site_burst: 2000,
  trusted_proxies: [],
  flood_exempt_cidrs: [],
  bot_exempt_cidrs: [],
};
const sites = [
  {
    id: 1,
    name: "Portal",
    hostnames: ["portal.example.com"],
    upstream: "http://10.0.0.10:8080",
    enabled: true,
    certificate_id: 1,
    redirect_https: true,
    preserve_host: true,
    protection,
    traffic_profile: "web",
    policies: [],
    headers: { response_set: {}, response_remove: [], request_set: {} },
    protection_status: {
      state: "protected",
      reason: "Request inspection blocks attacks.",
      scopes: [
        {
          addresses: [],
          level: "protected",
          reason: "Request inspection blocks attacks.",
          policies: [{ id: 7, name: "External traffic baseline", revision: 12, mode: "block", priority: 10000 }],
        },
      ],
    },
  },
];
const certs = [
  {
    id: 1,
    name: "Portal certificate",
    origin: "acme",
    domains: ["portal.example.com"],
    issuer: "Let's Encrypt",
    not_before: "2020-01-01T00:00:00Z",
    not_after: "2099-01-01T00:00:00Z",
    validity: "valid",
    assigned_sites: [{ id: 1, name: "Portal" }],
  },
];
const accounts = [
  {
    id: 1,
    directory: "https://acme-v02.api.letsencrypt.org/directory",
    email: "ops@example.com",
    tos_accepted_at: "2026-12-01T00:00:00Z",
  },
];
/* The policy carries a rule_set_update and an open rule_set_watch run, so the
   Policies page renders both rule-set notices and the text audit measures their
   headings, comparison copy, cost line and controls on every run. */
const policies = [
  {
    id: 7,
    revision: 12,
    spec: policySpec,
    applications: [{ site_id: 1, source_cidrs: [], priority: 10000 }],
    rule_set_update: {
      set_id: "crs-fixture",
      set_name: "OWASP CRS",
      current_version: "v4.30.0",
      available_set_id: "owasp-crs-v4.32.0",
      available_version: "v4.32.0",
      security_fixes: true,
      curated: false,
      needs_review: false,
      switch_available: true,
    },
    rule_set_watch: {
      enabled: true,
      window_minutes: 60,
      min_compared_requests: 20,
      allowed_result: "clean",
      cost: { per_request_ms: 0.95, engine_memory_mib: 25 },
      state: "watching",
      comparison: "active",
      latest: {
        watch_id: 5,
        status: "watching",
        from_set_id: "crs-fixture",
        from_version: "v4.30.0",
        to_set_id: "owasp-crs-v4.32.0",
        to_version: "v4.32.0",
        window_minutes: 60,
        min_compared_requests: 20,
        allowed_result: "clean",
        started_at: "2026-12-22T14:34:00Z",
        window_end: "2026-12-22T15:34:00Z",
        compared: 12,
        newly_blocked: 0,
        newly_allowed: 0,
        would_change: 0,
        dropped: 0,
      },
    },
  },
];
const accessRows = [
  {
    id: 31,
    at: now,
    site_id: 1,
    method: "POST",
    status: 403,
    duration_ms: 6,
    peer: "203.0.113.44",
    blocked: true,
    path: "/search",
    request_id: "req-31",
    policy_id: 7,
    policy_name: "External traffic baseline",
    policy_revision: 12,
    country: "BR",
    region_name: "São Paulo",
    client_fingerprint: "fp-2a91",
    client_objects: ["Office VPN"],
    signals: ["managed_signature"],
    rule_results: [],
  },
];
const auditRows = [
  { id: 90, at: now, actor: "operator", action: "policy.saved", resource: "policy:7 revision 12" },
];
const suggestionRows = [
  {
    id: 1,
    site_id: 1,
    site_name: "Portal",
    type: "block_at_firewall",
    severity: "warning",
    state: "open",
    title: "Block these addresses at your firewall",
    summary: "Aegis refuses requests from 2 addresses for Portal: 60 blocked requests since 2026-12-22 14:50 UTC.",
    action:
      "Add 203.0.113.7, 203.0.113.9 to the blocklist on your firewall or router until 2026-12-22 18:50 UTC. Aegis keeps refusing them meanwhile.",
    details: {
      addresses: ["203.0.113.7", "203.0.113.9"],
      address_detail: [
        {
          address: "203.0.113.7",
          blocked_requests: 40,
          first_seen: "2026-12-22T14:50:00Z",
          last_seen: "2026-12-22T15:03:00Z",
          activity: "#activity?blocked=true&client_ip=203.0.113.7&site_id=1",
        },
        {
          address: "203.0.113.9",
          blocked_requests: 20,
          first_seen: "2026-12-22T14:52:00Z",
          last_seen: "2026-12-22T15:02:00Z",
          activity: "#activity?blocked=true&client_ip=203.0.113.9&site_id=1",
        },
      ],
      ports: [80, 443],
      suggested_end_time: "2026-12-22T18:50:00Z",
      activity: "#activity?blocked=true&site_id=1",
    },
    evidence: {
      top_block_kind: "sql_injection",
      window_minutes: 15,
      blocked_requests: 60,
      addresses: 2,
      traffic_data_is_untrusted: true,
      request_examples: [
        { untrusted: true, host: "portal.example.com", method: "POST", path_class: "/search", at: now },
      ],
    },
    first_seen: "2026-12-22T14:50:00Z",
    last_seen: now,
    opened_at: now,
    updated_at: now,
  },
  {
    id: 2,
    site_id: 1,
    site_name: "Portal",
    type: "tighten_limit",
    severity: "warning",
    state: "dismissed",
    title: "Tighten a limit in Aegis",
    summary:
      'Aegis refused 300 requests from 25 addresses for Portal since 2026-12-22 14:50 UTC while policy "External traffic baseline" has HTTP flood protection off.',
    action: 'Simulate the prepared change to policy "External traffic baseline" first, then save it.',
    details: {
      kind: "http_flood",
      policy_id: 7,
      policy_name: "External traffic baseline",
      policy_revision: 12,
      simulate_tool: "simulate_rule_impact",
      change: {
        method: "PUT",
        path: "/api/policies/7",
        input: { revision: 12, spec: { name: "External traffic baseline", mode: "block" }, applications: [] },
      },
      observed: { window_minutes: 15, blocked_requests: 300, addresses: 25 },
      activity: "#activity?blocked=true&site_id=1",
    },
    evidence: { window_minutes: 15, blocked_requests: 300, addresses: 25, traffic_data_is_untrusted: true },
    first_seen: "2026-12-22T14:50:00Z",
    last_seen: now,
    opened_at: now,
    state_at: now,
    state_by: "operator",
    state_reason: "Expected traffic from our own test runner",
    updated_at: now,
  },
];

/* Live view fixture: the summary and event tail shapes documented in
   docs/management-api/08-dashboards.md, so the walk audits rendered live
   figures, lists and log rows rather than only the view shell. */
const liveCounts = (requests, allowed, blocked, observed) => ({ requests, allowed, blocked, observed });
const liveTrend = (last) => Array.from({ length: 30 }, (_, index) => (index === 29 ? last : 0));
const liveCountries = [
  {
    country: "NL",
    name: "Netherlands",
    allowed: 20,
    blocked: 12,
    observed: 1,
    map_point: { latitude: 52.1, longitude: 5.1 },
  },
  {
    country: "US",
    name: "United States",
    allowed: 84,
    blocked: 2,
    observed: 1,
    map_point: { latitude: 40, longitude: -100 },
  },
];
const liveAdvice = {
  code: "monitor_scanner",
  text: "Scanner probes are common on a public address. Keep the applications up to date.",
};
const liveTotals = {
  requests: 120,
  allowed: 104,
  blocked: 14,
  observed: 2,
  internet: liveCounts(118, 102, 14, 2),
  lan: liveCounts(2, 2, 0, 0),
};
const liveSummary = {
  minutes: 30,
  filters: {},
  status: {
    state: "raised",
    code: "above_usual",
    headline: "More blocked requests than usual",
    message:
      "6 attempts in the last minute, mostly from Netherlands. 2 requests from the same addresses got in.",
    got_through: 2,
    advice: liveAdvice,
  },
  incidents: {
    items: [
      {
        kind: "scanner_probes",
        kind_name: "Scanner probes",
        level: "raised",
        count: 14,
        per_minute: 6,
        applications: [{ site_id: 1, name: "Portal" }],
        applications_omitted: 0,
        sources: [{ country: "NL", name: "Netherlands", count: 8 }],
        sources_omitted: 0,
        main_address: { address: "203.0.113.44", names: ["Office VPN"], lan: false, blocked: 8 },
        first_seen: "2026-12-22T14:50:00Z",
        last_seen: now,
        got_through: 2,
        got_through_observed: 0,
        advice: liveAdvice,
      },
    ],
    omitted: 0,
  },
  totals: liveTotals,
  applications: {
    items: [
      {
        site_id: 1,
        name: "Portal",
        status: "above_usual",
        usual: 1.5,
        requests: 120,
        allowed: 104,
        blocked: 14,
        observed: 2,
        internet: liveTotals.internet,
        lan: liveTotals.lan,
        trend_blocked: liveTrend(6),
        trend_lan_blocked: liveTrend(0),
        trend_requests: liveTrend(8),
      },
    ],
    omitted: 0,
    idle: [],
    idle_omitted: 0,
  },
  sources: {
    gateway: {
      public_ip: "198.51.100.10",
      country: "US",
      region: "Oregon",
      map_point: { latitude: 44, longitude: -120.5 },
    },
    countries: liveCountries,
    omitted: 0,
    lan: liveTotals.lan,
    unknown: liveCounts(0, 0, 0, 0),
  },
  timeline: {
    step_seconds: 30,
    from: "2026-12-22T14:34:00Z",
    to: now,
    allowed: [18, 20, 22, 22, 22],
    blocked: [2, 3, 3, 3, 3],
    observed: [0, 1, 0, 1, 0],
  },
  top: {
    kinds: [{ kind: "scanner_probes", name: "Scanner probes", blocked: 14, observed: 0 }],
    kinds_omitted: 0,
    stopped_addresses: [
      { address: "203.0.113.44", names: ["Office VPN"], lan: false, blocked: 12, observed: 1 },
    ],
    stopped_addresses_omitted: 0,
    rules: [{ rule_id: 942100, blocked: 12, observed: 2 }],
    rules_omitted: 0,
    countries: liveCountries,
    countries_omitted: 0,
  },
  coverage: {
    at: now,
    from: "2026-12-22T14:34:00Z",
    to: now,
    complete: true,
    lost_events: 0,
    lost_by_cause: { queue_full: 0, database_unavailable: 0, crash_recovery: 0 },
    retained_hours: 24,
    retention_limited: false,
    truncated: false,
  },
};
const liveGateway = liveSummary.sources.gateway;
const liveEvents = [
  {
    id: 501,
    at: "2026-12-22T15:03:55Z",
    site_id: 1,
    site_name: "Portal",
    method: "POST",
    status: 403,
    blocked: true,
    peer: "203.0.113.44",
    country: "NL",
    region_code: "NH",
    region_name: "North Holland",
    path_class: "/login",
    kind: "scanner_probes",
    kind_name: "Scanner probes",
    rule_ids: ["942100"],
    result: "blocked",
    observed: false,
    client_objects: ["Office VPN"],
    response_source: "waf",
    location_source: "geoip",
    source_network: "internet",
    map_point: { latitude: 52.1, longitude: 5.1 },
  },
  {
    id: 500,
    at: "2026-12-22T15:03:50Z",
    site_id: 1,
    site_name: "Portal",
    method: "GET",
    status: 200,
    blocked: false,
    peer: "203.0.112.20",
    country: "US",
    region_code: "OR",
    region_name: "Oregon",
    path_class: "/api/items/{id}",
    kind: "",
    kind_name: "",
    rule_ids: [],
    result: "allowed",
    observed: false,
    client_objects: [],
    response_source: "upstream",
    location_source: "geoip",
    source_network: "internet",
    map_point: { latitude: 40, longitude: -100 },
  },
];
const liveFeed = {
  at: now,
  limit: 200,
  window_seconds: 60,
  refresh_seconds: 1,
  gateway_location: liveGateway,
  events: liveEvents,
};

/* Cloudflare edge page: an unconnected installation, as the management API
   reports it, with the five permissions the page lists. */
const cloudflareView = {
  configured: false,
  account_id: "",
  account_name: "",
  token_status: "",
  token_expires_on: null,
  verified_at: null,
  revision: 0,
  application_ids: [],
  applications: [],
  required_permissions: [
    { key: "zone_read", name: "Zone → Zone → Read", purpose: "Find the Cloudflare zones that hold your applications.", prefilled: true },
    { key: "dns_read", name: "Zone → DNS → Read", purpose: "Tell whether an application hostname is proxied by Cloudflare.", prefilled: true },
    { key: "zone_waf_edit", name: "Zone → Zone WAF → Edit", purpose: "Write the block rule Aegis creates in each zone.", prefilled: false },
    { key: "zone_settings_edit", name: "Zone → Zone Settings → Edit", purpose: "Turn on Under Attack mode for a zone in an emergency.", prefilled: true },
    { key: "filter_lists_edit", name: "Account → Account Filter Lists → Edit", purpose: "Create and maintain the Aegis blocklist.", prefilled: false },
  ],
  create_token_url: "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_settings%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=Aegis",
};

const fixtures = {
  "/api/setup": { setup_required: false },
  "/api/login/sso": { enabled: false },
  "/api/me": { username: "text-test", csrf: "test-csrf", role: "owner", mfa_enabled: false },
  "/api/status": {
    configuration_version: 1,
    database_available: true,
    propagation_seconds: 2,
    dropped_access_logs: 0,
    management_plaintext_non_loopback: false,
  },
  "/api/sites": sites,
  "/api/certificates": certs,
  "/api/cloudflare": cloudflareView,
  "/api/acme/accounts": accounts,
  "/api/acme/jobs": [],
  "/api/dns/credentials": [],
  "/api/address-objects": [
    { id: 1, name: "Office VPN", value: "192.0.2.0/24" },
    { id: 2, name: "Remote team", value: "203.0.113.0/24" },
  ],
  "/api/address-groups": [{ id: 1, name: "Trusted internal", object_ids: [1, 2] }],
  "/api/geolocation/local": { public_ip: "", country: "", region: "" },
  "/api/saved-searches": [],
  "/api/audit": { rows: auditRows, next_cursor: "" },
  "/api/access-logs": { rows: accessRows, next_cursor: "" },
  "/api/suggestions": suggestionRows,
  /* Routed request-details page (#requests/31): the detail shape the page
     reads from /api/access-logs/<id>, as documented for the investigation
     fixture in tests/investigation-ui/. */
  "/api/access-logs/31": {
    event: {
      id: 31,
      at: now,
      site_id: 1,
      method: "POST",
      status: 403,
      duration_ms: 6,
      peer: "203.0.113.44",
      blocked: true,
      path: "/search",
      request_id: "req-31",
      policy_id: 7,
      policy_name: "External traffic baseline",
      policy_revision: 12,
      country: "BR",
      region_name: "São Paulo",
      client_fingerprint: "fp-2a91",
      client_objects: ["Office VPN"],
      signals: ["managed_signature"],
      rule_results: [],
    },
    application: { name: "Portal", current_hostnames: ["portal.example.com"] },
    policy_snapshot: null,
    custom_rules: [],
    managed_rules: [],
    managed_metadata: "available",
    evidence_state: "not_captured",
    evidence_expires_at: null,
    evidence: null,
  },
  "/api/notification-channels": [],
  "/api/alert-rules": [],
  "/api/alert-setup": {
    default_rule_offer: false,
    default_rule: {
      name: "Unusual blocked requests",
      enabled: true,
      kind: "blocked_volume",
      site_id: 0,
      threshold: 4,
      window_minutes: 5,
      cooldown_minutes: 15,
      channel_ids: [],
    },
  },
  "/api/alerts": [],
  "/api/alert-deliveries": [],
  "/api/identity-providers": [],
  "/api/identity-providers/presets": [],
  "/api/application-access": [],
  "/api/application-sessions": [],
  "/api/application-presets": [],
  "/api/policies": policies,
  "/api/temporary-blocks": [],
  "/api/emergency-rules": [],
  "/api/agent-proposals": [],
  "/api/rules": [],
  "/api/rule-catalog": [],
  "/api/rule-feeds": [],
  "/api/signature-sets": [
    {
      id: "crs-fixture",
      name: "OWASP CRS",
      version: "4.30.0",
      rule_count: 627,
      digest: "a".repeat(64),
    },
  ],
  "/api/signature-sets/catalogue": [],
  "/api/live-traffic/summary": liveSummary,
  "/api/attacker-group-actions": [],
  "/api/attackers": {
    minutes: 30,
    at: "2026-12-22T15:05:00Z",
    from: "2026-12-22T14:35:00Z",
    complete: true,
    incomplete_reasons: [],
    groups_omitted: 0,
    addresses_considered: 2,
    groups: [
      {
        addresses: ["198.51.100.5", "198.51.100.6"],
        addresses_omitted: 0,
        address_count: 2,
        applications: [{ site_id: 1, name: "Payments API" }],
        first_seen: "2026-12-22T14:58:00Z",
        last_seen: "2026-12-22T15:04:00Z",
        got_through: 2,
        blocked: 8,
        observed: 0,
        requests: 10,
        tried: {
          rules: [{ rule_id: 942100, count: 8 }],
          paths: [{ path_class: "/login", count: 10 }],
          methods: ["POST"],
        },
        signs: ["rules", "paths"],
        confidence: "medium",
        confidence_text: "Medium confidence",
        why: "Shares the same matched rules and the same path order.",
      },
    ],
  },
  "/api/live-traffic": liveFeed,
  "/api/policy-capacity": {
    memory_budget: 536870912,
    estimated_bytes: 314572800,
    distinct: 1,
    engines: 1,
    evictions: 2,
    recompiles: 1,
    community_rules: { limit: 2000, stored: 0, remaining: 2000, per_source_limit: 2000, sources: 0 },
    configurations: [],
  },
  "/api/traffic-settings": [],
  "/api/traffic-events": [],
  "/api/agent-access": { enabled: false },
  "/api/agent-keys": [],
  "/api/rate-state": {
    settings: { backend: "memory", address: "redis:6379", username: "", tls: false, timeout_ms: 120 },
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

/* Every view the walk audits, keyed by hash route: the heading the page
   renders and content that appears only once its own data has arrived (a
   value from the fixtures above). The walk waits for both, so it measures a
   rendered page instead of pausing, and a sidebar page missing from this
   table fails the walk by name. */
const pageShows = {
  "#dashboard": { heading: "Dashboard", content: "Traffic over time" },
  "#applications": { heading: "Applications", content: "portal.example.com" },
  "#cloudflare": { heading: "Cloudflare", content: "Zone → DNS → Read" },
  "#traffic": { heading: "Traffic", content: "Recent evidence" },
  "#activity": { heading: "Audit & requests", content: "Application requests" },
  "#activity/audit": { heading: "Audit & requests", content: "Policy saved" },
  "#policies": { heading: "Policies", content: "External traffic baseline" },
  "#rules": { heading: "Rules", content: "Rules you create or import appear here" },
  "#address-objects": { heading: "Address objects", content: "Office VPN" },
  "#application-access": { heading: "Application access", content: "1. Identity providers" },
  "#ai": { heading: "Agent access", content: "Agent API keys" },
  "#proposals": { heading: "Proposals", content: "Change proposals from agents appear here" },
  "#certificates": { heading: "Certificates", content: "Portal certificate" },
  "#authorities": { heading: "Certificate authorities", content: "ops@example.com" },
  "#alerts": { heading: "Alerts", content: "Alert inbox" },
  "#suggestions": { heading: "Suggestions", content: "Block these addresses at your firewall" },
  "#system": { heading: "System", content: "Logs & retention" },
  "#account": { heading: "Account", content: "Two-factor authentication" },
  "#rule-feeds": { heading: "Rules", content: "Rule sources appear here once you add a manifest URL" },
  "#signature-sets": { heading: "Rules", content: "OWASP CRS" },
  "#live-map": { heading: "Aegis live", content: "More blocked requests than usual" },
  "#requests/31": { heading: "Request #31", content: "External traffic baseline · v12" },
};

/* Audit one subtree of the rendered page. Returns the number of text and
   control elements inspected plus every rule violation found. */
function auditSubtree(rootSelector) {
  const root = rootSelector ? document.querySelector(rootSelector) : document.body;
  if (!root) return { missing: rootSelector, violations: [], textCount: 0, controlCount: 0 };
  const violations = [];
  const describe = (element) => {
    const id = element.id ? `#${element.id}` : "";
    const cls = typeof element.className === "string" && element.className.trim()
      ? "." + element.className.trim().split(/\s+/).join(".")
      : "";
    const name = element.getAttribute("name") ? `[name=${element.getAttribute("name")}]` : "";
    const type = element.getAttribute("type") ? `[type=${element.getAttribute("type")}]` : "";
    return `${element.tagName.toLowerCase()}${id}${cls}${name}${type}`;
  };
  const parse = (value) => {
    const match = String(value).match(/rgba?\(([^)]+)\)/);
    if (!match) return null;
    const parts = match[1].split(/[ ,/]+/).map(Number);
    return { r: parts[0], g: parts[1], b: parts[2], a: parts[3] ?? 1 };
  };
  const channel = (v) => {
    const s = v / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  const luminance = (color) => 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
  const ratio = (one, two) =>
    (Math.max(luminance(one), luminance(two)) + 0.05) / (Math.min(luminance(one), luminance(two)) + 0.05);
  const blend = (front, back) => ({
    r: back.r * (1 - front.a) + front.r * front.a,
    g: back.g * (1 - front.a) + front.g * front.a,
    b: back.b * (1 - front.a) + front.b * front.a,
    a: 1,
  });
  const background = (element) => {
    const layers = [];
    for (let node = element; node; node = node.parentElement) {
      const color = parse(getComputedStyle(node).backgroundColor);
      if (color && color.a > 0) {
        layers.push(color);
        if (color.a >= 1) break;
      }
    }
    let base = { r: 255, g: 255, b: 255, a: 1 };
    for (const color of layers.reverse()) base = { ...blend(color, base), a: 1 };
    return base;
  };
  const visible = (element) => {
    const rect = element.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1) return false;
    const style = getComputedStyle(element);
    if (style.visibility === "hidden" || style.display === "none" || Number(style.opacity) === 0) return false;
    const closed = element.closest("details:not([open])");
    if (closed && !element.closest("summary")) return false;
    return true;
  };
  const monospaceSelector = ".domain, .mono, .json-view, .json-editor, code";
  const monoContent = /(\bcidrs?\b|\bjson\b|\bip\s+(?:address\s+)?(?:ranges?|lists?)\b)/i;
  const labelText = (element) => {
    const labels = element.labels ? [...element.labels] : [];
    return labels
      .map((label) => {
        const copy = label.cloneNode(true);
        for (const control of copy.querySelectorAll("textarea, input, select, option, button")) control.remove();
        return copy.textContent || "";
      })
      .join(" ");
  };
  let textCount = 0;
  let monospaceCount = 0;
  let monoRequiredCount = 0;
  const sizes = new Set();
  for (const element of root.querySelectorAll("*")) {
    if (["SCRIPT", "STYLE", "NOSCRIPT", "OPTION"].includes(element.tagName)) continue;
    if (!visible(element)) continue;
    const text = [...element.childNodes]
      .filter((node) => node.nodeType === 3)
      .map((node) => node.textContent.trim())
      .filter(Boolean)
      .join(" ");
    if (!text) continue;
    textCount++;
    const style = getComputedStyle(element);
    const size = parseFloat(style.fontSize);
    sizes.add(size);
    if (!Number.isFinite(size) || size < 12) {
      violations.push({ kind: "text-size", element: describe(element), size, text: text.slice(0, 40) });
    }
    const family = style.fontFamily || "";
    if (/monospace|ui-monospace|menlo|consolas|courier/i.test(family)) {
      monospaceCount++;
      if (!element.closest(monospaceSelector)) {
        violations.push({ kind: "monospace", element: describe(element), family, text: text.slice(0, 40) });
      }
    }
  }
  for (const element of root.querySelectorAll("textarea")) {
    const descriptor = [
      element.getAttribute("aria-label") || "",
      element.getAttribute("name") || "",
      element.getAttribute("placeholder") || "",
      labelText(element),
    ].join(" ");
    if (!monoContent.test(descriptor)) continue;
    monoRequiredCount++;
    const family = getComputedStyle(element).fontFamily || "";
    if (!/monospace|ui-monospace|menlo|consolas|courier/i.test(family)) {
      violations.push({
        kind: "monospace-required",
        element: describe(element),
        family,
        label: descriptor.replace(/\s+/g, " ").trim().slice(0, 60),
      });
    }
  }
  const excludedTypes = new Set(["checkbox", "radio", "hidden", "submit", "button", "reset", "file", "range", "color", "image"]);
  let controlCount = 0;
  let placeholderCount = 0;
  for (const element of root.querySelectorAll("input, select, textarea")) {
    if (element.tagName === "INPUT" && excludedTypes.has((element.getAttribute("type") || "text").toLowerCase())) continue;
    if (!visible(element)) continue;
    controlCount++;
    const style = getComputedStyle(element);
    const size = parseFloat(style.fontSize);
    if (!Number.isFinite(size) || size < 14) {
      violations.push({ kind: "control-size", element: describe(element), size });
    }
    const weight = Number(style.fontWeight);
    if (weight !== 400) {
      violations.push({ kind: "control-weight", element: describe(element), weight });
    }
    const placeholder = element.getAttribute("placeholder") || "";
    if (placeholder && element.tagName !== "SELECT") {
      placeholderCount++;
      const placeholderStyle = getComputedStyle(element, "::placeholder");
      const color = parse(placeholderStyle.color);
      const valueColor = parse(style.color);
      const bg = background(element);
      if (!color || !valueColor) {
        violations.push({ kind: "placeholder-color", element: describe(element), color: placeholderStyle.color });
      } else {
        const opacity = Number(placeholderStyle.opacity || "1");
        const effective = blend({ ...color, a: color.a * Math.min(1, Math.max(0, opacity)) }, bg);
        const placeholderRatio = ratio(effective, bg);
        const valueRatio = ratio(valueColor, bg);
        if (placeholderRatio < 4.5) {
          violations.push({
            kind: "placeholder-contrast",
            element: describe(element),
            contrast: Math.round(placeholderRatio * 100) / 100,
          });
        }
        if (valueRatio <= placeholderRatio) {
          violations.push({
            kind: "placeholder-lighter",
            element: describe(element),
            valueContrast: Math.round(valueRatio * 100) / 100,
            placeholderContrast: Math.round(placeholderRatio * 100) / 100,
          });
        }
      }
    }
  }
  return { violations, textCount, controlCount, placeholderCount, monospaceCount, monoRequiredCount, sizes: [...sizes] };
}

(async () => {
  const server = http.createServer((req, res) => {
    const file = req.url === "/" ? "index.html" : path.basename(req.url.split("?")[0]);
    const target = path.join(__dirname, "../internal/app/assets", file);
    if (!fs.existsSync(target)) {
      res.writeHead(404).end();
      return;
    }
    res.setHeader(
      "Content-Type",
      file.endsWith(".js") ? "application/javascript" : file.endsWith(".css") ? "text/css" : "text/html",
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
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
    const errors = [];
    const missingApi = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.route("**/api/**", async (route) => {
      const { pathname } = new URL(route.request().url());
      if (!(pathname in fixtures)) missingApi.push(pathname);
      await route.fulfill({ json: fixtures[pathname] ?? [] });
    });

    let auditedPages = 0;
    let auditedText = 0;
    let auditedControls = 0;
    let auditedPlaceholders = 0;
    let auditedMonospace = 0;
    let auditedMonoRequired = 0;
    let auditedFooter = 0;
    let auditedAuthorityDomains = 0;
    const renderedSizes = new Set();
    /* Nested pages that render inside another page's workspace, so they have
       no page link of their own in the sidebar, plus the routed request-details
       page (#requests/<id>), which the sidebar reaches only through a row. */
    const extraViews = ["#rule-feeds", "#signature-sets", "#live-map", "#requests/31", "#activity/audit"];

    const assertFixturesKnown = (href, where) => {
      assert.deepEqual(
        [...new Set(missingApi)].sort(),
        [],
        `page ${href} reads API routes that have no fixture (${where}); add them to fixtures`,
      );
    };

    /* Navigate to one hash route and wait for what the page really shows: its
       heading and the content its own data renders. Both waits fail with the
       page named, so a new page or a lost fixture costs one entry instead of
       a review round. */
    const auditView = async (href, where) => {
      const shown = pageShows[href];
      assert.ok(shown, `the walk knows page ${href}: add its heading and content to pageShows`);
      missingApi.length = 0;
      await page.evaluate((target) => {
        location.hash = target;
      }, href);
      await page
        .getByRole("heading", { name: shown.heading, exact: true })
        .waitFor({ timeout: 15000 })
        .catch(() => assert.fail(`page ${href} renders its heading "${shown.heading}" at ${where}`));
      await page.waitForFunction(() => !document.querySelector("#view .loading"));
      await page
        .locator("#view")
        .filter({ hasText: shown.content })
        .waitFor({ timeout: 15000 })
        .catch(() => assert.fail(`page ${href} renders its content "${shown.content}" at ${where}`));
      assertFixturesKnown(href, where);
      if (href === "#live-map") {
        await page.locator("#live-vh").filter({ hasText: /.+/ }).waitFor();
        await page.locator("#live-map-summary").filter({ hasText: /.+/ }).waitFor();
        await page.locator("#live-tbody tr.live-e").first().waitFor();
        const live = await page.evaluate(() => ({
          connected: document.querySelector("#live-conn")?.hidden === true,
          rows: document.querySelectorAll("#live-tbody tr.live-e").length,
          tops: document.querySelectorAll("#live-tops .live-t").length,
          chips: document.querySelectorAll("#live-va button").length,
          summary: (document.querySelector("#live-map-summary")?.textContent || "").trim(),
          message: (document.querySelector("#live-vp")?.textContent || "").trim(),
        }));
        assert.equal(live.connected, true, `live view is connected at ${where}`);
        assert.ok(live.rows >= 1, `live request log rows render at ${where}`);
        assert.ok(live.tops >= 1, `live top lists render at ${where}`);
        assert.ok(live.chips >= 1, `live verdict chips render at ${where}`);
        assert.match(live.summary, /countries in/, `live map summary renders at ${where}`);
        assert.ok(live.message.length > 0, `live verdict message renders at ${where}`);
      }
      const result = await page.evaluate(auditSubtree);
      auditedPages++;
      auditedText += result.textCount;
      auditedControls += result.controlCount;
      auditedPlaceholders += result.placeholderCount;
      auditedMonospace += result.monospaceCount;
      auditedMonoRequired += result.monoRequiredCount;
      for (const size of result.sizes) renderedSizes.add(size);
      assert.deepEqual(result.violations, [], `text and control rules on ${where}`);
      const footer = await page.evaluate(() => {
        const node = document.querySelector(".workspace-footer");
        if (!node) return null;
        return {
          texts: [...node.querySelectorAll("*")]
            .filter((el) => [...el.childNodes].some((c) => c.nodeType === 3 && c.textContent.trim()))
            .map((el) => parseFloat(getComputedStyle(el).fontSize)),
        };
      });
      assert.ok(footer && footer.texts.length >= 1, `workspace footer renders at ${where}`);
      assert.ok(footer.texts.every((size) => size >= 12), `workspace footer text is at least 12px at ${where}`);
      auditedFooter++;
      if (href === "#authorities") {
        const domain = await page.evaluate(() => {
          const node = document.querySelector(".authority-card .domain");
          return node ? parseFloat(getComputedStyle(node).fontSize) : null;
        });
        assert.ok(domain !== null, `authority card domain renders at ${where}`);
        assert.ok(domain >= 12, `authority card domain is ${domain}px at ${where}`);
        auditedAuthorityDomains++;
      }
      if (href === "#policies") {
        /* The policy editor is a routed page (#policies/<id>/edit), rendered
           inside #view rather than in the shared dialog. */
        await page.locator('[data-action="edit-policy"]').first().click();
        await page.waitForFunction(() => /^#policies\/\d+\/edit$/.test(location.hash));
        await page.locator("#view #policy-form #policy-section-basics").waitFor({ timeout: 15000 });
        const editor = await page.evaluate(auditSubtree, "#view");
        auditedText += editor.textCount;
        auditedControls += editor.controlCount;
        auditedPlaceholders += editor.placeholderCount;
        auditedMonospace += editor.monospaceCount;
        auditedMonoRequired += editor.monoRequiredCount;
        for (const size of editor.sizes) renderedSizes.add(size);
        assert.deepEqual(editor.violations, [], `policy editor controls on ${where}`);
        const description = await page.evaluate(() => {
          const area = document.querySelector('#view textarea[name="description"]');
          if (!area) return null;
          const style = getComputedStyle(area);
          return { family: style.fontFamily, size: parseFloat(style.fontSize), weight: Number(style.fontWeight) };
        });
        assert.ok(description, `policy description textarea renders at ${where}`);
        assert.doesNotMatch(description.family, /monospace|ui-monospace|menlo|consolas|courier/i, `description is not monospace at ${where}`);
        assert.ok(description.size >= 14, `description size is ${description.size}px at ${where}`);
        assert.equal(description.weight, 400, `description weight is ${description.weight} at ${where}`);
        /* The capacity caption must render the fixture's real figures: the
           stale pre-memory-budget shape used to print ~NaN MiB and
           undefined counters here. */
        const caption = await page.locator("#view [data-policy-capacity]").innerText();
        assert.match(
          caption,
          /1 distinct configuration \(~300 MiB estimated of 512 MiB budget\), 1 resident, 2 evictions, 1 recompile on this replica/,
          `managed-signature caption renders the capacity report at ${where}`,
        );
        assert.doesNotMatch(caption, /NaN|undefined/, `managed-signature caption has no placeholder values at ${where}`);
        await page.locator('#policy-form button[data-action="cancel"]').click();
        await page.waitForFunction(() => location.hash === "#policies" && !document.querySelector("#view #policy-form"));
      }
      /* Checked again after the view's own steps: a page can read an API route
         after its first content renders. */
      assertFixturesKnown(href, where);
    };

    for (const theme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme: theme });
      await page.goto(base + "/#dashboard");
      await page.waitForFunction(
        (expected) => document.documentElement.dataset.theme === expected,
        theme,
      );
      await page.getByRole("heading", { name: pageShows["#dashboard"].heading, exact: true }).waitFor();
      await page.locator("#view").filter({ hasText: pageShows["#dashboard"].content }).waitFor({ timeout: 15000 });
      assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), theme, `theme is ${theme}`);
      /* Page links only: a group link points at its first page, whose own
         page link is walked too, and its label ("Overview") is the group
         name rather than the page heading ("Dashboard"). */
      const links = await page
        .locator('nav[aria-label="Main navigation"] a.nav-page-link')
        .evaluateAll((nodes) =>
          nodes.map((a) => ({
            href: a.getAttribute("href"),
            label: (a.textContent || "").trim(),
          })),
        );
      assert.ok(links.length >= 16, `page links were found (${links.length})`);
      for (const viewport of [
        { width: 1440, height: 900 },
        { width: 390, height: 844 },
      ]) {
        await page.setViewportSize(viewport);
        for (const { href, label } of links) {
          assert.ok(
            pageShows[href],
            `the walk knows the sidebar page ${label} (${href}): add its heading, content and API fixtures to pageShows and fixtures`,
          );
          await auditView(href, `${theme} ${viewport.width}px ${href}`);
        }
        for (const href of extraViews) {
          await auditView(href, `${theme} ${viewport.width}px ${href}`);
        }
      }
    }
    assert.ok(auditedPages >= 80, `every page was walked in both themes and viewports (${auditedPages})`);
    assert.ok(auditedControls > 0, "form controls were audited");
    assert.ok(auditedPlaceholders > 0, "placeholders were audited");
    assert.ok(auditedMonospace > 0, "monospace text was present and allowed only in its places");
    assert.ok(auditedMonoRequired >= 20, `CIDR and JSON text areas were audited and render monospace (${auditedMonoRequired})`);
    assert.equal(auditedFooter, auditedPages, "the shared footer was audited on every page");
    assert.ok(auditedAuthorityDomains >= 4, "authority cards were audited in both themes and viewports");
    const offScale = [...renderedSizes].filter((size) => ![12, 13, 15, 18, 22, 28].includes(size));
    assert.deepEqual(offScale, [], `every rendered text size is on the type scale: ${[...renderedSizes].sort((a, b) => a - b).join(", ")}`);
    assert.deepEqual(errors, [], "no page errors");
    console.log(
      `PASS: walked ${auditedPages} page views, checking ${auditedText} text elements, ${auditedControls} controls, ${auditedPlaceholders} placeholders and ${auditedMonoRequired} CIDR or JSON text areas; every rendered size is on the type scale with none under 12px, controls at normal weight 14px or more, placeholders lighter at 4.5:1, monospace only in its places with CIDR and JSON text areas monospace, footer and authority domains included.`,
    );
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
