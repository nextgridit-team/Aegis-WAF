/* aegis-browser-suite: {"skip": "documentation screenshot tool run by make doc-screenshots"} */
/* Documentation screenshot command.
 *
 * Serves the built dashboard bundle (internal/app/assets) against a synthetic
 * management API and captures every screenshot used by the README and the
 * current guides under docs/. All data is made up: example.com hostnames,
 * documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and
 * a fixed operator account. No live deployment, traffic or credentials are
 * used. Names and viewport sizes are fixed in SIZES below; no screenshot is
 * edited after capture.
 *
 * Usage:
 *   make dashboard
 *   npm --prefix tests ci
 *   npm --prefix tests run screenshots
 *   # or: node tests/doc-screenshots.cjs [--out DIR]
 *   # BROWSER_EXECUTABLE=/path/to/chromium overrides the browser binary.
 */
const { chromium } = require("playwright");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const repo = path.join(__dirname, "..");
const outArg = process.argv.indexOf("--out");
const OUT =
  outArg > 0 ? path.resolve(process.argv[outArg + 1]) : process.env.DOC_SCREENSHOT_DIR || path.join(repo, "docs/screenshots");
fs.mkdirSync(OUT, { recursive: true });

// Fixed filename -> [viewport width, viewport height, full page capture].
const SIZES = {
  "overview.png": [1440, 900, false],
  "live-page/live-page-simple-1440-light.png": [1440, 1200, true],
  "live-page/live-page-top-1440-light.png": [1440, 942, false],
  "live-page/live-page-analyst-1440-light.png": [1440, 1200, true],
  "live-page/live-page-390-light.png": [390, 844, true],
  "certificates-current.png": [1440, 1000, false],
  "signature-sets.png": [1440, 1000, false],
  "rule-catalogue.png": [1440, 1000, false],
  "policies.png": [1440, 1000, true],
  "agent-access.png": [1440, 1000, false],
  "application-access.png": [1440, 1000, false],
  "system.png": [1440, 900, false],
  "bot-challenge.png": [1440, 1000, false],
  "alerts.png": [1440, 1000, false],
  "curated-set-builder.png": [1440, 1000, false],
  "policy-sensitivity.png": [1440, 1116, false],
  "signature-inventory.png": [1440, 1000, false],
  "signature-exclusions.png": [1440, 1000, false],
  "policy-editor-traffic.png": [1440, 1000, false],
  "request-details.png": [1440, 1000, false],
  "rules.png": [1440, 1000, false],
  "applications-overview.png": [1440, 1050, true],
  "application-detail.png": [1440, 1000, true],
  "application-dark.png": [1440, 1000, true],
  "under-attack.png": [1440, 1000, true],
  "protection-status/applications-all-states-1440-light.png": [1440, 1050, true],
  "protection-status/applications-all-states-1440-dark.png": [1440, 1050, true],
  "protection-status/applications-all-states-820-light.png": [820, 1000, true],
  "protection-status/applications-all-states-390-light.png": [390, 844, true],
  "protection-status/dashboard-all-states-1440-light.png": [1440, 1050, true],
  "protection-status/dashboard-all-states-820-light.png": [820, 1000, true],
  "protection-status/dashboard-all-states-390-light.png": [390, 844, true],
  "first-start/setup-1440-light.png": [1440, 900, false],
  "first-start/setup-1440-dark.png": [1440, 900, false],
  "first-start/setup-390-light.png": [390, 844, true],
  "first-start/setup-390-dark.png": [390, 844, true],
  "first-start/dashboard-1440-light.png": [1440, 900, true],
  "first-start/dashboard-1440-dark.png": [1440, 900, true],
  "first-start/dashboard-390-light.png": [390, 844, true],
  "first-start/dashboard-390-dark.png": [390, 844, true],
};

const NOW = "2026-12-25T15:00:00Z";
const COMMUNITY_URL =
  "https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release-v5.json";

// One timed rule in its warning window and one permanent entry; site ids match the applications below.
const emergencyRules = [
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
    made_permanent_at: "2026-12-21T09:00:00Z",
    made_permanent_by: "operator",
    status: "permanent",
    remaining_seconds: 0,
    warning: false,
  },
];

// One active block and one cancelled early; site ids match the applications below.
const temporaryBlocks = [
  {
    id: 1,
    site_id: 1,
    source_cidrs: ["203.0.113.44"],
    path_prefix: "",
    reason: "Live attack from scanner",
    created_by: "operator",
    created_at: "2026-12-25T14:50:00Z",
    expires_at: "2026-12-25T15:19:00Z",
    status: "active",
    remaining_seconds: 900,
  },
  {
    id: 2,
    site_id: 2,
    source_cidrs: [],
    path_prefix: "/login",
    reason: "Credential stuffing wave",
    created_by: "agent-key:3",
    created_at: "2026-12-25T14:00:00Z",
    expires_at: "2026-12-25T14:30:00Z",
    cancelled_at: "2026-12-25T14:20:00Z",
    cancelled_by: "operator",
    status: "cancelled",
    remaining_seconds: 0,
  },
];

// One provider guards one application; the other applications stay public. Site ids match the applications below.
const identityProviders = [
  {
    id: 7,
    revision: 2,
    has_secret: true,
    settings: {
      name: "Company sign-in",
      type: "oidc",
      enabled: true,
      oidc: { issuer: "https://id.example.com/", client_id: "aegis", scopes: ["openid", "profile", "email"], groups_claim: "groups" },
    },
    applications: [{ id: 1, name: "Customer portal" }],
  },
];
const accessSettings = (s) => ({
  site_id: s.id,
  name: s.name,
  hostnames: s.hostnames,
  revision: s.id === 1 ? 3 : 0,
  settings: {
    enabled: s.id === 1,
    provider_id: s.id === 1 ? 7 : 0,
    public_origin: "https://" + s.hostnames[0],
    allowed_groups: s.id === 1 ? ["staff", "support"] : [],
    allow_any_authenticated: false,
    session_minutes: 480,
  },
});
const accessSessions = [
  { id: "a", site_id: 1, provider_id: 7, identity: { subject: "u-1", username: "alex@example.com", groups: ["staff"] }, created_at: "2026-12-25T14:10:00Z", expires_at: "2026-12-25T22:10:00Z" },
  { id: "b", site_id: 1, provider_id: 7, identity: { subject: "u-2", username: "sam@example.com", groups: ["support"] }, created_at: "2026-12-25T13:35:00Z", expires_at: "2026-12-25T21:35:00Z" },
];

const managed = {
  set_id: "crs-fixture",
  mode: "block",
  paranoia_level: 1,
  inbound_threshold: 5,
  body_limit_bytes: 1048576,
  body_limit_action: "reject",
  response_mode: "observe",
  response_body_limit_bytes: 262144,
  response_body_limit_action: "reject",
  outbound_threshold: 4,
  excluded_rule_ids: [],
  application_presets: [],
  detection_pack: true,
  scoped_exclusions: [{ rule_ids: [942100], path_prefix: "/search", parameters: ["q"] }],
};

const policySpec = (over = {}) => ({
  name: "Public baseline",
  description: "Shared protection for public applications",
  mode: "observe",
  flood_enabled: true,
  bot_enabled: true,
  block_empty_user_agent: false,
  requests_per_second: 20,
  burst: 60,
  site_requests_per_second: 200,
  site_burst: 600,
  endpoint_rates: [{ path_pattern: "/login", requests_per_second: 5, burst: 9 }],
  bot_challenge: {
    enabled: true,
    score_threshold: 65,
    clearance_minutes: 30,
    risk_requests_per_second: 30,
    risk_burst: 90,
    verified_crawler_mode: "signal",
  },
  managed_signatures: { ...managed },
  network_access: {
    block_addresses: { object_ids: [], group_ids: [] },
    allow_addresses: { object_ids: [1], group_ids: [] },
    block_cidrs: ["198.51.100.0/24"],
    allow_cidrs: [],
    allow_scope: "geo",
    geo_mode: "block",
    geo_strategy: "block_selected",
    countries: ["US"],
    unknown_country: "allow",
  },
  community_mitigations: {
    enabled: true,
    update_mode: "follow",
    mode: "inherit",
    rules: [],
  },
  groups: [{ name: "Legacy export guard", path_prefix: "/legacy", methods: ["GET", "POST"], rules: [] }],
  ...over,
});

const policies = [
  {
    id: 1,
    revision: 3,
    built_in: true,
    built_in_key: "baseline-protection-observe",
    spec: policySpec({ name: "Baseline protection (Observe)", mode: "observe", description: "Included OWASP CRS request protection in Observe mode" }),
    applications: [
      { site_id: 1, source_cidrs: [], priority: 10000 },
      { site_id: 5, source_cidrs: [], priority: 10000 },
    ],
  },
  {
    id: 2,
    revision: 5,
    spec: policySpec({
      name: "Public baseline",
      mode: "block",
      managed_signatures: { ...managed, mode: "block" },
      community_mitigations: {
        enabled: true,
        update_mode: "follow",
        mode: "inherit",
        rules: [{ rule_id: 101, spec: { name: "NoSQL operator guard" }, feed: { revision: 2, digest: "b".repeat(64), pack: "community" } }],
      },
    }),
    applications: [
      { site_id: 2, source_cidrs: [], priority: 10000 },
      { site_id: 1, source_cidrs: ["10.0.0.0/8"], priority: 100 },
    ],
  },
  {
    id: 3,
    revision: 1,
    spec: policySpec({ name: "API edge", mode: "block", managed_signatures: { ...managed, allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE"] } }),
    applications: [],
  },
];

const protectionStatus = (state, reason, scopes) => ({
  state,
  reason,
  scopes: scopes || [
    {
      addresses: [],
      level: state === "off" ? "unprotected" : state === "partial" ? "watching" : state,
      reason,
      policies: [],
    },
  ],
});
const local = {
  mode: "off",
  bot_mode: "off",
  requests_per_second: 20,
  burst: 60,
  site_requests_per_second: 1000,
  site_burst: 2000,
  block_empty_user_agent: false,
  trusted_proxies: [],
  trusted_addresses: { object_ids: [], group_ids: [] },
  flood_exempt_cidrs: [],
  bot_exempt_cidrs: [],
  flood_exempt_addresses: { object_ids: [], group_ids: [] },
  bot_exempt_addresses: { object_ids: [], group_ids: [] },
  client_ip_header: "x-forwarded-for",
};

const sites = [
  {
    id: 1,
    name: "Customer portal",
    hostnames: ["customer.example.com"],
    upstream: "http://192.0.2.10:8080",
    enabled: true,
    certificate_id: 1,
    preserve_host: true,
    redirect_https: true,
    protection: local,
    traffic_profile: "web",
    protection_status: protectionStatus("partial", "Some clients block attacks; others only record matches.", [
      { addresses: [], level: "watching", reason: "Request inspection is in Observe mode.", policies: [{ id: 1, name: "Baseline protection (Observe)", revision: 3, mode: "observe", priority: 10000 }] },
      { addresses: ["10.0.0.0/8"], level: "protected", reason: "Request inspection blocks attacks.", policies: [{ id: 2, name: "Public baseline", revision: 5, mode: "block", priority: 100 }] },
    ]),
  },
  {
    id: 2,
    name: "Billing API",
    hostnames: ["billing.example.com"],
    upstream: "http://192.0.2.11:8080",
    enabled: true,
    certificate_id: 1,
    preserve_host: true,
    redirect_https: true,
    protection: local,
    traffic_profile: "api",
    protection_status: protectionStatus("protected", "Request inspection blocks attacks for every client.", [
      { addresses: [], level: "protected", reason: "Request inspection blocks attacks.", policies: [{ id: 2, name: "Public baseline", revision: 5, mode: "block", priority: 10000 }] },
    ]),
  },
  {
    id: 3,
    name: "New application",
    hostnames: ["new.example.com"],
    upstream: "http://192.0.2.12:8080",
    enabled: true,
    certificate_id: null,
    preserve_host: true,
    redirect_https: false,
    protection: local,
    traffic_profile: "web",
    protection_status: protectionStatus("unprotected", "No policy is assigned; rate limits and bot checks do not inspect requests."),
  },
  {
    id: 4,
    name: "Paused workspace",
    hostnames: ["paused.example.com"],
    upstream: "http://192.0.2.13:8080",
    enabled: false,
    certificate_id: 1,
    preserve_host: true,
    redirect_https: true,
    protection: local,
    traffic_profile: "web",
    protection_status: protectionStatus("off", "Application is disabled."),
  },
  {
    id: 5,
    name: "Legacy console",
    hostnames: ["legacy.example.com"],
    upstream: "http://192.0.2.14:8080",
    enabled: true,
    certificate_id: 2,
    preserve_host: true,
    redirect_https: true,
    protection: local,
    traffic_profile: "web",
    upstream_problem: "Upstream returned HTTP 502 on the last check.",
    protection_status: protectionStatus("watching", "Request inspection records matches and allows traffic for every client.", [
      { addresses: [], level: "watching", reason: "Request inspection is in Observe mode.", policies: [{ id: 1, name: "Baseline protection (Observe)", revision: 3, mode: "observe", priority: 10000 }] },
    ]),
  },
];

const protectionTotals = () => {
  const totals = { protected: 0, watching: 0, partial: 0, unprotected: 0, off: 0 };
  for (const site of sites) totals[site.protection_status.state]++;
  return totals;
};

const certificates = [
  {
    id: 1,
    name: "Public applications TLS",
    validity: "valid",
    not_before: "2026-12-01T00:00:00Z",
    not_after: "2027-03-01T00:00:00Z",
    domains: ["customer.example.com", "billing.example.com"],
    origin: "acme",
    challenge_type: "dns-01",
    renew_before_days: null,
    assigned_sites: [{ id: 1, name: "Customer portal" }, { id: 2, name: "Billing API" }],
    pending_dns_cleanup: false,
  },
  {
    id: 2,
    name: "Legacy console TLS",
    validity: "expired",
    not_before: "2024-01-01T00:00:00Z",
    not_after: "2026-01-01T00:00:00Z",
    domains: ["legacy.example.com"],
    origin: "upload",
    assigned_sites: [{ id: 5, name: "Legacy console" }],
  },
  {
    id: 3,
    name: "Edge wildcard",
    validity: "valid",
    not_before: "2026-11-15T00:00:00Z",
    not_after: "2027-02-15T00:00:00Z",
    domains: ["*.example.com"],
    origin: "acme",
    challenge_type: "dns-01",
    renew_before_days: 21,
    assigned_sites: [],
    pending_dns_cleanup: false,
  },
];

const rulesFixture = [
  { id: 942100, name: "SQL Injection Attack Detected via libinjection", category: "SQLi", severity: "CRITICAL", phase: 2, paranoia_level: 1, scope: "request", selectable: true, tags: ["attack-sqli", "paranoia-level-1"], source: "REQUEST-942-APPLICATION-ATTACK-SQLI.conf" },
  { id: 942190, name: "Detects MSSQL code execution and information gathering attempts", category: "SQLi", severity: "CRITICAL", phase: 2, paranoia_level: 2, scope: "request", selectable: true, tags: ["attack-sqli", "paranoia-level-2"], source: "REQUEST-942-APPLICATION-ATTACK-SQLI.conf" },
  { id: 942320, name: "Detects MySQL and PostgreSQL stored procedure/function injections", category: "SQLi", severity: "CRITICAL", phase: 2, paranoia_level: 2, scope: "request", selectable: true, tags: ["attack-sqli"], source: "REQUEST-942-APPLICATION-ATTACK-SQLI.conf" },
  { id: 941100, name: "XSS Attack Detected via libinjection", category: "XSS", severity: "CRITICAL", phase: 2, paranoia_level: 1, scope: "request", selectable: true, tags: ["attack-xss"], source: "REQUEST-941-APPLICATION-ATTACK-XSS.conf" },
  { id: 941160, name: "NoScript XSS InjectionChecker: HTML Injection", category: "XSS", severity: "CRITICAL", phase: 2, paranoia_level: 1, scope: "request", selectable: true, tags: ["attack-xss"], source: "REQUEST-941-APPLICATION-ATTACK-XSS.conf" },
  { id: 930100, name: "Path Traversal Attack (/../)", category: "LFI", severity: "CRITICAL", phase: 2, paranoia_level: 1, scope: "request", selectable: true, tags: ["attack-lfi"], source: "REQUEST-930-APPLICATION-ATTACK-LFI.conf" },
  { id: 932100, name: "Remote Command Execution: Unix Command Injection", category: "RCE", severity: "CRITICAL", phase: 2, paranoia_level: 1, scope: "request", selectable: true, tags: ["attack-rce"], source: "REQUEST-932-APPLICATION-ATTACK-RCE.conf" },
  { id: 920420, name: "Request content type is not allowed by policy", category: "Protocol", severity: "CRITICAL", phase: 1, paranoia_level: 1, scope: "request", selectable: true, tags: ["attack-protocol"], source: "REQUEST-920-PROTOCOL-ENFORCEMENT.conf" },
  { id: 949110, name: "Inbound Anomaly Score Exceeded", category: "Scoring", severity: "CRITICAL", phase: 2, paranoia_level: 1, scope: "setup", selectable: false, tags: [], source: "RESPONSE-949-ANOMALY-SCORING.conf" },
  { id: 980130, name: "Response header injection check", category: "Response", severity: "WARNING", phase: 4, paranoia_level: 1, scope: "response", selectable: true, tags: ["response"], source: "RESPONSE-980-CORRELATION.conf" },
];
for (let i = 0; i < 40; i++) {
  rulesFixture.push({
    id: 950000 + i,
    name: `Fixture detector ${i + 1}`,
    category: ["SQLi", "XSS", "LFI", "RCE", "Protocol"][i % 5],
    severity: i % 4 === 0 ? "CRITICAL" : "WARNING",
    phase: 2,
    paranoia_level: (i % 4) + 1,
    scope: "request",
    selectable: true,
    tags: ["fixture", `group-${i % 3}`],
    source: "fixture.conf",
  });
}

const communityRule = (id, name, cves, technology) => ({
  id,
  official: true,
  revision: 2,
  pack: "community",
  cves,
  spec: { name, all: [{ field: "path", op: "prefix", value: "/legacy" }] },
  metadata: {
    affected_versions: "Affected product 1.x–2.x",
    technology,
    coverage: "Matches the documented request pattern for this CVE.",
    limitations: "Partial mitigation; does not replace a vendor fix.",
    false_positive_risk: "Review requests that legitimately contain this pattern.",
    references: ["https://example.com/advisory"],
  },
});
const ruleCatalog = [
  communityRule(101, "NoSQL operator request guard", ["CVE-2026-0001"], ["nodejs"]),
  communityRule(102, "LDAP filter injection request guard", ["CVE-2026-0002"], ["java"]),
  communityRule(103, "PHP multipart upload guard", ["CVE-2026-0003"], ["php"]),
  communityRule(104, "Node.js Brotli request guard", ["CVE-2026-111497"], ["nodejs"]),
  communityRule(105, "Endpoint containment guard", ["CVE-2026-0005"], ["php"]),
  communityRule(106, "Template injection request guard", ["CVE-2026-0006"], ["java"]),
];

const feedItems = [
  { entry_id: "nosql-operator-guard", revision: 2, available: true, pending: false, rule_id: 11, spec: { name: "NoSQL operator request guard" }, metadata: { cves: ["CVE-2026-0001"], description: "Blocks NoSQL operator payloads in request values.", false_positive_risk: "Low; may match code samples or API filters.", affected_versions: "Node applications using query operators", coverage: "Documented operator patterns only.", limitations: "Partial mitigation; not a parser.", references: ["https://example.com/advisory"] }, policies: [{ id: 2, name: "Public baseline", revision: 5, update_available: false }] },
  { entry_id: "ldap-filter-guard", revision: 3, available: true, pending: false, rule_id: 12, spec: { name: "LDAP filter injection request guard" }, metadata: { cves: ["CVE-2026-0002"], description: "Detects LDAP filter injection through request parameters.", false_positive_risk: "Medium; directory search text can resemble filters.", affected_versions: "Java directory integrations", coverage: "Common filter operators.", limitations: "Does not inspect custom encodings.", references: ["https://example.com/advisory"] }, policies: [{ id: 2, name: "Public baseline", revision: 5, update_available: false }] },
  { entry_id: "php-multipart-guard", revision: 1, available: true, pending: false, rule_id: 13, spec: { name: "PHP multipart upload guard" }, metadata: { cves: ["CVE-2026-0003"], description: "Applies a technology-scoped multipart delivery constraint.", false_positive_risk: "High for upload-heavy PHP applications.", affected_versions: "PHP 8.x", coverage: "Technology-scoped; observes until php is listed.", limitations: "Rejects some legitimate multipart requests.", references: ["https://example.com/advisory"] }, policies: [{ id: 2, name: "Public baseline", revision: 4, update_available: true }] },
  { entry_id: "node-brotli-request-guard", revision: 2, available: true, pending: false, rule_id: 14, spec: { name: "Node.js Brotli request guard" }, metadata: { cves: ["CVE-2026-111497"], description: "Matches declared Brotli uploads.", false_positive_risk: "Matches legitimate Brotli uploads; technology-scoped.", affected_versions: ".NET and Node.js", coverage: "Declared Content-Encoding: br only.", limitations: "Does not identify exploit bytes.", references: ["https://example.com/advisory"] }, policies: [] },
  { entry_id: "template-injection-guard", revision: 1, available: true, pending: false, rule_id: 15, spec: { name: "Template injection request guard" }, metadata: { cves: ["CVE-2026-0006"], description: "Detects common template expression injection forms.", false_positive_risk: "Low to medium; templates in posts may match.", affected_versions: "Server-side template engines", coverage: "Documented expression syntax.", limitations: "Not every engine syntax.", references: ["https://example.com/advisory"] }, policies: [] },
  { entry_id: "retired-example-guard", revision: 1, available: false, pending: false, rule_id: 16, spec: { name: "Retired example guard" }, metadata: { cves: ["CVE-2025-9999"], description: "Removed from the current release.", false_positive_risk: "n/a", affected_versions: "n/a", coverage: "n/a", limitations: "Retired.", references: [] }, policies: [] },
];

const blockedRow = {
  id: 31,
  at: NOW,
  site_id: 1,
  method: "POST",
  status: 403,
  duration_ms: 6,
  peer: "203.0.113.44",
  blocked: true,
  request_id: "req-31",
  path: "/search",
  country: "BR",
  region_name: "São Paulo",
  policy_id: 2,
  policy_name: "Public baseline",
  policy_revision: 5,
  response_source: "waf",
  client_fingerprint: "fp-2a91",
  client_objects: ["Office VPN"],
  signals: ["managed_signature"],
  managed_signatures: { set_id: "crs-fixture", version: "4.30.0", mode: "block", rule_ids: [942100, 942320], matched_count: 2, inspection: "complete" },
  bot: { decision: "challenge", score: 82, threshold: 65, reasons: ["missing_accept_header", "html_headless"] },
  network_access: { decision: "allow", mode: "policy", geo_checked: false },
  rule_results: [{ rule_id: "crs:942100", message: "SQL Injection Attack Detected via libinjection", action: "block", result: "matched" }],
};
const allowedRow = (id, over = {}) => ({
  id,
  at: NOW,
  site_id: 1,
  method: "GET",
  status: 200,
  duration_ms: 12,
  peer: "198.51.100.7",
  blocked: false,
  request_id: "req-" + id,
  path: "/index.html",
  response_source: "upstream",
  rule_results: [],
  signals: [],
  ...over,
});
const accessRows = [
  blockedRow,
  allowedRow(32, { site_id: 2, peer: "192.0.2.9", path: "/v1/charge", country: "US", method: "POST" }),
  allowedRow(33, { status: 429, blocked: true, path: "/login", peer: "203.0.113.9", country: "DE", signals: ["flood"], rule_results: [{ rule_id: "flood", message: "Client rate exceeded", action: "block" }] }),
  allowedRow(34, { status: 502, path: "/api/export", country: "FR" }),
];
const detail = {
  event: { ...blockedRow, protection_exemptions: [] },
  custom_rules: [
    { rule_id: 44, name: "Block /legacy/export", action: "block", result: "not_matched", group: "Legacy export guard", definition_source: "current_library", definition: { match: { path: "/legacy/export" } } },
  ],
  managed_rules: rulesFixture.slice(0, 7),
  application: { name: "Customer portal", current_hostnames: ["customer.example.com"] },
  managed_metadata: "available",
  evidence: {
    content_type: "application/x-www-form-urlencoded",
    body_length: 34,
    facts: {
      "form:q": { state: "captured", values: ["' OR 1=1--"] },
      "query:debug": { state: "captured", values: ["1"] },
      "user-agent": { state: "captured", values: ["python-requests/2.32"] },
    },
  },
  evidence_state: "captured",
  evidence_expires_at: "2026-12-29T15:00:00Z",
  policy_snapshot: null,
};

const dashboardReport = {
  minutes: 15,
  site_id: 0,
  connections: 34,
  inflight: 3,
  reporting_replicas: 2,
  geo_updated_at: NOW,
  dropped_logs: 0,
  at: NOW,
  totals: { requests: 18432, blocked: 96, flagged: 210, exempt: 4, errors: 12, rps: 20.4, clients: 2811, mean_duration_ms: 18 },
  series: Array.from({ length: 90 }, (_, i) => ({ at: new Date(Date.parse(NOW) - (89 - i) * 10000).toISOString(), requests: 180 + Math.round(40 * Math.sin(i / 7)), blocked: i % 9 === 0 ? 4 : 1 })),
  countries: [
    { country: "US", requests: 9200, blocked: 41 },
    { country: "DE", requests: 4100, blocked: 12 },
    { country: "BR", requests: 1900, blocked: 9 },
  ],
  statuses: [{ status: 200, requests: 18120 }, { status: 403, requests: 91 }, { status: 429, requests: 5 }, { status: 502, requests: 6 }],
  response_statuses: [
    { site_id: 1, site_name: "Customer portal", hostnames: ["customer.example.com"], response_source: "upstream", status: 200, requests: 8800 },
    { site_id: 1, site_name: "Customer portal", hostnames: ["customer.example.com"], response_source: "waf", status: 403, requests: 80 },
    { site_id: 2, site_name: "Billing API", hostnames: ["billing.example.com"], response_source: "upstream", status: 200, requests: 4100 },
  ],
  signals: [{ signal: "flood", requests: 5 }, { signal: "bot", requests: 41 }],
  recent: accessRows,
  systems: [
    { id: "aegis-1", cpu_percent: 22.5, cpu_cores: 8, memory_bytes: 512 * 1048576, memory_limit_bytes: 2 * 1073741824, source: "cgroup" },
    { id: "aegis-2", cpu_percent: 18.1, cpu_cores: 8, memory_bytes: 480 * 1048576, memory_limit_bytes: 2 * 1073741824, source: "cgroup" },
  ],
  protection_totals: protectionTotals(),
  application_statuses: sites.map((s) => ({ site_id: s.id, name: s.name, protection_status: s.protection_status })),
};

const alertsFixture = [
  { id: 2, rule_id: 1, at: NOW, kind: "blocked_volume", site_id: 1, title: "Blocked request volume on Customer portal", details: "96 blocked requests in the last 15 minutes.", count: 96, window_start: "2026-12-25T14:45:00Z", window_end: NOW, acknowledged_at: null, acknowledged_by: "" },
  { id: 1, rule_id: 1, at: "2026-12-25T12:10:00Z", kind: "certificate_expiry", site_id: 5, title: "Certificate Legacy console TLS is expired", count: 1, window_start: "2026-12-25T12:00:00Z", window_end: "2026-12-25T12:10:00Z", acknowledged_at: "2026-12-25T12:30:00Z", acknowledged_by: "operator" },
];

const liveSpread = (total, length) => {
  const out = Array(length).fill(0);
  if (!length) return out;
  const base = Math.floor(total / length);
  let rest = total - base * length;
  for (let i = 0; i < length; i++) {
    out[i] = base + (rest > 0 ? 1 : 0);
    if (rest > 0) rest--;
  }
  return out;
};

const liveCurve = (total, length, mode) => {
  if (!length) return [];
  const weights = Array.from({ length }, (_, i) => {
    const t = length === 1 ? 1 : i / (length - 1);
    if (mode === "rising") return 0.2 + t * t * 3.8;
    if (mode === "falling") return 2.4 - t * 1.8;
    return 1;
  });
  const weightSum = weights.reduce((a, b) => a + b, 0);
  const out = weights.map((w) => Math.floor((total * w) / weightSum));
  let rest = total - out.reduce((a, b) => a + b, 0);
  for (let i = 0; i < length && rest > 0; i++, rest--) out[length - 1 - i] += 1;
  return out;
};

// The Live page sample: one 30-minute window with last-minute counts derived
// from the same requests, so every tile, row, list, chart and log entry agrees.
const liveFixture = {
  idle: [{ site_id: 4, name: "Paused workspace" }],
  apps: [
    {
      site_id: 1,
      name: "Customer portal",
      status: "under_attack",
      usual: 2,
      internet: { requests: 79, allowed: 7, blocked: 71, observed: 1 },
      lan: { requests: 2, allowed: 2, blocked: 0, observed: 0 },
      minute: {
        internet: { requests: 32, allowed: 5, blocked: 26, observed: 1 },
        lan: { requests: 1, allowed: 1, blocked: 0, observed: 0 },
      },
    },
    {
      site_id: 2,
      name: "Billing API",
      status: "above_usual",
      usual: 2,
      internet: { requests: 33, allowed: 9, blocked: 24, observed: 0 },
      lan: { requests: 0, allowed: 0, blocked: 0, observed: 0 },
      minute: {
        internet: { requests: 15, allowed: 4, blocked: 11, observed: 0 },
        lan: { requests: 0, allowed: 0, blocked: 0, observed: 0 },
      },
    },
    {
      site_id: 3,
      name: "New application",
      status: "normal",
      usual: 1,
      internet: { requests: 350, allowed: 350, blocked: 0, observed: 0 },
      lan: { requests: 612, allowed: 610, blocked: 2, observed: 0 },
      minute: {
        internet: { requests: 0, allowed: 0, blocked: 0, observed: 0 },
        lan: { requests: 3, allowed: 3, blocked: 0, observed: 0 },
      },
    },
    {
      site_id: 5,
      name: "Legacy console",
      status: "normal",
      usual: 1,
      internet: { requests: 3, allowed: 3, blocked: 0, observed: 0 },
      lan: { requests: 9, allowed: 9, blocked: 0, observed: 0 },
      minute: {
        internet: { requests: 0, allowed: 0, blocked: 0, observed: 0 },
        lan: { requests: 1, allowed: 1, blocked: 0, observed: 0 },
      },
    },
  ],
  countries: [
    { country: "US", name: "United States of America", allowed: 255, blocked: 8, observed: 0, map_point: { latitude: 40, longitude: -100 } },
    { country: "DE", name: "Germany", allowed: 90, blocked: 25, observed: 0, map_point: { latitude: 51, longitude: 10.4 } },
    { country: "NL", name: "Netherlands", allowed: 18, blocked: 52, observed: 1, map_point: { latitude: 52.1, longitude: 5.1 } },
    { country: "FR", name: "France", allowed: 6, blocked: 10, observed: 0, map_point: { latitude: 48.85, longitude: 2.35 } },
  ],
  minuteCountries: [
    { country: "NL", name: "Netherlands", allowed: 1, blocked: 26, observed: 1, map_point: { latitude: 52.1, longitude: 5.1 } },
    { country: "DE", name: "Germany", allowed: 1, blocked: 11, observed: 0, map_point: { latitude: 51, longitude: 10.4 } },
    { country: "US", name: "United States of America", allowed: 7, blocked: 0, observed: 0, map_point: { latitude: 40, longitude: -100 } },
  ],
  // Stopped addresses with the country each one geolocates to, so the list can
  // be checked against the countries and the network total it comes from. Both
  // lists are in server order (blocked count, then address); the minute list is
  // the last minute of the same addresses.
  stoppedAddresses: [
    { address: "203.0.113.42", country: "NL", lan: false, blocked: 34, observed: 1 },
    { address: "203.0.113.17", country: "DE", lan: false, blocked: 19, observed: 0 },
    { address: "203.0.113.9", country: "NL", lan: false, blocked: 12, observed: 0 },
    { address: "203.0.113.77", country: "FR", lan: false, blocked: 10, observed: 0 },
    { address: "198.51.100.24", country: "US", lan: false, blocked: 8, observed: 0 },
    { address: "203.0.113.30", country: "DE", lan: false, blocked: 6, observed: 0 },
    { address: "203.0.113.61", country: "NL", lan: false, blocked: 6, observed: 0 },
    { address: "192.168.50.54", country: "", lan: true, blocked: 2, observed: 0 },
  ],
  minuteStoppedAddresses: [
    { address: "203.0.113.42", country: "NL", lan: false, blocked: 20, observed: 1 },
    { address: "203.0.113.17", country: "DE", lan: false, blocked: 9, observed: 0 },
    { address: "203.0.113.9", country: "NL", lan: false, blocked: 4, observed: 0 },
    { address: "203.0.113.30", country: "DE", lan: false, blocked: 2, observed: 0 },
    { address: "203.0.113.61", country: "NL", lan: false, blocked: 2, observed: 0 },
  ],
};

// Each event in the last-minute log: the blocked rows are Aegis refusals,
// login guessing comes from the application sign-in gate with no matched rule
// id, and scanner probes record the real CRS scanner rule 913100.
const liveEvents = [
  { id: 999, ago: 3, site_id: 1, method: "POST", status: 403, blocked: true, peer: "203.0.113.42", country: "NL", path_class: "/login", kind: "login_guessing", kind_name: "Login guessing", rule_ids: [], result: "blocked", observed: false, response_source: "waf", source_network: "internet" },
  { id: 998, ago: 9, site_id: 2, method: "GET", status: 403, blocked: true, peer: "203.0.113.17", country: "DE", path_class: "/admin", kind: "scanner_probes", kind_name: "Scanner probes", rule_ids: ["913100"], result: "blocked", observed: false, response_source: "waf", source_network: "internet" },
  { id: 997, ago: 15, site_id: 1, method: "POST", status: 403, blocked: true, peer: "203.0.113.42", country: "NL", path_class: "/login", kind: "login_guessing", kind_name: "Login guessing", rule_ids: [], result: "blocked", observed: false, response_source: "waf", source_network: "internet" },
  { id: 996, ago: 21, site_id: 1, method: "GET", status: 200, blocked: false, peer: "203.0.113.42", country: "NL", path_class: "/", kind: "", kind_name: "", rule_ids: [], result: "allowed", observed: false, response_source: "upstream", source_network: "internet" },
  { id: 995, ago: 27, site_id: 1, method: "GET", status: 200, blocked: false, peer: "203.0.113.42", country: "NL", path_class: "/server-status", kind: "scanner_probes", kind_name: "Scanner probes", rule_ids: ["913100"], result: "observed", observed: true, response_source: "upstream", source_network: "internet" },
  { id: 994, ago: 33, site_id: 2, method: "GET", status: 403, blocked: true, peer: "203.0.113.17", country: "DE", path_class: "/.env", kind: "scanner_probes", kind_name: "Scanner probes", rule_ids: ["913100"], result: "blocked", observed: false, response_source: "waf", source_network: "internet" },
  { id: 993, ago: 39, site_id: 1, method: "POST", status: 403, blocked: true, peer: "203.0.113.42", country: "NL", path_class: "/login", kind: "login_guessing", kind_name: "Login guessing", rule_ids: [], result: "blocked", observed: false, response_source: "waf", source_network: "internet" },
  { id: 992, ago: 45, site_id: 3, method: "GET", status: 200, blocked: false, peer: "192.168.50.54", country: "US", path_class: "/", kind: "", kind_name: "", rule_ids: [], result: "allowed", observed: false, response_source: "upstream", source_network: "lan" },
  { id: 991, ago: 51, site_id: 2, method: "GET", status: 403, blocked: true, peer: "203.0.113.17", country: "DE", path_class: "/wp-login.php", kind: "scanner_probes", kind_name: "Scanner probes", rule_ids: ["913100"], result: "blocked", observed: false, response_source: "waf", source_network: "internet" },
  { id: 990, ago: 57, site_id: 1, method: "POST", status: 403, blocked: true, peer: "203.0.113.42", country: "NL", path_class: "/login", kind: "login_guessing", kind_name: "Login guessing", rule_ids: [], result: "blocked", observed: false, response_source: "waf", source_network: "internet" },
].map((event) => {
  const site = sites.find((s) => s.id === event.site_id);
  const lan = event.source_network === "lan";
  const point = lan ? undefined : liveFixture.countries.find((c) => c.country === event.country)?.map_point;
  return {
    ...event,
    at: new Date(Date.parse(NOW) - event.ago * 1000).toISOString(),
    site_name: site?.name || "No matching application",
    region_code: "",
    region_name: "",
    client_objects: lan ? ["Office laptop"] : event.peer.startsWith("203.0.113.") ? ["Remote team"] : [],
    location_source: lan ? "local_unlocated" : "geoip",
    map_point: point,
  };
});

function liveAppTrends(app) {
  const minuteInternet = app.minute.internet;
  const minuteLan = app.minute.lan;
  const minuteBlocked = minuteInternet.blocked + minuteLan.blocked;
  const minuteLanBlocked = minuteLan.blocked;
  const minuteObserved = minuteInternet.observed + minuteLan.observed;
  const minuteRequests = minuteInternet.requests + minuteLan.requests;
  const windowBlocked = app.internet.blocked + app.lan.blocked;
  const headBlocked =
    app.site_id === 3
      ? Array.from({ length: 29 }, (_, i) => ([9, 18].includes(i) ? 1 : 0))
      : liveCurve(windowBlocked - minuteBlocked, 29, "flat");
  const headLanBlocked =
    app.site_id === 3
      ? headBlocked.slice()
      : Array(29).fill(0);
  const headAllowedInternet = liveCurve(app.internet.allowed - minuteInternet.allowed, 29, app.site_id === 1 ? "falling" : "flat");
  const headObservedInternet = liveSpread(app.internet.observed - minuteInternet.observed, 29);
  const headAllowedLan = liveCurve(app.lan.allowed - minuteLan.allowed, 29, "flat");
  const headRequests = headBlocked.map((value, i) => value + headAllowedInternet[i] + headObservedInternet[i] + headAllowedLan[i]);
  const sum = (list) => list.reduce((a, b) => a + b, 0);
  const total = {
    requests: app.internet.requests + app.lan.requests,
    allowed: app.internet.allowed + app.lan.allowed,
    blocked: windowBlocked,
    observed: app.internet.observed + app.lan.observed,
    lanBlocked: app.lan.blocked,
  };
  if (sum(headBlocked) + minuteBlocked !== total.blocked) throw new Error(`live app ${app.name} blocked trend disagrees`);
  if (sum(headLanBlocked) + minuteLanBlocked !== total.lanBlocked) throw new Error(`live app ${app.name} LAN blocked trend disagrees`);
  if (sum(headAllowedInternet) + minuteInternet.allowed !== app.internet.allowed) throw new Error(`live app ${app.name} internet allowed trend disagrees`);
  if (sum(headObservedInternet) + minuteObserved !== total.observed) throw new Error(`live app ${app.name} observed trend disagrees`);
  if (sum(headAllowedLan) + minuteLan.allowed !== app.lan.allowed) throw new Error(`live app ${app.name} LAN allowed trend disagrees`);
  if (sum(headRequests) + minuteRequests !== total.requests) throw new Error(`live app ${app.name} request trend disagrees`);
  const trendBlocked = [...headBlocked, minuteBlocked];
  const trendRequests = [...headRequests, minuteRequests];
  for (let i = 0; i < 30; i++) {
    if (trendBlocked[i] > trendRequests[i]) throw new Error(`live app ${app.name} trend has more blocked than requests`);
  }
  return {
    trend_blocked: trendBlocked,
    trend_lan_blocked: [...headLanBlocked, minuteLanBlocked],
    trend_requests: trendRequests,
  };
}

function liveAppItem(app, minute, trends) {
  const part = minute ? app.minute : { internet: app.internet, lan: app.lan };
  const internet = { ...part.internet };
  const lan = { ...part.lan };
  const requests = internet.requests + lan.requests;
  const allowed = internet.allowed + lan.allowed;
  const blocked = internet.blocked + lan.blocked;
  const observed = internet.observed + lan.observed;
  if (requests !== allowed + blocked + observed) throw new Error(`live app ${app.name} counts disagree`);
  return {
    site_id: app.site_id,
    name: app.name,
    status: app.status,
    usual: app.usual,
    requests,
    allowed,
    blocked,
    observed,
    internet,
    lan,
    ...trends,
  };
}

function liveTotals(items) {
  const sum = (list, key) => list.reduce((total, item) => total + (key ? item[key] || 0 : item || 0), 0);
  const totals = {
    requests: sum(items, "requests"),
    allowed: sum(items, "allowed"),
    blocked: sum(items, "blocked"),
    observed: sum(items, "observed"),
    internet: {
      requests: sum(items.map((item) => item.internet), "requests"),
      allowed: sum(items.map((item) => item.internet), "allowed"),
      blocked: sum(items.map((item) => item.internet), "blocked"),
      observed: sum(items.map((item) => item.internet), "observed"),
    },
    lan: {
      requests: sum(items.map((item) => item.lan), "requests"),
      allowed: sum(items.map((item) => item.lan), "allowed"),
      blocked: sum(items.map((item) => item.lan), "blocked"),
      observed: sum(items.map((item) => item.lan), "observed"),
    },
  };
  for (const key of ["requests", "allowed", "blocked", "observed"]) {
    if (totals.internet[key] + totals.lan[key] !== totals[key]) throw new Error(`live summary fixture disagrees on ${key}`);
  }
  return totals;
}

// 60 half-minute bars for the 30-minute chart. The last two bars are the
// last minute and match the tiles: 52 requests, 37 blocked, 14 allowed and 1
// watched only; the blocked bars rise sharply into that last minute.
function liveWindowTimeline(totals) {
  const allowedLast = [8, 6];
  const blockedLast = [17, 20];
  const observedLast = [0, 1];
  const allowed = [...liveCurve(totals.allowed - 14, 58, "falling"), ...allowedLast];
  const blocked = [...liveCurve(totals.blocked - 37, 58, "rising"), ...blockedLast];
  const observed = [...liveSpread(totals.observed - 1, 58), ...observedLast];
  const sum = (list) => list.reduce((a, b) => a + b, 0);
  const tail = (list) => list.slice(-2).reduce((a, b) => a + b, 0);
  if (allowed.length !== 60 || blocked.length !== 60 || observed.length !== 60) throw new Error("live timeline must have 60 steps");
  if (sum(allowed) !== totals.allowed || sum(blocked) !== totals.blocked || sum(observed) !== totals.observed)
    throw new Error("live summary fixture timeline disagrees with totals");
  if (tail(allowed) !== 14 || tail(blocked) !== 37 || tail(observed) !== 1)
    throw new Error("live summary fixture last minute disagrees with the tiles");
  return { allowed, blocked, observed };
}

// Only the Remote team address object (203.0.113.0/24) holds a stopped
// address in this sample.
const liveAddressNames = (address) => (address.startsWith("203.0.113.") ? ["Remote team"] : []);

const liveAddressSum = (list, key) => list.reduce((total, item) => total + (item[key] || 0), 0);

// liveStoppedAddress turns one fixture entry into the response shape; the
// country stays in the fixture only.
function liveStoppedAddress(entry) {
  return {
    address: entry.address,
    names: liveAddressNames(entry.address),
    lan: entry.lan,
    blocked: entry.blocked,
    observed: entry.observed,
  };
}

// checkLiveStopped requires the stopped addresses to partition the blocked and
// observed counts they come from: each internet address counts under its
// country, and the local-network addresses count under the network total.
function checkLiveStopped(entries, countries, lan, label) {
  for (const entry of entries) {
    if (!entry.lan && !countries.some((country) => country.country === entry.country))
      throw new Error(`live ${label} stopped address ${entry.address} is not in a listed country`);
  }
  for (const country of countries) {
    const own = entries.filter((entry) => !entry.lan && entry.country === country.country);
    if (liveAddressSum(own, "blocked") !== country.blocked || liveAddressSum(own, "observed") !== country.observed)
      throw new Error(`live ${label} stopped addresses disagree with ${country.name}`);
  }
  const local = entries.filter((entry) => entry.lan);
  if (liveAddressSum(local, "blocked") !== lan.blocked || liveAddressSum(local, "observed") !== lan.observed)
    throw new Error(`live ${label} stopped addresses disagree with the network total`);
}

// checkLiveMinuteStopped requires every last-minute address to be one of the
// window's addresses with no larger count.
function checkLiveMinuteStopped(minute, window) {
  for (const entry of minute) {
    const whole = window.find((item) => item.address === entry.address);
    if (!whole || whole.country !== entry.country || whole.lan !== entry.lan)
      throw new Error(`live minute stopped address ${entry.address} is missing from the window sample`);
    if (entry.blocked > whole.blocked || entry.observed > whole.observed)
      throw new Error(`live minute stopped address ${entry.address} exceeds its window count`);
  }
}

// livePortalDetail is the open-row breakdown of Customer portal's last minute:
// its Netherlands login-guessing addresses, the two busiest named and the rest
// in the `other` entry the endpoint adds for a remainder.
function livePortalDetail() {
  const portal = liveFixture.apps.find((app) => app.site_id === 1);
  const minute = liveFixture.minuteStoppedAddresses
    .filter((entry) => entry.country === "NL")
    .sort((left, right) => right.blocked - left.blocked || left.address.localeCompare(right.address));
  if (liveAddressSum(minute, "blocked") !== portal.minute.internet.blocked)
    throw new Error("live portal detail disagrees with the minute application count");
  const sources = minute
    .slice(0, 2)
    .map((entry) => ({ address: entry.address, names: liveAddressNames(entry.address), count: entry.blocked }));
  const rest = liveAddressSum(minute.slice(2), "blocked");
  if (rest > 0) sources.push({ other: true, count: rest });
  return {
    site_id: 1,
    at: NOW,
    window_seconds: 60,
    blocked: portal.minute.internet.blocked,
    stopped: portal.minute.internet.blocked,
    lan_blocked: portal.minute.lan.blocked,
    internet_blocked: portal.minute.internet.blocked,
    types: [{ name: "Login guessing", count: portal.minute.internet.blocked }],
    sources,
    recent: [],
  };
}

function liveSummaryFixture(minutes) {
  const appTrends = new Map(liveFixture.apps.map((app) => [app.site_id, liveAppTrends(app)]));
  const windowItems = liveFixture.apps.map((app) => liveAppItem(app, false, appTrends.get(app.site_id)));
  const minuteItems = liveFixture.apps.map((app) => liveAppItem(app, true, appTrends.get(app.site_id)));
  const totals = liveTotals(windowItems);
  const minuteTotals = liveTotals(minuteItems);
  if (totals.requests !== 1088 || totals.allowed !== 990 || totals.blocked !== 97 || totals.observed !== 1)
    throw new Error("live summary fixture window totals changed");
  if (minuteTotals.requests !== 52 || minuteTotals.allowed !== 14 || minuteTotals.blocked !== 37 || minuteTotals.observed !== 1)
    throw new Error("live summary fixture minute totals changed");
  const countries = liveFixture.countries;
  const sum = (list, key) => list.reduce((total, item) => total + item[key], 0);
  if (sum(countries, "allowed") !== totals.internet.allowed || sum(countries, "blocked") !== totals.internet.blocked || sum(countries, "observed") !== totals.internet.observed)
    throw new Error("live summary fixture country counts disagree with internet totals");
  checkLiveStopped(liveFixture.stoppedAddresses, countries, totals.lan, "window");
  const incident = {
    kind: "login_guessing",
    kind_name: "Login guessing",
    level: "attack",
    count: 62,
    per_minute: 26,
    applications: [{ site_id: 1, name: sites[0]?.name || "Cloud" }],
    applications_omitted: 0,
    sources: [{ country: "NL", name: "Netherlands", count: 26 }],
    sources_omitted: 0,
    main_address: { address: "203.0.113.42", names: ["Remote team"], lan: false, blocked: 20 },
    first_seen: "2026-12-25T14:40:00Z",
    last_seen: NOW,
    got_through: 4,
    got_through_observed: 1,
    advice: { code: "strengthen_login", text: "Turn on two-step sign-in for this application if it is off, and consider simulating a longer block on the main address.", operation: "simulate_rule_impact" },
  };
  const secondIncident = {
    kind: "scanner_probes",
    kind_name: "Scanner probes",
    level: "raised",
    count: 35,
    per_minute: 11,
    applications: [{ site_id: 2, name: sites[1]?.name || "API" }],
    applications_omitted: 0,
    sources: [{ country: "DE", name: "Germany", count: 11 }],
    sources_omitted: 0,
    main_address: { address: "203.0.113.17", names: ["Remote team"], lan: false, blocked: 9 },
    first_seen: "2026-12-25T14:41:00Z",
    last_seen: NOW,
    got_through: 0,
    got_through_observed: 0,
    advice: { code: "monitor_scanner", text: "Scanner probes are common on a public address. Keep the applications up to date." },
  };
  if (incident.per_minute + secondIncident.per_minute !== minuteTotals.blocked)
    throw new Error("live summary fixture incidents do not add up to blocked a minute");
  const result = {
    minutes,
    filters: {},
    status: {
      state: "attack",
      code: "under_attack",
      headline: "Login guessing on Customer portal. Aegis is stopping it.",
      message: "26 attempts in the last minute, mostly from Netherlands. 4 requests from the same addresses got in (1 watched only), so check them. 1 other incident to look at.",
      got_through: 4,
      advice: incident.advice,
    },
    incidents: { items: [incident, secondIncident], omitted: 0 },
    totals,
    applications: { items: windowItems, omitted: 0, idle: liveFixture.idle, idle_omitted: 0 },
    sources: {
      gateway: { public_ip: "198.51.100.10", country: "US", region: "Oregon", map_point: { latitude: 44, longitude: -120.5 } },
      countries,
      omitted: 0,
      lan: totals.lan,
      unknown: { requests: 0, allowed: 0, blocked: 0, observed: 0 },
    },
    timeline: {
      step_seconds: 30,
      from: new Date(Date.parse(NOW) - minutes * 60000).toISOString(),
      to: NOW,
      ...liveWindowTimeline(totals),
    },
    top: {
      kinds: [
        { kind: "login_guessing", name: "Login guessing", blocked: 62, observed: 0 },
        { kind: "scanner_probes", name: "Scanner probes", blocked: 35, observed: 1 },
      ],
      kinds_omitted: 0,
      stopped_addresses: liveFixture.stoppedAddresses.map(liveStoppedAddress),
      stopped_addresses_omitted: 0,
      rules: [{ rule_id: 913100, blocked: 35, observed: 1 }],
      rules_omitted: 0,
      countries,
      countries_omitted: 0,
    },
    coverage: {
      at: NOW,
      from: new Date(Date.parse(NOW) - minutes * 60000).toISOString(),
      to: NOW,
      complete: true,
      lost_events: 0,
      lost_by_cause: { queue_full: 0, database_unavailable: 0, crash_recovery: 0 },
      retained_hours: 24,
      retention_limited: false,
      truncated: false,
    },
  };
  if (minutes === 1) return docMinuteSummary(result, minuteItems, minuteTotals);
  return result;
}

// Last-minute answer for the documentation sample: the same requests as the
// last two chart bars, split across four applications, three countries and two
// incidents (login guessing 26 + scanner probes 11 = 37 blocked of 52).
function docMinuteSummary(base, minuteItems, minuteTotals) {
  const countries = liveFixture.minuteCountries;
  const sum = (list, key) => list.reduce((total, item) => total + item[key], 0);
  if (sum(countries, "allowed") !== minuteTotals.internet.allowed || sum(countries, "blocked") !== minuteTotals.internet.blocked || sum(countries, "observed") !== minuteTotals.internet.observed)
    throw new Error("live minute summary countries disagree with internet totals");
  checkLiveStopped(liveFixture.minuteStoppedAddresses, countries, minuteTotals.lan, "minute");
  checkLiveMinuteStopped(liveFixture.minuteStoppedAddresses, liveFixture.stoppedAddresses);
  const minuteIncidents = base.incidents.items.map((item) => ({
    ...item,
    count: item.per_minute,
    first_seen: item.kind === "login_guessing" ? "2026-12-25T14:59:03Z" : "2026-12-25T14:59:09Z",
  }));
  return {
    ...base,
    minutes: 1,
    incidents: { items: minuteIncidents, omitted: 0 },
    totals: minuteTotals,
    applications: { items: minuteItems, omitted: 0, idle: liveFixture.idle, idle_omitted: 0 },
    sources: { ...base.sources, countries, lan: minuteTotals.lan, unknown: { requests: 0, allowed: 0, blocked: 0, observed: 0 } },
    timeline: { step_seconds: 30, from: new Date(Date.parse(NOW) - 60000).toISOString(), to: NOW, allowed: [8, 6], blocked: [17, 20], observed: [0, 1] },
    top: {
      kinds: [
        { kind: "login_guessing", name: "Login guessing", blocked: 26, observed: 0 },
        { kind: "scanner_probes", name: "Scanner probes", blocked: 11, observed: 1 },
      ],
      kinds_omitted: 0,
      stopped_addresses: liveFixture.minuteStoppedAddresses.map(liveStoppedAddress),
      stopped_addresses_omitted: 0,
      rules: [{ rule_id: 913100, blocked: 11, observed: 1 }],
      rules_omitted: 0,
      countries,
      countries_omitted: 0,
    },
    coverage: { ...base.coverage, from: new Date(Date.parse(NOW) - 60000).toISOString() },
  };
}
const challengeHtml = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Verify your request · Aegis WAF</title><style>*{box-sizing:border-box}body{margin:0;background:#10181e;color:#e4edf1;font:16px/1.6 system-ui,sans-serif;min-height:100vh;display:grid;place-items:center;padding:24px}main{max-width:460px;width:100%;padding:32px;border:1px solid #30414b;border-radius:16px;background:#18232b}h1{font-size:25px;margin-top:0}.muted{color:#a3b4be}label{display:block;margin:16px 0 8px}input,button{font:inherit;border-radius:8px;padding:12px;width:100%}input{background:#10181e;color:#fff;border:1px solid #58716d}button{margin-top:16px;background:#78d8bc;color:#10211e;border:0;cursor:pointer;font-weight:650}.secondary{background:transparent;color:#a3b4be;border:1px solid #30414b}img,audio{max-width:100%;display:block;margin:16px auto}small{display:block;margin-top:24px;overflow-wrap:anywhere}a{color:#78d8bc}</style></head><body><main><h1>Verify your request</h1><p role="status">Enter the six digits shown in the image.</p><p class="muted">This request needs a quick check before reaching the application.</p><img src="/challenge-image" width="240" height="80" alt="Six-digit verification image. An audio alternative is available below."><audio controls preload="none" aria-label="Listen to the six verification digits"><source src="/challenge-audio" type="audio/wav"></audio><form action="/verify" method="post"><input type="hidden" name="csrf" value="example-csrf"><label for="answer">Enter the six digits</label><input id="answer" name="answer" inputmode="numeric" pattern="[0-9]{6}" minlength="6" maxlength="6" required autocomplete="off"><button type="submit">Verify and continue</button><button class="secondary" type="submit" name="refresh" value="1" formnovalidate>Get a new challenge</button></form><small class="muted">Self-hosted verification by Aegis WAF. No external CAPTCHA service is contacted. Verification does not exempt requests from other security checks.</small></main></body></html>`;

const challengeImage = `<svg xmlns="http://www.w3.org/2000/svg" width="240" height="80" viewBox="0 0 240 80"><rect width="240" height="80" rx="8" fill="#10181e"/><path d="M8 54C40 20 76 66 112 30s72 44 120 6" stroke="#58716d" stroke-width="2" fill="none"/><text x="120" y="50" font-family="monospace" font-size="34" font-weight="700" letter-spacing="6" text-anchor="middle" fill="#e4edf1">482913</text></svg>`;

(async () => {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://fixture");
    if (url.pathname === "/.aegis/challenge") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(challengeHtml);
      return;
    }
    if (url.pathname === "/challenge-image") {
      res.writeHead(200, { "content-type": "image/svg+xml" });
      res.end(challengeImage);
      return;
    }
    const file = path.join(repo, "internal/app/assets", url.pathname === "/" ? "index.html" : path.basename(url.pathname));
    if (!fs.existsSync(file)) return res.writeHead(404).end();
    res.setHeader("Content-type", file.endsWith(".js") ? "application/javascript" : file.endsWith(".css") ? "text/css" : "text/html");
    res.end(fs.readFileSync(file));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const errors = [];
  const unknown = new Set();
  let firstStart = false;
  let emptySites = false;
  let underAttackOn = false;
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE || undefined,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    page.on("pageerror", (error) => errors.push("pageerror: " + error.message.slice(0, 200)));
    page.on("console", (message) => {
      if (message.type() === "error") errors.push("console: " + message.text().slice(0, 200));
    });
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const p = "/api" + url.pathname.slice(4);
      let json;
      if (p === "/api/setup") json = { setup_required: firstStart };
      else if (p === "/api/login/sso") json = { enabled: false };
      else if (p === "/api/me") json = { username: "operator", csrf: "fixture-docs", role: "owner" };
      else if (p === "/api/status") json = { database_available: true, configuration_version: 51, management_plaintext_non_loopback: false };
      else if (p === "/api/address-objects") json = [
        { id: 1, name: "Office VPN", value: "192.0.2.0/24", description: "Office egress" },
        { id: 2, name: "Remote team", value: "203.0.113.0/24", description: "Remote support" },
      ];
      else if (p === "/api/address-groups") json = [{ id: 1, name: "Trusted internal", object_ids: [1, 2] }];
      else if (p === "/api/sites") {
        if (emptySites) {
          json = url.searchParams.get("include_totals")
            ? { applications: [], protection_totals: { protected: 0, watching: 0, partial: 0, unprotected: 0, off: 0 } }
            : [];
        } else {
          const rows = sites.map((s) => ({
            ...s,
            policies: policies.flatMap((policy) =>
              policy.applications
                .filter((a) => a.site_id === s.id)
                .map((a) => ({ id: policy.id, name: policy.spec.name, mode: policy.spec.mode, revision: policy.revision, source_cidrs: a.source_cidrs, priority: a.priority })),
            ),
          }));
          json = url.searchParams.get("include_totals") ? { applications: rows, protection_totals: protectionTotals() } : rows;
        }
      }
      else if (p === "/api/certificates") json = certificates;
      else if (p === "/api/acme/accounts") json = [{ id: 1, email: "ops@example.com", directory: "https://acme-v02.api.letsencrypt.org/directory", tos_accepted_at: "2026-11-01T10:00:00Z" }];
      else if (p === "/api/acme/jobs") json = [{ id: 5, name: "*.example.com", status: "succeeded", attempts: 1, error: "", next_attempt: null, orders: [] }];
      else if (p === "/api/dns/credentials") json = [{ id: 1, name: "Cloudflare example.com" }];
      else if (p === "/api/geolocation/local") json = { public_ip: "", country: "", region: "" };
      else if (p === "/api/application-presets") json = [{ id: "wordpress", name: "WordPress", description: "Block-editor saves and posts", exclusions: [941100] }];
      else if (p === "/api/policies") json = policies;
      else if (/^\/api\/policies\/\d+$/.test(p)) json = policies.find((x) => x.id === Number(p.split("/").pop())) || policies[0];
      else if (/^\/api\/policies\/\d+\/history$/.test(p)) json = policies.slice(0, 2).map((x, i) => ({ revision: x.revision - i, at: NOW, actor: "operator", spec: x.spec }));
      else if (p === "/api/under-attack") json = sites.map((site) => {
        const isActive = underAttackOn && site.id === 1;
        return {
          site_id: site.id, site_name: site.name,
          active: isActive ? { id: 1, site_id: site.id, started_by: "operator", reason: "Live attack on the login form", started_at: "2026-12-25T14:52:00Z", expires_at: "2026-12-25T16:52:00Z", remaining_seconds: 6600 } : null,
          last: !isActive && site.id === 2 ? { started_by: "operator", reason: "Credential stuffing wave", started_at: "2026-12-25T12:00:00Z", expires_at: "2026-12-25T13:00:00Z", ended_at: "2026-12-25T13:00:00Z", status: "expired", summary: { stopped: 42, rate_limited: 30, challenged: 12 } } : null,
          limits: { client_requests_per_second: 5, client_burst: 30, application_requests_per_second: 100, application_burst: 400, browser_check_threshold: 25, browser_check: site.id !== 2 },
        };
      });
      else if (/^\/api\/sites\/\d+\/under-attack\/preview$/.test(p)) json = { site_id: 1, site_name: "Customer portal", window_seconds: 900, recent_visitors: 184, would_slow_down: 9, would_check: 14, browser_check: true };
      else if (/^\/api\/sites\/\d+\/under-attack$/.test(p)) {
        const sid = Number(p.split("/")[3]);
        const site = sites.find((row) => row.id === sid) || sites[0];
        json = {
          site_id: site.id, site_name: site.name,
          active: underAttackOn && site.id === 1 ? { id: 1, site_id: site.id, started_by: "operator", reason: "Live attack on the login form", started_at: "2026-12-25T14:52:00Z", expires_at: "2026-12-25T16:52:00Z", remaining_seconds: 6600 } : null,
          last: null,
          limits: { client_requests_per_second: 5, client_burst: 30, application_requests_per_second: 100, application_burst: 400, browser_check_threshold: 25, browser_check: site.id !== 2 },
        };
      }
      else if (p === "/api/emergency-rules") json = emergencyRules;
      else if (p === "/api/temporary-blocks") json = temporaryBlocks;
      else if (p === "/api/policy-capacity") json = { memory_budget: 4294967296, estimated_bytes: 58000000, distinct: 1, engines: 1, evictions: 0, recompiles: 0, configurations: [], sites: [], community_rules: { limit: 2000, stored: 100, remaining: 1900, per_source_limit: 2000, sources: 1 } };
      else if (p === "/api/policy-capacity/check") json = { memory_budget: 4294967296, estimated_bytes: 58000000, candidate_bytes: 58000000, distinct: 1, distinct_after: 1, would_create_new: false, nearest_policy_id: 1, nearest_policy: "Baseline protection (Observe)", differing_fields: [], blocked: false };
      else if (p === "/api/rule-catalog") json = ruleCatalog;
      else if (p === "/api/signature-sets") json = [{ id: "crs-fixture", name: "OWASP CRS", version: "4.30.0", rule_count: 627, digest: "a".repeat(64) }];
      else if (p === "/api/signature-sets/catalogue") json = [
        { set: { id: "crs-fixture", name: "OWASP CRS", version: "4.30.0", rule_count: 627, digest: "a".repeat(64) }, loaded: true, engine_version: "3.9.0" },
        { set: { id: "crs-curated-public-api", name: "Public API detection set", version: "4.30.0", rule_count: 627, digest: "c".repeat(64), curation: { source_set_id: "crs-fixture", source_version: "4.30.0", source_digest: "a".repeat(64), selected_rule_ids: [942100, 942320, 941100] } }, loaded: true, engine_version: "3.9.0" },
      ];
      else if (/^\/api\/signature-sets\/[^/]+\/rules$/.test(p)) json = { rules: rulesFixture };
      else if (p === "/api/rule-feeds") json = [{ id: 1, name: "Aegis community mitigations", url: COMMUNITY_URL, site_id: null, last_attempt: NOW, last_success: NOW, next_sync: "2026-12-26T03:00:00Z", error: "", candidates: 100, pending: 0, rule_count: 100, rule_limit: 2000 }];
      else if (/^\/api\/rule-feeds\/\d+\/items$/.test(p)) json = feedItems;
      else if (p === "/api/rules") json = [
        { id: 44, site_id: 1, enabled: true, expires_at: "2026-12-26T12:00:00Z", revision: 2, status: "active", spec: { schema_version: 1, name: "Block /legacy/export", scope: { site_id: 1, path_prefix: "/legacy" }, all: [{ field: "path", op: "prefix", value: "/legacy/export" }], action: "block", ttl_seconds: 3600 } },
        { id: 45, site_id: 2, enabled: false, expires_at: null, revision: 1, status: "draft", spec: { schema_version: 1, name: "Require API JSON", scope: { site_id: 2 }, all: [{ field: "header", key: "accept", op: "contains", value: "application/json" }], action: "observe", ttl_seconds: 3600 } },
      ];
      else if (p === "/api/traffic-settings") json = [];
      else if (p === "/api/traffic-events") json = [];
      else if (p === "/api/agent-access") json = { enabled: true, mcp_url: "https://waf.example.com:9090/mcp" };
      else if (p === "/api/identity-providers") json = identityProviders;
      else if (p === "/api/identity-providers/presets") json = identityProviders.map((x) => x.settings);
      else if (p === "/api/application-access") json = sites.map(accessSettings);
      else if (p === "/api/application-sessions") json = accessSessions;
      else if (p === "/api/agent-keys") json = [{ id: 3, name: "night-watch", prefix: "ae_live_9f2c", scopes: ["read", "evidence"], allowed_addresses: { object_ids: [1], group_ids: [] }, expires_at: "2027-06-01T00:00:00Z", revoked_at: null }];
      else if (p === "/api/ai/provider") json = { base_url: "https://api.example.com/v1", has_api_key: false };
      else if (p === "/api/rate-state") json = { settings: { backend: "memory", address: "redis:6379", username: "", tls: false, timeout_ms: 120 }, revision: 6, loaded_revision: 6, has_password: false, backend_failures: 0 };
      else if (p === "/api/log-settings") json = { retention_hours: 24, audit_retention_hours: 720, revision: 4, last_cleanup_at: NOW, last_export_at: NOW, cleanup_error: "", export_error: "", access_deleted: 4120, audit_deleted: 36, evidence_deleted: 18, pending_access_export: false, pending_audit_export: false, unexported_access_logs: 0, unexported_audit_events: 0, log_storage_bytes: 629145600, dropped_stdout_logs: 0, dropped_database_logs: 0 };
      else if (p === "/api/protection-settings") json = sites.map((s, i) => ({ site_id: s.id, name: s.name, settings: local, default: i === sites.length - 1 }));
      else if (p === "/api/endpoint-costs") json = { site_id: 1, hours: 1, endpoints: [] };
      else if (p === "/api/dashboard") {
        const sid = Number(url.searchParams.get("site_id")) || 0;
        json = { ...dashboardReport, site_id: sid, protection_totals: protectionTotals(), application_statuses: sites.map((s) => ({ site_id: s.id, name: s.name, protection_status: s.protection_status })) };
        if (emptySites) {
          json = {
            minutes: 15, site_id: 0, at: NOW, connections: 0, inflight: 0, reporting_replicas: 1,
            geo_updated_at: null, dropped_logs: 0,
            totals: { requests: 0, blocked: 0, flagged: 0, exempt: 0, errors: 0, rps: 0, clients: 0, mean_duration_ms: 0 },
            series: [], countries: [], statuses: [], response_statuses: [], signals: [], recent: [], systems: [],
            protection_totals: { protected: 0, watching: 0, partial: 0, unprotected: 0, off: 0 },
            application_statuses: [],
          };
        } else if (sid) json.recent = accessRows.filter((r) => r.site_id === sid);
      }
      else if (p === "/api/access-logs") json = { rows: accessRows, next_cursor: "" };
      else if (/^\/api\/access-logs\/\d+$/.test(p)) json = detail;
      else if (p === "/api/audit") json = { rows: [{ id: 90, at: NOW, actor: "agent-key:3", action: "policy.saved", resource: "policy:2 revision 5" }], next_cursor: "" };
      else if (p === "/api/saved-searches") json = [];
      else if (p === "/api/notification-channels") json = [{ id: 1, name: "On-call webhook", provider: "automation", enabled: true, revision: 1, has_config: true }];
      else if (p === "/api/alert-rules") json = [{ id: 1, revision: 2, name: "Blocked volume on portal", enabled: true, kind: "blocked_volume", site_id: 1, threshold: 50, window_minutes: 15, cooldown_minutes: 60, channel_ids: [1] }];
      else if (p === "/api/alert-setup") json = {
        default_rule_offer: false,
        default_rule: { name: "Unusual blocked requests", enabled: true, kind: "blocked_volume", site_id: 0, threshold: 4, window_minutes: 5, cooldown_minutes: 15, channel_ids: [] },
        certificate_rules_offer: false,
        certificate_rules: [],
      };
      else if (p === "/api/alerts") json = alertsFixture;
      else if (p === "/api/alert-deliveries") json = [{ id: 1, alert_id: 2, channel_id: 1, status: "sent", attempts: 1, error: "", next_attempt: "" }];
      else if (p === "/api/live-traffic/summary") json = liveSummaryFixture(Number(url.searchParams.get("minutes") || 30));
      else if (p === "/api/live-traffic") json = {
        at: NOW,
        limit: 200,
        window_seconds: 60,
        refresh_seconds: 1,
        events: liveEvents,
        gateway_location: { country: "US", public_ip: "198.51.100.10", region: "Oregon", map_point: { latitude: 44, longitude: -120.5 } },
      };
      else if (/^\/api\/live-traffic\/applications\/\d+$/.test(p)) json = livePortalDetail();
      else if (/^\/api\/application-declarations\/\d+$/.test(p)) json = { site_id: Number(p.split("/").pop()), revision: 1, declarations: [{ path_prefix: "/kb/articles", location: "form", field_name: "body", content_type: "rich-text" }] };
      else {
        unknown.add(p);
        json = [];
      }
      await route.fulfill({ json });
    });

    const shot = async (name, theme = "light") => {
      const size = SIZES[name];
      if (!size) throw new Error("screenshot has no fixed size in SIZES: " + name);
      await page.evaluate((value) => {
        if (value === "dark") document.documentElement.dataset.theme = "dark";
        else document.documentElement.removeAttribute("data-theme");
        try { localStorage.setItem("aegis-theme", value); } catch {}
      }, theme);
      await page.setViewportSize({ width: size[0], height: size[1] });
      await page.waitForTimeout(250);
      const target = path.join(OUT, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      await page.screenshot({ path: target, fullPage: size[2], animations: "disabled" });
      console.log("captured", path.relative(OUT, target));
    };
    const go = async (hash, selector = "#view h1") => {
      await page.goto(base + "/#" + hash);
      await page.locator(selector).first().waitFor({ timeout: 8000 });
      await page.waitForTimeout(350);
    };
    const closeDialog = async () => {
      if (await page.locator("#editor[open]").count()) {
        await page.locator('#editor [data-action="cancel"]').first().click({ timeout: 3000 });
        await page.waitForFunction(() => !document.querySelector("#editor[open]"), null, { timeout: 3000 });
      }
    };

    // First start: the setup screen and the empty dashboard's next step, both
    // themes at desktop and phone widths.
    firstStart = true;
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(base + "/");
    await page.getByRole("heading", { name: "Set up your gateway", exact: true }).waitFor({ timeout: 8000 });
    await shot("first-start/setup-1440-light.png");
    await shot("first-start/setup-1440-dark.png", "dark");
    await page.setViewportSize({ width: 390, height: 844 });
    await shot("first-start/setup-390-light.png");
    await shot("first-start/setup-390-dark.png", "dark");
    firstStart = false;
    emptySites = true;
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(base + "/#dashboard");
    await page.reload();
    await page.getByRole("heading", { name: "Add your first application", exact: true }).waitFor({ timeout: 8000 });
    await page.waitForTimeout(300);
    await shot("first-start/dashboard-1440-light.png");
    await shot("first-start/dashboard-1440-dark.png", "dark");
    await page.setViewportSize({ width: 390, height: 844 });
    await shot("first-start/dashboard-390-light.png");
    await shot("first-start/dashboard-390-dark.png", "dark");
    emptySites = false;
    await page.goto(base + "/#dashboard");
    await page.reload();

    // Dashboard overview and protection totals.
    await go("dashboard", "#dashboard-data .dashboard-protection");
    await shot("overview.png");
    await shot("protection-status/dashboard-all-states-1440-light.png");
    await page.setViewportSize({ width: 820, height: 1000 });
    await page.waitForTimeout(250);
    await shot("protection-status/dashboard-all-states-820-light.png");
    await shot("protection-status/dashboard-all-states-390-light.png");

    // Applications states, detail and theme.
    await page.setViewportSize({ width: 1440, height: 1050 });
    await go("applications", "#application-list");
    await shot("applications-overview.png");
    await shot("protection-status/applications-all-states-1440-light.png");
    await shot("protection-status/applications-all-states-1440-dark.png", "dark");
    await shot("protection-status/applications-all-states-820-light.png");
    await shot("protection-status/applications-all-states-390-light.png");
    await page.setViewportSize({ width: 1440, height: 1000 });
    await go("applications/1/traffic", "#application-traffic");
    await page.getByRole("heading", { name: "Recent traffic", exact: true }).waitFor({ timeout: 8000 });
    await shot("application-detail.png");
    await shot("application-dark.png", "dark");
    underAttackOn = true;
    await go("applications/1", "#application-under-attack");
    await page.reload();
    await page.locator("#application-under-attack h2").filter({ hasText: "Under attack is on" }).waitFor({ timeout: 8000 });
    await shot("under-attack.png");
    underAttackOn = false;

    // Certificates, signature sets and builder.
    await go("certificates", "#certificate-list");
    await shot("certificates-current.png");
    await go("signature-sets", "#view table");
    await shot("signature-sets.png");
    await page.locator('tr:has([data-action="view-signature-set"]) [data-row-menu]').first().click();
    await page.locator('[data-action="view-signature-set"]').first().click();
    await page.locator("#editor[open] [data-signature-search]").waitFor({ timeout: 8000 });
    await page.locator("#editor[open] tbody tr").first().waitFor({ timeout: 8000 });
    await shot("signature-inventory.png");
    await closeDialog();
    await page.locator('[data-action="create-curated-set"]').first().click();
    await page.locator("#signature-builder-form tbody tr").first().waitFor({ timeout: 8000 });
    await page.locator('#signature-builder-form [data-select-signature="942100"]').check({ timeout: 5000 }).catch(() => {});
    await shot("curated-set-builder.png");
    await closeDialog();

    // Community rule catalogue review.
    await go("rule-feeds", "#view table");
    await page.locator('tr:has([data-action="review-feed"]) [data-row-menu]').first().click();
    await page.locator('[data-action="review-feed"]').first().click();
    await page.locator("#editor[open] .feed-candidate").first().waitFor({ timeout: 8000 });
    await shot("rule-catalogue.png");
    await closeDialog();

    // Policies, policy editor sections and signature exceptions.
    await go("policies", "#view table");
    await shot("policies.png");
    await page.locator('[data-action="edit-policy"][data-id="2"]').click();
    await page.locator("#policy-form").waitFor({ timeout: 8000 });
    await page.locator('[data-policy-jump="traffic"]').click();
    await shot("policy-editor-traffic.png");
    await page.locator('[data-policy-jump="signatures"]').click();
    await shot("policy-sensitivity.png");
    await page.locator("[data-policy-exceptions] > summary").click();
    await page.locator("[data-policy-exceptions]").scrollIntoViewIfNeeded();
    await shot("signature-exclusions.png");
    await closeDialog();

    // Agent access, system, alerts and custom rules.
    await go("ai", "#view h1");
    await shot("agent-access.png");
    await go("application-access", "#view table");
    await shot("application-access.png");
    await go("system", "#view h1");
    await shot("system.png");
    await go("alerts", "#view table");
    await shot("alerts.png");
    await go("rules", "#view table");
    await shot("rules.png");

    // Request details page from a blocked row.
    await go("dashboard", "#dashboard-data .dashboard-protection");
    await page.locator('[data-action="request-details"]').first().click();
    await page.locator(".request-detail").waitFor({ timeout: 8000 });
    await shot("request-details.png");
    await page.locator("#view [data-request-back]").click();
    await page.waitForFunction(() => location.hash.startsWith("#dashboard"));

    // Self-hosted verification page.
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.goto(base + "/.aegis/challenge?return=%2F");
    await page.locator("form").waitFor({ timeout: 5000 });
    await shot("bot-challenge.png");

    // Live page with synthetic server summary and event tail: Simple, Analyst and phone.
    await page.goto(base + "/#live-map");
    await page.locator("#live-vh").filter({ hasText: /.+/ }).waitFor({ timeout: 8000 });
    await page.locator(".live-pin").first().waitFor({ timeout: 8000 });
    await page.waitForTimeout(400);
    await page.locator('#live-view [data-view="simple"]').click();
    await page.locator("#live-view [data-view=\"simple\"][aria-pressed=\"true\"]").waitFor({ timeout: 3000 });
    await shot("live-page/live-page-simple-1440-light.png");
    await page.mouse.move(0, 0);
    await shot("live-page/live-page-top-1440-light.png");
    await page.locator('#live-view [data-view="analyst"]').click();
    await page.locator("#live-view [data-view=\"analyst\"][aria-pressed=\"true\"]").waitFor({ timeout: 3000 });
    await page.waitForTimeout(400);
    await shot("live-page/live-page-analyst-1440-light.png");
    await page.locator('#live-view [data-view="simple"]').click();
    await page.locator("#live-view [data-view=\"simple\"][aria-pressed=\"true\"]").waitFor({ timeout: 3000 });
    await shot("live-page/live-page-390-light.png");

    if (unknown.size) console.log("unknown API endpoints:", [...unknown].join(", "));
    if (errors.length) console.log("browser errors:", errors.join(" | "));
    console.log("done:", Object.keys(SIZES).length, "fixed screenshots in", OUT);
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
