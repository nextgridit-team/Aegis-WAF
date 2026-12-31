/* aegis-browser-suite: {"name": "basics", "timeout": 900} */
/* Dashboard basics suite (issue #1236): production bundle, stubbed API.
 *
 * Renders every dashboard page, the shared dialogs and the sign-in screens at
 * 1440x900 and 390x844 in light and dark, and measures the list at the top of
 * issue #474 on every one of them:
 * - no rendered text below 12 px;
 * - text contrast of at least 4.5:1 (3:1 for large text);
 * - no overlapping stacked blocks or neighbouring buttons;
 * - no sideways page scrolling, and a dialog never scrolls sideways or leaves
 *   the viewport;
 * - at most one main (primary) button per view or dialog;
 * - keyboard focus lands on a visible control with a visible focus ring.
 *
 * The fixture data is the shared accessibility fixture set plus populated
 * rows for the pages added since the first review: Cloudflare, application
 * access, suggestions, alerts, certificate authorities, and the policy
 * editor's WebSocket protection and hidden link routes.
 *
 * Run: BROWSER_EXECUTABLE=/opt/brave-bin/brave NODE_PATH=tests/node_modules \
 *      node tests/dashboard-basics-ui.cjs
 */
const { chromium } = require("playwright");
const assert = require("node:assert/strict"),
  http = require("node:http"),
  fs = require("node:fs"),
  path = require("node:path");

const { createFixtures, attachApi } = require("./accessibility-fixtures.cjs");
const { createRouteControl } = require("./browser-routes.cjs");

const repo = path.join(__dirname, "..");
const now = "2026-12-22T15:04:00Z";

/* Adds synthetic rows for the pages and states that the shared accessibility
   fixtures leave empty. All values use RFC 2606/5737 reserved names. */
function extendFixtures(state) {
  const f = state.fixtures;
  const oidcPreset = {
    name: "Microsoft Entra ID",
    type: "oidc",
    enabled: true,
    oidc: {
      issuer: "https://login.microsoftonline.com/TENANT-ID/v2.0",
      client_id: "",
      groups_claim: "roles",
      scopes: ["openid", "profile", "email"],
    },
  };
  const ldapPreset = {
    name: "Active Directory",
    type: "ldap",
    enabled: true,
    ldap: {
      url: "ldaps://directory.example.test:636",
      bind_dn: "",
      user_base_dn: "",
      group_base_dn: "",
      user_filter: "(sAMAccountName={username})",
      username_attribute: "sAMAccountName",
      email_attribute: "mail",
      groups_attribute: "memberOf",
      group_filter: "(member={dn})",
      group_name_attribute: "cn",
    },
  };
  f["/api/identity-providers/presets"] = [oidcPreset, ldapPreset];
  f["/api/identity-providers"] = [
    {
      id: 1,
      revision: 2,
      settings: {
        ...oidcPreset,
        oidc: { ...oidcPreset.oidc, client_id: "aegis-client" },
      },
      has_secret: true,
      applications: ["Portal", "Payments API"],
    },
  ];
  f["/api/application-access"] = [
    {
      site_id: 2,
      name: "Portal",
      hostnames: ["portal.example.com"],
      revision: 3,
      settings: {
        enabled: true,
        provider_id: 1,
        public_origin: "https://portal.example.com",
        allowed_groups: ["CN=Finance,OU=Groups,DC=example,DC=test"],
        allow_any_authenticated: false,
        access_exceptions: [{ match: "prefix", path: "/webhooks", methods: ["POST"] }],
        session_minutes: 30,
        identity_headers: {
          enabled: true,
          subject: "X-Aegis-Identity-Subject",
          username: "X-Aegis-Identity-User",
          email: "X-Aegis-Identity-Email",
          groups: "X-Aegis-Identity-Groups",
        },
        identity_token: {
          enabled: true,
          header: "X-Aegis-Identity-Token",
          ttl_seconds: 60,
        },
      },
    },
    {
      site_id: 3,
      name: "Admin",
      hostnames: ["admin.example.com"],
      revision: 0,
      settings: {
        enabled: false,
        provider_id: 0,
        public_origin: "https://admin.example.com",
        allowed_groups: [],
        allow_any_authenticated: false,
        access_exceptions: [],
        session_minutes: 30,
        identity_headers: {
          enabled: false,
          subject: "X-Aegis-Identity-Subject",
          username: "X-Aegis-Identity-User",
          email: "X-Aegis-Identity-Email",
          groups: "X-Aegis-Identity-Groups",
        },
        identity_token: {
          enabled: false,
          header: "X-Aegis-Identity-Token",
          ttl_seconds: 60,
        },
      },
    },
  ];
  f["/api/application-sessions"] = [
    {
      id: "session-1",
      site_id: 2,
      provider_id: 1,
      identity: { username: "alice", email: "alice@example.com", groups: ["Finance"] },
      expires_at: "2030-01-01T00:00:00Z",
    },
    {
      id: "session-2",
      site_id: 2,
      provider_id: 1,
      identity: { username: "bob", email: "bob@example.com", groups: ["Operations"] },
      expires_at: "2030-01-01T00:00:00Z",
    },
  ];
  f["/api/cloudflare"] = {
    configured: true,
    account_id: "acct0000000000000000000000000001",
    account_name: "Example account",
    token_status: "active",
    token_expires_on: null,
    verified_at: now,
    revision: 2,
    application_ids: [2],
    applications: [
      {
        site_id: 2,
        name: "Portal",
        hostnames: ["portal.example.com"],
        proxied: true,
        zone_id: "zone0000000000000000000000000001",
        zone_name: "example.com",
      },
    ],
    required_permissions: [
      { key: "zone_read", name: "Zone → Zone → Read", purpose: "Find the Cloudflare zones that hold your applications." },
      { key: "dns_read", name: "Zone → DNS → Read", purpose: "Tell whether an application hostname is proxied by Cloudflare." },
      { key: "zone_waf_edit", name: "Zone → Zone WAF → Edit", purpose: "Write the block rule Aegis creates in each zone." },
      { key: "zone_settings_edit", name: "Zone → Zone Settings → Edit", purpose: "Turn on Under Attack mode for a zone in an emergency." },
      { key: "filter_lists_edit", name: "Account → Account Filter Lists → Edit", purpose: "Create and maintain the Aegis blocklist." },
    ],
    create_token_url: "https://dash.cloudflare.com/profile/api-tokens",
    block_group_ids: [1],
    allow_group_ids: [],
    allowlist_only: false,
    blocklist_entry_count: 2,
    blocklist_synced_at: now,
    blocklist_sync_error: "",
    address_groups: [{ id: 1, name: "Blocked group", description: "", object_count: 2 }],
    auto_block_mode: "watch",
    auto_blocks: [
      {
        address: "203.0.113.50",
        reason: "temporary_block",
        sent: false,
        expires_at: "2026-12-22T15:14:00Z",
        created_at: now,
      },
    ],
    auto_block_active_count: 1,
    auto_block_hourly_count: 1,
    auto_block_max_active: 1000,
    auto_block_max_per_hour: 60,
    auto_block_warning:
      "An IP address can be shared by many people, for example on a mobile network. Blocking it at Cloudflare blocks everyone using that address.",
    under_attack: [
      {
        zone_id: "zone0000000000000000000000000001",
        zone_name: "example.com",
        previous_level: "medium",
        confirmed: true,
        started_at: now,
        started_by: "operator",
        expires_at: "2026-12-22T16:04:00Z",
        error: "",
      },
    ],
    under_attack_warning:
      "Under Attack mode applies to the whole zone, including every site and API client in it, and can block ordinary visitors. Aegis restores the previous security level at the end time.",
  };
  f["/api/cloudflare/test"] = {
    ok: true,
    token_status: "active",
    token_expires_on: null,
    account: { id: "acct0000000000000000000000000001", name: "Example account" },
    permissions: [
      { key: "zone_read", name: "Zone → Zone → Read", purpose: "Find the zones.", status: "ok" },
      { key: "dns_read", name: "Zone → DNS → Read", purpose: "Proxied state.", status: "ok" },
      { key: "zone_waf_edit", name: "Zone → Zone WAF → Edit", purpose: "Write the rule.", status: "ok" },
      { key: "zone_settings_edit", name: "Zone → Zone Settings → Edit", purpose: "Under Attack mode.", status: "ok" },
      { key: "filter_lists_edit", name: "Account → Account Filter Lists → Edit", purpose: "Maintain the list.", status: "ok" },
    ],
    applications: [
      {
        site_id: 2,
        name: "Portal",
        hostnames: ["portal.example.com"],
        selected: true,
        proxied: true,
        zone_id: "zone0000000000000000000000000001",
        zone_name: "example.com",
        status: "proxied",
        hosts: [{ hostname: "portal.example.com", proxied: true, status: "proxied" }],
      },
    ],
    problems: [],
    create_token_url: "https://dash.cloudflare.com/profile/api-tokens",
  };
  f["/api/suggestions"] = [
    {
      id: 1,
      site_id: 2,
      site_name: "Portal",
      type: "block_at_firewall",
      severity: "warning",
      state: "open",
      title: "Block these addresses at your firewall",
      summary:
        "Aegis refuses requests from 2 addresses for Portal: 60 blocked requests since 2026-12-28 03:50 UTC.",
      action:
        "Add 203.0.113.7, 203.0.113.9 to the blocklist on your firewall or router until 2026-12-28 07:50 UTC.",
      details: {
        addresses: ["203.0.113.7", "203.0.113.9"],
        ports: [80, 443],
        suggested_end_time: "2026-12-28T07:50:00Z",
        activity: "#activity?blocked=true&site_id=2",
      },
      evidence: {
        top_block_kind: "sql_injection",
        window_minutes: 15,
        blocked_requests: 60,
        addresses: 2,
        traffic_data_is_untrusted: true,
      },
      first_seen: "2026-12-28T03:50:00Z",
      last_seen: "2026-12-28T03:59:00Z",
      opened_at: "2026-12-28T04:00:00Z",
      updated_at: "2026-12-28T04:00:00Z",
    },
  ];
  f["/api/alerts"] = [
    {
      id: 5,
      rule_id: 3,
      at: "2026-12-22T14:50:00Z",
      kind: "blocked_volume",
      severity: "warning",
      site_id: 2,
      title: "Blocked requests above threshold",
      details: "96 blocked requests from 12 addresses in 5 minutes.",
      count: 96,
      window_start: "2026-12-22T14:45:00Z",
      window_end: "2026-12-22T14:50:00Z",
      acknowledged_at: null,
      acknowledged_by: "",
    },
  ];
  f["/api/alert-rules"] = [
    {
      id: 3,
      revision: 1,
      name: "Unusual blocked requests",
      enabled: true,
      kind: "blocked_volume",
      site_id: 2,
      threshold: 25,
      window_minutes: 5,
      cooldown_minutes: 15,
      channel_ids: [1],
    },
  ];
  f["/api/notification-channels"] = [
    { id: 1, name: "Operations webhook", provider: "webhook", enabled: true, revision: 1, has_config: true },
  ];
  f["/api/alert-deliveries"] = [
    {
      id: 11,
      alert_id: 5,
      channel_id: 1,
      status: "failed",
      attempts: 5,
      last_error: "connection refused by mail.example.com",
      created_at: "2026-12-22T14:50:00Z",
      delivered_at: null,
    },
  ];
  f["/api/acme/accounts"] = [
    {
      id: 1,
      email: "ops@example.com",
      directory: "https://acme-staging.api.letsencrypt.org/directory",
      tos_accepted_at: "2026-12-20T09:00:00Z",
    },
  ];
  f["/api/certificates"] = [
    {
      id: 1,
      name: "Portal certificate",
      origin: "upload",
      domains: ["portal.example.com", "admin.example.com", "api.example.com"],
      issuer: "Fixture CA",
      not_before: "2020-01-01T00:00:00Z",
      not_after: "2099-01-01T00:00:00Z",
      validity: "valid",
      assigned_sites: [{ id: 2, name: "Portal" }],
    },
    {
      id: 2,
      name: "API certificate",
      origin: "acme",
      domains: ["api.example.com"],
      issuer: "Fixture CA",
      not_before: "2020-01-01T00:00:00Z",
      not_after: "2099-01-01T00:00:00Z",
      validity: "valid",
      assigned_sites: [],
      challenge_type: "http-01",
      renew_before_days: null,
      renewal_due_at: null,
      renewal_source: "default",
      pending_dns_cleanup: false,
    },
  ];
  f["/api/dns/credentials"] = [
    { id: 1, name: "Cloudflare DNS", provider: "cloudflare" },
  ];
  // WebSocket protection and hidden link injection states in the policy editor.
  const baseSpec = JSON.parse(JSON.stringify(f["/api/policies/7"].spec));
  const richSpec = {
    ...baseSpec,
    websocket: {
      mode: "block",
      allow: true,
      allowed_origins: ["https://portal.example.com"],
      max_message_bytes: 65536,
      max_messages_per_second: 100,
      max_open_per_client: 10,
    },
    deception: {
      traps: [
        { path_pattern: "/.env" },
        { path_pattern: "/gone", match: "exact", method: "POST" },
      ],
      decoy_response: "not_found",
      hidden_link: { routes: [{ path_pattern: "/docs/", match: "prefix" }] },
    },
  };
  f["/api/policies/7"].spec = richSpec;
  for (const version of f["/api/policies/7/history"])
    version.spec = JSON.parse(JSON.stringify(richSpec));
  f["/api/policies/7"].rule_set_update = {
    set_id: "crs-fixture",
    set_name: "OWASP CRS",
    current_version: "4.30.0",
    available_set_id: "crs-next",
    available_version: "4.31.0",
    security_fixes: true,
    curated: false,
    needs_review: false,
    switch_available: true,
  };
  f["/api/policies/8"].rule_set_rollback = {
    switch_id: 4,
    from_set_id: "crs-prev",
    from_version: "4.28.0",
    to_set_id: "crs-fixture",
    to_version: "4.30.0",
  };
  f["/api/policies/7/rule-set-update"] = {
    policy_id: 7,
    revision: 12,
    current: { set_id: "crs-fixture", name: "OWASP CRS", version: "4.30.0", curated: false },
    available: { set_id: "crs-next", name: "OWASP CRS", version: "4.31.0", curated: false },
    notice: true,
    security_fixes: true,
    switch_available: true,
    needs_review: false,
    incompatible_exclusions: [
      { rule_id: 942320, path_prefix: "/search", parameters: ["q"] },
    ],
    recorded_traffic: {
      lookback_minutes: 60,
      covered_applications: 1,
      sampled_requests: 12,
      sample_truncated: false,
      evaluated_requests: 12,
      newly_blocked: 0,
      newly_unblocked: 1,
      unknown_requests: 1,
      warnings: ["Recorded requests are re-evaluated from metadata only."],
    },
  };

  // A drafted custom rule so rule details, editing and evidence replay open.
  const ruleSpec = {
    schema_version: 1,
    name: "Block /legacy/export",
    scope: { site_id: 2, path_prefix: "/legacy" },
    all: [{ field: "path", op: "equals", value: "/legacy/export" }],
    action: "observe",
    ttl_seconds: 3600,
  };
  const rule = {
    id: 44,
    site_id: 2,
    spec: ruleSpec,
    enabled: false,
    expires_at: null,
    revision: 1,
    status: "draft",
  };
  f["/api/rules"] = [rule];
  f["/api/rules/44/history"] = [
    { id: 1, actor: "operator", at: now, enabled: false, spec: ruleSpec },
  ];

  // Traffic capture settings and one bounded evidence sample.
  f["/api/traffic-settings"] = [
    {
      site_id: 2,
      settings: {
        enabled: true,
        security_samples: true,
        capture_path: true,
        query_keys: ["q"],
        header_keys: ["user-agent"],
        json_body_keys: ["/query"],
        redact_patterns: ["token=[^&]+"],
        sample_every: 10,
        max_per_minute: 60,
        retention_hours: 24,
      },
    },
  ];
  f["/api/traffic-events"] = [
    {
      id: "evt-1",
      site_id: 2,
      at: now,
      expires_at: "2027-01-01T00:00:00Z",
      data: {
        schema_version: 1,
        content_type: "application/x-www-form-urlencoded",
        body_length: 34,
        facts: {
          "method:": { state: "captured", values: ["POST"] },
          "path:": { state: "captured", values: ["/admin/export"] },
          "form:user": { state: "captured", values: ["alice"] },
          "header:authorization": { state: "redacted", values: [] },
        },
        rule_results: [
          { rule_id: 44, message: "Fixture rule match", action: "observe", result: "matched" },
        ],
      },
    },
  ];

  // Two rule feeds: one bound to an application, one workspace catalogue.
  f["/api/rule-feeds"] = [
    {
      id: 1,
      name: "Example mitigation feed",
      url: "https://feeds.example.com/aegis.json",
      site_id: 2,
      last_attempt: now,
      last_success: now,
      next_sync: "2026-12-22T18:00:00Z",
      error: "",
      candidates: 1,
      pending: 1,
      rule_count: 4,
      rule_limit: 2000,
    },
    {
      id: 2,
      name: "Workspace catalogue",
      url: "https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release-v5.json",
      site_id: null,
      last_attempt: now,
      last_success: now,
      next_sync: "2026-12-22T18:00:00Z",
      error: "",
      candidates: 1,
      pending: 0,
      rule_count: 12,
      rule_limit: 2000,
    },
  ];
  const candidate = {
    entry_id: "fixture-candidate",
    spec: {
      schema_version: 1,
      name: "Fixture candidate rule",
      scope: { site_id: 2 },
      all: [{ field: "path", op: "equals", value: "/.git" }],
      action: "observe",
      ttl_seconds: 3600,
    },
    available: true,
    rule_id: null,
    pending: true,
    revision: 1,
    metadata: {
      pack: "fixture",
      cves: ["CVE-2026-0001"],
      technology: ["Web server"],
      description: "Example candidate used by the dashboard basics fixture.",
      affected_versions: "1.0",
      coverage: "Partial mitigation.",
      limitations: "Fixture only.",
      false_positive_risk: "Low.",
      references: ["https://example.com/advisory"],
    },
    policies: [
      { id: 7, name: "External traffic baseline", revision: 12, update_available: false },
    ],
  };
  f["/api/rule-feeds/1/items"] = [candidate];
  f["/api/rule-feeds/2/items"] = [{ ...candidate, entry_id: "catalogue-candidate" }];

  // Geo sync status and dashboard map sources.
  f["/api/geolocation/status"] = [
    { kind: "country", enabled: true, auto_sync: true, status: "ready", error: "", updated_at: now, next_sync: null },
    { kind: "city", enabled: false, auto_sync: false, status: "disabled", error: "", updated_at: null, next_sync: null },
  ];
  f["/api/dashboard"].geo_sources = f["/api/geolocation/status"];

  // A site with recovery pending and a site in watching state so the recovery
  // and start-blocking dialogs can open.
  const adminSite = f["/api/sites"].find((site) => site.id === 3);
  adminSite.recovery_pending = true;
  adminSite.recovery_dependencies = [
    {
      kind: "certificate_key",
      detail: "The private key for the connected certificate is missing.",
      action: "Restore the certificate key from backup, or waive it.",
    },
  ];
  const portalSite = f["/api/sites"].find((site) => site.id === 2);
  const watchingSite = JSON.parse(JSON.stringify(portalSite));
  watchingSite.id = 5;
  watchingSite.name = "Legacy portal";
  watchingSite.hostnames = ["legacy.example.com"];
  watchingSite.upstream = "http://10.0.0.15:8080";
  watchingSite.policies = [portalSite.policies[0]];
  watchingSite.protection_status = {
    state: "watching",
    reason: "Request inspection records matches and allows traffic for every client.",
    scopes: [
      {
        addresses: [],
        level: "watching",
        reason: "Request inspection is in Observe mode.",
        policies: [{ id: 7, name: "External traffic baseline", revision: 12, mode: "block", priority: 10000 }],
      },
    ],
  };
  f["/api/sites"].push(watchingSite);

  // A configured AI provider and one saved search, so their dialogs open.
  f["/api/ai/provider"] = {
    configured: true,
    base_url: "https://api.example.com/v1",
    has_api_key: true,
    model: "gpt-fixture",
    models: ["gpt-fixture"],
    checked_at: now,
    revision: 2,
  };
  f["/api/saved-searches"] = [
    { id: 9, name: "Owner's view", filters: { blocked: "true" } },
  ];
  f["/api/sessions"] = [
    {
      id: 9,
      ip: "198.51.100.7",
      user_agent: "Fixture browser",
      created_at: now,
      last_seen_at: now,
      current: false,
    },
  ];
}

/* Every page route and the content its own data renders, so a slow render is
   never audited while it still shows a skeleton. */
const ROUTES = [
  { route: "dashboard", ready: "Traffic over time" },
  { route: "applications", ready: "Payments API" },
  { route: "applications/2", ready: "Routing & TLS" },
  { route: "applications/2/declarations", ready: "No fields declared" },
  { route: "applications/2/protection", ready: "Office VPN bypass" },
  { route: "applications/2/traffic", ready: "Recent traffic" },
  { route: "cloudflare", ready: "Blocklist and allowlist" },
  {
    route: "cloudflare",
    ready: "Turn on Under Attack mode",
    reload: true,
    setup: (state) => {
      state.savedUnderAttack = state.fixtures["/api/cloudflare"].under_attack;
      state.fixtures["/api/cloudflare"].under_attack = [];
    },
    teardown: (state) => {
      state.fixtures["/api/cloudflare"].under_attack = state.savedUnderAttack || [];
      delete state.savedUnderAttack;
    },
  },
  { route: "traffic", ready: "POST /admin/export" },
  { route: "activity", ready: "Application requests" },
  { route: "activity/audit", ready: "Policy saved" },
  { route: "policies", ready: "External traffic baseline" },
  { route: "policies/7/edit", ready: "External traffic baseline · version 12", advanced: true },
  { route: "policies/new", ready: "New protection policy", advanced: true },
  { route: "rules", ready: "Block /legacy/export" },
  { route: "rule-feeds", ready: "Example mitigation feed" },
  { route: "signature-sets", ready: "OWASP CRS" },
  { route: "address-objects", ready: "Office VPN" },
  { route: "application-access", ready: "1. Identity providers" },
  { route: "ai", ready: "nudge" },
  { route: "proposals", ready: "Activate rule" },
  { route: "certificates", ready: "Portal certificate" },
  { route: "authorities", ready: "ops@example.com" },
  { route: "alerts", ready: "Alert inbox" },
  { route: "alerts/rules", ready: "Trigger rules" },
  { route: "alerts/destinations", ready: "Notification destinations" },
  { route: "suggestions", ready: "Block these addresses at your firewall" },
  { route: "system", ready: "Rate-limit state" },
  { route: "account", ready: "Administrators" },
  { route: "requests/31", ready: "Verification required" },
  { route: "live-map", ready: "Live request log" },
];
const READY = Object.fromEntries(ROUTES.map((entry) => [entry.route, entry.ready]));

/* The shared dialogs, keyed by the page that opens them. `action` is clicked in
   `row` when given (a visible row button or an item in the row's More actions
   menu). `form` is the dialog form to wait for; dialogs without a form wait on
   their heading title instead. Confirm dialogs use the shared
   `.confirm-dialog` class. `open` drives multi-step dialogs. */
const DIALOGS = [
  { name: "add-application", route: "applications", action: "Add application", title: "Connect an application", form: "#site-form" },
  { name: "edit-application", route: "applications/2", action: "Edit application", title: "Edit application", form: "#site-form" },
  { name: "edit-declarations", route: "applications/2/declarations", action: "Edit declarations", title: "Field declarations · Portal", form: "#declarations-form" },
  { name: "delete-application", route: "applications/2", action: "Delete application", title: "Delete application", form: ".confirm-dialog" },
  { name: "recovery", route: "applications/3", ready: "Recovery pending", action: "Waive missing dependencies", title: "Recovery · Admin", form: "#recovery-form" },
  { name: "start-blocking", route: "applications", row: "Legacy portal", action: "Start blocking", title: "Start blocking", form: "#protection-fix-form" },

  { name: "upload-certificate", route: "certificates", action: "Upload PEM", title: "Upload a PEM certificate", form: "#upload-form" },
  { name: "request-certificate", route: "certificates", action: "Request certificate", title: "Request a certificate", form: "#issue-form" },
  { name: "certificate-details", route: "certificates", action: "Portal certificate", title: "Portal certificate" },
  {
    name: "replace-certificate",
    route: "certificates",
    title: "Replace certificate",
    form: "#upload-form",
    open: async (page) => {
      await clickAction(page, "Portal certificate");
      await waitDialogTitle(page, "Portal certificate");
      await page.locator("dialog[open]").last().getByRole("button", { name: "Replace PEM", exact: true }).click();
    },
  },
  {
    name: "delete-certificate",
    route: "certificates",
    title: "Delete certificate",
    form: ".confirm-dialog",
    open: async (page) => {
      await clickAction(page, "Portal certificate");
      await waitDialogTitle(page, "Portal certificate");
      await page.locator("dialog[open]").last().getByRole("button", { name: "Delete certificate", exact: true }).click();
    },
  },
  { name: "api-certificate-details", route: "certificates", action: "API certificate", title: "API certificate", form: "#renewal-form" },
  { name: "add-authority", route: "authorities", action: "Add authority", title: "Connect a certificate authority", form: "#account-form" },
  { name: "connect-cloudflare-dns", route: "authorities", action: "Connect Cloudflare", title: "Connect Cloudflare", form: "#dns-form" },
  { name: "edit-cloudflare-credential", route: "authorities", row: "Cloudflare DNS", action: "Edit", title: "Edit Cloudflare credential", form: "#dns-form" },
  { name: "delete-cloudflare-credential", route: "authorities", row: "Cloudflare DNS", action: "Delete", title: "Delete Cloudflare credential", form: ".confirm-dialog" },

  { name: "create-api-key", route: "ai", action: "Create API key", title: "Create agent API key", form: "#agent-key-form" },
  {
    name: "save-api-key",
    route: "ai",
    title: "Save your API key",
    open: async (page) => {
      await clickAction(page, "Create API key");
      await waitDialogTitle(page, "Create agent API key");
      await page.locator('#agent-key-form input[name="name"]').fill("review agent");
      await page.locator('#agent-key-form select[name="allowed"]').selectOption("o:1");
      await page.locator('#agent-key-form button[type="submit"]').click();
    },
  },
  { name: "revoke-agent-key", route: "ai", row: "nudge", action: "Revoke", title: "Revoke agent key", form: "#agent-revoke-form" },

  { name: "add-identity-provider", route: "application-access", action: "Add identity provider", title: "Connect an identity provider", form: "#identity-provider-form" },
  { name: "edit-identity-provider", route: "application-access", row: "Microsoft Entra ID", action: "Edit", title: "Edit identity provider", form: "#identity-provider-form" },
  { name: "delete-identity-provider", route: "application-access", row: "Microsoft Entra ID", action: "Delete", title: "Delete identity provider", form: ".confirm-dialog" },
  { name: "configure-access", route: "application-access", row: "^Portal", action: "Configure access", title: "Access for Portal", form: "#application-access-form" },
  { name: "revoke-session", route: "application-access", action: "Revoke", title: "Revoke session", form: ".confirm-dialog" },
  { name: "revoke-all-sessions", route: "application-access", row: "^Portal", action: "Revoke sessions", title: "Revoke sessions", form: ".confirm-dialog" },

  { name: "alert-details", route: "alerts", row: "Blocked requests above threshold", action: "Details", title: "Alert details" },
  { name: "add-alert-rule", route: "alerts/rules", action: "Add alert rule", title: "Add alert rule", form: "#alert-rule-form" },
  { name: "edit-alert-rule", route: "alerts/rules", row: "Unusual blocked requests", action: "Edit", title: "Edit alert rule", form: "#alert-rule-form" },
  { name: "delete-alert-rule", route: "alerts/rules", row: "Unusual blocked requests", action: "Delete", title: "Delete alert rule", form: ".confirm-dialog" },
  { name: "add-destination", route: "alerts/destinations", action: "Add destination", title: "Add destination", form: "#alert-channel-form" },
  { name: "edit-destination", route: "alerts/destinations", row: "Operations webhook", action: "Edit", title: "Edit destination", form: "#alert-channel-form" },
  { name: "delete-destination", route: "alerts/destinations", row: "Operations webhook", action: "Delete", title: "Delete destination", form: ".confirm-dialog" },

  { name: "new-address-object", route: "address-objects", action: "New object", title: "New address object", form: "#address-form" },
  { name: "edit-address-object", route: "address-objects", row: "Office VPN", action: "Edit", title: "Edit address object", form: "#address-form" },
  { name: "delete-address-object", route: "address-objects", row: "Office VPN", action: "Delete", title: "Delete object", form: "#address-form" },
  { name: "new-address-group", route: "address-objects", action: "New group", title: "New address group", form: "#address-form" },
  { name: "edit-address-group", route: "address-objects", row: "Trusted internal", action: "Edit", title: "Edit address group", form: "#address-form" },
  { name: "delete-address-group", route: "address-objects", row: "Trusted internal", action: "Delete", title: "Delete group", form: "#address-form" },
  { name: "local-location", route: "address-objects", action: "Set local network location", title: "Local network location", form: "#local-location-form" },

  { name: "cloudflare-disconnect", route: "cloudflare", action: "Disconnect", title: "Disconnect Cloudflare", form: "#cloudflare-disconnect-form" },
  { name: "restore-under-attack", route: "cloudflare", action: "Restore now", title: "Restore security level", form: "#cloudflare-under-attack-cancel-form" },

  { name: "protection-settings", route: "dashboard", action: "Protection settings", title: "Application protection", form: "#protection-form" },
  { name: "geo-update", route: "dashboard", action: "Update database", title: "Enable country locations", form: "#geo-form" },
  { name: "geo-sync", route: "dashboard", action: "Database sync & regions", title: "Location databases and sync", form: "#geo-sync-form" },

  { name: "policy-history", route: "policies", row: "External traffic baseline", action: "History", title: "External traffic baseline · history" },
  {
    name: "restore-policy-version",
    route: "policies",
    title: "Restore version 11",
    form: ".confirm-dialog",
    open: async (page) => {
      await clickAction(page, "History", "External traffic baseline");
      await waitDialogTitle(page, "External traffic baseline · history");
      await page.locator("dialog[open]").last().getByRole("button", { name: "Restore", exact: true }).first().click();
    },
  },
  { name: "rule-set-update", route: "policies", action: "Review switch", title: "Rule set update · External traffic baseline", form: "#rule-set-switch-form" },
  { name: "rollback-rule-set", route: "policies", action: "Return to 4.28.0", title: "Return to 4.28.0", form: ".confirm-dialog" },
  { name: "delete-policy", route: "policies", row: "External traffic baseline", action: "Delete", title: "Delete policy", form: ".confirm-dialog" },
  { name: "add-emergency-rule", route: "policies", action: "Add emergency rule", title: "Add emergency rule", form: "#emergency-rule-form" },
  { name: "extend-emergency-rule", route: "policies", row: "Virtual patch for CVE-2023-42793", action: "Extend", title: "Extend emergency rule", form: "#emergency-extend-form" },
  { name: "make-emergency-rule-permanent", route: "policies", row: "Virtual patch for CVE-2023-42793", action: "Make permanent", title: "Make emergency rule permanent", form: ".confirm-dialog" },
  { name: "cancel-emergency-rule", route: "policies", row: "Virtual patch for CVE-2023-42793", action: "Cancel", title: "Cancel emergency rule", form: ".confirm-dialog" },
  { name: "create-temporary-block", route: "policies", action: "Create block", title: "Create temporary block", form: "#temporary-block-form" },
  { name: "stop-temporary-block", route: "policies", row: "Live attack from scanner", action: "Cancel", title: "Stop temporary block", form: ".confirm-dialog" },

  { name: "create-rule", route: "rules", action: "Create rule", title: "Create a rule", form: "#rule-form" },
  { name: "import-rule", route: "rules", action: "Import JSON", title: "Import a rule proposal", form: "#import-rule-form" },
  { name: "rule-details", route: "rules", row: "Block /legacy/export", action: "Details", title: "Block /legacy/export" },
  {
    name: "edit-rule-draft",
    route: "rules",
    title: "Edit rule draft",
    form: "#rule-form",
    open: async (page) => {
      await clickAction(page, "Details", "Block /legacy/export");
      await waitDialogTitle(page, "Block /legacy/export");
      await page.locator("dialog[open]").last().getByRole("button", { name: "Edit draft", exact: true }).click();
    },
  },
  { name: "test-rule-evidence", route: "rules", row: "Block /legacy/export", action: "Test", title: "Test a rule against evidence", form: "#replay-form" },
  {
    name: "enforce-blocking-rule",
    route: "rules",
    title: "Enforce blocking",
    form: ".confirm-dialog",
    open: async (page) => {
      await clickAction(page, "Details", "Block /legacy/export");
      await waitDialogTitle(page, "Block /legacy/export");
      await page.locator("dialog[open]").last().getByRole("button", { name: "Enforce blocking", exact: true }).click();
    },
  },
  {
    name: "delete-rule",
    route: "rules",
    title: "Delete rule",
    form: ".confirm-dialog",
    open: async (page) => {
      await clickAction(page, "Details", "Block /legacy/export");
      await waitDialogTitle(page, "Block /legacy/export");
      await page.locator("dialog[open]").last().getByRole("button", { name: "Delete rule", exact: true }).click();
    },
  },
  { name: "traffic-capture", route: "traffic", row: "^Portal", action: "Configure", title: "Traffic capture · Portal", form: "#capture-form" },
  { name: "captured-evidence", route: "traffic", row: "POST /admin/export", action: "Inspect", title: "Captured evidence" },

  { name: "add-rule-source", route: "rule-feeds", action: "Add source", title: "Add rule source", form: "#feed-form" },
  { name: "review-feed-site", route: "rule-feeds", row: "Example mitigation feed", action: "Review", title: "Example mitigation feed" },
  { name: "review-feed-catalogue", route: "rule-feeds", row: "Workspace catalogue", action: "Review", title: "Workspace catalogue" },
  { name: "remove-rule-source", route: "rule-feeds", row: "Example mitigation feed", action: "Remove", title: "Remove rule source", form: ".confirm-dialog" },

  { name: "create-curated-set", route: "signature-sets", action: "Create curated set", title: "Create curated signature set", form: "#signature-builder-form" },
  { name: "apply-signature-set", route: "signature-sets", row: "OWASP CRS", action: "Apply to policy", title: "Apply signature set to a policy", form: "#signature-policy-form" },
  { name: "view-signature-browser", route: "signature-sets", row: "OWASP CRS", action: "View signatures", title: "OWASP CRS 4.30.0 · signatures", wait: "#signature-browser [data-signature-count]" },

  { name: "suggestion-done", route: "suggestions", action: "Mark done", title: "Mark suggestion done", form: "#suggestion-decision-form" },
  { name: "suggestion-dismiss", route: "suggestions", action: "Dismiss", title: "Dismiss suggestion", form: "#suggestion-decision-form" },
  { name: "reject-proposal", route: "proposals", action: "Reject", title: "Reject proposal", form: "#proposal-reject-form" },
  { name: "delete-saved-search", route: "activity", row: "Owner's view", action: "Delete", title: "Delete saved search", form: ".confirm-dialog" },
  { name: "account-revoke-session", route: "account", row: "Session #9", action: "Revoke", title: "Revoke session", form: ".confirm-dialog" },
  {
    name: "save-signature-configuration",
    route: "policies/7/edit",
    ready: "External traffic baseline · version 12",
    title: "Save a new signature configuration",
    form: ".confirm-dialog",
    open: async (page, state) => {
      state.forceCapacity = "new";
      await page.getByRole("button", { name: "Save policy", exact: true }).click();
    },
  },
  {
    name: "save-over-memory-budget",
    route: "policies/7/edit",
    ready: "External traffic baseline · version 12",
    title: "Save over the engine memory budget",
    form: ".confirm-dialog",
    open: async (page, state) => {
      state.forceCapacity = "blocked";
      await page.getByRole("button", { name: "Save policy", exact: true }).click();
    },
  },
  {
    name: "save-with-observe-first",
    route: "policies/7/edit",
    ready: "External traffic baseline · version 12",
    title: "Save with Observe first?",
    form: ".confirm-dialog",
    open: async (page) => {
      await page.evaluate(() => {
        document.querySelectorAll("#view details").forEach((details) => {
          details.open = true;
        });
      });
      await page
        .locator('#policy-form textarea[name="signature_scoped_exclusions"]')
        .fill(
          JSON.stringify([
            { rule_ids: [942100], path_prefix: "/search", parameters: ["q"] },
            { rule_ids: [942200], path_prefix: "/admin", parameters: ["q"] },
          ]),
        );
      await page.getByRole("button", { name: "Save policy", exact: true }).click();
    },
  },
];

/* Clicks a page action by name, using the named table row when given, and
   opening the row's More actions menu when the action is a menu item. */
async function clickAction(page, label, rowText) {
  const row = rowText
    ? page
        .getByRole("row", {
          name: rowText instanceof RegExp ? rowText : new RegExp(rowText),
        })
        .first()
    : null;
  const scope = row || page;
  const direct = scope.getByRole("button", { name: label, exact: true });
  if (await direct.count()) {
    await direct.first().click();
    return;
  }
  const text = new RegExp("^\\s*" + label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*$");
  const item = (row ? row.locator(".row-menu-item", { hasText: text }) : page.locator(".row-menu-item", { hasText: text })).first();
  const toggle = item.locator("xpath=ancestor::tr[1]").locator("[data-row-menu]").first();
  if ((await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
  await page.getByRole("menuitem", { name: label, exact: true }).first().click();
}

async function waitDialogTitle(page, title) {
  await page.waitForFunction(
    (expected) => {
      const open = [...document.querySelectorAll("dialog[open]")];
      const dialog = open[open.length - 1];
      const heading = dialog && dialog.querySelector("h2");
      return Boolean(heading && heading.textContent.trim() === expected);
    },
    title,
    { timeout: 15000 },
  );
}

/* Measures the rendered view in the browser: text size, text contrast against
   the background chain, stacked-block and neighbouring-button overlap, page
   sideways overflow, the visible primary buttons, and, when a dialog is open,
   the dialog's own text, sideways scroll and viewport fit. */
function auditView(options) {
  const openDialogs = options && options.dialog ? [...document.querySelectorAll("dialog[open]")] : [];
  const dialog = openDialogs.length ? openDialogs[openDialogs.length - 1] : null;
  if (options && options.dialog && !dialog) return { error: "no dialog open" };
  const root = dialog || document.body;
  const parse = (value) => {
    if (!value) return null;
    const match = value.match(/rgba?\(([^)]+)\)/);
    if (!match) return null;
    const parts = match[1].split(/[ ,/]+/).map(Number);
    return { r: parts[0], g: parts[1], b: parts[2], a: parts[3] ?? 1 };
  };
  const blend = (fg, bg) => ({
    r: fg.r * fg.a + bg.r * (1 - fg.a),
    g: fg.g * fg.a + bg.g * (1 - fg.a),
    b: fg.b * fg.a + bg.b * (1 - fg.a),
    a: 1,
  });
  const luminance = (color) => {
    const channel = (v) => {
      const s = v / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
  };
  const contrast = (a, b) =>
    (Math.max(luminance(a), luminance(b)) + 0.05) / (Math.min(luminance(a), luminance(b)) + 0.05);
  const backgroundOf = (el) => {
    const stack = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = getComputedStyle(cur);
      const color = parse(style.backgroundColor);
      if (color && color.a > 0) stack.push(color);
      cur = cur.parentElement;
    }
    const rootColor = parse(getComputedStyle(document.documentElement).backgroundColor) || {
      r: 255,
      g: 255,
      b: 255,
      a: 1,
    };
    let base = rootColor.a < 1 ? blend(rootColor, { r: 255, g: 255, b: 255, a: 1 }) : rootColor;
    for (let i = stack.length - 1; i >= 0; i--) base = blend(stack[i], base);
    return base;
  };
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1) return false;
    const style = getComputedStyle(el);
    if (style.visibility === "hidden" || style.display === "none" || Number(style.opacity) === 0)
      return false;
    const closed = el.closest("details:not([open])");
    if (closed && !el.closest("summary")) return false;
    return true;
  };
  const describe = (el) =>
    el.tagName.toLowerCase() +
    (el.id ? "#" + el.id : "") +
    (typeof el.className === "string" && el.className
      ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".")
      : "");
  const sizeBad = [];
  const textBad = [];
  let textChecks = 0;
  let minRatio = Infinity;
  for (const el of root.querySelectorAll("*")) {
    if (!visible(el)) continue;
    if (el.closest("script,style,noscript,.skip")) continue;
    if (el instanceof SVGElement) continue;
    const direct = [...el.childNodes]
      .filter((node) => node.nodeType === 3)
      .map((node) => node.textContent.trim())
      .join("");
    if (!direct) continue;
    const style = getComputedStyle(el);
    const size = parseFloat(style.fontSize);
    if (!Number.isFinite(size) || size < 12)
      sizeBad.push({ el: describe(el), text: direct.slice(0, 30), size });
    const fg = parse(style.color);
    if (!fg || fg.a === 0) continue;
    const bg = backgroundOf(el);
    const fgBlended = fg.a < 1 ? blend(fg, bg) : fg;
    const ratio = contrast(fgBlended, bg);
    const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
    const required = large ? 3 : 4.5;
    minRatio = Math.min(minRatio, ratio);
    textChecks++;
    if (ratio < required)
      textBad.push({
        el: describe(el),
        text: direct.slice(0, 30),
        ratio: Math.round(ratio * 100) / 100,
        required,
      });
  }
  const primaries = [...root.querySelectorAll(".primary")]
    .filter(visible)
    .map((el) => (el.textContent || "").trim().slice(0, 40));
  const result = {
    overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    sizeBad: sizeBad.slice(0, 12),
    textBad: textBad.slice(0, 12),
    textChecks,
    minRatio: textChecks ? Math.round(minRatio * 100) / 100 : null,
    primaries,
  };
  if (dialog) {
    const rect = dialog.getBoundingClientRect();
    return {
      ...result,
      title: dialog.querySelector("h2")?.textContent?.trim() || "",
      dialogOverflowX: dialog.scrollWidth - dialog.clientWidth,
      inside:
        rect.left >= -1 &&
        rect.right <= innerWidth + 1 &&
        rect.top >= -1 &&
        rect.bottom <= innerHeight + 1,
      rect: [Math.round(rect.left), Math.round(rect.top), Math.round(rect.width), Math.round(rect.height)],
    };
  }
  const overlapBad = [];
  const stacked = ["block", "flex", "grid", "list-item", "fieldset"];
  const checkChildren = (parent, where) => {
    const kids = [...parent.children].filter((child) => {
      if (!visible(child)) return false;
      const position = getComputedStyle(child).position;
      return position !== "absolute" && position !== "fixed";
    });
    for (let i = 0; i < kids.length - 1; i++) {
      const a = kids[i];
      const b = kids[i + 1];
      const ra = a.getBoundingClientRect();
      const rb = b.getBoundingClientRect();
      const overlapX = Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left);
      if (overlapX <= 0) continue;
      const gap = rb.top - ra.bottom;
      if (gap >= -0.5) continue;
      const da = getComputedStyle(a).display;
      const db = getComputedStyle(b).display;
      if (!stacked.includes(da) || !stacked.includes(db)) continue;
      if (a.classList.contains("dashboard-row") && b.classList.contains("dashboard-row"))
        continue;
      overlapBad.push({
        where: `${where} (${describe(parent)})`,
        a: describe(a),
        b: describe(b),
        overlap: Math.round(-gap),
      });
    }
  };
  const view = document.querySelector("#view") || document.querySelector(".auth-card") || document.body;
  checkChildren(view, "page");
  for (const selector of [
    ".dashboard-panel",
    ".application-panel",
    ".application-attention",
    ".info-panel",
    ".section",
    ".section-notice",
    ".empty-state",
    ".request-detail",
    ".stack",
    ".auth-card",
  ])
    for (const el of document.querySelectorAll(selector)) checkChildren(el, "card");
  for (const button of view.querySelectorAll(
    "button, a.secondary, .heading-actions > *, .row-actions > *, nav.workspace-tabs a, .form-actions > *",
  )) {
    if (!visible(button)) continue;
    let next = button.nextElementSibling;
    while (next && !visible(next)) next = next.nextElementSibling;
    if (!next || !/^(BUTTON|A)$/.test(next.tagName)) continue;
    const rect = button.getBoundingClientRect();
    const nextRect = next.getBoundingClientRect();
    if (Math.abs(nextRect.top - rect.top) > 20) continue;
    const gap = nextRect.left - rect.right;
    if (gap < -0.5 && gap > -60)
      overlapBad.push({
        where: `buttons (${describe(button.parentElement)})`,
        a: describe(button),
        b: describe(next),
        overlap: Math.round(-gap),
      });
  }
  return { ...result, overlapBad: overlapBad.slice(0, 12), overlapChecks: overlapBad.length };
}


/* Reads the focused element after pressing Tab, to confirm the shared focus
   ring is painted on the keyboard focus target. */
function focusState() {
  const el = document.activeElement;
  if (!el || el === document.body) return { missing: true };
  const style = getComputedStyle(el);
  const ring =
    (style.outlineStyle !== "none" &&
      parseFloat(style.outlineWidth) >= 2 &&
      style.outlineColor !== "rgba(0, 0, 0, 0)") ||
    style.boxShadow !== "none";
  const rect = el.getBoundingClientRect();
  return {
    tag: el.tagName,
    text: (el.getAttribute("aria-label") || el.textContent || "").trim().replace(/\s+/g, " ").slice(0, 40),
    ring,
    visible: rect.width > 0 && rect.height > 0,
    inDialog: Boolean(el.closest("dialog")),
  };
}

async function waitReady(page, marker) {
  await page.waitForFunction(
    (text) => {
      const view = document.querySelector("#view");
      if (!view || !(view.innerText || "").includes(text)) return false;
      return !view.querySelector(".loading, .skeleton, [aria-busy='true']");
    },
    marker,
    { timeout: 30000 },
  );
}

async function closeOpenDialog(page) {
  for (let attempt = 0; attempt < 6; attempt++) {
    if ((await page.locator("dialog[open]").count()) === 0) break;
    await page.keyboard.press("Escape").catch(() => {});
    await page.waitForTimeout(60);
    if ((await page.locator("dialog[open]").count()) === 0) break;
    await page.evaluate(() => {
      const open = [...document.querySelectorAll("dialog[open]")];
      open[open.length - 1]?.close();
    });
  }
  await page.locator("dialog[open]").waitFor({ state: "detached", timeout: 5000 }).catch(() => {});
  if ((await page.locator("[data-row-menu][aria-expanded='true']").count()) > 0)
    await page.keyboard.press("Escape").catch(() => {});
}

async function pressTabFromStart(page) {
  await page.evaluate(() => {
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  });
  await page.keyboard.press("Tab");
  return page.evaluate(focusState);
}

/* A promise gate for holding one stalled API answer until the test releases it. */
function heldGate() {
  let markHeld;
  let release;
  const opened = new Promise((resolve) => (markHeld = resolve));
  const released = new Promise((resolve) => (release = resolve));
  return { markHeld, released, release, opened };
}

async function waitForHeld(gate, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`timed out waiting for the held ${label} request`)),
      60000,
    );
  });
  try {
    await Promise.race([gate.opened, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

async function showPolicies(page) {
  await page.evaluate((hash) => {
    if (location.hash === "#" + hash) location.hash = "#dashboard";
    location.hash = hash;
  }, "policies");
  await waitReady(page, READY.policies);
}

async function showRules(page) {
  await page.evaluate(() => {
    if (location.hash === "#rules") location.hash = "#dashboard";
    location.hash = "rules";
  });
  await waitReady(page, READY.rules);
}

async function watchViewRepaint(page) {
  await page.evaluate(() => {
    window.__viewReplaced = false;
    window.__viewObserver = new MutationObserver(() => {
      window.__viewReplaced = true;
    });
    window.__viewObserver.observe(document.getElementById("view"), {
      childList: true,
    });
  });
}

async function waitViewRepaint(page) {
  await page.waitForFunction(() => window.__viewReplaced === true, null, {
    timeout: 10000,
  });
  await page.evaluate(() => window.__viewObserver?.disconnect());
}

/* Audits the unauthenticated screens: setup, sign-in, password recovery and
   the second sign-in step. Each renders from its own stubbed API. */
async function auditAuthScreens(browser, base, failures) {
  const screens = [
    { name: "setup", ready: "Set up your gateway", setup: true },
    { name: "sign-in", ready: "Welcome back" },
    {
      name: "recover",
      ready: "Welcome back",
      click: "#recover-access",
      after: "Recover access",
    },
    {
      name: "mfa",
      ready: "Welcome back",
      mfa: true,
      after: "Two-factor authentication",
    },
  ];
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
  page.setDefaultTimeout(30000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message.slice(0, 200)));
  const routes = createRouteControl(page);
  let intercepted = false;
  let audited = 0;
  let checkedText = 0;
  for (const theme of ["light", "dark"]) {
    for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
      await page.setViewportSize(viewport);
      for (const screen of screens) {
        if (intercepted) await routes.release("**/api/**");
        await routes.intercept("**/api/**", async (route) => {
          const p = new URL(route.request().url()).pathname;
          if (p === "/api/setup")
            return route.fulfill({ json: { setup_required: screen.setup === true } });
          if (p === "/api/login/sso") return route.fulfill({ json: { enabled: false } });
          if (p === "/api/me") return route.fulfill({ status: 401, json: { error: "Unauthorized" } });
          if (p === "/api/login") return route.fulfill({ json: { mfa_required: true, ticket: "fixture-ticket" } });
          return route.fulfill({ json: [] });
        });
        intercepted = true;
        await page.goto("about:blank");
        await page.goto(base + "/");
        await page.getByRole("heading", { name: screen.ready, exact: true }).waitFor({ timeout: 30000 });
        if (screen.click) await page.locator(screen.click).click();
        if (screen.mfa) {
          await page.getByLabel("Username", { exact: true }).fill("operator");
          await page.getByLabel("Password", { exact: true }).fill("a-long-fixture-password");
          await page.getByRole("button", { name: "Sign in", exact: true }).click();
        }
        if (screen.after)
          await page.getByRole("heading", { name: screen.after, exact: true }).waitFor({ timeout: 30000 });
        await page.emulateMedia({ colorScheme: theme });
        await page.waitForFunction(
          (expected) => document.documentElement.dataset.theme === expected,
          theme,
        );
        const where = `${screen.name} ${theme} ${viewport.width}px`;
        if (screen.setup) {
          assert.equal(
            await page.getByLabel("Setup code", { exact: true }).count(),
            1,
            `${where}: setup asks for the Setup code`,
          );
          const cardText = await page.locator(".auth-card").innerText();
          assert.match(
            cardText,
            /Use a unique password of 14–72 bytes\./,
            `${where}: setup states the password rule`,
          );
          assert.match(
            cardText,
            /Your setup code is shown by the install script or kept in secrets\/bootstrap_secret\./,
            `${where}: setup says where the setup code is shown`,
          );
          assert.doesNotMatch(
            cardText,
            /alert rules/i,
            `${where}: setup help no longer explains alert rules`,
          );
        }
        const audit = await page.evaluate(auditView);
        checkedText += audit.textChecks;
        for (const bad of audit.sizeBad)
          failures.push(`${where}: text size ${bad.el} "${bad.text}" ${bad.size}px`);
        for (const bad of audit.textBad)
          failures.push(`${where}: text contrast ${bad.el} "${bad.text}" ${bad.ratio} < ${bad.required}`);
        for (const bad of audit.overlapBad)
          failures.push(`${where}: overlap ${bad.overlap}px ${bad.a} -> ${bad.b} in ${bad.where}`);
        if (audit.overflow > 0) failures.push(`${where}: ${audit.overflow}px sideways overflow`);
        if (audit.primaries.length > 1)
          failures.push(`${where}: ${audit.primaries.length} main buttons: ${audit.primaries.join(", ")}`);
        const focus = await pressTabFromStart(page);
        if (!focus.ring || !focus.visible)
          failures.push(`${where}: no visible focus ring on ${JSON.stringify(focus)}`);
        audited++;
      }
    }
  }
  for (const error of errors) failures.push("auth page error: " + error);
  if (intercepted) await routes.release("**/api/**");
  await page.close();
  return { audited, checkedText };
}

(async () => {
  const state = createFixtures();
  extendFixtures(state);
  const server = http.createServer((req, res) => {
    const file = path.join(
      repo,
      "internal/app/assets",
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
  const base = `http://127.0.0.1:${server.address().port}`;
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage({
      viewport: { width: 1440, height: 900 },
      reducedMotion: "reduce",
    });
    page.setDefaultTimeout(30000);
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message.slice(0, 200)));
    await attachApi(page, state);
    let statusHold = null;
    let policyHold = null;
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const pathname = new URL(request.url()).pathname;
      if (
        request.method() === "GET" &&
        pathname === "/api/status" &&
        statusHold
      ) {
        const hold = statusHold;
        statusHold = null;
        hold.markHeld();
        await hold.released;
      }
      if (
        request.method() === "GET" &&
        pathname === "/api/policies" &&
        policyHold
      ) {
        const hold = policyHold;
        policyHold = null;
        hold.markHeld();
        await hold.released;
      }
      if (request.method() === "POST" && pathname === "/api/agent-keys")
        return route.fulfill({ json: { api_key: "ae_live_fixture_show_once" } });
      if (
        request.method() === "POST" &&
        pathname === "/api/policy-capacity/check" &&
        state.forceCapacity
      ) {
        const mode = state.forceCapacity;
        state.forceCapacity = null;
        return route.fulfill({
          json: {
            would_create_new: true,
            blocked: mode === "blocked",
            distinct: 1,
            distinct_after: 2,
            estimated_bytes: 600 * 1048576,
            candidate_bytes: 300 * 1048576,
            memory_budget: 536870912,
            nearest_policy: "Office VPN bypass",
            differing_fields: ["mode"],
          },
        });
      }
      return route.fallback();
    });

    const failures = [];
    let auditedPages = 0;
    let auditedDialogs = 0;
    let textChecks = 0;
    const perTheme = { light: null, dark: null };

    for (const theme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme: theme });
      await page.goto(base + "/#dashboard");
      await waitReady(page, READY.dashboard);
      await page.evaluate((value) => {
        localStorage.setItem("aegis-theme", value);
        document.documentElement.dataset.theme = value;
      }, theme);
      const sidebarPages = await page
        .locator('nav[aria-label="Main navigation"] a.nav-page-link')
        .evaluateAll((nodes) => nodes.map((link) => link.getAttribute("href")));
      assert.ok(sidebarPages.length >= 16, `sidebar page links were found (${sidebarPages.length})`);
      for (const href of sidebarPages)
        assert.ok(
          ROUTES.some((entry) => `#${entry.route}` === href),
          `the basics walk knows the sidebar page ${href}: add its route and ready text to ROUTES`,
        );
      for (const viewport of [
        { width: 1440, height: 900 },
        { width: 390, height: 844 },
      ]) {
        await page.setViewportSize(viewport);
        for (const entry of ROUTES) {
          if (entry.setup) entry.setup(state);
          try {
            await page.evaluate((hash) => {
              if (location.hash === "#" + hash) location.hash = "#dashboard";
              location.hash = hash;
            }, entry.route);
            if (entry.reload) await page.reload();
            try {
              await waitReady(page, entry.ready);
            } catch {
              failures.push(`${entry.route} ${theme} ${viewport.width}px: did not render "${entry.ready}"`);
              continue;
            }
            await page.evaluate((value) => {
              document.documentElement.dataset.theme = value;
            }, theme);
            if (entry.advanced)
              await page.evaluate(() => {
                document.querySelectorAll("#view details.advanced").forEach((details) => {
                  details.open = true;
                });
              });
            const where = `${entry.route} ${theme} ${viewport.width}px`;
            const audit = await page.evaluate(auditView);
            textChecks += audit.textChecks;
            if (audit.minRatio !== null)
              perTheme[theme] =
                perTheme[theme] === null ? audit.minRatio : Math.min(perTheme[theme], audit.minRatio);
            for (const bad of audit.sizeBad)
              failures.push(`${where}: text size ${bad.el} "${bad.text}" ${bad.size}px`);
            for (const bad of audit.textBad)
              failures.push(`${where}: text contrast ${bad.el} "${bad.text}" ${bad.ratio} < ${bad.required}`);
            for (const bad of audit.overlapBad)
              failures.push(`${where}: overlap ${bad.overlap}px ${bad.a} -> ${bad.b} in ${bad.where}`);
            if (audit.overflow > 0) failures.push(`${where}: ${audit.overflow}px sideways overflow`);
            if (audit.primaries.length > 1)
              failures.push(`${where}: ${audit.primaries.length} main buttons: ${audit.primaries.join(", ")}`);
            const focus = await pressTabFromStart(page);
            if (!focus.ring || !focus.visible)
              failures.push(`${where}: no visible focus ring on ${JSON.stringify(focus)}`);
            auditedPages++;
          } finally {
            if (entry.teardown) entry.teardown(state);
          }
        }

        let dialogRoute = "";
        for (const dialog of DIALOGS) {
          if (dialogRoute !== dialog.route) {
            await page.evaluate((hash) => {
              if (location.hash === "#" + hash) location.hash = "#dashboard";
              location.hash = hash;
            }, dialog.route);
            try {
              await waitReady(page, dialog.ready || READY[dialog.route]);
            } catch {
              failures.push(`dialog ${dialog.name} ${theme} ${viewport.width}px: page ${dialog.route} did not render`);
              continue;
            }
            dialogRoute = dialog.route;
          }
          await page.evaluate((value) => {
            document.documentElement.dataset.theme = value;
          }, theme);
          const where = `dialog ${dialog.name} (${dialog.route}) ${theme} ${viewport.width}px`;
          try {
            if (dialog.open) await dialog.open(page, state);
            else await clickAction(page, dialog.action, dialog.row);
            if (dialog.title) await waitDialogTitle(page, dialog.title);
            if (dialog.form)
              await page.locator(dialog.form).waitFor({ state: "visible", timeout: 15000 });
            if (dialog.wait)
              await page.locator(dialog.wait).waitFor({ state: "visible", timeout: 15000 });
          } catch (error) {
            failures.push(
              `${where}: did not open ${dialog.title || dialog.form} (${String(error.message || error).split("\n")[0]})`,
            );
            await closeOpenDialog(page);
            continue;
          }
          await page.evaluate((value) => {
            document.documentElement.dataset.theme = value;
          }, theme);
          const audit = await page.evaluate(auditView, { dialog: true });
          textChecks += audit.textChecks || 0;
          if (audit.error) {
            failures.push(`${where}: ${audit.error}`);
            await closeOpenDialog(page);
            continue;
          }
          if (audit.overflow > 0) failures.push(`${where}: ${audit.overflow}px page sideways overflow`);
          if (audit.dialogOverflowX > 0)
            failures.push(`${where}: dialog scrolls sideways by ${audit.dialogOverflowX}px`);
          if (!audit.inside)
            failures.push(`${where}: dialog outside the viewport ${JSON.stringify(audit.rect)}`);
          for (const bad of audit.sizeBad)
            failures.push(`${where}: text size ${bad.el} "${bad.text}" ${bad.size}px`);
          for (const bad of audit.textBad)
            failures.push(`${where}: text contrast ${bad.el} "${bad.text}" ${bad.ratio} < ${bad.required}`);
          if (audit.primaries.length > 1)
            failures.push(`${where}: ${audit.primaries.length} main buttons: ${audit.primaries.join(", ")}`);
          let focus = await page.evaluate(focusState);
          if (!focus.ring || !focus.visible || !focus.inDialog) focus = await pressTabFromStart(page);
          if (!focus.ring || !focus.visible || !focus.inDialog)
            failures.push(`${where}: no visible focus ring inside the dialog on ${JSON.stringify(focus)}`);
          await closeOpenDialog(page);
          auditedDialogs++;
        }
      }
    }

    // A tap on a row menu entry lands while a background refresh answers: the
    // open menu must stay on its row, the table must keep its sideways scroll,
    // and the entry must open its dialog. Issues #1273 and #1294.
    const menuRefreshFailures = [];
    for (const viewport of [
      { width: 1440, height: 900 },
      { width: 390, height: 844 },
    ]) {
      const where = `row menu refresh ${viewport.width}px`;
      await page.setViewportSize(viewport);
      await showRules(page);
      const ruleRow = page
        .getByRole("row", { name: /Block \/legacy\/export/ })
        .first();
      const ruleToggle = ruleRow.locator("[data-row-menu]").first();
      // On a phone the person scrolls the table sideways to reach the row's
      // More actions button before tapping it.
      if (viewport.width < 600) await ruleToggle.scrollIntoViewIfNeeded();
      const scrollBefore = await page.evaluate(
        () => document.querySelector("#view .table-wrap")?.scrollLeft ?? 0,
      );
      const refresh = heldGate();
      statusHold = refresh;
      await page.evaluate(() =>
        document.dispatchEvent(new Event("visibilitychange")),
      );
      await waitForHeld(refresh, "status");
      await ruleToggle.click();
      await page
        .getByRole("menuitem", { name: "Test", exact: true })
        .first()
        .focus();
      await page.evaluate(() => {
        window.__viewReplaced = false;
        window.__refreshSawLoading = false;
        window.__refreshLostMenu = false;
        window.__refreshObserver = new MutationObserver(() => {
          const view = document.getElementById("view");
          if (view.querySelector(".loading")) window.__refreshSawLoading = true;
          if (!view.querySelector("[data-row-menu][aria-expanded='true']"))
            window.__refreshLostMenu = true;
          window.__viewReplaced = true;
        });
        window.__refreshObserver.observe(document.getElementById("view"), {
          childList: true,
          subtree: true,
        });
      });
      refresh.release();
      await page.waitForFunction(() => window.__viewReplaced === true, null, {
        timeout: 10000,
      });
      await page.evaluate(() => window.__refreshObserver?.disconnect());
      const afterRefresh = await page.evaluate(() => {
        const view = document.getElementById("view");
        const toggle = view.querySelector(
          "[data-row-menu][aria-expanded='true']",
        );
        const menu = toggle?.nextElementSibling;
        const item = [...view.querySelectorAll(".row-menu-item")].find(
          (node) => node.textContent.trim() === "Test",
        );
        const rect = toggle?.getBoundingClientRect();
        return {
          sawLoading: window.__refreshSawLoading,
          lostMenu: window.__refreshLostMenu,
          scrollLeft: view.querySelector(".table-wrap")?.scrollLeft ?? 0,
          open: Boolean(toggle) && menu instanceof HTMLElement && !menu.hidden,
          anchorVisible:
            Boolean(rect) &&
            rect.width > 0 &&
            rect.right > 0 &&
            rect.left < window.innerWidth &&
            rect.top < window.innerHeight,
          itemVisible: Boolean(item && item.getClientRects().length),
          focused:
            document.activeElement?.closest?.(".row-menu-item")?.textContent?.trim() ??
            document.activeElement?.tagName ??
            "none",
        };
      });
      const check = (ok, message) => {
        if (!ok) menuRefreshFailures.push(`${where}: ${message}`);
      };
      check(
        !afterRefresh.sawLoading,
        "the refresh replaces the table with a loading placeholder",
      );
      check(
        !afterRefresh.lostMenu,
        "the open row menu disappears during the refresh",
      );
      check(
        afterRefresh.scrollLeft === scrollBefore,
        `the refresh changes the table's sideways scroll (${afterRefresh.scrollLeft} instead of ${scrollBefore})`,
      );
      check(
        afterRefresh.anchorVisible,
        "the row's action button leaves the screen",
      );
      check(afterRefresh.open, "the row menu is closed after the refresh");
      check(afterRefresh.itemVisible, "the Test entry is not visible");
      check(
        afterRefresh.focused === "Test",
        `focus is on ${JSON.stringify(afterRefresh.focused)} instead of the Test entry`,
      );
      if (afterRefresh.itemVisible && afterRefresh.open) {
        await page
          .getByRole("menuitem", { name: "Test", exact: true })
          .first()
          .click();
        try {
          await waitDialogTitle(page, "Test a rule against evidence");
          await page
            .locator("#replay-form")
            .waitFor({ state: "visible", timeout: 15000 });
        } catch (error) {
          menuRefreshFailures.push(
            `${where}: the Test dialog did not open (${String(error.message || error).split("\n")[0]})`,
          );
        }
      }
      await closeOpenDialog(page);
    }
    assert.deepEqual(
      menuRefreshFailures,
      [],
      `row menu entry after a refresh:\n${menuRefreshFailures.join("\n")}`,
    );

    // A background refresh while a row menu is open repaints the table: the
    // menu stays open and focus stays on the menu item. Issue #1273.
    await page.setViewportSize({ width: 1440, height: 900 });
    await showPolicies(page);
    const status = heldGate();
    statusHold = status;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await waitForHeld(status, "status");
    const menuRow = page
      .getByRole("region", { name: "Protection policies", exact: true })
      .locator("tbody tr")
      .first();
    await menuRow.locator("[data-row-menu]").click();
    await page.getByRole("menuitem", { name: "History", exact: true }).first().focus();
    await watchViewRepaint(page);
    status.release();
    await waitViewRepaint(page);
    const keptMenu = await page.evaluate(() => {
      const toggle = document.querySelector(
        "[data-row-menu][aria-expanded='true']",
      );
      const menu = toggle?.nextElementSibling;
      const active = document.activeElement;
      return {
        open: Boolean(toggle) && menu instanceof HTMLElement && !menu.hidden,
        focused: active?.textContent?.trim(),
        focusedInMenu: Boolean(active?.closest(".row-menu")),
        focusedConnected: Boolean(active?.isConnected),
      };
    });
    assert.equal(keptMenu.open, true, "a background refresh keeps the row menu open");
    assert.equal(keptMenu.focused, "History", "focus stays on the row menu item");
    assert.equal(keptMenu.focusedInMenu, true, "focus stays inside the row menu");
    assert.equal(keptMenu.focusedConnected, true, "the focused item is the current one");
    await page.keyboard.press("Escape");

    // At 390 px the repaint keeps the table's sideways scroll, so the row's
    // action button stays on screen and the open menu is reopened with its
    // focus. Issues #1273 and #1294.
    await page.setViewportSize({ width: 390, height: 844 });
    await showPolicies(page);
    const mobileStatus = heldGate();
    statusHold = mobileStatus;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await waitForHeld(mobileStatus, "status");
    const mobileRow = page
      .getByRole("region", { name: "Protection policies", exact: true })
      .locator("tbody tr")
      .first();
    await page.evaluate(() => {
      const wrap = document.querySelector("#view .table-wrap");
      if (wrap) wrap.scrollLeft = wrap.scrollWidth;
    });
    const wasOnScreen = await mobileRow.locator("[data-row-menu]").evaluate((el) => {
      const rect = el.getBoundingClientRect();
      return (
        rect.width > 0 &&
        rect.height > 0 &&
        rect.right > 0 &&
        rect.bottom > 0 &&
        rect.left < window.innerWidth &&
        rect.top < window.innerHeight
      );
    });
    assert.equal(wasOnScreen, true, "the row's action button is scrolled into view before the refresh");
    await mobileRow.locator("[data-row-menu]").click();
    await page.getByRole("menuitem", { name: "History", exact: true }).first().focus();
    await watchViewRepaint(page);
    mobileStatus.release();
    await waitViewRepaint(page);
    const keptMobile = await mobileRow.locator("[data-row-menu]").evaluate((el) => {
      const menu = el.nextElementSibling;
      const rect = el.getBoundingClientRect();
      return {
        anchorVisible:
          rect.width > 0 &&
          rect.height > 0 &&
          rect.right > 0 &&
          rect.bottom > 0 &&
          rect.left < window.innerWidth &&
          rect.top < window.innerHeight,
        open: el.getAttribute("aria-expanded") === "true",
        menuShown: menu instanceof HTMLElement && !menu.hidden,
        focusedInMenu: Boolean(document.activeElement?.closest(".row-menu")),
      };
    });
    assert.equal(keptMobile.anchorVisible, true, "the repaint keeps the table's sideways scroll so the action button stays on screen");
    assert.equal(keptMobile.open, true, "a repaint keeps the row menu open at 390 px too");
    assert.equal(keptMobile.menuShown, true, "the reopened menu is shown on its row");
    assert.equal(keptMobile.focusedInMenu, true, "focus returns to the menu item at 390 px");
    await page.keyboard.press("Escape");

    // A menu dismissed while the refresh's data fetch is in flight stays
    // closed: the repaint must not reopen it or move focus back. Issue #1273.
    await page.setViewportSize({ width: 1440, height: 900 });
    await showPolicies(page);
    const dismissStatus = heldGate();
    const dismissRender = heldGate();
    statusHold = dismissStatus;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await waitForHeld(dismissStatus, "status");
    const dismissRow = page
      .getByRole("region", { name: "Protection policies", exact: true })
      .locator("tbody tr")
      .first();
    await dismissRow.locator("[data-row-menu]").click();
    await page.getByRole("menuitem", { name: "History", exact: true }).first().focus();
    // The policy list read is cached for 15 s, so let that entry expire before
    // the background repaint asks for it over the network.
    await page.waitForTimeout(16000);
    policyHold = dismissRender;
    dismissStatus.release();
    await waitForHeld(dismissRender, "policies");
    await page.keyboard.press("Escape");
    const dismissed = await page.evaluate(() => ({
      open: document.querySelector("[data-row-menu][aria-expanded='true']") !== null,
      focusedInMenu: Boolean(document.activeElement?.closest(".row-menu")),
    }));
    assert.equal(dismissed.open, false, "Escape closes the row menu while the refresh is in flight");
    assert.equal(dismissed.focusedInMenu, false, "focus leaves the closed row menu");
    await watchViewRepaint(page);
    dismissRender.release();
    await waitViewRepaint(page);
    const afterDismiss = await page.evaluate(() => {
      const toggle = document.querySelector(
        "[data-row-menu][aria-expanded='true']",
      );
      const menu = toggle?.nextElementSibling;
      return {
        open: Boolean(toggle) && menu instanceof HTMLElement && !menu.hidden,
        focusedInMenu: Boolean(document.activeElement?.closest(".row-menu")),
      };
    });
    assert.equal(afterDismiss.open, false, "a menu dismissed during the refresh stays closed");
    assert.equal(afterDismiss.focusedInMenu, false, "focus does not return to the dismissed menu");

    const auth = await auditAuthScreens(browser, base, failures);
    const auditedAuth = auth.audited;
    textChecks += auth.checkedText;

    for (const error of pageErrors) failures.push("page error: " + error);
    assert.deepEqual(
      failures,
      [],
      `${failures.length} dashboard basics findings:\n` + failures.slice(0, 40).join("\n"),
    );
    assert.ok(auditedPages >= ROUTES.length * 4, `every page was measured in both themes and widths (${auditedPages})`);
    assert.ok(auditedDialogs >= DIALOGS.length * 4, `every dialog was measured in both themes and widths (${auditedDialogs})`);
    assert.ok(auditedAuth >= 16, `every sign-in screen was measured in both themes and widths (${auditedAuth})`);
    assert.ok(textChecks > 1000, `text elements were measured (${textChecks})`);
    assert.ok(perTheme.light >= 4.5, `light text contrast ${perTheme.light}:1`);
    assert.ok(perTheme.dark >= 4.5, `dark text contrast ${perTheme.dark}:1`);
    console.log(
      `PASS: dashboard basics across ${auditedPages} page views, ${auditedDialogs} dialogs and ${auditedAuth} sign-in screens at 1440x900 and 390x844 in light and dark; ` +
        `${textChecks} text runs checked; lowest text contrast light ${perTheme.light}:1 dark ${perTheme.dark}:1; ` +
        "no overlap, no sideways scrolling, at most one main button, and a visible keyboard focus ring throughout.",
    );
  } finally {
    await browser?.close();
    server.close();
  }
})().catch((error) => {
  console.error(error.stack || error.message || error);
  process.exit(1);
});
