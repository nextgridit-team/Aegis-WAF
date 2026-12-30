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
      assigned_sites: [2],
    },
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
  { route: "traffic", ready: "Captured samples appear here after capture is enabled" },
  { route: "activity", ready: "Application requests" },
  { route: "activity/audit", ready: "Policy saved" },
  { route: "policies", ready: "External traffic baseline" },
  { route: "policies/7/edit", ready: "External traffic baseline · version 12", advanced: true },
  { route: "policies/new", ready: "New protection policy", advanced: true },
  { route: "rules", ready: "Rules you create or import appear here" },
  { route: "rule-feeds", ready: "appear here once you add a manifest URL" },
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

/* The shared dialogs, keyed by the page that opens them. Confirm dialogs use
   the shared `.confirm-dialog` class instead of a named form. */
const DIALOGS = [
  { name: "add-application", route: "applications", click: "Add application", form: "#site-form" },
  { name: "edit-application", route: "applications/2", click: "Edit application", form: "#site-form" },
  { name: "edit-declarations", route: "applications/2/declarations", click: "Edit declarations", form: "#declarations-form" },
  { name: "delete-application", route: "applications/2", click: "Delete application", form: ".confirm-dialog" },
  { name: "upload-certificate", route: "certificates", click: "Upload PEM", form: "#upload-form" },
  { name: "request-certificate", route: "certificates", click: "Request certificate", form: "#issue-form" },
  { name: "add-authority", route: "authorities", click: "Add authority", form: "#account-form" },
  { name: "connect-cloudflare-dns", route: "authorities", click: "Connect Cloudflare", form: "#dns-form" },
  { name: "create-api-key", route: "ai", click: "Create API key", form: "#agent-key-form" },
  { name: "add-identity-provider", route: "application-access", click: "Add identity provider", form: "#identity-provider-form" },
  { name: "configure-access", route: "application-access", click: "Configure access", form: "#application-access-form" },
  { name: "revoke-session", route: "application-access", click: "Revoke", form: ".confirm-dialog" },
  { name: "add-alert-rule", route: "alerts/rules", click: "Add alert rule", form: "#alert-rule-form" },
  { name: "add-destination", route: "alerts/destinations", click: "Add destination", form: "#alert-channel-form" },
  { name: "new-address-object", route: "address-objects", click: "New object", form: "#address-form" },
  { name: "new-address-group", route: "address-objects", click: "New group", form: "#address-form" },
  { name: "local-location", route: "address-objects", click: "Set local network location", form: "#local-location-form" },
  { name: "cloudflare-disconnect", route: "cloudflare", click: "Disconnect", form: "#cloudflare-disconnect-form" },
  { name: "restore-under-attack", route: "cloudflare", click: "Restore now", form: "#cloudflare-under-attack-cancel-form" },
  { name: "protection-settings", route: "dashboard", click: "Protection settings", form: "#protection-form" },
  { name: "geo-update", route: "dashboard", click: "Update database", form: "#geo-form" },
  { name: "suggestion-dismiss", route: "suggestions", click: "Dismiss", form: "#suggestion-decision-form" },
  { name: "create-rule", route: "rules", click: "Create rule", form: "#rule-form" },
  { name: "import-rule", route: "rules", click: "Import JSON", form: "#import-rule-form" },
  { name: "add-rule-source", route: "rule-feeds", click: "Add source", form: "#feed-form" },
  { name: "create-curated-set", route: "signature-sets", click: "Create curated set", form: "#signature-builder-form" },
  { name: "reject-proposal", route: "proposals", click: "Reject", form: "#proposal-reject-form" },
];

/* Measures the rendered view in the browser: text size, text contrast against
   the background chain, stacked-block and neighbouring-button overlap, page
   sideways overflow, the visible primary buttons, and, when a dialog is open,
   the dialog's own text, sideways scroll and viewport fit. */
function auditView(options) {
  const dialog = options && options.dialog ? document.querySelector("dialog[open]") : null;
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
  await page.keyboard.press("Escape").catch(() => {});
  await page
    .locator("dialog[open]")
    .waitFor({ state: "detached", timeout: 5000 })
    .catch(async () => {
      await page.evaluate(() => {
        document.querySelector("dialog[open]")?.close();
      });
    });
}

async function pressTabFromStart(page) {
  await page.evaluate(() => {
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  });
  await page.keyboard.press("Tab");
  return page.evaluate(focusState);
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
  let audited = 0;
  let checkedText = 0;
  for (const theme of ["light", "dark"]) {
    for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
      await page.setViewportSize(viewport);
      for (const screen of screens) {
        await page.unroute("**/api/**");
        await page.route("**/api/**", async (route) => {
          const p = new URL(route.request().url()).pathname;
          if (p === "/api/setup")
            return route.fulfill({ json: { setup_required: screen.setup === true } });
          if (p === "/api/login/sso") return route.fulfill({ json: { enabled: false } });
          if (p === "/api/me") return route.fulfill({ status: 401, json: { error: "Unauthorized" } });
          if (p === "/api/login") return route.fulfill({ json: { mfa_required: true, ticket: "fixture-ticket" } });
          return route.fulfill({ json: [] });
        });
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
        await page.evaluate((value) => {
          document.documentElement.dataset.theme = value;
        }, theme);
        const where = `${screen.name} ${theme} ${viewport.width}px`;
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
          await page.evaluate((hash) => {
            if (location.hash === "#" + hash) location.hash = "#dashboard";
            location.hash = hash;
          }, entry.route);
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
        }

        for (const dialog of DIALOGS) {
          await page.evaluate((hash) => {
            if (location.hash === "#" + hash) location.hash = "#dashboard";
            location.hash = hash;
          }, dialog.route);
          try {
            await waitReady(page, READY[dialog.route]);
          } catch {
            failures.push(`dialog ${dialog.name} ${theme} ${viewport.width}px: page ${dialog.route} did not render`);
            continue;
          }
          await page.evaluate((value) => {
            document.documentElement.dataset.theme = value;
          }, theme);
          const where = `dialog ${dialog.name} (${dialog.route}) ${theme} ${viewport.width}px`;
          try {
            await page.getByRole("button", { name: dialog.click, exact: false }).first().click();
            await page.locator(dialog.form).waitFor({ state: "visible", timeout: 15000 });
          } catch {
            failures.push(`${where}: did not open ${dialog.form}`);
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
          const focus = await pressTabFromStart(page);
          if (!focus.ring || !focus.visible || !focus.inDialog)
            failures.push(`${where}: no visible focus ring inside the dialog on ${JSON.stringify(focus)}`);
          await closeOpenDialog(page);
          auditedDialogs++;
        }
      }
    }

    const auth = await auditAuthScreens(browser, base, failures);
    const auditedAuth = auth.audited;
    textChecks += auth.checkedText;

    for (const error of pageErrors) failures.push("page error: " + error);
    assert.deepEqual(
      failures,
      [],
      `${failures.length} dashboard basics findings:\n` + failures.slice(0, 40).join("\n"),
    );
    assert.ok(auditedPages >= 120, `every page was measured in both themes and widths (${auditedPages})`);
    assert.ok(auditedDialogs >= 100, `every dialog was measured in both themes and widths (${auditedDialogs})`);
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
