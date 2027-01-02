/* aegis-browser-suite: {"name": "local-flow"} */
/* Live page UX fixture.
 *
 * Serves the production dashboard bundle against synthetic management API
 * responses and checks the Live page: status first, map, applications, trend,
 * lists and request log with one filter for everything, Simple and Analyst,
 * pause, wall view, keyboard use, CSV safety and the edge scenarios. Every
 * name, address and figure is made up from documentation ranges.
 *
 * Run: BROWSER_EXECUTABLE=/path/to/chromium node tests/live-page-ui.cjs
 * Screenshots go to BROWSER_ARTIFACT_DIR (default /tmp/aegis-live-page-ux).
 */
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const repo = path.join(__dirname, "..");
const out =
  process.env.BROWSER_ARTIFACT_DIR ||
  path.join(os.tmpdir(), "aegis-live-page-ux");
fs.mkdirSync(out, { recursive: true });
const NOW = new Date().toISOString();
const OLD = new Date(Date.now() - 20000).toISOString();

let scenario = "attack";
let counter = 0;
let addEvents = false;
let mutateAttack = false;
let lastRequests = [];
let groupActionPreview = null;
let groupActionPosts = [];

const counts = (requests, allowed, blocked, observed) => ({
  requests,
  allowed,
  blocked,
  observed,
});
const empty = () => counts(0, 0, 0, 0);
const appItem = (id, name, status, data) => ({
  site_id: id,
  name,
  status,
  usual: 2,
  ...data,
  internet: data.internet || counts(data.requests, data.allowed, data.blocked, data.observed),
  lan: data.lan || empty(),
  trend_blocked: Array.from({ length: 30 }, (_, i) => (i > 24 ? data.blocked : 0)),
  trend_lan_blocked: Array(30).fill(0),
  trend_requests: curve(data.requests, 30, data.blocked > 0 ? "rising" : "flat"),
});
const baseApps = () => [
  appItem(1, "Cloud", "under_attack", {
    requests: 113,
    allowed: 40,
    blocked: 70,
    observed: 3,
    internet: counts(100, 37, 60, 3),
    lan: counts(13, 3, 10, 0),
  }),
  appItem(2, "Search", "above_usual", {
    requests: 30,
    allowed: 12,
    blocked: 18,
    observed: 0,
    internet: counts(30, 12, 18, 0),
    lan: empty(),
  }),
  appItem(3, "Jellyfin", "blocked_from_lan", {
    requests: 960,
    allowed: 958,
    blocked: 2,
    observed: 0,
    internet: counts(350, 350, 0, 0),
    lan: counts(610, 608, 2, 0),
  }),
  appItem(4, "Home Assistant", "normal", {
    requests: 142,
    allowed: 140,
    blocked: 0,
    observed: 2,
    internet: counts(52, 50, 0, 2),
    lan: counts(90, 90, 0, 0),
  }),
];
const baseCountries = () => [
  { country: "NL", name: "Netherlands", allowed: 4, blocked: 34, observed: 0, map_point: { latitude: 52.1, longitude: 5.1 } },
  { country: "DE", name: "Germany", allowed: 8, blocked: 12, observed: 0, map_point: { latitude: 51, longitude: 10.4 } },
  { country: "SG", name: "Singapore", allowed: 2, blocked: 9, observed: 0, map_point: { latitude: 1.35, longitude: 103.8 } },
  { country: "FR", name: "France", allowed: 16, blocked: 14, observed: 0, map_point: { latitude: 48.85, longitude: 2.35 } },
  { country: "US", name: "United States of America", allowed: 419, blocked: 9, observed: 5, map_point: { latitude: 40, longitude: -100 } },
];
const spread = (total, length) => {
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
const curve = (total, length, mode) => {
  if (!length) return [];
  const weights = Array.from({ length }, (_, i) => {
    const t = length === 1 ? 1 : i / (length - 1);
    if (mode === "rising") return 0.2 + t * t * 3.8;
    if (mode === "falling") return 2.4 - t * 1.8;
    return 1;
  });
  const sum = weights.reduce((a, b) => a + b, 0);
  const out = weights.map((w) => Math.floor((total * w) / sum));
  let rest = total - out.reduce((a, b) => a + b, 0);
  for (let i = 0; i < length && rest > 0; i++, rest--) out[length - 1 - i] += 1;
  return out;
};
const sumApps = (apps) => {
  const total = { requests: 0, allowed: 0, blocked: 0, observed: 0 };
  const internet = { requests: 0, allowed: 0, blocked: 0, observed: 0 };
  const lan = { requests: 0, allowed: 0, blocked: 0, observed: 0 };
  for (const app of apps) {
    for (const key of Object.keys(total)) {
      total[key] += app[key] || 0;
      internet[key] += app.internet?.[key] || 0;
      lan[key] += app.lan?.[key] || 0;
    }
  }
  return { ...total, internet, lan };
};
const baseEvents = () => {
  const list = [];
  const now = Date.now();
  const hostile = scenario === "markup";
  const total = scenario === "heavy" || scenario === "thousand" ? 200 : 120;
  for (let i = 0; i < total; i++) {
    const blocked = i % 4 === 0;
    const observed = i % 9 === 0;
    const lan = i % 4 === 0;
    list.push({
      id: 5000 - i,
      at: new Date(now - i * 1000).toISOString(),
      site_id: i % 9 === 0 ? 0 : i % 3 === 0 ? 3 : 1,
      site_name: hostile && i === 2
        ? '<img src=x onerror=window.__xss=5>'
        : i % 9 === 0 ? "No matching application" : i % 3 === 0 ? "Jellyfin" : i === 5 ? "=1+1" : "Cloud",
      method: i % 2 ? "POST" : "GET",
      status: blocked ? 403 : 200,
      blocked,
      peer: lan ? "192.168.50.54" : `203.0.113.${20 + (i % 5)}`,
      country: lan ? "US" : i === 5 || i === 9 ? "FR" : "NL",
      region_code: "NH",
      region_name: lan ? "" : "North Holland",
      path_class: i === 7 ? '"><img src=x onerror=window.__xss=1>' : i % 3 === 0 ? "/login" : "/api/items/{id}",
      kind: blocked ? "login_guessing" : observed ? "country" : "",
      kind_name: blocked ? "Login guessing" : observed ? "Country not allowed" : "",
      rule_ids: blocked ? ["942100"] : [],
      result: blocked ? "blocked" : observed ? "observed" : "allowed",
      observed,
      client_objects: hostile ? ['<img src=x onerror=window.__xss=4>'] : lan ? ["Office laptop"] : ["Known client"],
      response_source: blocked ? "waf" : "upstream",
      location_source: lan ? "local_unlocated" : "geoip",
      source_network: lan ? "lan" : "internet",
      map_point: lan ? undefined : { latitude: 52.1, longitude: 5.1 },
    });
  }
  return list;
};

function summaryFrom(params) {
  const minutes = Number(params.get("minutes") || 5);
  let apps = baseApps();
  let countries = baseCountries();
  let idle = [{ site_id: 5, name: "Notes" }];
  let unknown = empty();
  let quiet = scenario === "quiet";
  let lanOnly = scenario === "lan-only";
  let markup = scenario === "markup";
  if (quiet) {
    apps = [
      appItem(1, "Cloud", "normal", { requests: 80, allowed: 80, blocked: 0, observed: 0, internet: counts(70, 70, 0, 0), lan: counts(10, 10, 0, 0) }),
      appItem(2, "Search", "normal", { requests: 30, allowed: 30, blocked: 0, observed: 0, internet: counts(30, 30, 0, 0), lan: empty() }),
      appItem(3, "Jellyfin", "normal", { requests: 960, allowed: 960, blocked: 0, observed: 0, internet: counts(350, 350, 0, 0), lan: counts(610, 610, 0, 0) }),
      appItem(4, "Home Assistant", "normal", { requests: 142, allowed: 142, blocked: 0, observed: 0, internet: counts(52, 52, 0, 0), lan: counts(90, 90, 0, 0) }),
    ];
    countries = [];
  } else if (scenario === "disabled-app") {
    apps = [
      ...baseApps(),
      appItem(6, "Archived", "disabled", { requests: 12, allowed: 12, blocked: 0, observed: 0, internet: counts(12, 12, 0, 0), lan: empty() }),
    ];
    countries = baseCountries().map((country, index) => (index === 4 ? { ...country, allowed: country.allowed + 12 } : country));
  } else if (scenario === "apps-60" || scenario === "apps-12") {
    const total = scenario === "apps-60" ? 60 : 12;
    apps = [];
    for (let index = 1; index <= total; index++)
      apps.push(
        appItem(100 + index, index === 7 ? "Application 07 with a very long descriptive name that wraps" : `Application ${String(index).padStart(2, "0")}`, index % 10 === 0 ? "under_attack" : "normal", {
          requests: index * 2,
          allowed: index * 2 - 1,
          blocked: index % 10 === 0 ? 4 : 1,
          observed: 0,
          internet: counts(index * 2, index * 2 - 1, index % 10 === 0 ? 4 : 1, 0),
          lan: empty(),
        }),
      );
    idle = [
      { site_id: 501, name: "Idle one" },
      { site_id: 502, name: "Idle two" },
    ];
  } else if (scenario === "apps-1") {
    apps = apps.slice(0, 1);
  } else if (scenario === "apps-0") {
    apps = [];
    idle = [];
  } else if (scenario === "heavy" || scenario === "thousand") {
    const requests = scenario === "heavy" ? 1200 : 60000;
    const blocked = scenario === "heavy" ? 250 : 12000;
    const observed = 5;
    const allowed = requests - blocked - observed;
    apps = [
      appItem(1, "Cloud", "under_attack", {
        requests,
        allowed,
        blocked,
        observed,
        internet: counts(requests - 20, allowed - 1, blocked, observed),
        lan: counts(20, 1, 0, 0),
      }),
    ];
    idle = [];
  } else if (scenario === "lan-only") {
    apps = baseApps().map((app) => ({
      ...app,
      internet: empty(),
      lan: counts(app.requests, app.allowed, app.blocked, app.observed),
    }));
    countries = [];
  } else if (scenario === "unknown-only") {
    countries = [];
  }
  let totals = sumApps(apps);
  if (quiet) {
    const places = [
      ["NL", "Netherlands", 52.1, 5.1],
      ["DE", "Germany", 51, 10.4],
      ["FR", "France", 48.85, 2.35],
      ["US", "United States of America", 40, -100],
    ];
    const allowedParts = spread(totals.internet.allowed, places.length);
    const blockedParts = spread(totals.internet.blocked, places.length);
    const observedParts = spread(totals.internet.observed, places.length);
    countries = places.map(([country, name, latitude, longitude], index) => ({
      country,
      name,
      allowed: allowedParts[index],
      blocked: blockedParts[index],
      observed: observedParts[index],
      map_point: { latitude, longitude },
    }));
  }
  if (mutateAttack) apps = apps.map((app, index) => (index === 0 ? { ...app, name: "Cloud B" } : app));
  const appOverride = ["apps-60", "apps-12", "heavy", "thousand", "apps-1", "apps-0"].includes(scenario);
  if (appOverride) {
    countries =
      totals.internet.requests > 0
        ? [
            {
              country: "US",
              name: "United States of America",
              allowed: totals.internet.allowed,
              blocked: totals.internet.blocked,
              observed: totals.internet.observed,
              map_point: { latitude: 40, longitude: -100 },
            },
          ]
        : [];
  }
  if (scenario === "countries-100" || scenario === "countries-1" || scenario === "countries-0") {
    const codes =
      "AF AL DZ AD AO AR AM AU AT AZ BS BH BD BY BE BZ BJ BT BO BA BW BR BN BG BF BI CV KH CM CA CF TD CL CN CO KM CD CG CR CI HR CU CY CZ DK DJ DM DO EC EG SV GQ ER EE SZ ET FJ FI FR GA GM GE DE GH GR GD GT GN GW GY HT HN HU IS IN ID IR IQ IE IL IT JM JP JO KZ KE KI KP KR KW KG LA LV LB LS LR LY LI LT LU MG MW MY MV ML MT MH MR MU MX FM MD MN ME MA MZ MM NA NR NP NL NZ NI NE NG MK NO OM PK PW PA PG PY PE PH PL PT QA RO RU RW KN LC VC WS SM ST SA SN RS SC SL SG SK SI SB SO ZA SS ES LK SD SR SE CH SY TJ TZ TH TL TG TO TT TN TR TM TV UG UA AE GB US UY UZ VU VA VE VN YE ZM ZW".split(
        " ",
      );
    const limit = scenario === "countries-100" ? 100 : scenario === "countries-1" ? 1 : 0;
    const next = codes.slice(0, limit).map((code, i) => ({
      country: code,
      name: `Example country ${String(i + 1).padStart(3, "0")}`,
      allowed: 0,
      blocked: 0,
      observed: 0,
      map_point: i < 3 ? { latitude: 10 + i, longitude: 10 * i } : undefined,
    }));
    if (limit === 0) {
      unknown = { ...totals.internet };
      countries = [];
    } else {
      const allowedParts = spread(totals.internet.allowed, limit);
      const blockedParts = spread(totals.internet.blocked, limit);
      const observedParts = spread(totals.internet.observed, limit);
      next.forEach((country, i) => {
        country.allowed = allowedParts[i];
        country.blocked = blockedParts[i];
        country.observed = observedParts[i];
      });
      countries = next.filter((country) => country.allowed + country.blocked + country.observed > 0);
    }
  } else if (scenario === "unknown-only") {
    unknown = { ...totals.internet };
  } else if (lanOnly) {
    unknown = empty();
  } else if (!quiet) {
    // baseCountries already sums to totals.internet
  }
  if (scenario === "no-location" || scenario === "gateway-unknown") {
    countries = countries.map((country) => ({ ...country, map_point: undefined }));
  }
  if (markup) {
    apps = apps.map((app, index) =>
      index === 0
        ? { ...app, name: '=1+1 <img src=x onerror=window.__xss=2>' }
        : app,
    );
    countries = countries.map((country, index) =>
      index === 0
        ? { ...country, name: "<b onclick=window.__xss=6>Netherlands</b>" }
        : country,
    );
    totals = sumApps(apps);
  }
  const quietTotals = totals;
  const incidents = quiet || lanOnly
    ? lanOnly
      ? [
          {
            kind: "unusual_request_format",
            kind_name: "Unusual request format",
            level: "raised",
            lan: true,
            count: 2,
            per_minute: 2,
            applications: [{ site_id: 3, name: "Jellyfin" }],
            applications_omitted: 0,
            sources: [{ lan: true, count: 2 }],
            sources_omitted: 0,
            first_seen: OLD,
            last_seen: NOW,
            got_through: 0,
            got_through_observed: 0,
            advice: { code: "identify_device", text: "Find out which device on your network is being blocked, then decide whether a rule is too strict." },
          },
        ]
      : []
    : [
        {
          kind: "login_guessing",
          kind_name: "Login guessing",
          level: "attack",
          count: 70,
          per_minute: 37,
          applications: [{ site_id: 1, name: "Cloud" }],
          applications_omitted: 0,
          sources: [{ country: "NL", name: "Netherlands", count: 34 }],
          sources_omitted: 0,
          main_address: { address: "203.0.113.42", names: ["Known client"], lan: false, blocked: 30 },
          first_seen: OLD,
          last_seen: NOW,
          got_through: 4,
          got_through_observed: 1,
          advice: { code: "strengthen_login", text: "Turn on two-step sign-in for this application if it is off, and consider simulating a longer block on the main address.", operation: "simulate_rule_impact" },
        },
        {
          kind: "scanner_probes",
          kind_name: "Scanner probes",
          level: "raised",
          count: 20,
          per_minute: 15,
          applications: [{ site_id: 1, name: markup ? '=1+1 <img src=x onerror=window.__xss=2>' : "Cloud" }],
          applications_omitted: 0,
          sources: [{ country: "SG", name: "Singapore", count: 15 }],
          sources_omitted: 0,
          main_address: { address: "203.0.113.17", lan: false, blocked: 15 },
          first_seen: OLD,
          last_seen: NOW,
          got_through: 0,
          got_through_observed: 0,
          advice: { code: "monitor_scanner", text: "Scanner probes are common on a public address. Keep the applications up to date." },
        },
      ];
  const state = quiet ? "quiet" : lanOnly ? "raised" : "attack";
  const timelineLength = Math.min(60, Math.max(2, minutes * 2));
  const allowedTimeline = curve(totals.allowed, timelineLength, "falling");
  const blockedTimeline = curve(totals.blocked, timelineLength, "rising");
  const observedTimeline = spread(totals.observed, timelineLength);
  const kindRows = quiet || lanOnly
    ? []
    : [
        { kind: "login_guessing", name: "Login guessing", blocked: Math.min(62, totals.blocked), observed: 0 },
        { kind: "sql_injection", name: "SQL injection", blocked: Math.max(0, Math.min(28, totals.blocked - 62)), observed: 0 },
      ];
  const addressRows = quiet || lanOnly
    ? []
    : [
        { address: "203.0.113.42", names: ["Known client"], lan: false, blocked: Math.min(50, totals.blocked) },
        { address: "203.0.113.17", lan: false, blocked: Math.max(0, Math.min(25, totals.blocked - 50)) },
      ];
  const ruleRows = quiet || lanOnly
    ? []
    : [
        { rule_id: 942100, blocked: Math.min(60, totals.blocked), observed: Math.min(3, totals.observed) },
        { rule_id: 949110, blocked: Math.max(0, totals.blocked - 60), observed: Math.max(0, totals.observed - 3) },
      ];
  const headline = quiet
    ? "All quiet"
    : lanOnly
      ? "A device on your network is being blocked"
      : markup
        ? "Login guessing on <script>window.__xss=3</script>. Aegis is stopping it."
        : "Login guessing on Cloud. Aegis is stopping it.";
  const message = quiet
    ? `${quietTotals.requests} requests in the last ${minutes} ${minutes === 1 ? "minute" : "minutes"}: 0 blocked, ${quietTotals.observed} watched only. Nothing unusual.`
    : lanOnly
      ? "2 requests from your network in the last minute. Nothing from those addresses got in."
      : markup
        ? "37 attempts in the last minute, mostly from <img src=x onerror=window.__xss=7>. Nothing from those addresses got in."
        : "37 attempts in the last minute, mostly from Netherlands. 4 requests from the same addresses got in (1 watched only), so check them. 1 other incident to look at.";
  const adviceText = quiet
    ? "No action needed."
    : lanOnly
      ? "Find out which device on your network is being blocked, then decide whether a rule is too strict."
      : markup
        ? "Turn on two-step sign-in <img src=x onerror=window.__xss=8> for this application if it is off."
        : "Turn on two-step sign-in for this application if it is off, and consider simulating a longer block on the main address.";
  const result = {
    minutes,
    filters: {},
    status: quiet
      ? { state: "quiet", code: "quiet", headline, message, got_through: 0, advice: { code: "none", text: adviceText } }
      : lanOnly
        ? { state: "raised", code: "blocked_from_lan", headline, message, got_through: 0, advice: { code: "identify_device", text: adviceText } }
        : { state: "attack", code: "under_attack", headline, message, got_through: 4, advice: { code: "strengthen_login", text: adviceText, operation: "simulate_rule_impact" } },
    incidents: { items: incidents, omitted: 0 },
    totals,
    applications: { items: apps, omitted: 0, idle: params.get("site_id") ? [] : idle, idle_omitted: 0 },
    sources: {
      gateway:
        scenario === "no-location" || scenario === "gateway-unknown"
          ? { public_ip: "", country: "", region: "" }
          : { public_ip: "198.51.100.10", country: "US", region: "Oregon", map_point: scenario === "no-location" ? undefined : { latitude: 44, longitude: -120.5 } },
      countries,
      omitted: 0,
      lan: totals.lan,
      unknown,
    },
    timeline: {
      step_seconds: 30,
      from: new Date(Date.now() - minutes * 60000).toISOString(),
      to: NOW,
      allowed: allowedTimeline,
      blocked: blockedTimeline,
      observed: observedTimeline,
    },
    top: {
      kinds: kindRows,
      kinds_omitted: 0,
      stopped_addresses: addressRows,
      stopped_addresses_omitted: 0,
      rules: ruleRows,
      rules_omitted: 0,
      countries,
      countries_omitted: 0,
    },
    coverage: { at: NOW, from: new Date(Date.now() - minutes * 60000).toISOString(), to: NOW, complete: true, lost_events: 0, lost_by_cause: { queue_full: 0, database_unavailable: 0, crash_recovery: 0 }, retained_hours: 24, retention_limited: false, truncated: false },
  };
  if (minutes === 1 && scenario === "attack") return minuteSummary(result);
  if (minutes === 1 && quiet) return quietMinuteSummary(result);
  return result;
}

// The attacker view fixture: one linked group, or an empty list in calm
// scenarios, with hostile text in the markup scenario.
function attackerFrom(params) {
  const minutes = Number(params.get("minutes") || 30);
  if (scenario === "markup") {
    return {
      minutes, at: NOW, from: OLD, complete: false, incomplete_reasons: ["row_limit"],
      groups_omitted: 1, addresses_considered: 2,
      groups: [{
        addresses: ["198.51.100.5", '"><img src=x onerror=window.__xss=1>'], addresses_omitted: 0, address_count: 2,
        applications: [{ site_id: 1, name: '=1+1 <script>alert("x")</script>' }],
        first_seen: OLD, last_seen: NOW, got_through: 6, blocked: 9, observed: 1, requests: 16,
        tried: { rules: [{ rule_id: 942100, count: 9 }], paths: [{ path_class: "<b onclick=window.__xss=1>", count: 9 }], methods: ["POST"] },
        signs: ["rules", "paths"], confidence: "medium", confidence_text: "Medium confidence",
        why: "Shares the same matched rules and the same path order.",
      }],
    };
  }
  if (scenario === "quiet" || scenario === "apps-0") {
    return { minutes, at: NOW, from: OLD, complete: true, incomplete_reasons: [], groups: [], groups_omitted: 0, addresses_considered: 0 };
  }
  return {
    minutes, at: NOW, from: OLD, complete: true, incomplete_reasons: [], groups_omitted: 0, addresses_considered: 50,
    groups: [{
      addresses: ["198.51.100.5", "198.51.100.6", "198.51.100.7"], addresses_omitted: 47, address_count: 50,
      applications: [{ site_id: 1, name: "Cloud" }],
      first_seen: OLD, last_seen: NOW, got_through: 12, blocked: 140, observed: 3, requests: 155,
      tried: {
        rules: [{ rule_id: 942100, count: 140 }, { rule_id: 949110, count: 140 }],
        paths: [{ path_class: "/login", count: 100 }, { path_class: "/account", count: 50 }],
        methods: ["POST", "GET"],
      },
      signs: ["rules", "paths", "timing"], confidence: "high", confidence_text: "High confidence",
      why: "Shares the same matched rules, the same path order and a similar request timing.",
    }],
  };
}

// Last-minute answer of the quiet scenario: calm figures below the window's
// busiest half minute, every application working normally.
function quietMinuteSummary(base) {
  const totals = {
    requests: 39,
    allowed: 39,
    blocked: 0,
    observed: 0,
    internet: { requests: 32, allowed: 32, blocked: 0, observed: 0 },
    lan: { requests: 7, allowed: 7, blocked: 0, observed: 0 },
  };
  const app = {
    ...base.applications.items[0],
    status: "normal",
    requests: 39,
    allowed: 39,
    blocked: 0,
    observed: 0,
    internet: { ...totals.internet },
    lan: { ...totals.lan },
  };
  return {
    ...base,
    minutes: 1,
    totals,
    status: {
      state: "quiet",
      code: "quiet",
      headline: "All quiet",
      message: "39 requests in the last 1 minute: 0 blocked, 0 watched only. Nothing unusual.",
      got_through: 0,
      advice: { code: "none", text: "No action needed." },
    },
    incidents: { items: [], omitted: 0 },
    applications: { ...base.applications, items: [app], idle: [], idle_omitted: 0 },
  };
}

// The last-minute answer is a real subset: its figures, applications,
// countries and two-bar timeline all add up to the same 52 requests.
function minuteSummary(base) {
  const totals = {
    requests: 52,
    allowed: 14,
    blocked: 37,
    observed: 1,
    internet: { requests: 47, allowed: 11, blocked: 35, observed: 1 },
    lan: { requests: 5, allowed: 3, blocked: 2, observed: 0 },
  };
  const cloud = base.applications.items[0];
  const app = {
    ...cloud,
    requests: 52,
    allowed: 14,
    blocked: 37,
    observed: 1,
    status: "under_attack",
    internet: { ...totals.internet },
    lan: { ...totals.lan },
  };
  const countries = [
    { country: "NL", name: "Netherlands", allowed: 2, blocked: 34, observed: 1, map_point: { latitude: 52.1, longitude: 5.1 } },
    { country: "US", name: "United States of America", allowed: 9, blocked: 1, observed: 0, map_point: { latitude: 40, longitude: -100 } },
  ];
  return {
    ...base,
    minutes: 1,
    totals,
    applications: { ...base.applications, items: [app], idle: [], idle_omitted: 0 },
    sources: { ...base.sources, countries, lan: { ...totals.lan }, unknown: { requests: 0, allowed: 0, blocked: 0, observed: 0 } },
    timeline: {
      step_seconds: 30,
      from: new Date(Date.now() - 60000).toISOString(),
      to: NOW,
      allowed: curve(14, 2, "falling"),
      blocked: curve(37, 2, "rising"),
      observed: spread(1, 2),
    },
    top: {
      kinds: [{ kind: "login_guessing", name: "Login guessing", blocked: 30, observed: 0 }, { kind: "scanner_probes", name: "Scanner probes", blocked: 7, observed: 0 }],
      kinds_omitted: 0,
      stopped_addresses: [{ address: "203.0.113.42", names: ["Known client"], lan: false, blocked: 30 }, { address: "203.0.113.17", lan: false, blocked: 7 }],
      stopped_addresses_omitted: 0,
      rules: [{ rule_id: 942100, blocked: 30, observed: 1 }, { rule_id: 949110, blocked: 7, observed: 0 }],
      rules_omitted: 0,
      countries,
      countries_omitted: 0,
    },
    coverage: { ...base.coverage, from: new Date(Date.now() - 60000).toISOString() },
  };
}

function hasFilterParams(params) {
  return ["site_id", "country", "source", "client_ip", "kind", "rule_id", "result", "q"].some((k) => params.get(k));
}

function feedFrom(params) {
  let events = baseEvents();
  if (scenario === "outcomes") {
    const outcomeRow = (id, extra) => ({
      id,
      at: NOW,
      site_id: 1,
      site_name: "Cloud",
      method: "GET",
      status: 200,
      blocked: false,
      peer: "203.0.113.20",
      country: "NL",
      region_code: "NH",
      region_name: "North Holland",
      path_class: "/",
      kind: "",
      kind_name: "",
      rule_ids: [],
      result: "allowed",
      observed: false,
      client_objects: [],
      response_source: "upstream",
      source_network: "internet",
      map_point: { latitude: 52.1, longitude: 5.1 },
      ...extra,
    });
    events = [
      outcomeRow(6001, {}),
      outcomeRow(6002, { signals: ["automation_user_agent"] }),
      outcomeRow(6003, { observed: true, result: "observed", signals: ["method_would_block"] }),
      outcomeRow(6004, { blocked: true, result: "blocked", status: 403, response_source: "waf", signals: ["sql_injection_blocked"] }),
      outcomeRow(6005, { status: 502 }),
      outcomeRow(6006, { status: 503, response_source: "gateway_error" }),
      outcomeRow(6007, { blocked: true, status: 403, result: "blocked", response_source: "waf", bot_decision: "challenge", signals: ["bot_challenge_required"] }),
      outcomeRow(6008, { status: 303, bot_decision: "passed" }),
      outcomeRow(6009, { observed: true, result: "observed", rule_results: [{ rule_id: 942100, action: "observe", result: "matched" }] }),
    ];
  } else if (addEvents) {
    events = [
      {
        ...events[0],
        id: 90000 + counter,
        at: new Date(Date.now() + 1000).toISOString(),
        site_name: "Cloud",
        blocked: false,
        result: "allowed",
        observed: false,
        kind: "",
        kind_name: "",
      },
      ...events,
    ];
  }
  const result = params.get("result");
  const site = params.get("site_id");
  let out = events;
  if (result) out = out.filter((e) => e.result === result);
  if (site) out = out.filter((e) => String(e.site_id) === site);
  if (params.get("source") === "lan") out = out.filter((e) => e.source_network === "lan");
  if (params.get("country")) out = out.filter((e) => e.country.toLowerCase() === params.get("country").toLowerCase());
  return {
    at: NOW,
    limit: 200,
    window_seconds: 60,
    refresh_seconds: 1,
    gateway_location:
      scenario === "no-location" || scenario === "gateway-unknown"
        ? { public_ip: "", country: "", region: "" }
        : { public_ip: "198.51.100.10", country: "US", region: "Oregon", map_point: { latitude: 44, longitude: -120.5 } },
    events: out,
  };
}

(async () => {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const file = path.join(
      repo,
      "internal/app/assets",
      url.pathname === "/" ? "index.html" : path.basename(url.pathname),
    );
    if (!fs.existsSync(file)) {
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
    res.end(fs.readFileSync(file));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1100 } });
  await context.addInitScript(() => {
    window.__copied = [];
    window.__xss = false;
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: (text) => {
          window.__copied.push(String(text));
          return Promise.resolve();
        },
      },
    });
  });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") console.error("browser console:", m.text());
  });
  await page.route("**/api/**", async (route) => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    const params = url.searchParams;
    lastRequests.push(url.pathname + url.search);
    let json = [];
    if (p === "/api/setup") json = { setup_required: false };
    else if (p === "/api/login/sso") json = { enabled: false };
    else if (p === "/api/me") json = { username: "live-test", csrf: "fixture", role: "owner" };
    else if (p === "/api/status") json = { database_available: true, configuration_version: 1, management_plaintext_non_loopback: false };
    else if (p === "/api/sites")
      json = {
        applications: [
          { id: 1, name: "Cloud", hostnames: ["cloud.example.com"], enabled: true },
          { id: 2, name: "Search", hostnames: ["search.example.com"], enabled: true },
          { id: 3, name: "Jellyfin", hostnames: ["media.example.com"], enabled: true },
        ],
        protection_totals: { protected: 3, watching: 0, partial: 0, unprotected: 0, off: 0 },
      };
    else if (p === "/api/address-objects") json = [];
    else if (p === "/api/address-groups") json = [];
    else if (p === "/api/geolocation/local") json = { public_ip: "", country: "", region: "" };
    else if (p === "/api/live-traffic/summary") json = summaryFrom(params);
    else if (p === "/api/attackers") json = attackerFrom(params);
    else if (p === "/api/attacker-group-actions" && route.request().method() === "GET") json = [];
    else if (p === "/api/attacker-group-actions/preview" && route.request().method() === "POST") json = groupActionPreview || [];
    else if (p === "/api/attacker-group-actions" && route.request().method() === "POST") {
      groupActionPosts.push(route.request().postDataJSON());
      json = { id: 9, action: "slow", reason: "live attack group", created_by: "live-test", created_at: NOW, expires_at: NOW, status: "active", remaining_seconds: 3600, addresses: ["198.51.100.5"], address_count: 1, sites: [{ site_id: 1, name: "Cloud" }] };
    }
    else if (p === "/api/live-traffic") {
      counter++;
      json = feedFrom(params);
    } else if (p.startsWith("/api/")) json = [];
    await route.fulfill({ json });
  });
  const shot = async (name) => {
    await page.screenshot({ path: path.join(out, name + ".png"), fullPage: true });
  };
  const goto = async (hash = "#live-map", fresh = false) => {
    await page.goto(base + (fresh ? `/?s=${Date.now()}` : "") + "/" + hash);
    await page.getByRole("heading", { name: "Aegis live", exact: true }).waitFor();
    await page.locator("#live-vh").filter({ hasText: /.+/ }).waitFor();
  };
  // Geometry of the map panel: its height, the map drawing area inside it and
  // the height of the world the projection draws at the current scale.
  const mapFit = () =>
    page.evaluate(() => {
      const panel = document.querySelector(".live-map-panel").getBoundingClientRect();
      const map = document.querySelector("#live-map").getBoundingClientRect();
      const reach = document.querySelector(".live-reach").getBoundingClientRect();
      const land = document.querySelector("#live-land");
      const scale = Number((/scale\(([\d.]+)\)/.exec(land.getAttribute("transform") || "") || [])[1] || 0);
      return {
        panel: Math.round(panel.height),
        map: Math.round(map.height),
        band: Math.round(land.getBBox().height * scale),
        reach: Math.round(reach.height),
      };
    });
  const assertMapFits = async (label) => {
    const fit = await mapFit();
    assert.ok(fit.panel <= 720, `the map panel keeps its height beside a taller list in ${label} (${fit.panel}px)`);
    assert.ok(
      fit.band >= fit.map * 0.75,
      `the world fills the map area in ${label} (${fit.band}px of ${fit.map}px)`,
    );
    assert.ok(
      fit.reach > fit.panel,
      `the applications list continues below the map panel in ${label} (${fit.reach}px against ${fit.panel}px)`,
    );
    return fit;
  };
  // Timing-sensitive checks wait for their condition with a bounded deadline
  // instead of sampling once, so a slow host slows the check rather than
  // failing it.
  const waitUntil = async (check, message, timeout = 10000) => {
    const deadline = Date.now() + timeout;
    for (;;) {
      if (await check()) return;
      if (Date.now() >= deadline) assert.fail(message);
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  };
  const waitForRequest = (matches, message) =>
    waitUntil(() => lastRequests.some(matches), message);
  const waitForStyleSettle = async () => {
    const settled = await page.evaluate(
      () =>
        new Promise((resolve) => {
          const deadline = Date.now() + 10000;
          let quietFrames = 0;
          const check = () => {
            const running = document
              .getAnimations()
              .some((animation) => animation.playState === "running");
            quietFrames = running ? 0 : quietFrames + 1;
            if (quietFrames >= 2) return resolve(true);
            if (Date.now() >= deadline) return resolve(false);
            requestAnimationFrame(check);
          };
          requestAnimationFrame(check);
        }),
    );
    assert.equal(settled, true, "style transitions settled before the contrast audit");
  };
  try {
    await goto();
    // Status first and figures
    assert.match(await page.locator("#live-vh").textContent(), /Login guessing on Cloud/);
    assert.equal(await page.locator("#live-verdict").getAttribute("class"), "live-verdict attack");
    assert.match(await page.locator("#live-figs").textContent(), /Requests a minute\s*52/);
    assert.match(await page.locator("#live-figs").textContent(), /Blocked a minute\s*37/);
    assert.match(await page.locator("#live-figs").textContent(), /From the internet\s*47/);
    // The applications-to-check figure counts the rows the list beside it marks,
    // not the smaller last-minute answer.
    assert.match(await page.locator("#live-figs").textContent(), /Apps to check\s*3 of 5/);
    assert.equal(
      await page.locator(".live-app").evaluateAll((nodes) => nodes.filter((node) => !["normal", "disabled"].includes(node.dataset.status)).length),
      3,
      "the applications-to-check figure and the application rows agree",
    );
    assert.equal(await page.getByRole("button", { name: "Filter to Login guessing" }).count(), 1);
    assert.equal(await page.getByRole("button", { name: "Filter to Scanner probes" }).count(), 1);
    assert.match(await page.locator("#live-incident-0").textContent(), /^Login guessing, 37$/);
    assert.match(await page.locator("#live-incident-1").textContent(), /^Scanner probes, 15$/);
    // All parts answer for the same window with the same figures.
    const agreement = await page.evaluate(async () => {
      const summary = await (await fetch("/api/live-traffic/summary?minutes=30&parts=incidents,applications,sources,top,groups")).json();
      const sum = (arr, key) => arr.reduce((total, item) => total + (key ? item[key] || 0 : item), 0);
      const apps = summary.applications.items;
      const countries = summary.sources.countries;
      return {
        totals: summary.totals,
        apps: {
          requests: sum(apps, "requests"),
          allowed: sum(apps, "allowed"),
          blocked: sum(apps, "blocked"),
          observed: sum(apps, "observed"),
        },
        knownInternet: {
          allowed: sum(countries, "allowed") + summary.sources.unknown.allowed,
          blocked: sum(countries, "blocked") + summary.sources.unknown.blocked,
          observed: sum(countries, "observed") + summary.sources.unknown.observed,
        },
        timeline: {
          length: summary.timeline.allowed.length,
          allowed: sum(summary.timeline.allowed),
          blocked: sum(summary.timeline.blocked),
          observed: sum(summary.timeline.observed),
        },
      };
    });
    assert.deepEqual(
      {
        requests: agreement.apps.requests,
        allowed: agreement.apps.allowed,
        blocked: agreement.apps.blocked,
        observed: agreement.apps.observed,
      },
      {
        requests: agreement.totals.requests,
        allowed: agreement.totals.allowed,
        blocked: agreement.totals.blocked,
        observed: agreement.totals.observed,
      },
      "figure totals agree with the application rows",
    );
    assert.deepEqual(agreement.knownInternet, {
      allowed: agreement.totals.internet.allowed,
      blocked: agreement.totals.internet.blocked,
      observed: agreement.totals.internet.observed,
    }, "country and unknown counts agree with the internet totals");
    assert.equal(agreement.timeline.length, 60);
    assert.deepEqual(
      { allowed: agreement.timeline.allowed, blocked: agreement.timeline.blocked, observed: agreement.timeline.observed },
      { allowed: agreement.totals.allowed, blocked: agreement.totals.blocked, observed: agreement.totals.observed },
      "trend bars agree with the window totals",
    );

    // Map, applications, chart, lists
    await page.locator(".live-c.has").first().waitFor();
    await page.locator(".live-pin").first().waitFor();
    assert.ok((await page.locator(".live-app").count()) >= 4);
    assert.equal(await page.locator(".live-app .st").first().textContent(), "Under attack");
    assert.equal(await page.locator("#live-g1").textContent(), "1,155", "the gate shows the requests it let in");
    assert.equal(await page.locator("#live-g2").textContent(), "90", "the gate shows the requests it stopped");
    assert.ok((await page.locator("#live-app-4 .live-spark rect").count()) > 0, "a normal application draws its request trend");
    assert.ok((await page.locator("#live-app-1 .live-spark rect").count()) > 0, "an application under attack draws its request trend");
    assert.ok((await page.locator("#live-bars rect").count()) > 0);
    assert.ok((await page.locator("#live-tops .live-t").count()) > 0);
    assert.ok((await page.locator("#live-tbody tr").count()) > 0);
    // Addresses that belong together: got through first, addresses, applications, tried and why.
    await page.locator("#live-attackers .live-agroup").first().waitFor();
    const attackerPanel = await page.locator("#live-attackers").textContent();
    assert.match(attackerPanel, /12\s*got through/, "the group shows what got through first");
    assert.match(attackerPanel, /50 addresses/);
    assert.match(attackerPanel, /High confidence/);
    assert.equal(attackerPanel.split("High confidence").length - 1, 1, "the confidence label renders once, in the badge");
    assert.match(attackerPanel, /Shares the same matched rules, the same path order and a similar request timing\./, "the reason sentence carries no confidence prefix");
    assert.match(attackerPanel, /Cloud/);
    assert.match(attackerPanel, /\/login \(100\)/);
    assert.match(attackerPanel, /942100 \(140\)/);
    assert.match(attackerPanel, /198\.51\.100\.5/);
    assert.equal(await page.locator("#live-attackers .live-agroup").count(), 1);
    await waitForRequest((url) => url.includes("/api/attackers?minutes=30"), "the Live page reads the attacker view");
    // Group actions: the preview marks normal use and leaves it unchecked,
    // names what was left out, and only the selected addresses are applied.
    groupActionPreview = {
      action: "slow", minutes: 30, address_limit: 16, default_ttl_seconds: 3600, max_ttl_seconds: 86400,
      selected_count: 1, normal_use_count: 1, signed_in_count: 1, limit_exceeded: false,
      addresses: [
        { address: "198.51.100.5", selected: true, normal_use: false, signed_in: false, requests: 50, got_through: 12, blocked: 38 },
        { address: "198.51.100.6", selected: false, normal_use: true, signed_in: false, requests: 5, got_through: 5, blocked: 0 },
        { address: "198.51.100.7", selected: false, normal_use: true, signed_in: true, requests: 4, got_through: 4, blocked: 0 },
      ],
      left_out: [{ address: "198.51.100.8", reason: "operator_address", reason_text: "the operator's own address" }],
      applications: [{ site_id: 1, name: "Cloud" }],
    };
    await page.getByRole("button", { name: "Slow down (suggested)", exact: true }).click();
    await page.locator("#live-group-action-form").waitFor();
    assert.match(await page.locator("#live-group-action-form").textContent(), /Slow down \(suggested\): check first/);
    assert.match(await page.locator("#live-group-action-form").textContent(), /198\.51\.100\.8 — the operator's own address/);
    assert.equal(await page.locator('#live-group-action-form input[value="198.51.100.5"]').isChecked(), true, "the attacking address is selected");
    assert.equal(await page.locator('#live-group-action-form input[value="198.51.100.6"]').isChecked(), false, "a normal-use address is not selected by default");
    assert.equal(await page.locator('#live-group-action-form input[value="198.51.100.7"]').isChecked(), false, "a signed-in address is not selected by default");
    assert.match(await page.locator('#live-group-action-form label:has(input[value="198.51.100.6"])').textContent(), /Normal use/);
    await page.locator('#live-group-action-form input[name="reason"]').fill("live attack group");
    await page.locator('#live-group-action-form button[type="submit"]').click();
    await page.locator("#live-attackers-editor").waitFor({ state: "hidden" });
    assert.equal(groupActionPosts.length, 1);
    assert.equal(groupActionPosts[0].action, "slow");
    assert.deepEqual(groupActionPosts[0].addresses, ["198.51.100.5"], "only the selected address is applied");
    assert.deepEqual(groupActionPosts[0].site_ids, [1]);
    assert.equal(groupActionPosts[0].ttl_seconds, 3600);
    assert.equal(groupActionPosts[0].reason, "live attack group");
    // Idle applications fold away and open again.
    await page.locator("#live-idle summary").click();
    await page.locator("#live-idle .live-idle-btn", { hasText: "Notes" }).waitFor();
    await page.locator("#live-idle summary").click();
    await page.locator("#live-idle .live-idle-btn").waitFor({ state: "hidden" });

    // Countries are shaded by majority and carry a shade even without a pin label.
    const mapTone = await page.evaluate(() => {
      const pick = (code) => {
        const node = document.querySelector(`.live-c[data-c="${code}"]`);
        return node
          ? {
              has: node.classList.contains("has"),
              host: node.style.getPropertyValue("--h"),
              shade: node.style.getPropertyValue("--k"),
              fill: getComputedStyle(node).fill,
            }
          : null;
      };
      const plain = document.querySelector(".live-c:not(.has)");
      return { us: pick("US"), nl: pick("NL"), de: pick("DE"), fr: pick("FR"), plain: plain ? getComputedStyle(plain).fill : "" };
    });
    for (const code of ["us", "nl", "de", "fr"])
      assert.ok(mapTone[code]?.has && mapTone[code]?.shade, `${code} is shaded`);
    assert.match(await page.locator("#live-map-summary").textContent(), /5 countries/);
    assert.match(mapTone.us.host, /success/, "mostly allowed country is green");
    assert.match(mapTone.nl.host, /danger/, "mostly blocked country is red");
    assert.notEqual(mapTone.nl.fill, mapTone.plain, "shaded country differs from unshaded land");
    // Where-from rows rank by the number each row shows; the named network row stays last.
    const whereRows = await page.locator('#live-tops .live-t[data-f="src"]').evaluateAll((nodes) =>
      nodes.map((node) => ({
        name: (node.querySelector("span")?.textContent || "").trim(),
        value: node.dataset.v || "",
        count: Number((node.querySelectorAll("span")[1]?.textContent || "").replace(/[^0-9]/g, "")),
      })),
    );
    assert.ok(whereRows.length >= 5, "the where-from list is shown");
    assert.equal(whereRows.at(-1).name, "Your network", "the network row is pinned after the ranked places");
    assert.equal(whereRows.at(-1).value, "LAN", "the pinned network row filters your network");
    for (let index = 1; index < whereRows.length - 1; index++)
      assert.ok(
        whereRows[index - 1].count >= whereRows[index].count,
        `where-from rows rank by the count they show (${whereRows.map((row) => `${row.name} ${row.count}`).join(", ")})`,
      );
    // Map drawing area and the world drawn in it.
    const mapFitMain = await mapFit();
    assert.ok(
      mapFitMain.band >= mapFitMain.map * 0.75,
      `the world fills the map area at 1440px (${mapFitMain.band}px of ${mapFitMain.map}px)`,
    );
    // Log is newest first and names France rather than its code.
    const rowIds = await page.locator("#live-tbody [data-row-toggle]").evaluateAll((nodes) => nodes.map((node) => Number(node.getAttribute("data-row-toggle"))));
    assert.deepEqual(rowIds, [...rowIds].sort((a, b) => b - a), "log ids descend newest first");
    assert.match(await page.locator("#live-tbody").textContent(), /France/);
    assert.ok(!(await page.locator("#live-tbody").textContent()).includes("in FR"));
    // Longer names and statuses never run into the chart.
    const overlaps = await page.evaluate(() => {
      const out = [];
      for (const row of document.querySelectorAll(".live-app")) {
        const spark = row.querySelector(".live-spark");
        if (!spark) continue;
        const limit = spark.getBoundingClientRect().left;
        const cols = getComputedStyle(row).gridTemplateColumns;
        for (const node of row.querySelectorAll(".live-app-name b, .live-app-name .st")) {
          const range = document.createRange();
          range.selectNodeContents(node);
          for (const rect of range.getClientRects())
            if (rect.right > limit - 1)
              out.push({ text: node.textContent.slice(0, 30), right: Math.round(rect.right), limit: Math.round(limit), cols, rowW: Math.round(row.getBoundingClientRect().width), parentW: Math.round(row.parentElement.getBoundingClientRect().width), reachW: Math.round(row.closest(".live-reach").getBoundingClientRect().width), box: getComputedStyle(row).boxSizing });
        }
      }
      return out;
    });
    assert.deepEqual(overlaps, [], "application names stay clear of the chart");
    const sparkBox = await page.locator(".live-spark").first().boundingBox();
    assert.ok(sparkBox && sparkBox.width >= 48 && sparkBox.height >= 20, `sparkline is readable (${sparkBox?.width}x${sparkBox?.height})`);
    assert.equal(await page.locator("#live-more").isVisible(), true, "Show more appears when more requests exist");
    // Hostile names and paths are text, never markup
    assert.equal(await page.evaluate(() => window.__xss), false);
    assert.equal(await page.locator("#live-tbody img").count(), 0);
    assert.ok(!(await page.locator("#live-map-summary").textContent()).includes("<"));
    await shot("live-1440-light-attack");

    // Analyst view, full table, copy summary and CSV safety
    await page.getByRole("button", { name: "Analyst", exact: true }).click();
    await page.getByRole("columnheader", { name: "Rule", exact: true }).waitFor();
    assert.match(await page.locator("#live-tbody").textContent(), /<img/);
    assert.equal(await page.locator("#live-log .live-log-note").count(), 1);
    assert.equal(await page.locator("#live-log .live-nosql").count(), 0, "the no-query note appears once, not per row");
    assert.match(await page.locator("#live-log .live-log-note").textContent(), /no query string/);
    assert.equal(await page.locator("#live-tbody img").count(), 0);
    await page.getByRole("button", { name: "Copy summary", exact: true }).click();
    assert.match((await page.evaluate(() => window.__copied.at(-1))) || "", /Apps: Cloud/);
    await page.getByRole("button", { name: "Copy these rows as CSV", exact: true }).click();
    const csv = (await page.evaluate(() => window.__copied.at(-1))) || "";
    assert.match(csv, /^time,result,app/);
    assert.match(csv, /"'=1\+1"/, "CSV cell starting with a formula character is neutralised");
    await shot("live-1440-light-analyst");
    await page.getByRole("button", { name: "Simple", exact: true }).click();
    await page.getByRole("columnheader", { name: "What happened", exact: true }).waitFor();

    // Open a log row: stays open across updates; details link present
    const rowButton = page.locator("#live-tbody [data-row-toggle]").nth(1);
    await rowButton.click();
    await page.locator(".live-det").waitFor();
    await page.locator('.live-det [data-action="request-details"]').waitFor();
    const openId = await rowButton.getAttribute("data-row-toggle");
    await page.waitForTimeout(1200);
    assert.equal(await page.locator("#live-tbody .live-det").count(), 1, "an update never closes the open row");
    assert.equal(await page.locator(`[data-row-toggle="${openId}"]`).getAttribute("aria-expanded"), "true");
    // Filter from the open row
    await page.locator(".live-det [data-filter-ip]").click();
    await page.locator("#live-chips").filter({ hasText: "Address:" }).waitFor();
    await waitForRequest(
      (r) => r.includes("client_ip="),
      "the address filter reaches the API",
    );
    await page.locator("#live-chips [data-clear-all]").click();
    await page.locator("#live-chips").waitFor({ state: "hidden" });

    // Filter through an application row, the map and an incident, then Escape clears
    await page.locator(".live-app").first().click();
    await page.locator("#live-chips").filter({ hasText: "App:" }).waitFor();
    await waitForRequest((r) => r.includes("site_id=1"), "the application filter reaches the API");
    await page.keyboard.press("Escape");
    await page.locator("#live-chips").waitFor({ state: "hidden" });
    await page.locator(".live-pin .hit").first().click({ force: true });
    await page.locator("#live-chips").filter({ hasText: "From:" }).waitFor();
    await waitForRequest(
      (r) => r.includes("country=") || r.includes("source=lan"),
      "the map pin filter reaches the API",
    );
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Filter to Login guessing" }).click();
    await page.locator("#live-chips").filter({ hasText: "Kind: Login guessing" }).waitFor();
    await waitForRequest(
      (r) => r.includes("kind=login_guessing"),
      "the incident filter reaches the API",
    );
    await page.locator("#live-chips [data-clear-all]").click();
    // Search field with / and chips
    await page.locator("body").click({ position: { x: 5, y: 5 } });
    await page.keyboard.press("/");
    assert.equal(await page.evaluate(() => document.activeElement?.id), "live-q");
    await page.keyboard.type("Cloud");
    await page.locator("#live-chips").filter({ hasText: "Search: Cloud" }).waitFor();
    await waitForRequest((r) => r.includes("q=Cloud"), "the search request reaches the API");
    await page.keyboard.press("Escape");
    await page.locator("#live-chips").waitFor({ state: "hidden" });

    // Range changes the window and title
    await page.getByRole("button", { name: "1 min", exact: true }).click();
    await page.locator("#live-trend-title").filter({ hasText: "Last 1 minute" }).waitFor();
    await waitForRequest((r) => r.includes("minutes=1"), "the range change reaches the API");
    await page.getByRole("button", { name: "30 min", exact: true }).click();

    // Pause freezes the page and counts waiting requests
    await page.getByRole("button", { name: "Pause", exact: true }).click();
    await page.getByRole("button", { name: "Resume", exact: true }).waitFor();
    addEvents = true;
    await page.locator("#live-figs").filter({ hasText: /Paused, [1-9]/ }).waitFor({ timeout: 8000 });
    const frozenRows = await page.locator("#live-tbody tr").count();
    await page.waitForTimeout(1200);
    assert.equal(await page.locator("#live-tbody tr").count(), frozenRows, "pause freezes the log");
    addEvents = false;
    await page.getByRole("button", { name: "Resume", exact: true }).click();
    await page.getByRole("button", { name: "Pause", exact: true }).waitFor();

    // A range change while paused must keep the waiting count correct (issue
    // #744). The paused poll has to survive the reset and keep counting only
    // the requests that arrive from now on. Before the fix the reset cancelled
    // the paused poll and froze the count, or a stale timer kept a second loop
    // alive that recounted the whole ~120-event feed as waiting. Assert both:
    // the count stays far below the stale feed size and it keeps climbing.
    await page.getByRole("button", { name: "Pause", exact: true }).click();
    await page.getByRole("button", { name: "Resume", exact: true }).waitFor();
    addEvents = true;
    await page.locator("#live-figs").filter({ hasText: /Paused, [1-9]/ }).waitFor({ timeout: 8000 });
    const readWaiting = async () => {
      const text = (await page.locator("#live-figs").textContent()) || "";
      const m = text.match(/Paused, ([\d,]+) waiting/);
      return m ? Number(m[1].replace(/,/g, "")) : -1;
    };
    const waitForWaitingAbove = async (n) => {
      for (let attempt = 0; attempt < 80; attempt++) {
        if ((await readWaiting()) > n) return true;
        await page.waitForTimeout(100);
      }
      return false;
    };
    await page.getByRole("button", { name: "5 min", exact: true }).click();
    await page.waitForTimeout(1500);
    const waitingAfter = await readWaiting();
    assert.ok(
      waitingAfter < 50,
      "the waiting count after a range change excludes the stale feed (saw " +
        waitingAfter +
        ")",
    );
    assert.ok(
      await waitForWaitingAbove(waitingAfter),
      "the paused poll keeps counting after a range change (" + waitingAfter + ")",
    );
    addEvents = false;
    await page.getByRole("button", { name: "Resume", exact: true }).click();
    await page.getByRole("button", { name: "Pause", exact: true }).waitFor();

    // Clearing a filter while paused must not count the wider feed as waiting
    // (issue #744). The last feed was fetched with the application filter, so
    // seeding from it misses every other application's events, which the
    // paused poll then fetches and would count as waiting.
    await page.locator(".live-app").first().click();
    await page.locator("#live-chips").filter({ hasText: "App:" }).waitFor();
    await page.getByRole("button", { name: "Pause", exact: true }).click();
    await page.getByRole("button", { name: "Resume", exact: true }).waitFor();
    await page.waitForTimeout(1200);
    assert.equal(await readWaiting(), 0, "a pause with no new requests counts nothing waiting");
    await page.locator("#live-chips [data-clear-all]").click();
    await page.waitForTimeout(1500);
    const widenedWaiting = await readWaiting();
    assert.ok(
      widenedWaiting < 10,
      "clearing a filter while paused does not count the wider feed as waiting (saw " +
        widenedWaiting +
        ")",
    );
    addEvents = true;
    assert.ok(
      await waitForWaitingAbove(widenedWaiting),
      "the paused poll keeps counting after the filter is cleared (" + widenedWaiting + ")",
    );
    addEvents = false;
    await page.getByRole("button", { name: "Resume", exact: true }).click();
    await page.getByRole("button", { name: "Pause", exact: true }).waitFor();

    // Wall view fills the screen and Escape leaves it
    await page.getByRole("button", { name: "Wall view", exact: true }).click();
    await page.locator(".live-page.wall").waitFor();
    assert.equal(await page.locator("#live-top").isVisible(), false);
    assert.equal(await page.locator("#live-log").isVisible(), false);
    assert.equal(await page.locator(".live-tools").isVisible(), false);
    await page.locator("#live-exit-wall").waitFor();
    await shot("live-1440-light-wall");
    await page.keyboard.press("Escape");
    await page.locator(".live-page.wall").waitFor({ state: "detached" }).catch(() => {});
    assert.equal(await page.locator(".live-page.wall").count(), 0);
    assert.equal(await page.locator("#live-wall").isVisible(), true);

    // An update must not swallow a click: hold the pointer on an application
    // row across a poll that changes the page, then release.
    await goto("#live-map", true);
    await page.locator(".live-app").first().waitFor();
    mutateAttack = true;
    await page.locator("#live-app-1").hover();
    await page.mouse.down();
    await page.waitForTimeout(1500);
    mutateAttack = false;
    await page.mouse.up();
    await page.locator("#live-chips").filter({ hasText: "App: Cloud" }).waitFor({ timeout: 5000 });
    await page.keyboard.press("Escape");
    await page.locator("#live-chips").waitFor({ state: "hidden" });

    // The log holds still while someone reads it, then catches up afterwards.
    await page.mouse.move(5, 5);
    await goto("#live-map", true);
    addEvents = true;
    await page.locator("#live-scroll").scrollIntoViewIfNeeded();
    await page.locator("#live-scroll").hover();
    await page.locator("#live-log-state").filter({ hasText: "Holding still while you read" }).waitFor({ timeout: 5000 });
    const heldFirst = await page.locator("#live-tbody tr.live-e").first().getAttribute("data-id");
    await page.waitForTimeout(1600);
    assert.equal(await page.locator("#live-tbody tr.live-e").first().getAttribute("data-id"), heldFirst, "the log holds still while the pointer is over it");
    await page.mouse.move(5, 5);
    await page.waitForFunction(
      (before) => {
        const first = document.querySelector("#live-tbody tr.live-e");
        return !!first && Number(first.getAttribute("data-id")) > Number(before);
      },
      heldFirst,
      { timeout: 5000 },
    );
    addEvents = false;
    await page.locator("#live-log-state").filter({ hasText: /^12[01] requests, newest first$/ }).waitFor({ timeout: 5000 });

    // Updates keep focus, zoom, search text and scroll position.
    await goto("#live-map", true);
    await page.evaluate(() => window.scrollTo(0, 420));
    await page.locator(".live-app").first().focus();
    const focusedBefore = await page.evaluate(() => ({
      cls: String(document.activeElement?.className || ""),
      text: (document.activeElement?.textContent || "").slice(0, 20),
      y: window.scrollY,
    }));
    await page.locator("#live-zin").click();
    const zoomed = await page.locator("#live-land").getAttribute("transform");
    await page.locator(".live-app").first().focus();
    await page.keyboard.press("/");
    await page.keyboard.type("Cloud");
    await page.locator("#live-chips").filter({ hasText: "Search: Cloud" }).waitFor();
    const scrollBeforeUpdate = await page.evaluate(() => window.scrollY);
    await page.waitForTimeout(1300);
    const afterUpdate = await page.evaluate(() => ({
      focusId: document.activeElement?.id,
      search: document.querySelector("#live-q").value,
      y: window.scrollY,
      zoom: document.querySelector("#live-land").getAttribute("transform"),
    }));
    assert.equal(afterUpdate.focusId, "live-q", "focus stays in the search field across updates");
    assert.equal(afterUpdate.search, "Cloud", "search text is not reset");
    assert.equal(afterUpdate.y, scrollBeforeUpdate, "scroll position is not reset");
    assert.equal(afterUpdate.zoom, zoomed, "map zoom is not reset");
    await page.keyboard.press("Escape");
    await page.locator("#live-chips").waitFor({ state: "hidden" });
    assert.equal(await page.locator("#live-zin").isVisible(), true);

    // Keyboard only: every control is reachable and activates without a mouse.
    const openViaKeyboard = async (matchId, matchClass) => {
      await page.evaluate(() => document.activeElement?.blur());
      for (let i = 0; i < 160; i++) {
        await page.keyboard.press("Tab");
        const hit = await page.evaluate(([id, cls]) => {
          const active = document.activeElement;
          if (!active) return false;
          return (id && active.id === id) || (cls && String(active.className || "").split(/\s+/).includes(cls));
        }, [matchId, matchClass]);
        if (hit) return true;
      }
      return false;
    };
    const reached = {};
    for (const [key, id, cls] of [
      ["search", "live-q"],
      ["zoom", "live-zin"],
      ["fit", "live-fit"],
      ["pause", "live-pause"],
      ["wall", "live-wall"],
      ["incident", "live-incident-0"],
      ["appRow", "", "live-app"],
      ["topRow", "", "live-t"],
      ["more", "live-more"],
      ["scroll", "live-scroll"],
    ]) reached[key] = await openViaKeyboard(id || null, cls || null);
    for (const [key, ok] of Object.entries(reached)) assert.equal(ok, true, `${key} is reachable from the keyboard`);
    assert.equal(await openViaKeyboard(null, "live-app"), true);
    await page.keyboard.press("Enter");
    await page.locator("#live-chips").filter({ hasText: "App:" }).waitFor();
    await page.keyboard.press("Escape");
    await page.locator("#live-chips").waitFor({ state: "hidden" });
    assert.equal(await openViaKeyboard("live-q"), true);
    assert.equal(await openViaKeyboard("live-pause"), true);
    await page.keyboard.press("Enter");
    await page.getByRole("button", { name: "Resume", exact: true }).waitFor();
    await page.keyboard.press("Enter");
    await page.getByRole("button", { name: "Pause", exact: true }).waitFor();

    // Viewports, light and dark
    await page.keyboard.press("Escape");
    for (const width of [1440, 1024, 820, 390]) {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 1024 });
      await page.waitForTimeout(250);
      assert.ok(
        await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
        `live page overflows at ${width}`,
      );
      // The log header keeps its title, result control and state line inside the panel.
      const logHead = await page.evaluate(() => {
        const ph = document.querySelector("#live-log .live-ph");
        const seg = document.querySelector("#live-log .live-seg");
        const state = document.querySelector("#live-log-state");
        const box = ph.getBoundingClientRect();
        return {
          overflow: ph.scrollWidth - ph.clientWidth,
          segRight: Math.round(seg.getBoundingClientRect().right),
          panelRight: Math.round(box.right),
          clipped: [...seg.querySelectorAll("button")].filter((b) => b.scrollWidth > b.clientWidth + 1).length,
          stateWidth: Math.round(state.getBoundingClientRect().width),
        };
      });
      assert.ok(logHead.overflow <= 1, `the log header fits its panel at ${width}px`);
      assert.ok(logHead.segRight <= logHead.panelRight + 1, `the log result control stays inside its panel at ${width}px`);
      assert.equal(logHead.clipped, 0, `no log result button clips its label at ${width}px`);
      assert.ok(logHead.stateWidth > 0, `the log state line keeps its width at ${width}px`);
      if (width === 390) {
        const sizes = await page.evaluate(() => {
          const pick = (selector) => {
            const node = document.querySelector(selector);
            return node ? parseFloat(getComputedStyle(node).fontSize) : 99;
          };
          return {
            time: pick("#live-tbody .tm button"),
            app: pick(".live-app"),
            chip: pick(".live-chip"),
            button: pick(".live-btn"),
            body: pick(".live-page"),
          };
        });
        for (const [name, size] of Object.entries(sizes))
          assert.ok(size >= 13, `${name} text is ${size}px, below 13px`);
      }
      const audit = async (theme) => {
        await waitForStyleSettle();
        const findings = await page.evaluate(() => {
          const parse = (value) => {
            const match = value.match(/rgba?\(([^)]+)\)/);
            if (!match) return null;
            const parts = match[1].split(/[ ,/]+/).map(Number);
            return { r: parts[0], g: parts[1], b: parts[2], a: parts[3] ?? 1 };
          };
          const lum = (color) => {
            const channel = (v) => {
              const s = v / 255;
              return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
            };
            return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
          };
          const background = (element) => {
            const layers = [];
            for (let node = element; node; node = node.parentElement) {
              const color = parse(getComputedStyle(node).backgroundColor);
              if (color && color.a > 0) {
                layers.push(color);
                if (color.a >= 1) break;
              }
            }
            let base = { r: 255, g: 255, b: 255 };
            for (const color of layers.reverse())
              base = {
                r: base.r * (1 - color.a) + color.r * color.a,
                g: base.g * (1 - color.a) + color.g * color.a,
                b: base.b * (1 - color.a) + color.b * color.a,
              };
            return base;
          };
          const bad = [];
          for (const element of document.querySelectorAll(".live-page *")) {
            const rect = element.getBoundingClientRect();
            if (rect.width < 1 || rect.height < 1) continue;
            const style = getComputedStyle(element);
            if (style.visibility === "hidden" || style.display === "none" || Number(style.opacity) === 0) continue;
            const closed = element.closest("details:not([open])");
            if (closed && !element.closest("summary")) continue;
            const text = [...element.childNodes]
              .filter((node) => node.nodeType === 3)
              .map((node) => node.textContent.trim())
              .join("");
            if (!text) continue;
            const size = parseFloat(style.fontSize);
            if (size < 13) bad.push({ kind: "size", size, text: text.slice(0, 30) });
            if (element instanceof SVGElement) continue;
            const foreground = parse(style.color);
            if (!foreground || foreground.a === 0) continue;
            const fill = background(element);
            const ratio = (Math.max(lum(foreground), lum(fill)) + 0.05) / (Math.min(lum(foreground), lum(fill)) + 0.05);
            if (ratio < 4.5) bad.push({ kind: "contrast", ratio: Math.round(ratio * 100) / 100, text: text.slice(0, 30) });
          }
          return bad;
        });
        assert.deepEqual(findings, [], `text size and contrast at ${width}px ${theme}`);
      };
      await audit("light");
      await shot(`live-${width}-light`);
      await page.getByRole("button", { name: "Analyst", exact: true }).click();
      await page.getByRole("columnheader", { name: "Rule", exact: true }).waitFor();
      if (width === 390) {
        // On a phone the Analyst log restacks into labelled cards rather than
        // clipping columns, so nothing scrolls sideways and every field stays.
        const analyst = await page.evaluate(() => {
          const scroller = document.querySelector("#live-scroll");
          const region = scroller.getBoundingClientRect();
          const cells = [...document.querySelectorAll("#live-tbody tr.live-e > td")];
          return {
            overflow: scroller.scrollWidth - scroller.clientWidth,
            tableWidth: Math.round(scroller.querySelector("table").getBoundingClientRect().width),
            regionWidth: Math.round(region.width),
            clipped: cells.filter((cell) => {
              const box = cell.getBoundingClientRect();
              return box.width < 1 || box.left < region.left - 1 || box.right > region.right + 1;
            }).length,
            squeezed: cells.filter((cell) => cell.scrollWidth > cell.clientWidth + 1).length,
            labelled: cells.filter((cell) => cell.hasAttribute("data-label")).length,
            labels: [...new Set(cells.map((cell) => cell.getAttribute("data-label")).filter(Boolean))],
            cells: cells.length,
          };
        });
        assert.ok(analyst.overflow <= 1, `the Analyst log fits its panel at 390px (${analyst.overflow}px wider)`);
        assert.ok(analyst.tableWidth <= analyst.regionWidth + 1, "the Analyst table is no wider than its scroll region at 390px");
        assert.equal(analyst.clipped, 0, "no Analyst cell is cut off at 390px");
        assert.equal(analyst.squeezed, 0, "no Analyst cell clips its own text at 390px");
        assert.equal(analyst.labelled, analyst.cells, "every Analyst cell names its column at 390px");
        for (const label of ["Time", "Result", "App", "Client", "Location", "Request", "Status", "Rule"])
          assert.ok(analyst.labels.includes(label), `the ${label} field stays readable at 390px`);
        assert.ok(analyst.cells >= 9, "an Analyst row keeps its fields at 390px");
        const caption = await page.evaluate(() => {
          const cell = document.querySelector('#live-tbody tr.live-e > td[data-label="Location"]');
          return cell ? getComputedStyle(cell, "::before").content : "";
        });
        assert.match(caption, /Location/, "the column label is drawn on the card");
      }
      await audit("light-analyst");
      await shot(`live-${width}-light-analyst`);
      await page.getByRole("button", { name: "Simple", exact: true }).click();
      await page.getByRole("columnheader", { name: "What happened", exact: true }).waitFor();
      await page.emulateMedia({ colorScheme: "dark" });
      await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
      await page.waitForTimeout(400);
      if (width === 1440) {
        await page.locator("#live-idle summary").click();
        await page.waitForTimeout(250);
      }
      await audit("dark");
      await shot(`live-${width}-dark`);
      if (width === 1440) await page.locator("#live-idle summary").click();
      await page.getByRole("button", { name: "Analyst", exact: true }).click();
      await page.getByRole("columnheader", { name: "Rule", exact: true }).waitFor();
      await audit("dark-analyst");
      await shot(`live-${width}-dark-analyst`);
      await page.getByRole("button", { name: "Simple", exact: true }).click();
      await page.getByRole("columnheader", { name: "What happened", exact: true }).waitFor();
      await page.emulateMedia({ colorScheme: "light" });
      await page.waitForFunction(() => document.documentElement.dataset.theme !== "dark");
      await page.waitForTimeout(350);
    }

    // Reduced motion keeps the page usable with no dots
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.setViewportSize({ width: 1440, height: 1100 });
    await waitUntil(
      () =>
        page.evaluate(() => {
          const canvas = document.querySelector("#live-map-cv");
          const data = canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height).data;
          for (let i = 3; i < data.length; i += 4) if (data[i]) return false;
          return true;
        }),
      "reduced motion clears moving dots",
    );
    await page.emulateMedia({ reducedMotion: "no-preference" });

    // The Live request log uses the shared status component and the same
    // request outcome as every other list, from the fields the server sends.
    scenario = "outcomes";
    await goto("#live-map", true);
    await page.waitForFunction(() => document.querySelectorAll("#live-tbody tr.live-e").length === 9);
    const logOutcomes = await page.evaluate(() => {
      const out = {};
      for (const row of document.querySelectorAll("#live-tbody tr.live-e")) {
        const badge = row.querySelector(".live-res");
        if (!badge) continue;
        out[Number(row.dataset.id)] = {
          key: badge.getAttribute("data-status"),
          text: (badge.textContent || "").trim(),
          cls: badge.getAttribute("class") || "",
          icons: badge.querySelectorAll("svg").length,
        };
      }
      return out;
    });
    const wantOutcomes = {
      6001: ["allowed", "Allowed", "status--success"],
      6002: ["flagged", "Flagged · allowed", "status--warning"],
      6003: ["watched", "Watched only", "status--warning"],
      6004: ["blocked", "Blocked", "status--danger"],
      6005: ["upstream-error", "Upstream error", "status--danger"],
      6006: ["gateway-error", "Gateway error", "status--danger"],
      6007: ["verification-required", "Verification required", "status--info"],
      6008: ["verification-passed", "Verification passed", "status--info"],
      6009: ["watched", "Watched only", "status--warning"],
    };
    for (const [id, [key, text, tone]] of Object.entries(wantOutcomes)) {
      const got = logOutcomes[id];
      assert.ok(got, `live log row ${id} missing`);
      assert.equal(got.key, key, `live log row ${id} status`);
      assert.equal(got.text, text, `live log row ${id} text`);
      assert.match(got.cls, /status--outcome/, `live log row ${id} uses the shared status component`);
      assert.match(got.cls, new RegExp(tone), `live log row ${id} tone`);
      assert.equal(got.icons, 1, `live log row ${id} icon`);
    }
    scenario = "attack";

    // Show more grows the log one step at a time
    await goto("#live-map", true);
    assert.equal(await page.locator("#live-tbody tr").count(), 50);
    assert.equal(await page.locator("#live-more").isVisible(), true);
    await page.locator("#live-more").click();
    assert.equal(await page.locator("#live-tbody tr").count(), 100);
    await page.locator("#live-more").click();
    assert.equal(await page.locator("#live-tbody tr").count(), 120);
    assert.equal(await page.locator("#live-more").isVisible(), false, "Show more hides at the end of the bounded tail");

    // Scenarios
    for (const name of ["quiet", "apps-60", "apps-12", "apps-1", "apps-0", "countries-100", "countries-1", "countries-0", "lan-only", "unknown-only", "no-location", "gateway-unknown", "markup", "disabled-app", "heavy", "thousand"]) {
      scenario = name;
      await goto("#live-map", true);
      await page.waitForTimeout(300);
      assert.equal(errors.length, 0, `page error in ${name}: ${errors.join("; ")}`);
      if (name === "quiet") {
        assert.equal(await page.locator("#live-vh").textContent(), "All quiet");
        assert.equal(await page.locator("#live-verdict").getAttribute("class"), "live-verdict quiet");
        // A quiet answer carries no attack-styled row and mostly allowed countries.
        assert.match(await page.locator("#live-figs").textContent(), /Apps to check\s*0 of 5/);
        assert.match(await page.locator("#live-figs").textContent(), /All working normally/);
        assert.match(await page.locator("#live-figs").textContent(), /Requests a minute\s*39/, "a quiet minute answer stays below the window's busiest half minute");
        assert.equal(await page.locator(".live-app.attack, .live-app.raised").count(), 0, "a quiet scenario shows no raised or attacking row");
        const quietShade = await page.evaluate(() => {
          const node = document.querySelector('.live-c[data-c="NL"]');
          return node ? node.style.getPropertyValue("--h") : "";
        });
        assert.match(quietShade, /success/, "a mostly allowed country is shaded green in the quiet scenario");
      }
      if (name === "disabled-app") {
        const archived = page.locator("#live-app-6");
        assert.equal(await archived.getAttribute("data-status"), "disabled");
        assert.equal(await archived.locator(".st").textContent(), "Disabled");
        assert.ok(!/attack|raised/.test((await archived.getAttribute("class")) || ""), "a disabled application carries no warning style");
      }
      if (name === "apps-60") {
        assert.ok((await page.locator(".live-app").count()) >= 60);
        assert.match(await page.locator(".live-app b", { hasText: "very long descriptive name" }).textContent(), /very long descriptive name/);
        await assertMapFits(name);
      }
      if (name === "apps-12") {
        assert.equal(await page.locator(".live-app").count(), 12);
        await page.locator(".live-app b", { hasText: "very long descriptive name" }).waitFor();
        await assertMapFits(name);
      }
      if (name === "apps-1") assert.equal(await page.locator(".live-app").count(), 1);
      if (name === "apps-0") {
        assert.equal(await page.locator(".live-app").count(), 0);
        await page.locator("#live-apps .live-none").waitFor();
      }
      if (name === "countries-1") assert.equal(await page.locator(".live-c.has").count(), 1);
      if (name === "countries-0") assert.equal(await page.locator(".live-c.has").count(), 0);
      if (name === "lan-only") {
        assert.equal(await page.locator("#live-vh").textContent(), "A device on your network is being blocked");
        await page.locator(".live-pin.lan").waitFor();
      }
      if (name === "unknown-only") {
        await page.locator("#live-map-summary").filter({ hasText: "unknown places" }).waitFor();
      }
      if (name === "countries-100") {
        assert.ok((await page.locator(".live-c.has").count()) >= 10);
        // Every country the summary sent is reachable from the keyboard
        // through the list, not only the first six rows.
        const srcRows = page.locator('#live-tops .live-t[data-f="src"]');
        assert.equal(await srcRows.count(), 6, "the where-from list starts with six rows");
        const more = page.locator('#live-tops button[data-more="src"]');
        await more.waitFor();
        assert.match(await more.textContent(), /more$/);
        await more.focus();
        await page.keyboard.press("Enter");
        await page.waitForFunction(() => document.querySelectorAll('#live-tops .live-t[data-f="src"]').length > 6);
        assert.equal(await srcRows.count(), 101, "opening the list shows every country plus the network row");
        assert.equal(await page.locator('#live-tops button[data-more="src"]').getAttribute("aria-expanded"), "true");
        await waitUntil(
          async () =>
            (await page.evaluate(() => document.activeElement?.getAttribute("data-more") || "")) === "src",
          "focus stays on the list control",
        );
        const focusAfterUpdate = await page.evaluate(
          () =>
            new Promise((resolve) => {
              const box = document.querySelector("#live-tops");
              const observer = new MutationObserver(() => {
                observer.disconnect();
                resolve(document.activeElement?.getAttribute("data-more") || "");
              });
              observer.observe(box, { childList: true });
              setTimeout(() => {
                observer.disconnect();
                resolve("timeout");
              }, 10000);
            }),
        );
        assert.equal(focusAfterUpdate, "src", "focus stays on the list control across updates");
        const twentieth = page.locator('#live-tops .live-t[data-f="src"]', { hasText: "Example country 020" });
        await twentieth.focus();
        await page.keyboard.press("Enter");
        await page.locator("#live-chips").filter({ hasText: "From: Example country 020" }).waitFor();
        await waitForRequest(
          (r) => r.includes("country=BA"),
          "a country past the sixth row filters the page from the keyboard",
        );
        await page.keyboard.press("Escape");
        await page.locator("#live-chips").waitFor({ state: "hidden" });
        await page.locator('#live-tops button[data-more="src"]').focus();
        await page.keyboard.press("Enter");
        await page.waitForFunction(() => document.querySelectorAll('#live-tops .live-t[data-f="src"]').length === 6);
      }
      if (name === "apps-60") {
        const overlaps = await page.evaluate(() => {
          let count = 0;
          for (const row of document.querySelectorAll(".live-app")) {
            const spark = row.querySelector(".live-spark");
            if (!spark) continue;
            const limit = spark.getBoundingClientRect().left;
            for (const node of row.querySelectorAll(".live-app-name b, .live-app-name .st")) {
              const range = document.createRange();
              range.selectNodeContents(node);
              for (const rect of range.getClientRects()) if (rect.right > limit - 1) count++;
            }
          }
          return count;
        });
        assert.equal(overlaps, 0, "long names stay clear of the chart in the sixty-application scenario");
      }
      if (name === "markup") {
        assert.equal(await page.locator(".live-page img, .live-page script").count(), 0);
        assert.equal(await page.locator("#live-tops b, #live-map-summary b, #live-attackers b, #live-apps img").count(), 0);
        assert.equal(await page.evaluate(() => window.__xss), false);
        assert.match(await page.locator("#live-vh").textContent(), /<script>/);
        assert.match(await page.locator("#live-tops").textContent(), /<b onclick=/);
        assert.match(await page.locator("#live-attackers").textContent(), /<img src=x/);
        assert.match(await page.locator("#live-attackers").textContent(), /incomplete \(row_limit\)/);
        assert.equal(await page.locator("#live-attackers .live-agaddrs code").count(), 2);
        await page.getByRole("button", { name: "Analyst", exact: true }).click();
        await page.getByRole("button", { name: "Copy these rows as CSV", exact: true }).click();
        const csv = (await page.evaluate(() => window.__copied.at(-1))) || "";
        assert.match(csv, /"'=1\+1/, "formula in an application name is neutralised in CSV");
        assert.match(csv, /"'=1\+1/, "formula prefix is quoted");
        await page.getByRole("button", { name: "Simple", exact: true }).click();
      }
      if (name === "heavy") {
        assert.match(await page.locator("#live-figs").textContent(), /Requests a minute\s*1,200/);
        assert.match(await page.locator("#live-log-state").textContent(), /bounded sample/);
        await page.locator("#live-more").click();
        await page.locator("#live-more").click();
        await page.locator("#live-more").click();
        assert.equal(await page.locator("#live-tbody tr").count(), 200);
        assert.equal(await page.locator("#live-more").isVisible(), false);
      }
      if (name === "thousand") {
        assert.match(await page.locator("#live-figs").textContent(), /Requests a minute\s*60,000/);
        assert.match(await page.locator(".live-map-panel").textContent(), /sample of recent requests/i);
        await page.locator(".live-app").first().click();
        try {
          await page
            .locator("#live-chips")
            .filter({ hasText: "App:" })
            .waitFor({ timeout: 10000 });
        } catch {
          assert.fail("the page stays usable under a thousand requests a second");
        }
        await page.keyboard.press("Escape");
      }
      if (name === "gateway-unknown" || name === "no-location") {
        await page.locator("#live-pins").filter({ hasText: "location unavailable" }).waitFor();
      }
      await shot(`scenario-${name}`);
    }
    scenario = "attack";
    assert.deepEqual(errors, []);
    console.log(
      "PASS: Live page matches the design at 1440/1024/820/390 px in light and dark, with status, figures agreeing with the application rows, map, applications and their request trends, the gate figures, chart, lists and log; Simple/Analyst, incident and chip filters, search and Escape, range, pause with waiting count, wall view, open-row persistence, click safety across updates, the log holding still while read, keyboard-only flows, focus/zoom/search/scroll persistence, agreement across all parts, text size and contrast, escaped text, formula-safe CSV, reduced motion, show more, heavy and thousand-request traffic, markup, and the application/country/LAN/unknown/location/quiet/disabled scenarios with the full country list reachable by keyboard.",
    );
  } finally {
    await browser.close();
    server.close();
  }
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
