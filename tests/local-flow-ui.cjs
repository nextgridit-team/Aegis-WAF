/* Live traffic flow UX fixture (issue #520).
 *
 * Serves the production local-flow component and stylesheet with explicitly
 * synthetic applications, last-minute totals, 30-minute trends and statuses.
 * Checks the mockup layout at 1440, 1024, 820 and 390 px in both themes,
 * summary figures, status limits, row order and focus, pause, Hide LAN
 * traffic, the usual hint, search and paging for 0/1/5/60 applications, line
 * widths, dot movement and reduced motion. Screenshots go to
 * BROWSER_ARTIFACT_DIR (default /tmp/aegis-live-flow-ux).
 */
const { chromium } = require("playwright");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const assert = require("node:assert/strict");

const repo = path.join(__dirname, "..");
const out = process.env.BROWSER_ARTIFACT_DIR || path.join(os.tmpdir(), "aegis-live-flow-ux");
fs.mkdirSync(out, { recursive: true });
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "aegis-flow-"));
execFileSync(
  path.join(repo, "web/node_modules/.bin/esbuild"),
  [
    path.join(repo, "web/src/local-flow.ts"),
    "--bundle",
    "--format=iife",
    "--global-name=Flow",
    "--outfile=" + path.join(temp, "flow.js"),
  ],
  { stdio: "pipe" },
);
const flowJs = fs.readFileSync(path.join(temp, "flow.js"));
const styleCss = fs.readFileSync(path.join(repo, "web/src/style.css"));

const SITES = [
  { id: 1, name: "Wiki", hostnames: ["wiki.example.com"], enabled: true },
  { id: 2, name: "Requests", hostnames: ["requests.example.com"], enabled: true },
  { id: 3, name: "Jellyfin", hostnames: ["media.example.com"], enabled: true },
  { id: 4, name: "Home Assistant", hostnames: ["home.example.com"], enabled: true },
  { id: 5, name: "Photos", hostnames: ["photos.example.com"], enabled: true },
];
const HIST = [
  [2, 3, 1, 4, 3, 2, 3, 5, 2, 3, 4, 2, 3, 3, 2, 4, 3, 2, 5, 4, 6, 9, 18, 31, 44, 52, 60, 64, 68, 71],
  [8, 6, 9, 7, 10, 8, 7, 9, 6, 8, 11, 9, 7, 8, 10, 8, 9, 7, 8, 12, 10, 11, 14, 13, 17, 19, 18, 22, 21, 24],
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 2, 0, 1, 0, 3, 2],
  [0, 1, 0, 0, 2, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 2, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0],
  [1, 0, 0, 1, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0],
];
const TOTALS = [
  { site_id: 1, allowed: 6, blocked: 71, internet: { allowed: 4, blocked: 71 }, lan: { allowed: 2, blocked: 0 } },
  { site_id: 2, allowed: 9, blocked: 24, internet: { allowed: 8, blocked: 24 }, lan: { allowed: 1, blocked: 0 } },
  { site_id: 3, allowed: 960, blocked: 2, internet: { allowed: 350, blocked: 0 }, lan: { allowed: 610, blocked: 2 } },
  { site_id: 4, allowed: 140, blocked: 0, internet: { allowed: 50, blocked: 0 }, lan: { allowed: 90, blocked: 0 } },
  { site_id: 5, allowed: 12, blocked: 0, internet: { allowed: 3, blocked: 0 }, lan: { allowed: 9, blocked: 0 } },
];
const STATUSES = [
  { site_id: 1, status: "under_attack", usual: 3, trend_blocked: HIST[0], trend_lan_blocked: new Array(30).fill(0) },
  { site_id: 2, status: "above_usual", usual: 8, trend_blocked: HIST[1], trend_lan_blocked: new Array(30).fill(0) },
  { site_id: 3, status: "blocked_from_lan", usual: 0, trend_blocked: HIST[2], trend_lan_blocked: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2] },
  { site_id: 4, status: "normal", usual: 1, trend_blocked: HIST[3], trend_lan_blocked: new Array(30).fill(0) },
  { site_id: 5, status: "normal", usual: 1, trend_blocked: HIST[4], trend_lan_blocked: new Array(30).fill(0) },
];

function sixty() {
  const sites = [];
  const totals = [];
  const statuses = [];
  for (let index = 1; index <= 60; index++) {
    const id = 100 + index;
    const name =
      index === 7
        ? "Application 07 with a very long descriptive name that wraps"
        : `Application ${String(index).padStart(2, "0")}`;
    sites.push({
      id,
      name,
      hostnames: [index === 9 ? "*.wild.example.test" : `app${index}.example.test`],
      enabled: index !== 12,
    });
    const allowed = index * 3;
    const blocked = index % 11 === 0 ? 30 : index % 5 === 0 ? 12 : index % 3 === 0 ? 2 : 0;
    totals.push({
      site_id: id,
      allowed,
      blocked,
      internet: { allowed: Math.max(0, allowed - 5), blocked },
      lan: { allowed: Math.min(5, allowed), blocked: 0 },
    });
    const status =
      index === 1 || index === 3 || index === 5
        ? "under_attack"
        : index === 2 || index === 4
          ? "above_usual"
          : index === 6 || index === 8
            ? "blocked_from_lan"
            : index === 12
              ? "disabled"
              : "normal";
    const hist = new Array(30).fill(0).map((_, step) => (step > 24 ? blocked : 0));
    statuses.push({
      site_id: id,
      status,
      usual: index % 4 === 0 ? null : index % 7,
      trend_blocked: hist,
      trend_lan_blocked: new Array(30).fill(0),
    });
  }
  return { sites, totals, statuses };
}

const script = `<script src="/flow.js"></script><script>
const DEFAULT_SITES = ${JSON.stringify(SITES)};
const DEFAULT_TOTALS = ${JSON.stringify(TOTALS)};
const DEFAULT_STATUSES = ${JSON.stringify(STATUSES)};
const DETAIL_AT = "2026-12-24T22:00:00Z";
const wikiDetail = {
  site_id: 1,
  at: DETAIL_AT,
  window_seconds: 60,
  blocked: 71,
  stopped: 71,
  lan_blocked: 0,
  internet_blocked: 71,
  types: [
    { name: "Login guessing", count: 44 },
    { name: "SQL injection", count: 18 },
    { name: "Scanner probes", count: 9 },
  ],
  sources: [
    { address: "203.0.113.42", count: 50 },
    { address: "198.51.100.17", count: 15 },
    { other: true, count: 6 },
  ],
  recent: [
    { at: "2026-12-24T21:59:56Z", address: "203.0.113.42", method: "POST", path_class: "/login", type: "Login guessing" },
    { at: "2026-12-24T21:59:49Z", address: "203.0.113.42", method: "POST", path_class: "/login", type: "Login guessing" },
    { at: "2026-12-24T21:59:41Z", address: "198.51.100.17", method: "GET", path_class: "/search", type: "SQL injection" },
    { at: "2026-12-24T21:59:33Z", address: "203.0.113.42", method: "POST", path_class: "/login", type: "Login guessing" },
    { at: "2026-12-24T21:59:23Z", address: "203.0.113.42", method: "GET", path_class: "/.env", type: "Scanner probes" },
  ],
};
const emptyDetail = (id) => ({
  site_id: id, at: DETAIL_AT, window_seconds: 60,
  blocked: 0, stopped: 0, lan_blocked: 0, internet_blocked: 0,
  types: [], sources: [], recent: [],
});
const DEFAULT_DETAILS = {
  "1|": wikiDetail,
  "1|internet": { ...wikiDetail, source: "internet" },
  "1|lan": emptyDetail(1),
  "3|": {
    site_id: 3, at: DETAIL_AT, window_seconds: 60,
    blocked: 2, stopped: 2, lan_blocked: 2, internet_blocked: 0,
    types: [{ name: "Unusual request format", count: 2 }],
    sources: [{ address: "192.168.1.54", lan: true, count: 2 }],
    recent: [
      { at: "2026-12-24T21:59:58Z", address: "192.168.1.54", lan: true, method: "POST", path_class: "/Sessions/Playing", type: "Unusual request format" },
      { at: "2026-12-24T21:59:46Z", address: "192.168.1.54", lan: true, method: "POST", path_class: "/Sessions/Playing", type: "Unusual request format" },
    ],
  },
  "3|lan": {
    site_id: 3, at: DETAIL_AT, window_seconds: 60, source: "lan",
    blocked: 2, stopped: 2, lan_blocked: 2, internet_blocked: 0,
    types: [{ name: "Unusual request format", count: 2 }],
    sources: [{ address: "192.168.1.54", lan: true, count: 2 }],
    recent: [
      { at: "2026-12-24T21:59:58Z", address: "192.168.1.54", lan: true, method: "POST", path_class: "/Sessions/Playing", type: "Unusual request format" },
      { at: "2026-12-24T21:59:46Z", address: "192.168.1.54", lan: true, method: "POST", path_class: "/Sessions/Playing", type: "Unusual request format" },
    ],
  },
  "3|internet": emptyDetail(3),
};
window.flow = { sites: DEFAULT_SITES, totals: DEFAULT_TOTALS, statuses: DEFAULT_STATUSES, selected: "", calls: [], detailCalls: [], details: DEFAULT_DETAILS, hideLan: false, paused: false };
window.setDetail = (key, value) => { window.flow.details[key] = value; };
window.resetDetails = () => { window.flow.details = JSON.parse(JSON.stringify(DEFAULT_DETAILS)); };
window.mountFlow = (sites) => {
  if (window.flow.handle) window.flow.handle.dispose();
  window.flow.calls = [];
  window.flow.detailCalls = [];
  window.flow.selected = "";
  window.flow.handle = Flow.mountLocalFlow(
    document.querySelector("[data-local-flow]"),
    sites,
    (id) => { window.flow.calls.push(id); window.updateFlow({}, id, []); },
    {
      hideLan: window.flow.hideLan,
      paused: window.flow.paused,
      onHideLan: (v) => { window.flow.hideLan = v; window.flow.handle.setControls(v, window.flow.paused); },
      onPause: (v) => { window.flow.paused = v; window.flow.handle.setControls(window.flow.hideLan, v); },
      loadDetail: (id, source) => {
        window.flow.detailCalls.push([String(id), source]);
        const key = String(id) + "|" + source;
        const value = window.flow.details[key] || window.flow.details[String(id) + "|"] || emptyDetail(Number(id));
        return Promise.resolve(JSON.parse(JSON.stringify(value)));
      },
    },
  );
  return window.flow.handle;
};
window.updateFlow = (meta, selected, fresh) => {
  meta = meta || {};
  if (selected !== null && selected !== undefined) window.flow.selected = selected || "";
  const current = window.flow.selected;
  window.flow.handle.update(fresh || [], current, fresh || [], {
    totals: meta.totals || window.flow.totals,
    statuses: meta.statuses || window.flow.statuses,
    sharedPrivateClient: meta.shared || "",
    current: meta.current !== false,
  });
};
function rgb(text) {
  const match = String(text).match(/rgba?\\(([^)]+)\\)/);
  if (!match) return null;
  const parts = match[1].split(/[ ,/]+/).map(Number);
  return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
}
function lum(c) {
  const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
  return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
}
function contrast(a, b) {
  const [l1, l2] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (l1 + 0.05) / (l2 + 0.05);
}
function backgroundOf(el) {
  let node = el;
  while (node && node !== document.documentElement) {
    const c = rgb(getComputedStyle(node).backgroundColor);
    if (c && c.a > 0.05) return c;
    node = node.parentElement;
  }
  const body = rgb(getComputedStyle(document.body).backgroundColor);
  return body && body.a > 0 ? body : { r: 255, g: 255, b: 255, a: 1 };
}
function inspect() {
  const panel = document.querySelector(".local-flow-panel");
  const flow = panel.querySelector(".local-flow-flow");
  const flowBox = flow.getBoundingClientRect();
  const box = (el) => { const r = el.getBoundingClientRect(); return { left: Math.round(r.left - flowBox.left), top: Math.round(r.top - flowBox.top), right: Math.round(r.right - flowBox.left), bottom: Math.round(r.bottom - flowBox.top), width: Math.round(r.width), height: Math.round(r.height) }; };
  const text = (el) => (el ? el.innerText.replace(/\\s+/g, " ").trim() : "");
  const rows = [...panel.querySelectorAll(".local-flow-app")].map((li) => {
    const head = li.querySelector(".local-flow-row");
    const why = li.querySelector(".local-flow-why");
    const link = li.querySelector("[data-flow-open]");
    const css = getComputedStyle(li);
    return {
      id: li.dataset.flowApp,
      name: li.querySelector(".local-flow-name b").textContent,
      status: li.dataset.flowStatus,
      statusText: li.querySelector("[data-flow-status-text]").textContent,
      allowed: li.querySelector(".local-flow-allowed strong").textContent,
      blocked: li.querySelector(".local-flow-blocked strong").textContent,
      blockedBad: li.querySelector(".local-flow-blocked").classList.contains("is-bad"),
      allowedColor: getComputedStyle(li.querySelector(".local-flow-allowed strong")).color,
      blockedColor: getComputedStyle(li.querySelector(".local-flow-blocked strong")).color,
      statusColor: getComputedStyle(li.querySelector("[data-flow-status-text]")).color,
      expanded: head.getAttribute("aria-expanded"),
      on: li.classList.contains("is-on"),
      dim: li.classList.contains("is-dim"),
      attack: li.classList.contains("attack"),
      raised: li.classList.contains("raised"),
      lanhit: li.classList.contains("lanhit"),
      bg: css.backgroundColor,
      tile: getComputedStyle(li.querySelector(".local-flow-tile")).display,
      spark: getComputedStyle(li.querySelector(".local-flow-spark")).display,
      grid: getComputedStyle(head).gridTemplateColumns.split(" ").length,
      whyHidden: why.hidden,
      usual: text(why.querySelector("[data-flow-usual]")),
      chart: text(why.querySelector(".local-flow-chart h4")),
      axis: [...why.querySelectorAll(".local-flow-axis span")].map((s) => s.textContent),
      headline: text(why.querySelector("[data-flow-headline]")),
      sentence: text(why.querySelector("[data-flow-sentence]")),
      breakdown: [...why.querySelectorAll(".local-flow-bargroup")].map((group) => ({
        title: text(group.querySelector("h4")),
        bars: [...group.querySelectorAll(".local-flow-bar")].map((bar) => {
          const spans = bar.querySelectorAll("span");
          return {
            label: text(spans[0]),
            count: text(spans[1]),
            width: bar.querySelector("i").style.getPropertyValue("--w"),
          };
        }),
      })),
      logButtonHidden: why.querySelector("[data-flow-log]").hidden,
      logButtonText: why.querySelector("[data-flow-log]").textContent,
      logExpanded: why.querySelector("[data-flow-log]").getAttribute("aria-expanded"),
      logPanelHidden: why.querySelector("[data-flow-log-panel]").hidden,
      logRows: [...why.querySelectorAll(".local-flow-log-list li")].map((li) => {
        const spans = li.querySelectorAll("span");
        return {
          time: text(spans[0]),
          address: text(li.querySelector("b")),
          request: text(li.querySelector("code")),
          type: text(spans[spans.length - 1]),
        };
      }),
      logLinkText: why.querySelector("[data-flow-log-all]").textContent,
      logLinkHref: why.querySelector("[data-flow-log-all]").getAttribute("href"),
      actsLeft: Math.round(why.querySelector(".local-flow-acts").getBoundingClientRect().left),
      linkText: link.hidden ? "" : link.textContent,
      linkHref: link.hidden ? "" : link.getAttribute("href"),
      linkDecoration: link.hidden ? "" : getComputedStyle(link).textDecorationLine,
      chartLeft: Math.round(why.querySelector(".local-flow-chart-svg").getBoundingClientRect().left),
      linkLeft: link.hidden ? null : Math.round(link.getBoundingClientRect().left),
      usualLine: why.querySelector(".local-flow-chart-usual").getAttribute("d") || "",
      box: box(head),
    };
  });
  const src = (key) => {
    const button = panel.querySelector('[data-flow-source="' + key + '"]');
    return {
      counts: text(button.querySelector("[data-flow-" + (key === "internet" ? "net" : "lan") + "-counts]")),
      pressed: button.getAttribute("aria-pressed"),
      off: button.classList.contains("is-off"),
      dim: button.classList.contains("is-dim"),
      box: box(button.querySelector(".local-flow-src-icon")),
      icon: box(button.querySelector(".local-flow-src-icon svg")),
    };
  };
  const lines = [...panel.querySelectorAll(".local-flow-route")].map((p) => ({
    key: p.getAttribute("data-flow-line"),
    d: p.getAttribute("d"),
    width: Number(getComputedStyle(p).strokeWidth.replace("px", "")),
    on: p.classList.contains("is-on"),
    away: p.classList.contains("is-away"),
    bad: p.classList.contains("local-flow-route-bad"),
    dash: p.getAttribute("stroke-dasharray") || "",
  }));
  const violations = [];
  const inner = (el) => [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
  for (const el of panel.querySelectorAll("*")) {
    if (!inner(el)) continue;
    if (el.closest("[hidden]") || el.closest("svg")) continue;
    const style = getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") continue;
    if (!el.getClientRects().length) continue;
    const size = parseFloat(style.fontSize);
    const entry = { text: el.textContent.trim().slice(0, 30), size };
    if (size < 13) violations.push({ ...entry, problem: "font-size" });
    if (el.closest(".is-dim") || el.closest(".is-off")) continue;
    const color = rgb(style.color);
    if (!color) continue;
    const ratio = contrast(color, backgroundOf(el));
    if (ratio < 4.5) violations.push({ ...entry, ratio: +ratio.toFixed(2), problem: "contrast" });
  }
  const sum = [...panel.querySelectorAll(".local-flow-sum dd")].map((dd) => ({ value: dd.firstChild.textContent, small: dd.querySelector("small").textContent, warn: dd.querySelector("small").classList.contains("is-warn") }));
  return {
    viewport: innerWidth,
    containerWidth: panel.getBoundingClientRect().width,
    overflow: document.documentElement.scrollWidth - innerWidth,
    panelOverflow: panel.scrollWidth - panel.clientWidth,
    summary: sum,
    summaryColumns: getComputedStyle(panel.querySelector(".local-flow-sum")).gridTemplateColumns.split(" ").length,
    net: src("internet"),
    lan: src("lan"),
    hub: { percent: text(panel.querySelector("[data-flow-percent]")), note: text(panel.querySelector("[data-flow-hub-note]")), box: box(panel.querySelector(".local-flow-hub")) },
    stop: { count: text(panel.querySelector("[data-flow-stop-count]")), zero: panel.querySelector(".local-flow-stop").classList.contains("is-zero"), color: getComputedStyle(panel.querySelector(".local-flow-stop b")).color, box: box(panel.querySelector(".local-flow-stop-icon")) },
    rows,
    lines,
    dots: [...panel.querySelectorAll(".local-flow-dot")].map((d) => ({ cls: d.getAttribute("class"), x: +d.getAttribute("cx"), y: +d.getAttribute("cy") })),
    hint: panel.querySelector("[data-flow-hint]").hidden ? "" : text(panel.querySelector("[data-flow-hint]")),
    hintLink: panel.querySelector("[data-flow-hint] a").getAttribute("href"),
    toolsHidden: panel.querySelector("[data-flow-tools]").hidden,
    searchHidden: panel.querySelector("[data-flow-search]").hidden,
    pagerHidden: panel.querySelector("[data-flow-pager]").hidden,
    range: text(panel.querySelector("[data-flow-range]")),
    showAllHidden: panel.querySelector("[data-flow-show-all]").hidden,
    pause: { text: text(panel.querySelector("[data-flow-pause]")), pressed: panel.querySelector("[data-flow-pause]").getAttribute("aria-pressed") },
    dotsChecked: panel.querySelector("[data-flow-dots]").checked,
    hideChecked: panel.querySelector("[data-flow-hide]").checked,
    helpOpen: panel.querySelector(".local-flow-help").open,
    helpText: panel.querySelector(".local-flow-help").textContent.replace(/\\s+/g, " ").trim(),
    appsBox: box(panel.querySelector(".local-flow-apps")),
    violations,
  };
}
window.setData = (totals, statuses) => {
  if (totals) window.flow.totals = totals;
  if (statuses) window.flow.statuses = statuses;
  window.updateFlow({}, null, []);
};
window.inspect = inspect;
window.mountFlow(DEFAULT_SITES);
window.updateFlow({}, "", []);
</script>`;

const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Live traffic flow fixture</title><link rel="stylesheet" href="/style.css"><style>body{margin:0;background:var(--surface);color:var(--ink);font:15px/1.5 Inter,system-ui,sans-serif}main{max-width:1200px;margin:auto;padding:clamp(16px,3vw,40px)}</style></head><body><main><section class="dashboard-panel" data-local-flow></section></main>${script}</body></html>`;

const server = http.createServer((request, response) => {
  const url = new URL(request.url, "http://fixture");
  if (url.pathname === "/flow.js") {
    response.writeHead(200, { "content-type": "text/javascript" });
    response.end(flowJs);
  } else if (url.pathname === "/style.css") {
    response.writeHead(200, { "content-type": "text/css" });
    response.end(styleCss);
  } else if (url.pathname === "/") {
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(html);
  } else {
    response.writeHead(404);
    response.end();
  }
});

let running;
(async () => {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = "http://127.0.0.1:" + server.address().port + "/";
  const browser = await chromium.launch({
    executablePath: process.env.BROWSER_EXECUTABLE || undefined,
    headless: true,
  });
  running = browser;
  const context = await browser.newContext({ viewport: { width: 1440, height: 1200 }, reducedMotion: "no-preference" });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(String(error)));
  await page.goto(base);
  await page.waitForFunction(() => !!window.flow && !!window.flow.handle);

  const measure = () => page.evaluate(() => window.inspect());
  const wide = (n) => (n <= 0 ? 1 : Math.min(12, Math.max(1.5, 0.9 * Math.log2(1 + n))));
  const theme = async (name) => {
    await page.evaluate((value) => {
      if (value === "light") document.documentElement.removeAttribute("data-theme");
      else document.documentElement.dataset.theme = value;
    }, name);
    await page.waitForTimeout(260);
  };
  const update = (meta = {}, selected, fresh = []) =>
    page.evaluate(([m, s, f]) => window.updateFlow(m, s, f), [meta, selected === undefined ? null : selected, fresh]);
  const remount = (sites) =>
    page.evaluate((value) => {
      window.mountFlow(value);
      window.updateFlow({ totals: [], statuses: [] }, "", []);
    }, sites);
  const shot = (name) => page.screenshot({ path: path.join(out, name), fullPage: true });
  // Screenshots are taken once the chevron has finished turning, so an open
  // row shows its arrow straight rather than part way through the transition.
  const chevronSettled = () =>
    page.waitForFunction(() => {
      const chevrons = [...document.querySelectorAll(".local-flow-chev")];
      return chevrons.every((chevron) => {
        const transform = getComputedStyle(chevron).transform;
        if (!chevron.closest(".is-on")) return transform === "none";
        if (transform === "none") return false;
        const matrix = new DOMMatrixReadOnly(transform);
        return Math.abs(matrix.a + 1) < 0.001 && Math.abs(matrix.b) < 0.001;
      });
    }, null, { timeout: 3000 });
  const overlaps = (a, b) => a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1;

  // 1. Mockup figures and layout at 1440 px, light.
  await theme("light");
  let view = await measure();
  assert.equal(view.viewport, 1440);
  assert.ok(view.overflow <= 1 && view.panelOverflow <= 1, "no sideways scroll at 1440");
  assert.deepEqual(view.summary.map((s) => s.value), ["1,224", "97", "3 of 5", view.summary[3].value]);
  assert.equal(view.summary[0].small, "1,127 allowed");
  assert.equal(view.summary[1].small, "usually about 13");
  assert.equal(view.summary[2].small, "1 under attack");
  assert.equal(view.summary[3].small, "Live");
  assert.equal(view.net.counts, "510 requests 95 blocked");
  assert.equal(view.lan.counts, "714 requests 2 blocked");
  assert.equal(view.net.icon.width, 26, "Internet icon is 26 px inside its circle");
  assert.equal(view.net.icon.height, 26, "Internet icon is 26 px high");
  assert.equal(view.lan.icon.width, 26, "LAN icon is 26 px inside its circle");
  assert.equal(view.lan.icon.height, 26, "LAN icon is 26 px high");
  assert.equal(view.rows[0].blockedBad, true);
  assert.equal(view.rows[0].blockedColor, view.stop.color, "a blocked count above zero uses the danger colour in light theme");
  assert.notEqual(view.rows[0].blockedColor, view.rows[0].allowedColor, "blocked and allowed counts differ in light theme");
  assert.equal(view.rows[3].blockedBad, false);
  assert.equal(view.rows[3].blockedColor, view.rows[3].allowedColor, "a blocked count of zero stays in ink in light theme");
  assert.equal(view.hub.percent, "8%");
  assert.equal(view.hub.note, "of traffic blocked");
  assert.equal(view.stop.count, "97 blocked");
  assert.equal(view.stop.zero, false);
  assert.deepEqual(view.rows.map((r) => r.name), ["Wiki", "Requests", "Jellyfin", "Home Assistant", "Photos"]);
  assert.deepEqual(view.rows.map((r) => r.statusText), ["Under attack", "Above usual", "Blocked from LAN", "Normal", "Normal"]);
  assert.deepEqual(view.rows.map((r) => r.allowed + "/" + r.blocked), ["6/71", "9/24", "960/2", "140/0", "12/0"]);
  assert.equal(view.rows[0].attack, true);
  assert.equal(view.rows[1].raised, true);
  assert.equal(view.rows[2].lanhit, true);
  assert.equal(view.rows[2].blockedBad, true);
  assert.equal(view.helpOpen, false, "How to read this starts closed");
  assert.match(view.helpText, /Thicker lines carry more requests/);
  assert.match(view.helpText, /Dots are a sample of traffic/);
  assert.match(view.helpText, /Status compares blocks with what is usual/);
  assert.match(view.helpText, /Blocks from your LAN are always flagged/);
  assert.equal(view.toolsHidden, true, "search and pages are hidden for five applications");
  assert.equal(view.showAllHidden, true);
  assert.ok(view.rows[0].box.left > view.hub.box.right, "rows sit to the right of Aegis at 1440");
  assert.ok(view.stop.box.top > view.hub.box.bottom, "stop sign sits below Aegis at 1440");
  assert.ok(view.net.box.bottom < view.hub.box.top, "Internet sits above Aegis");
  assert.ok(view.lan.box.right < view.hub.box.left, "LAN sits left of Aegis");
  for (let index = 0; index < view.rows.length; index++) {
    assert.equal(overlaps(view.rows[index].box, view.hub.box), false, "row " + index + " must not overlap Aegis");
    assert.equal(overlaps(view.rows[index].box, view.stop.box), false);
    if (index) assert.ok(view.rows[index].box.top >= view.rows[index - 1].box.bottom, "rows are stacked without overlap");
  }
  assert.deepEqual(view.violations, [], "text is at least 13 px with 4.5:1 contrast in light theme");
  assert.equal(view.lines.length, 8, "two source lines, five application lines and the red line");
  const red = view.lines.find((line) => line.key === "bad");
  assert.ok(red && Math.abs(red.width - wide(97)) < 0.15, "red line width follows blocked requests");
  const redPoints = red.d.match(/-?[0-9.]+/g).map(Number);
  assert.ok(
    red.d.startsWith("M") && redPoints.length >= 4 &&
      Math.abs(redPoints[0] - redPoints[redPoints.length - 2]) < 0.5 &&
      redPoints[redPoints.length - 1] > redPoints[1],
    "red line drops from Aegis to the stop sign",
  );
  const internetLine = view.lines.find((line) => line.key === "internet");
  assert.ok(internetLine && Math.abs(internetLine.width - wide(510)) < 0.15, "internet line width follows its requests");
  const lanLine = view.lines.find((line) => line.key === "lan");
  assert.ok(lanLine && Math.abs(lanLine.width - wide(714)) < 0.15, "LAN line width follows its requests");
  assert.ok(view.lines.some((line) => line.key === "1" && Math.abs(line.width - wide(6)) < 0.15), "application line counts allowed requests only");

  // 2. Dark theme contrast and distinct status colours.
  await theme("dark");
  view = await measure();
  assert.deepEqual(view.violations, [], "text is at least 13 px with 4.5:1 contrast in dark theme");
  assert.equal(view.net.icon.width, 26, "Internet icon keeps its size in dark theme");
  assert.equal(view.lan.icon.width, 26, "LAN icon keeps its size in dark theme");
  assert.equal(view.rows[0].blockedBad, true);
  assert.equal(view.rows[0].blockedColor, view.stop.color, "a blocked count above zero uses the danger colour in dark theme");
  assert.notEqual(view.rows[0].blockedColor, view.rows[0].allowedColor, "blocked and allowed counts differ in dark theme");
  assert.equal(view.rows[3].blockedBad, false);
  assert.equal(view.rows[3].blockedColor, view.rows[3].allowedColor, "a blocked count of zero stays in ink in dark theme");
  const colours = new Set(view.rows.slice(0, 4).map((r) => r.statusColor));
  assert.equal(colours.size, 4, "status colours differ in dark theme");
  const lightColours = view.rows.slice(0, 4).map((r) => r.statusColor);
  await theme("light");
  const lightView = await measure();
  assert.equal(new Set(lightView.rows.slice(0, 4).map((r) => r.statusColor)).size, 4, "status colours differ in light theme");
  assert.notDeepEqual(lightColours, lightView.rows.slice(0, 4).map((r) => r.statusColor));

  // 3. Open a row by keyboard: path spotlight, share, chart and link.
  const wiki = page.locator('[data-flow-filter="1"]');
  await wiki.focus();
  await page.keyboard.press("Enter");
  view = await measure();
  const openWiki = view.rows.find((r) => r.id === "1");
  assert.equal(openWiki.expanded, "true");
  assert.equal(openWiki.on, true);
  assert.equal(openWiki.whyHidden, false);
  assert.equal(openWiki.chart, "Blocked per minute");
  assert.deepEqual(openWiki.axis, ["30 min ago", "Dashed: usual, about 3", "Now"]);
  assert.equal(openWiki.linkText, "Open wiki.example.com");
  assert.equal(openWiki.linkHref, "https://wiki.example.com");
  assert.match(openWiki.linkDecoration, /underline/, "the application link is underlined at rest");
  assert.equal(openWiki.actsLeft, openWiki.chartLeft, "the open-row actions align with the chart above them");
  assert.ok(openWiki.linkLeft > openWiki.actsLeft, "View blocked requests comes before the application link");
  assert.equal(view.hub.percent, "92%");
  assert.equal(view.hub.note, "of Wiki traffic blocked");
  assert.equal(view.stop.count, "71 blocked");
  assert.equal(view.net.counts, "75 requests 71 blocked");
  assert.equal(view.lan.counts, "2 requests");
  assert.equal(view.summary[0].value, "1,224", "summary figures stay page-wide");
  assert.equal(view.showAllHidden, false);
  assert.equal(view.rows.find((r) => r.name === "Home Assistant").dim, true, "Normal rows step back");
  assert.equal(view.rows.find((r) => r.name === "Requests").dim, false, "rows that need attention keep full strength");
  assert.equal(view.rows.find((r) => r.name === "Jellyfin").dim, false);
  assert.deepEqual(
    view.lines.filter((line) => line.on).map((line) => line.key).sort(),
    ["1", "internet", "lan"],
    "the selected application's path and the sources it received from stay lit",
  );
  assert.equal(view.lines.filter((line) => line.away).length, 4, "other application lines step back");
  assert.ok(
    Math.abs(view.lines.find((line) => line.bad).width - wide(71)) < 0.15,
    "red line width follows the scoped blocked count",
  );
  assert.deepEqual(view.violations, [], "open row keeps 13 px and contrast");
  await page.keyboard.press("Enter");
  view = await measure();
  assert.equal(view.rows.find((r) => r.id === "1").expanded, "false");
  assert.equal(view.showAllHidden, true);
  assert.deepEqual(await page.evaluate(() => window.flow.calls), ["1", ""]);

  // 4. Selecting Internet and LAN with a source-only application.
  const withZeroLan = JSON.parse(JSON.stringify(TOTALS));
  withZeroLan[4].lan = { allowed: 0, blocked: 0 };
  const statusesNoLan = JSON.parse(JSON.stringify(STATUSES));
  await page.evaluate(([t, s]) => window.setData(t, s), [withZeroLan, statusesNoLan]);
  await page.locator('[data-flow-source="lan"]').focus();
  await page.keyboard.press("Enter");
  view = await measure();
  assert.equal(view.lan.pressed, "true");
  assert.equal(view.net.dim, true);
  assert.equal(view.hub.note, "of LAN traffic blocked");
  assert.equal(view.stop.count, "2 blocked");
  assert.equal(view.rows.find((r) => r.name === "Photos").dim, true, "applications LAN did not reach step back");
  assert.equal(view.rows.find((r) => r.name === "Jellyfin").allowed, "610");
  assert.equal(view.rows.find((r) => r.name === "Jellyfin").blocked, "2");
  assert.equal(view.rows.find((r) => r.name === "Wiki").blocked, "0");
  assert.ok(view.lines.some((line) => line.on && line.key === "lan"), "LAN line is lit");
  assert.equal(view.showAllHidden, false);
  await page.locator('[data-flow-source="lan"]').click();
  await update({});
  view = await measure();
  assert.equal(view.lan.pressed, "false");
  assert.equal(view.hub.note, "of traffic blocked");
  assert.equal(view.rows.find((r) => r.name === "Jellyfin").allowed, "960");
  await page.locator('[data-flow-source="internet"]').click();
  view = await measure();
  assert.equal(view.hub.note, "of internet traffic blocked");
  assert.equal(view.rows.find((r) => r.name === "Wiki").blocked, "71");
  assert.equal(view.rows.find((r) => r.name === "Wiki").allowed, "4");
  await page.locator("[data-flow-show-all]").click();
  view = await measure();
  assert.equal(view.net.pressed, "false");
  assert.equal(view.showAllHidden, true);
  assert.equal(await page.evaluate(() => document.activeElement?.hasAttribute("data-flow-pause")), true, "Show all returns focus to Pause updates");

  // The usual value is the median of blocked internet requests, so a LAN trend has none.
  await page.locator('[data-flow-source="lan"]').click();
  await page.locator('[data-flow-filter="1"]').click();
  view = await measure();
  const lanRow = view.rows.find((r) => r.id === "1");
  assert.equal(lanRow.expanded, "true");
  assert.equal(lanRow.usual, "", "a LAN trend shows no usual caption");
  assert.equal(lanRow.usualLine, "", "a LAN trend draws no usual line");
  await page.locator('[data-flow-source="internet"]').click();
  await page.locator('[data-flow-filter="1"]').click();
  view = await measure();
  const netRow = view.rows.find((r) => r.id === "1");
  assert.equal(netRow.usual, "Dashed: usual, about 3", "the internet trend keeps its usual caption");
  assert.notEqual(netRow.usualLine, "", "the internet trend draws the usual line");
  await page.locator('[data-flow-filter="1"]').click();
  await page.locator("[data-flow-show-all]").click();
  view = await measure();
  assert.equal(view.net.pressed, "false");

  // 5. Hide LAN traffic changes the whole panel and clears a LAN selection.
  await page.locator('[data-flow-source="lan"]').click();
  await page.locator("[data-flow-hide]").check();
  await page.waitForTimeout(80);
  const hiddenStatuses = statusesNoLan.map((status) =>
    status.site_id === 3 ? { ...status, status: "normal", trend_lan_blocked: new Array(30).fill(0) } : status,
  );
  const hiddenTotals = withZeroLan.map((t) =>
    t.site_id === 3
      ? { ...t, allowed: 350, blocked: 0, lan: { allowed: 0, blocked: 0 } }
      : { ...t, allowed: t.internet.allowed, blocked: t.internet.blocked, lan: { allowed: 0, blocked: 0 } },
  );
  await page.evaluate(([t, s]) => window.setData(t, s), [hiddenTotals, hiddenStatuses]);
  view = await measure();
  assert.equal(view.hideChecked, true);
  assert.equal(view.lan.counts, "Hidden");
  assert.equal(view.lan.off, true);
  assert.equal(view.lan.pressed, "false", "hiding LAN ends a LAN selection");
  assert.equal(view.net.counts, "510 requests 95 blocked");
  assert.equal(view.summary[0].value, "510");
  assert.equal(view.summary[1].value, "95");
  assert.equal(view.rows.find((r) => r.name === "Jellyfin").allowed, "350");
  assert.equal(view.rows.find((r) => r.name === "Jellyfin").blocked, "0");
  assert.equal(view.hub.percent, "19%");
  assert.ok(view.lines.some((line) => line.dash === "3 5"), "LAN line is dashed while hidden");
  assert.equal(view.rows.find((r) => r.name === "Jellyfin").statusText, "Blocked from LAN", "a status improves only after 15 seconds");
  await page.locator("[data-flow-hide]").uncheck();
  await page.waitForTimeout(80);
  await page.evaluate(([t, s]) => window.setData(t, s), [TOTALS, STATUSES]);
  view = await measure();
  assert.equal(view.lan.counts, "714 requests 2 blocked");
  assert.equal(view.rows.find((r) => r.name === "Jellyfin").blocked, "2");

  // 6. Shared private client hint.
  await update({ shared: "172.17.0.1" });
  view = await measure();
  assert.match(view.hint, /Every request in this sample came from 172\.17\.0\.1/);
  assert.equal(view.hintLink, "/help.html#trusted-proxy");
  await update({});
  assert.equal((await measure()).hint, "");

  // 7. Pause freezes the panel, clears dots and keeps row order.
  await page.mouse.move(10, 10);
  await page.locator("[data-flow-pause]").click();
  view = await measure();
  assert.equal(view.pause.pressed, "true");
  assert.equal(view.pause.text, "Resume updates");
  assert.equal(view.summary[3].small, "Paused, not live");
  assert.equal(view.summary[3].warn, true);
  const pausedOrder = view.rows.map((r) => r.name);
  const flipped = statusesNoLan.map((status) =>
    status.site_id === 5 ? { ...status, status: "under_attack" } : status,
  );
  await update({ statuses: flipped });
  view = await measure();
  assert.deepEqual(view.rows.map((r) => r.name), pausedOrder, "rows do not move while paused");
  await page.locator("[data-flow-pause]").click();
  await update({});
  view = await measure();
  assert.equal(view.pause.pressed, "false");
  assert.equal(view.summary[3].small, "Live");

  // 8. Focus kept over updates, a click is not swallowed, order changes only when allowed.
  const allNormal = STATUSES.map((status) => ({ ...status, status: "normal" }));
  await page.evaluate((sites) => window.mountFlow(sites), SITES);
  await update({ totals: TOTALS, statuses: allNormal });
  view = await measure();
  assert.deepEqual(view.rows.map((r) => r.name), ["Home Assistant", "Jellyfin", "Photos", "Requests", "Wiki"], "normal rows sort by name");
  const attackWiki = allNormal.map((status) => (status.site_id === 1 ? { ...status, status: "under_attack" } : status));
  await update({ statuses: attackWiki });
  view = await measure();
  assert.deepEqual(view.rows.map((r) => r.name), ["Wiki", "Home Assistant", "Jellyfin", "Photos", "Requests"], "status first, then name");
  const homeAssistant = page.locator('[data-flow-filter="4"]');
  await homeAssistant.focus();
  const attackRequests = attackWiki.map((status) => (status.site_id === 2 ? { ...status, status: "under_attack" } : status));
  await update({ statuses: attackRequests });
  view = await measure();
  assert.deepEqual(view.rows.map((r) => r.name), ["Wiki", "Home Assistant", "Jellyfin", "Photos", "Requests"], "rows stay put while one has the focus");
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("data-flow-filter")), "4", "focus is kept over updates");
  await page.locator("[data-flow-dots]").focus();
  await page.waitForTimeout(40);
  await update({ statuses: attackRequests });
  view = await measure();
  assert.deepEqual(view.rows.map((r) => r.name), ["Requests", "Wiki", "Home Assistant", "Jellyfin", "Photos"], "rows reorder once focus leaves");
  // A pointer held down across an update still clicks the row.
  await page.locator("[data-flow-dots]").focus();
  const wikiBox = await page.locator('[data-flow-filter="1"]').boundingBox();
  await page.mouse.move(wikiBox.x + wikiBox.width / 2, wikiBox.y + wikiBox.height / 2);
  await page.mouse.down();
  await update({ statuses: attackRequests });
  await page.mouse.up();
  await page.waitForTimeout(60);
  assert.equal(await page.evaluate(() => window.flow.calls.at(-1)), "1", "an update must not swallow a click");
  // Close again.
  await page.locator('[data-flow-filter="1"]').click();
  await update({ statuses: allNormal });

  // 9. Status: worse at once, better after 15 seconds; opening a row blocks reordering.
  await page.mouse.move(5, 5);
  await page.evaluate((sites) => window.mountFlow(sites), SITES);
  await page.evaluate(([t, s]) => window.setData(t, s), [TOTALS, allNormal]);
  await page.locator('[data-flow-filter="2"]').click();
  await page.waitForTimeout(60);
  await update({ statuses: attackRequests });
  view = await measure();
  assert.deepEqual(view.rows.map((r) => r.name), ["Home Assistant", "Jellyfin", "Photos", "Requests", "Wiki"], "an open row keeps its place while others change");
  await page.locator("[data-flow-show-all]").click();
  await update({ statuses: allNormal });
  assert.equal(
    (await measure()).rows.find((r) => r.name === "Requests").statusText,
    "Under attack",
    "a better status waits 15 seconds",
  );
  await page.waitForTimeout(600);
  assert.equal(
    (await measure()).rows.find((r) => r.name === "Requests").statusText,
    "Under attack",
    "still waiting a moment later",
  );
  await page.waitForTimeout(14600);
  view = await measure();
  assert.equal(view.rows.find((r) => r.name === "Requests").statusText, "Normal");
  assert.deepEqual(view.rows.map((r) => r.name), ["Home Assistant", "Jellyfin", "Photos", "Requests", "Wiki"]);
  const raised = allNormal.map((status) => (status.site_id === 2 ? { ...status, status: "above_usual" } : status));
  await update({ statuses: raised });
  view = await measure();
  assert.equal(view.rows.find((r) => r.name === "Requests").statusText, "Above usual", "a worse status shows at once");

  // 10. Moving dots: allowed reaches its application, blocked stops at Aegis only.
  await page.locator("[data-flow-dots]").focus();
  await update({ statuses: attackRequests }, "", [{ site_id: 1, blocked: true, source_network: "internet" }]);
  let maxX = -1;
  let sawStart = false;
  let sawRedLeg = false;
  // Sample across both legs of the animation (source to Aegis, Aegis to the
  // stop sign) so the check does not depend on when the first leg starts.
  for (let step = 0; step < 15; step++) {
    await page.waitForTimeout(100);
    view = await measure();
    for (const dot of view.dots) maxX = Math.max(maxX, dot.x);
    const noDots = view.dots.filter((dot) => dot.cls.includes("local-flow-dot-no"));
    if (noDots.length) sawStart = true;
    if (noDots.some((dot) => dot.y > view.hub.box.bottom && dot.y < view.stop.box.top + 5)) sawRedLeg = true;
  }
  assert.ok(sawStart, "a blocked dot starts at the source");
  assert.ok(sawRedLeg, "a blocked dot continues on the red line to the stop sign");
  assert.ok(maxX <= view.rows[0].box.left - 20, "a blocked dot never travels towards an application");
  await page.waitForTimeout(600);
  assert.equal((await measure()).dots.length, 0, "dots are removed afterwards");
  await update({ statuses: attackRequests }, "", [{ site_id: 4, blocked: false, source_network: "internet" }]);
  await page.waitForTimeout(900);
  view = await measure();
  assert.ok(view.dots.some((dot) => dot.cls.includes("local-flow-dot-ok") && dot.x > view.hub.box.right - 1), "an allowed dot reaches its application");
  await page.waitForTimeout(900);
  assert.equal((await measure()).dots.length, 0);
  // Moving dots off is remembered.
  await page.locator("[data-flow-dots]").uncheck();
  assert.equal(await page.evaluate(() => localStorage.getItem("aegis.traffic-flow-dots")), "false");
  await update({ statuses: allNormal }, "", [{ site_id: 4, blocked: false, source_network: "internet" }]);
  await page.waitForTimeout(400);
  assert.equal((await measure()).dots.length, 0, "no dots while Moving dots is off");
  await page.locator("[data-flow-dots]").check();
  assert.equal(await page.evaluate(() => localStorage.getItem("aegis.traffic-flow-dots")), "true");
  await page.waitForTimeout(50);

  // 11. Reduced motion: nothing moves.
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.waitForTimeout(60);
  await update({ statuses: allNormal }, "", [{ site_id: 4, blocked: false, source_network: "lan" }]);
  await page.waitForTimeout(500);
  assert.equal((await measure()).dots.length, 0, "no dots with reduced motion");
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.waitForTimeout(60);

  // 12. Line widths for 0, 1, 10, 1,000 and 1,000,000 requests; blocked never widens app lines.
  const widthSites = [0, 1, 10, 1000, 1000000].map((_, index) => ({
    id: 200 + index,
    name: "Width " + index,
    hostnames: ["w" + index + ".example.test"],
    enabled: true,
  }));
  const widthTotals = [0, 1, 10, 1000, 1000000].map((allowed, index) => ({
    site_id: 200 + index,
    allowed,
    blocked: index === 1 ? 100000 : 0,
    internet: { allowed, blocked: index === 1 ? 100000 : 0 },
    lan: { allowed: 0, blocked: 0 },
  }));
  const widthStatuses = widthTotals.map((total) => ({
    site_id: total.site_id,
    status: "normal",
    usual: 0,
    trend_blocked: new Array(30).fill(0),
    trend_lan_blocked: new Array(30).fill(0),
  }));
  await remount(widthSites);
  await update({ totals: widthTotals, statuses: widthStatuses });
  view = await measure();
  const appWidths = view.lines.filter((line) => /^\d+$/.test(line.key || "")).map((line) => line.width);
  const wanted = [0, 1, 10, 1000, 1000000].map((n) => +wide(n).toFixed(1));
  appWidths.forEach((width, index) => assert.ok(Math.abs(width - wanted[index]) < 0.25, `line width for ${[0, 1, 10, 1000, 1000000][index]} requests: ${width} vs ${wanted[index]}`));
  const redWidth = view.lines.find((line) => line.bad).width;
  assert.ok(Math.abs(redWidth - wide(100000)) < 0.25 && Math.abs(appWidths[1] - wide(1)) < 0.25, "blocked requests widen only the red line");
  assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector(".local-flow-route")).stroke), "rgb(203, 214, 219)", "lines are neutral");

  // 13. Zero, one and sixty applications, long names, disabled and wildcard.
  await remount([]);
  view = await measure();
  assert.equal(view.summary[0].value, "0");
  assert.equal(view.summary[2].value, "0 of 0");
  assert.equal(view.summary[2].small, "none under attack");
  assert.equal(view.hub.percent, "0%");
  assert.equal(view.stop.count, "0 blocked");
  assert.equal(view.stop.zero, true);
  assert.equal(view.rows.length, 0);
  assert.equal(view.net.counts, "0 requests");
  assert.equal(view.lan.counts, "0 requests");
  assert.equal(view.lines.filter((line) => line.bad).length, 0);
  // Wildcard host has no link; one application.
  await remount([{ id: 300, name: "Wildcard", hostnames: ["*.wild.example.test"], enabled: true }]);
  await update({
    totals: [{ site_id: 300, allowed: 5, blocked: 0, internet: { allowed: 5, blocked: 0 }, lan: { allowed: 0, blocked: 0 } }],
    statuses: [{ site_id: 300, status: "normal", usual: null, trend_blocked: new Array(30).fill(0), trend_lan_blocked: new Array(30).fill(0) }],
  });
  await page.locator('[data-flow-filter="300"]').click();
  view = await measure();
  const wildcard = view.rows[0];
  assert.equal(wildcard.linkText, "", "a wildcard host has no open link");
  assert.equal(wildcard.linkHref, "");
  assert.equal(wildcard.usual, "Dashed: usual, not known yet");
  assert.equal(view.summary[1].small, "usually not known yet");
  await page.locator("[data-flow-show-all]").click();
  // Sixty applications.
  const many = await page.evaluate(() => {
    const sites = [];
    const totals = [];
    const statuses = [];
    for (let index = 1; index <= 60; index++) {
      const id = 100 + index;
      sites.push({
        id,
        name: index === 7 ? "Application 07 with a very long descriptive name that wraps" : "Application " + String(index).padStart(2, "0"),
        hostnames: index === 9 ? ["*.wild.example.test"] : ["app" + index + ".example.test"],
        enabled: index !== 12,
      });
      const allowed = index * 3;
      const blocked = index % 11 === 0 ? 30 : index % 5 === 0 ? 12 : index % 3 === 0 ? 2 : 0;
      totals.push({
        site_id: id,
        allowed,
        blocked,
        internet: { allowed: Math.max(0, allowed - 5), blocked },
        lan: { allowed: Math.min(5, allowed), blocked: 0 },
      });
      const status = index === 1 || index === 3 || index === 5 ? "under_attack" : index === 2 || index === 4 ? "above_usual" : index === 6 || index === 8 ? "blocked_from_lan" : index === 12 ? "disabled" : "normal";
      statuses.push({
        site_id: id,
        status,
        usual: index % 4 === 0 ? null : index % 7,
        trend_blocked: new Array(30).fill(0).map((_, step) => (step > 24 ? blocked : 0)),
        trend_lan_blocked: new Array(30).fill(0),
      });
    }
    return { sites, totals, statuses };
  });
  await remount(many.sites);
  await update({ totals: many.totals, statuses: many.statuses });
  view = await measure();
  assert.equal(view.rows.length, 12, "twelve rows on a wide page");
  assert.equal(view.range, "1–12 of 60");
  assert.equal(view.toolsHidden, false);
  assert.equal(view.searchHidden, false);
  assert.equal(view.rows[0].statusText, "Under attack");
  assert.match(view.rows[0].name, /Application 0[1-9]/);
  await page.locator("[data-flow-next]").click();
  view = await measure();
  assert.equal(view.range, "13–24 of 60");
  const positions = [...view.rows].map((r) => r.box.top);
  assert.deepEqual(positions, [...positions].sort((a, b) => a - b), "second page keeps rows in order");
  await page.locator("[data-flow-search] input").fill("Application 07");
  view = await measure();
  assert.equal(view.rows.length, 1);
  assert.equal(view.rows[0].name, "Application 07 with a very long descriptive name that wraps");
  assert.equal(view.range, "1–1 of 1");
  assert.ok(view.overflow <= 1, "a long name wraps without sideways scroll");
  await page.locator("[data-flow-search] input").fill("no-such-app");
  view = await measure();
  assert.equal(view.rows.length, 0);
  await page.locator("[data-flow-search] input").fill("");
  view = await measure();
  assert.equal(view.range, "1–12 of 60");
  assert.equal(await page.locator("[data-flow-prev]").isDisabled(), true, "Previous is disabled on the first page");
  await page.locator("[data-flow-search] input").fill("Application 12");
  view = await measure();
  assert.equal(view.rows[0].statusText, "Disabled", "disabled application keeps Disabled");
  assert.equal(view.rows[0].attack, false);
  await page.locator("[data-flow-search] input").fill("");

  // 13b. An open row explains blocked requests: fixed headline and sentence,
  // type and source bars, newest five with a full-list link, polling only
  // while open, text-safe recorded values, and every headline case.
  const detailAt = "2026-12-24T22:00:00Z";
  const detailWith = (over) => ({
    site_id: 1, at: detailAt, window_seconds: 60,
    blocked: 10, stopped: 10, lan_blocked: 0, internet_blocked: 10,
    types: [{ name: "Login guessing", count: 10 }],
    sources: [{ address: "203.0.113.42", count: 10 }],
    recent: [],
    ...over,
  });
  const waitHeadline = async (id, headline) => {
    await page.waitForFunction(
      ([rowId, text]) => {
        const li = [...document.querySelectorAll(".local-flow-app")].find((el) => el.dataset.flowApp === String(rowId));
        return !!li && li.classList.contains("is-on") && li.querySelector("[data-flow-headline]").textContent === text;
      },
      [id, headline],
    );
  };
  const openWith = async (id, headline) => {
    await page.locator(`[data-flow-filter="${id}"]`).click();
    await waitHeadline(id, headline);
  };
  const closeRow = async (id) => {
    await page.locator(`[data-flow-filter="${id}"]`).click();
    await page.waitForFunction((rowId) => {
      const li = [...document.querySelectorAll(".local-flow-app")].find((el) => el.dataset.flowApp === String(rowId));
      return !!li && !li.classList.contains("is-on");
    }, id);
  };
  const baseFlow = async () => {
    await page.setViewportSize({ width: 1440, height: 1100 });
    await page.evaluate(() => { window.resetDetails(); window.flow.hideLan = false; window.flow.paused = false; });
    await remount(SITES);
    await page.evaluate(([t, s]) => window.setData(t, s), [TOTALS, STATUSES]);
    await page.waitForTimeout(60);
  };

  await baseFlow();
  await page.locator('[data-flow-filter="1"]').focus();
  await page.keyboard.press("Enter");
  await waitHeadline("1", "Someone is guessing passwords");
  view = await measure();
  let openRow = view.rows.find((row) => row.id === "1");
  assert.equal(openRow.headline, "Someone is guessing passwords");
  assert.equal(openRow.sentence, "Most of it comes from one address. Everything shown was stopped. Consider a longer block on 203.0.113.42.");
  assert.deepEqual(openRow.breakdown.map((group) => group.title), ["What was tried", "Where it came from"]);
  assert.deepEqual(openRow.breakdown[0].bars.map((bar) => [bar.label, bar.count]), [
    ["Login guessing", "44"], ["SQL injection", "18"], ["Scanner probes", "9"],
  ]);
  assert.ok(Math.abs(parseFloat(openRow.breakdown[0].bars[0].width) - (44 / 71) * 100) < 0.01);
  assert.deepEqual(openRow.breakdown[1].bars.map((bar) => [bar.label, bar.count]), [
    ["203.0.113.42", "50"], ["198.51.100.17", "15"], ["Other addresses", "6"],
  ]);
  assert.equal(openRow.logButtonHidden, false);
  assert.equal(openRow.logButtonText, "View blocked requests");
  assert.equal(openRow.logExpanded, "false");
  assert.equal(openRow.logPanelHidden, true);
  assert.equal(openRow.logLinkText, "View all blocked requests");
  assert.equal(openRow.logLinkHref, "#activity?site_id=1&blocked=true");
  assert.deepEqual(await page.evaluate(() => window.flow.detailCalls.at(-1)), ["1", ""]);

  const logButton = page.locator(".local-flow-app.is-on [data-flow-log]");
  await logButton.focus();
  await page.keyboard.press("Enter");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.equal(openRow.logExpanded, "true");
  assert.equal(openRow.logButtonText, "Hide blocked requests");
  assert.equal(openRow.logPanelHidden, false);
  assert.equal(openRow.logRows.length, 5);
  assert.deepEqual(openRow.logRows[0], {
    time: "4s ago", address: "203.0.113.42", request: "POST /login", type: "Login guessing",
  });
  assert.equal(openRow.logRows[2].time, "19s ago");
  assert.equal(openRow.logRows[2].request, "GET /search");
  assert.equal(openRow.logRows[2].type, "SQL injection");
  assert.equal(await page.evaluate(() => document.activeElement === document.querySelector(".local-flow-app.is-on [data-flow-log]")), true);

  await page.evaluate(() => window.scrollTo(0, 110));
  const scrollBefore = await page.evaluate(() => window.scrollY);
  await update({ totals: TOTALS, statuses: STATUSES }, "1", []);
  await page.waitForTimeout(40);
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.equal(openRow.logExpanded, "true", "an update does not close the blocked-request list");
  assert.equal(openRow.logPanelHidden, false);
  assert.equal(openRow.logRows.length, 5);
  assert.equal(await page.evaluate(() => document.activeElement === document.querySelector(".local-flow-app.is-on [data-flow-log]")), true, "an update keeps focus");
  assert.equal(await page.evaluate(() => window.scrollY), scrollBefore, "an update does not scroll the page");

  await page.evaluate(() => window.flow.handle.setControls(false, true));
  const pausedCalls = await page.evaluate(() => window.flow.detailCalls.length);
  await page.waitForTimeout(3200);
  assert.equal(await page.evaluate(() => window.flow.detailCalls.length), pausedCalls, "paused updates read no blocked details");
  await page.evaluate(() => window.flow.handle.setControls(false, false));
  await page.waitForFunction((count) => window.flow.detailCalls.length > count, pausedCalls);
  const resumedCalls = await page.evaluate(() => window.flow.detailCalls.length);
  await closeRow("1");
  await page.waitForTimeout(3200);
  assert.equal(await page.evaluate(() => window.flow.detailCalls.length), resumedCalls, "a closed row reads no blocked details");

  await openWith("1", "Someone is guessing passwords");
  const paceStart = await page.evaluate(() => window.flow.detailCalls.length);
  await page.waitForTimeout(3200);
  assert.equal(await page.evaluate(() => window.flow.detailCalls.length), paceStart + 1, "an open row reads blocked details no faster than every three seconds");
  await closeRow("1");

  // Every block type has a fixed headline; no clear majority uses the generic one.
  const headlineCases = [
    ["Login guessing", "Someone is guessing passwords"],
    ["SQL injection", "Someone is trying to break into a database"],
    ["Script injection", "Someone is trying to inject scripts"],
    ["Command injection", "Someone is trying to run commands"],
    ["File access", "Someone is looking for files"],
    ["Scanner probes", "Automated scanners are looking for weak spots"],
    ["Unusual request format", "Requests are arriving in an unusual format"],
    ["Rate limit", "Traffic is arriving faster than allowed"],
    ["Bad bots", "Automated bots are being blocked"],
    ["Country", "Requests are blocked from a selected country"],
    ["Access rule", "Requests are blocked by an access rule"],
    ["Client risk", "A repeat client is being blocked"],
    ["API contract", "Requests do not match the API contract"],
    ["Custom rule", "A custom rule is blocking requests"],
    ["Other", "More requests are blocked than usual"],
  ];
  for (const [type, headline] of headlineCases) {
    await page.evaluate(([value]) => window.setDetail("1|", value), [detailWith({
      types: [{ name: type, count: 10 }],
    })]);
    await openWith("1", headline);
    await closeRow("1");
  }
  await page.evaluate(([value]) => window.setDetail("1|", value), [detailWith({
    types: [{ name: "SQL injection", count: 4 }, { name: "Script injection", count: 3 }, { name: "Rate limit", count: 3 }],
    sources: [{ address: "203.0.113.42", count: 4 }, { address: "198.51.100.17", count: 3 }, { other: true, count: 3 }],
  })]);
  await openWith("1", "More requests are blocked than usual");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.match(openRow.sentence, /No single kind of request stands out/);
  await closeRow("1");

  // Normal rows, stopped vs only recorded, LAN majority, shared private hint.
  await page.evaluate(([value]) => window.setDetail("4|", value), [detailWith({
    site_id: 4, types: [{ name: "Scanner probes", count: 5 }],
    blocked: 5, stopped: 5, internet_blocked: 5,
    sources: [{ address: "203.0.113.42", count: 5 }],
  })]);
  await openWith("4", "Nothing unusual here");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "4");
  assert.equal(openRow.sentence, "A little background noise, all of it stopped.");
  assert.equal(openRow.breakdown.length, 2);
  await closeRow("4");
  await page.evaluate(([value]) => window.setDetail("4|", value), [detailWith({
    site_id: 4, types: [], sources: [], recent: [],
    blocked: 0, stopped: 0, internet_blocked: 0,
  })]);
  await openWith("4", "Nothing unusual here");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "4");
  assert.equal(openRow.sentence, "No blocked requests in the last minute.");
  assert.equal(openRow.breakdown.length, 0);
  assert.equal(openRow.logButtonHidden, true);
  await closeRow("4");

  await page.evaluate(([value]) => window.setDetail("1|", value), [detailWith({ stopped: 5 })]);
  await openWith("1", "Someone is guessing passwords");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.match(openRow.sentence, /Some of it was only recorded\./);
  assert.doesNotMatch(openRow.sentence, /Everything shown was stopped/);
  await closeRow("1");
  await page.evaluate(([value]) => window.setDetail("1|", value), [detailWith({ stopped: 0 })]);
  await openWith("1", "Someone is guessing passwords");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.match(openRow.sentence, /None of it was stopped\./);
  await closeRow("1");

  await page.evaluate(([value]) => window.setDetail("1|", value), [detailWith({
    sources: [{ address: "172.17.0.1", count: 10 }],
  })]);
  await openWith("1", "Someone is guessing passwords");
  await update({ shared: "172.17.0.1" }, "1");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.equal(openRow.sentence, "Most of it comes from one address. Everything shown was stopped.");
  assert.doesNotMatch(openRow.sentence, /Consider a longer block/);
  await closeRow("1");
  await update({ shared: "" }, "");
  await openWith("1", "Someone is guessing passwords");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.match(openRow.sentence, /Consider a longer block on 172\.17\.0\.1\./);
  await closeRow("1");

  await openWith("3", "A device on your own network is being blocked");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "3");
  assert.equal(openRow.sentence, "Often a rule that is too strict, sometimes a compromised device. Check what 192.168.1.54 is.");
  assert.equal(openRow.breakdown[1].bars[0].label, "192.168.1.54 (LAN)");
  await page.locator(".local-flow-app.is-on [data-flow-log]").click();
  view = await measure();
  openRow = view.rows.find((row) => row.id === "3");
  assert.equal(openRow.logRows[0].address, "192.168.1.54 (LAN)");
  await closeRow("3");

  // Source selection limits the detail request; changing Hide LAN refreshes it.
  await page.locator('[data-flow-source="lan"]').click();
  await update({ totals: TOTALS, statuses: STATUSES }, "");
  await openWith("1", "Nothing unusual here");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.equal(openRow.sentence, "No blocked requests in the last minute.");
  assert.deepEqual(await page.evaluate(() => window.flow.detailCalls.at(-1)), ["1", "lan"]);
  await closeRow("1");
  await page.locator("[data-flow-show-all]").click();
  await update({ totals: TOTALS, statuses: STATUSES }, "");
  await openWith("1", "Someone is guessing passwords");
  await page.locator("[data-flow-hide]").check();
  await page.waitForFunction(() => window.flow.detailCalls.at(-1)?.[1] === "internet");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.equal(openRow.expanded, "true", "changing Hide LAN keeps the row open");
  await page.locator("[data-flow-hide]").uncheck();
  await closeRow("1");

  // Markup-like and long recorded values stay text and inside the panel.
  const recordedHost = '"><img src=x onerror="window.__xss=1">.example.test';
  const recordedAddress = '<img src=x onerror="window.__xss=2">';
  const recordedName = "<script>window.__xss=3</script>";
  const recordedMethod = "<svg/onload=window.__xss=4>";
  const recordedPath = "<img src=x onerror=window.__xss=5>" + "x".repeat(160);
  const recordedSites = JSON.parse(JSON.stringify(SITES));
  recordedSites[0].hostnames = [recordedHost];
  await page.evaluate(([value]) => window.setDetail("1|", value), [detailWith({
    types: [{ name: "Custom rule", count: 10 }],
    sources: [{ address: recordedAddress, names: [recordedName], count: 10 }],
    recent: [{
      at: "2026-12-24T21:59:56Z", address: recordedAddress, names: [recordedName],
      method: recordedMethod, path_class: recordedPath, type: "Custom rule",
    }],
  })]);
  await remount(recordedSites);
  await page.evaluate(([t, s]) => window.setData(t, s), [TOTALS, STATUSES]);
  await openWith("1", "A custom rule is blocking requests");
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.equal(openRow.linkText, "Open " + recordedHost);
  assert.equal(openRow.linkHref, "https://" + recordedHost);
  assert.match(openRow.sentence, /Consider a longer block on <img src=x/);
  assert.equal(openRow.breakdown[1].bars[0].label, `${recordedAddress} · ${recordedName}`);
  await page.locator(".local-flow-app.is-on [data-flow-log]").click();
  view = await measure();
  openRow = view.rows.find((row) => row.id === "1");
  assert.equal(openRow.logRows[0].request, `${recordedMethod} ${recordedPath}`);
  assert.equal(openRow.logRows[0].address, `${recordedAddress} · ${recordedName}`);
  assert.equal(await page.evaluate(() => window.__xss), undefined);
  assert.equal(await page.locator(".local-flow-app.is-on img, .local-flow-app.is-on script, .local-flow-app.is-on [onerror], .local-flow-app.is-on [onload]").count(), 0);
  assert.ok(view.overflow <= 1 && view.panelOverflow <= 1, "recorded values stay inside the panel");
  await closeRow("1");
  await page.evaluate(() => window.resetDetails());

  // 14. Narrow layouts at 1024, 820 and 390 px, closed and open, both themes.
  await page.evaluate(
    ([sites, totals, statuses]) => {
      window.mountFlow(sites);
      window.updateFlow({ totals, statuses }, "", []);
    },
    [JSON.parse(JSON.stringify(SITES)), JSON.parse(JSON.stringify(TOTALS)), JSON.parse(JSON.stringify(STATUSES))],
  );
  for (const width of [1440, 1024, 820, 390]) {
    await page.setViewportSize({ width, height: 1100 });
    await page.waitForTimeout(120);
    for (const name of ["light", "dark"]) {
      await theme(name);
      await page.evaluate(() => {
        window.flow.handle.setControls(false, false);
      });
      view = await measure();
      assert.ok(view.overflow <= 1 && view.panelOverflow <= 1, `no sideways scroll at ${width} ${name}`);
      assert.deepEqual(view.violations, [], `text size and contrast at ${width} ${name}`);
      if (width === 390) {
        assert.equal(view.summaryColumns, 2, "summary has two columns on a phone");
        assert.equal(view.rows[0].tile, "none", "tile is hidden on a phone");
        assert.equal(view.rows[0].spark, "none", "trend is hidden on a phone");
        assert.equal(view.rows[0].grid, 4, "row has four columns on a phone");
        assert.ok(view.appsBox.top > view.hub.box.bottom, "applications sit below Aegis on narrow panels");
      } else if (width === 820) {
        assert.ok(view.appsBox.top > view.hub.box.bottom, "applications sit below Aegis up to 900 px");
        assert.ok(view.stop.box.left > view.hub.box.right, "stop sign sits right of Aegis up to 900 px");
        assert.ok(view.hub.box.top > view.net.box.bottom, "Internet stays above Aegis");
        assert.equal(view.rows[0].tile, "grid", "wide rows show their tile");
      } else {
        assert.ok(view.rows[0].box.left > view.hub.box.right, `rows sit right of Aegis at ${width}`);
      }
      await chevronSettled();
      await shot(`live-traffic-flow-${width}-${name}-closed.png`);
      await page.locator('[data-flow-filter="1"]').click();
      await chevronSettled();
      await page.waitForFunction(() => {
        const row = document.querySelector(".local-flow-app.is-on");
        return !!row && row.querySelector("[data-flow-headline]").textContent === "Someone is guessing passwords";
      });
      await page.locator(".local-flow-app.is-on [data-flow-log]").click();
      view = await measure();
      openRow = view.rows.find((row) => row.id === "1");
      assert.equal(openRow.expanded, "true");
      assert.equal(openRow.whyHidden, false);
      assert.equal(openRow.logExpanded, "true");
      assert.equal(openRow.logPanelHidden, false);
      assert.equal(openRow.logRows.length, 5);
      assert.deepEqual(view.violations, [], `open explanation text and contrast at ${width} ${name}`);
      assert.ok(view.overflow <= 1 && view.panelOverflow <= 1, `open row stays inside at ${width} ${name}`);
      await shot(`live-traffic-flow-${width}-${name}-open.png`);
      await page.locator('[data-flow-filter="1"]').click();
      await chevronSettled();
    }
  }

  // 15. Phone pagination and restored Moving dots preference.
  await page.setViewportSize({ width: 390, height: 1100 });
  await page.evaluate(
    ([sites, totals, statuses]) => {
      window.mountFlow(sites);
      window.updateFlow({ totals, statuses }, "", []);
    },
    [many.sites, many.totals, many.statuses],
  );
  await page.waitForTimeout(120);
  view = await measure();
  assert.equal(view.rows.length, 6, "six rows on a narrow page");
  assert.equal(view.range, "1–6 of 60");
  assert.equal(view.toolsHidden, false);
  await page.locator("[data-flow-next]").click();
  view = await measure();
  assert.equal(view.range, "7–12 of 60");
  await page.evaluate(() => localStorage.removeItem("aegis.traffic-flow-dots"));
  await page.reload();
  await page.waitForFunction(() => !!window.flow && !!window.flow.handle);
  assert.equal((await measure()).dotsChecked, true, "Moving dots is on by default");

  assert.deepEqual(errors, []);
  console.log(
    "PASS: Live traffic flow matches the mockup at 1440/1024/820/390 px in both themes with closed and open rows, summary figures, status limits with 15-second fall, pause, Hide LAN traffic, shared-client hint, order and focus, search and paging for 0/1/5/60 applications, line widths, moving dots, reduced motion, open-row blocked explanation with type/source bars and newest five, every headline, Observe-only wording, LAN and shared-private advice, markup-like and long recorded values kept as text, and polling only while open.",
  );
  await browser.close();
  server.close();
  fs.rmSync(temp, { recursive: true, force: true });
})().catch(async (error) => {
  console.error(error);
  if (running) await running.close().catch(() => {});
  server.close();
  fs.rmSync(temp, { recursive: true, force: true });
  process.exitCode = 1;
});
