import type { Site } from "./types";

type FlowEvent = {
  site_id: number;
  blocked: boolean;
  source_network?: string;
};
type PairCount = { allowed?: number; blocked?: number };
type AppTotal = {
  site_id: number;
  allowed?: number;
  blocked?: number;
  internet?: PairCount;
  lan?: PairCount;
};
type AppStatus = {
  site_id: number;
  status?: string;
  usual?: number | null;
  trend_blocked?: number[];
  trend_lan_blocked?: number[];
};
export type FlowDetailType = { name: string; count: number };
export type FlowDetailSource = {
  address?: string;
  names?: string[];
  lan?: boolean;
  count: number;
  other?: boolean;
};
export type FlowDetailRequest = {
  at: string;
  address?: string;
  names?: string[];
  lan?: boolean;
  method: string;
  path_class: string;
  type: string;
};
export type FlowDetail = {
  site_id: number;
  at: string;
  window_seconds: number;
  source?: string;
  blocked: number;
  stopped: number;
  lan_blocked: number;
  internet_blocked: number;
  types?: FlowDetailType[];
  sources?: FlowDetailSource[];
  recent?: FlowDetailRequest[];
};
export type FlowMeta = {
  totals?: AppTotal[];
  statuses?: AppStatus[];
  sharedPrivateClient?: string;
  current?: boolean;
};
export type FlowControls = {
  hideLan: boolean;
  paused: boolean;
  onHideLan: (hide: boolean) => void;
  onPause: (paused: boolean) => void;
  loadDetail?: (
    siteId: number,
    source: "" | "internet" | "lan",
  ) => Promise<FlowDetail>;
};
export type FlowHandle = {
  update: (
    events: FlowEvent[],
    selected: string,
    fresh: FlowEvent[],
    meta: FlowMeta,
  ) => void;
  setControls: (hideLan: boolean, paused: boolean) => void;
  dispose: () => void;
};

type Counts = { ok: number; bad: number; lanOk: number; lanBad: number };
type AppView = {
  id: number;
  name: string;
  hostname: string;
  wildcard: boolean;
  enabled: boolean;
  letter: string;
  total: Counts;
  trend: number[];
  trendLan: number[];
  usual: number | null;
  status: string;
};
type Point = [number, number];
type Row = {
  id: number;
  li: HTMLLIElement;
  button: HTMLButtonElement;
  tile: HTMLElement;
  name: HTMLElement;
  statusIcon: SVGSVGElement;
  statusText: HTMLElement;
  sparkFill: SVGPathElement;
  sparkLine: SVGPathElement;
  allowed: HTMLElement;
  blocked: HTMLElement;
  why: HTMLElement;
  headline: HTMLElement;
  sentence: HTMLElement;
  breakdown: HTMLElement;
  chartFill: SVGPathElement;
  chartLine: SVGPathElement;
  chartUsual: SVGPathElement;
  usualText: HTMLElement;
  logButton: HTMLButtonElement;
  logPanel: HTMLElement;
  logList: HTMLUListElement;
  logLink: HTMLAnchorElement;
  openLink: HTMLAnchorElement;
  detail?: FlowDetail;
  detailUnavailable: boolean;
  logOpen: boolean;
};

const dotsPreferenceKey = "aegis.traffic-flow-dots";
const statusFallDelayMs = 15000;
const maxDots = 16;
const pulseStaggerMs = 120;
const svgNS = "http://www.w3.org/2000/svg";

const STATUS_NAMES: Record<string, string> = {
  under_attack: "Under attack",
  above_usual: "Above usual",
  blocked_from_lan: "Blocked from LAN",
  normal: "Normal",
  disabled: "Disabled",
};
const STATUS_CLASS: Record<string, string> = {
  under_attack: "attack",
  above_usual: "raised",
  blocked_from_lan: "lanhit",
};
const STATUS_ORDER: Record<string, number> = {
  under_attack: 0,
  above_usual: 1,
  blocked_from_lan: 2,
  normal: 3,
  disabled: 4,
};
const STATUS_ICON: Record<string, string> = {
  under_attack:
    '<path d="M8 1.5 15 14H1Z"/><path d="M8 6v4M8 12v.2" stroke="var(--surface)" stroke-width="1.6"/>',
  above_usual: '<path d="M8 2l6 7h-4v5H6V9H2Z"/>',
  blocked_from_lan: '<path d="M5 1h6v5H9v2h5v6H9v-4H7v4H2V8h5V6H5Z"/>',
  normal: '<circle cx="8" cy="8" r="3.5"/>',
};

const DETAIL_HEADLINES: Record<string, string> = {
  "Login guessing": "Someone is guessing passwords",
  "SQL injection": "Someone is trying to break into a database",
  "Script injection": "Someone is trying to inject scripts",
  "Command injection": "Someone is trying to run commands",
  "File access": "Someone is looking for files",
  "Scanner probes": "Automated scanners are looking for weak spots",
  "Unusual request format": "Requests are arriving in an unusual format",
  "Rate limit": "Traffic is arriving faster than allowed",
  "Bad bots": "Automated bots are being blocked",
  Country: "Requests are blocked from a selected country",
  "Access rule": "Requests are blocked by an access rule",
  "Client risk": "A repeat client is being blocked",
  "API contract": "Requests do not match the API contract",
  "Custom rule": "A custom rule is blocking requests",
  "Temporary block": "An active temporary block is stopping requests",
  Other: "More requests are blocked than usual",
};
const DETAIL_SENTENCES: Record<string, string> = {
  "SQL injection":
    "Requests that look like database commands are being blocked.",
  "Script injection": "Requests carrying script content are being blocked.",
  "Command injection":
    "Requests that look like system commands are being blocked.",
  "File access": "Requests for sensitive files are being blocked.",
  "Scanner probes": "Spread over many addresses, which is typical of bots.",
  "Unusual request format":
    "Requests with an unexpected shape are being blocked.",
  "Rate limit": "Requests over the configured limit are being blocked.",
  "Bad bots": "Requests that look like automated tools are being blocked.",
  Country: "Traffic from a blocked country is being refused.",
  "Access rule":
    "Traffic matching a blocked address or network rule is being refused.",
  "Client risk": "A client with a rising risk score is being blocked.",
  "API contract": "Requests outside the declared API shape are being rejected.",
  "Custom rule": "Traffic matching one of your rules is being blocked.",
  "Temporary block": "Traffic matching an active temporary block is being refused.",
  Other: "No single kind of request stands out.",
};

const numberFormat = new Intl.NumberFormat("en-US");
function n0(value: number) {
  return numberFormat.format(value);
}

function clipDisplay(value: string, limit: number) {
  const runes = [...value];
  if (runes.length <= limit) return value;
  return runes.slice(0, Math.max(0, limit - 1)).join("") + "…";
}

function addressLabel(address?: string, names?: string[], lan?: boolean) {
  let label = address || "Unknown address";
  if (names && names.length) label += ` · ${names.join(", ")}`;
  if (lan) label += " (LAN)";
  return label;
}

function sourceLabel(source: FlowDetailSource) {
  if (source.other) return "Other addresses";
  return addressLabel(source.address, source.names, source.lan);
}

function stoppedClause(detail: FlowDetail) {
  if (detail.blocked <= 0) return "";
  if (detail.stopped >= detail.blocked) return "Everything shown was stopped.";
  if (detail.stopped <= 0) return "None of it was stopped.";
  return "Some of it was only recorded.";
}

// The advice may name an address only when at least half of the blocked
// requests come from it, and never an address known to hide all clients.
function adviceAddress(detail: FlowDetail, sharedPrivate: string) {
  const top = (detail.sources || [])[0];
  if (!top || top.other || !top.address) return "";
  if (top.count * 2 < detail.blocked) return "";
  if (sharedPrivate && top.address === sharedPrivate) return "";
  return top.address;
}

function oneAddressMajority(detail: FlowDetail) {
  const top = (detail.sources || [])[0];
  return !!top && !top.other && top.count * 2 >= detail.blocked;
}

function typedDetailSentence(
  type: string,
  oneAddress: boolean,
  stop: string,
  advice: string,
) {
  if (type === "Login guessing") {
    let sentence = oneAddress
      ? "Most of it comes from one address."
      : "The attempts are spread across several addresses.";
    if (stop) sentence += ` ${stop}`;
    if (advice) sentence += ` Consider a longer block on ${advice}.`;
    return sentence;
  }
  let base = DETAIL_SENTENCES[type] || "Requests are being blocked.";
  if (type === "Scanner probes" && !oneAddress)
    base = "Spread over many addresses, which is typical of bots.";
  let sentence = oneAddress
    ? `Most of it comes from one address. ${base}`
    : base;
  if (stop) sentence += ` ${stop}`;
  if (advice) sentence += ` Consider a longer block on ${advice}.`;
  return sentence;
}

function describeDetail(
  detail: FlowDetail,
  status: string,
  sharedPrivate: string,
) {
  if (detail.blocked <= 0) {
    return {
      headline: "Nothing unusual here",
      sentence: "No blocked requests in the last minute.",
    };
  }
  if (status === "normal" || status === "disabled") {
    return {
      headline: "Nothing unusual here",
      sentence:
        detail.stopped >= detail.blocked
          ? "A little background noise, all of it stopped."
          : detail.stopped > 0
            ? "A little background noise, some of it stopped."
            : "A little background noise, recorded only.",
    };
  }
  const advice = adviceAddress(detail, sharedPrivate);
  if (detail.lan_blocked * 2 > detail.blocked) {
    return {
      headline: "A device on your own network is being blocked",
      sentence:
        "Often a rule that is too strict, sometimes a compromised device." +
        (advice ? ` Check what ${advice} is.` : ""),
    };
  }
  const top = (detail.types || [])[0];
  const clear = !!top && top.name !== "Other" && top.count * 2 > detail.blocked;
  const stop = stoppedClause(detail);
  const oneAddress = oneAddressMajority(detail);
  if (!clear) {
    let sentence = oneAddress
      ? "Most of it comes from one address."
      : "No single kind of request stands out.";
    if (stop) sentence += ` ${stop}`;
    if (advice) sentence += ` Consider a longer block on ${advice}.`;
    return { headline: "More requests are blocked than usual", sentence };
  }
  return {
    headline:
      DETAIL_HEADLINES[top.name] || "More requests are blocked than usual",
    sentence: typedDetailSentence(top.name, oneAddress, stop, advice),
  };
}

function dotsPreference() {
  try {
    return localStorage.getItem(dotsPreferenceKey) !== "false";
  } catch {
    return true;
  }
}

function saveDotsPreference(value: boolean) {
  try {
    localStorage.setItem(dotsPreferenceKey, String(value));
  } catch {
    /* The figures carry the panel when browser storage is off. */
  }
}

// A line gets thicker with the requests it carried: 1 px for none, then
// 0.9 * log2(1 + n) clamped between 1.5 px and 12 px.
function lineWidth(requests: number) {
  if (requests <= 0) return 1;
  return Math.min(12, Math.max(1.5, 0.9 * Math.log2(1 + requests)));
}

function statusClass(name: string) {
  return STATUS_CLASS[name] || "";
}
function statusName(name: string) {
  return STATUS_NAMES[name] || "Normal";
}

function trendPaths(values: number[], usual: number | null) {
  const max = Math.max(10, ...values) * 1.08;
  const y = (value: number) => (100 - (value / max) * 96 - 2).toFixed(1);
  const line = values
    .map(
      (value, index) =>
        `${index ? "L" : "M"}${((index / (values.length - 1)) * 100).toFixed(1)},${y(value)}`,
    )
    .join("");
  return {
    line,
    fill: `${line}L100,100L0,100Z`,
    usualY: usual === null ? null : y(usual),
  };
}

// One thin line with rounded corners at its turns; used for the elbow into
// each application row and for the bus on narrow panels.
function roundedPath(points: Point[], radius: number) {
  if (!points.length) return "";
  const round = (value: number) => Math.round(value * 10) / 10;
  const unique = points.filter(
    (point, index) =>
      index === 0 ||
      point[0] !== points[index - 1][0] ||
      point[1] !== points[index - 1][1],
  );
  let path = `M${round(unique[0][0])},${round(unique[0][1])}`;
  for (let index = 1; index < unique.length - 1; index++) {
    const [px, py] = unique[index];
    const [ax, ay] = unique[index - 1];
    const [bx, by] = unique[index + 1];
    const inLength = Math.hypot(px - ax, py - ay);
    const outLength = Math.hypot(bx - px, by - py);
    const cut = Math.min(radius, inLength / 2, outLength / 2);
    if (cut < 0.5) {
      path += ` L${round(px)},${round(py)}`;
      continue;
    }
    const sx = px + ((ax - px) / inLength) * cut;
    const sy = py + ((ay - py) / inLength) * cut;
    const ex = px + ((bx - px) / outLength) * cut;
    const ey = py + ((by - py) / outLength) * cut;
    path += ` L${round(sx)},${round(sy)} Q${round(px)},${round(py)} ${round(ex)},${round(ey)}`;
  }
  const last = unique[unique.length - 1];
  return `${path} L${round(last[0])},${round(last[1])}`;
}

const iconGlobe =
  '<svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18Z"/></svg>';
const iconLan =
  '<svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4"/></svg>';
const iconShield =
  '<svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 12l2 2 4-4"/></svg>';
const iconStop =
  '<svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M6 6l12 12"/></svg>';
const iconChevron =
  '<svg class="local-flow-chev" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6l5 5 5-5"/></svg>';

export function mountLocalFlow(
  container: HTMLElement,
  sites: Site[],
  filter: (id: string) => void,
  controls: FlowControls,
): FlowHandle {
  const panel = document.createElement("div");
  panel.className = "local-flow-panel";
  panel.dataset.flowPanel = "";
  panel.innerHTML = `<div class="local-flow-head"><h2>Live traffic flow</h2><p class="local-flow-sub">What is reaching your applications, and what Aegis is stopping.</p><p class="local-flow-hint" data-flow-hint hidden><span data-flow-hint-text></span> <a href="/help.html#trusted-proxy" target="_blank" rel="noopener noreferrer">Trusted proxies and client identity</a></p></div>
<dl class="local-flow-sum">
<div><dt>Requests per minute</dt><dd data-flow-sum="requests"></dd></div>
<div><dt>Blocked per minute</dt><dd data-flow-sum="blocked"></dd></div>
<div><dt>Applications to check</dt><dd data-flow-sum="check"></dd></div>
<div><dt>Last updated</dt><dd data-flow-sum="updated"></dd></div>
</dl>
<div class="local-flow-top"><label class="local-flow-check"><input type="checkbox" data-flow-dots ${dotsPreference() ? "checked" : ""}><span>Moving dots</span></label><label class="local-flow-check"><input type="checkbox" data-flow-hide ${controls.hideLan ? "checked" : ""}><span>Hide LAN traffic</span></label><button type="button" class="local-flow-btn" data-flow-show-all hidden>Show all</button><button type="button" class="local-flow-btn local-flow-pause" data-flow-pause aria-pressed="false">Pause updates</button></div>
<div class="local-flow-tools" data-flow-tools hidden><label class="local-flow-search" data-flow-search><input type="search" aria-label="Find an application" placeholder="Find an application" autocomplete="off"></label><div class="local-flow-pager" data-flow-pager><span data-flow-range role="status"></span><button type="button" class="local-flow-btn" data-flow-prev aria-label="Previous page">Previous</button><button type="button" class="local-flow-btn" data-flow-next aria-label="Next page">Next</button></div></div>
<div class="local-flow-flow"><svg class="local-flow-overlay" aria-hidden="true" focusable="false"><g data-flow-lines></g><g data-flow-dot-layer></g></svg>
<button type="button" class="local-flow-src local-flow-net" data-flow-source="internet" aria-pressed="false"><span class="local-flow-src-icon">${iconGlobe}</span><b>Internet</b><div data-flow-net-counts></div></button>
<button type="button" class="local-flow-src local-flow-lan" data-flow-source="lan" aria-pressed="false"><span class="local-flow-src-icon">${iconLan}</span><b>LAN</b><div data-flow-lan-counts></div></button>
<div class="local-flow-hub"><span class="local-flow-shield">${iconShield}</span><b>Aegis WAF</b><strong data-flow-percent></strong><span data-flow-hub-note></span></div>
<div class="local-flow-stop"><span class="local-flow-stop-icon">${iconStop}</span><b data-flow-stop-count></b><span>stopped here</span></div>
<ul class="local-flow-apps" aria-label="Applications" data-flow-apps></ul></div>
<details class="local-flow-help"><summary><i aria-hidden="true">?</i> How to read this</summary><ul><li>Thicker lines carry more requests. After the shield, lines show only what was let through.</li><li>Dots are a sample of traffic, not one per request.</li><li>Status compares blocks with what is usual for that application, so everyday background noise stays quiet.</li><li>Open a row to see what was blocked, where it came from and the newest blocked requests.</li><li>Blocks from your LAN are always flagged, because they come from inside your network.</li></ul></details>`;
  container.replaceChildren(panel);

  const sum = (key: string) =>
    panel.querySelector<HTMLElement>(`[data-flow-sum="${key}"]`)!;
  const hint = panel.querySelector<HTMLElement>("[data-flow-hint]")!;
  const hintText = panel.querySelector<HTMLElement>("[data-flow-hint-text]")!;
  const dotsBox = panel.querySelector<HTMLInputElement>("[data-flow-dots]")!;
  const hideBox = panel.querySelector<HTMLInputElement>("[data-flow-hide]")!;
  const showAll = panel.querySelector<HTMLButtonElement>("[data-flow-show-all]")!;
  const pauseButton = panel.querySelector<HTMLButtonElement>("[data-flow-pause]")!;
  const tools = panel.querySelector<HTMLElement>("[data-flow-tools]")!;
  const search = panel.querySelector<HTMLElement>("[data-flow-search]")!;
  const searchInput = search.querySelector<HTMLInputElement>("input")!;
  const pager = panel.querySelector<HTMLElement>("[data-flow-pager]")!;
  const range = panel.querySelector<HTMLElement>("[data-flow-range]")!;
  const prev = panel.querySelector<HTMLButtonElement>("[data-flow-prev]")!;
  const next = panel.querySelector<HTMLButtonElement>("[data-flow-next]")!;
  const flow = panel.querySelector<HTMLElement>(".local-flow-flow")!;
  const linesLayer = flow.querySelector<SVGGElement>("[data-flow-lines]")!;
  const dotsLayer = flow.querySelector<SVGGElement>("[data-flow-dot-layer]")!;
  const netButton = flow.querySelector<HTMLButtonElement>('[data-flow-source="internet"]')!;
  const lanButton = flow.querySelector<HTMLButtonElement>('[data-flow-source="lan"]')!;
  const netIcon = netButton.querySelector<HTMLElement>(".local-flow-src-icon")!;
  const lanIcon = lanButton.querySelector<HTMLElement>(".local-flow-src-icon")!;
  const netCounts = netButton.querySelector<HTMLElement>("[data-flow-net-counts]")!;
  const lanCounts = lanButton.querySelector<HTMLElement>("[data-flow-lan-counts]")!;
  const hub = flow.querySelector<HTMLElement>(".local-flow-hub")!;
  const percent = hub.querySelector<HTMLElement>("[data-flow-percent]")!;
  const hubNote = hub.querySelector<HTMLElement>("[data-flow-hub-note]")!;
  const stop = flow.querySelector<HTMLElement>(".local-flow-stop")!;
  const stopIcon = stop.querySelector<HTMLElement>(".local-flow-stop-icon")!;
  const stopCount = stop.querySelector<HTMLElement>("[data-flow-stop-count]")!;
  const appsEl = flow.querySelector<HTMLElement>("[data-flow-apps]")!;

  const siteInfo = new Map<
    number,
    { name: string; hostname: string; wildcard: boolean; enabled: boolean }
  >();
  for (const site of sites) {
    const hostname = site.hostnames?.[0] || "";
    siteInfo.set(site.id, {
      name: site.name,
      hostname,
      wildcard: hostname.startsWith("*."),
      enabled: site.enabled !== false,
    });
  }

  let disposed = false;
  let hideLan = controls.hideLan;
  let paused = controls.paused;
  let moving = dotsPreference();
  let selected = "";
  let source: "" | "internet" | "lan" = "";
  let query = "";
  let page = 0;
  let stamp = new Date();
  let current = true;
  let totals = new Map<number, AppTotal>();
  let statusData = new Map<number, AppStatus>();
  let sharedPrivate = "";
  let views: AppView[] = [];
  let order: number[] = [];
  let pageIds: number[] = [];
  const rows = new Map<number, Row>();
  const statusShown = new Map<
    number,
    { name: string; pending?: string; timer?: ReturnType<typeof setTimeout> }
  >();
  const paths = { internet: "", lan: "", bad: "" };
  const appPaths = new Map<number, string>();
  let pointerInApps = false;
  let focusInApps = false;
  let held = false;
  let activeDots = 0;
  let detailTimer: ReturnType<typeof setTimeout> | undefined;
  let detailSerial = 0;
  let detailKey = "";
  let detailBusy = false;
  const animations = new Set<number>();
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let narrow = container.clientWidth <= 900;
  let pageSize = narrow ? 6 : 12;

  function viewCounts(app: AppView) {
    if (source === "lan") return { ok: app.total.lanOk, bad: app.total.lanBad };
    if (source === "internet" || hideLan)
      return {
        ok: Math.max(0, app.total.ok - app.total.lanOk),
        bad: Math.max(0, app.total.bad - app.total.lanBad),
      };
    return { ok: app.total.ok, bad: app.total.bad };
  }

  function trendFor(app: AppView) {
    if (source === "lan") return app.trendLan.map((value) => value);
    if (source === "internet" || hideLan)
      return app.trend.map((value, index) =>
        Math.max(0, value - (app.trendLan[index] || 0)),
      );
    return app.trend.map((value) => value);
  }

  // The usual value is the median of blocked internet requests, so it is only
  // drawn against a trend that includes them.
  function usualFor(app: AppView) {
    return source === "lan" ? null : app.usual;
  }

  function quiet(app: AppView) {
    if (!source) return false;
    const counts = viewCounts(app);
    return counts.ok + counts.bad === 0;
  }

  function resolveStatus(id: number, raw: string) {
    const entry = statusShown.get(id);
    if (!entry) {
      statusShown.set(id, { name: raw });
      return raw;
    }
    if (entry.name === raw) {
      if (entry.timer) clearTimeout(entry.timer);
      entry.timer = undefined;
      entry.pending = undefined;
      return entry.name;
    }
    const rawOrder = STATUS_ORDER[raw] ?? STATUS_ORDER.normal;
    const shownOrder = STATUS_ORDER[entry.name] ?? STATUS_ORDER.normal;
    if (raw === "disabled" || entry.name === "disabled" || rawOrder < shownOrder) {
      if (entry.timer) clearTimeout(entry.timer);
      entry.timer = undefined;
      entry.pending = undefined;
      entry.name = raw;
      return raw;
    }
    // A better status waits 15 seconds so that it does not flicker.
    if (entry.pending !== raw) {
      entry.pending = raw;
      if (entry.timer) clearTimeout(entry.timer);
      entry.timer = setTimeout(() => {
        entry.timer = undefined;
        if (disposed || paused) {
          entry.pending = undefined;
          return;
        }
        if (entry.pending) {
          entry.name = entry.pending;
          entry.pending = undefined;
          render();
        }
      }, statusFallDelayMs);
    }
    return entry.name;
  }

  function buildViews() {
    views = [...siteInfo.entries()].map(([id, info]) => {
      const total = totals.get(id);
      const status = statusData.get(id);
      const ok = Math.max(0, total?.allowed ?? 0);
      const bad = Math.max(0, total?.blocked ?? 0);
      const lanOk = Math.max(0, total?.lan?.allowed ?? 0);
      const lanBad = Math.max(0, total?.lan?.blocked ?? 0);
      const trend = new Array<number>(30).fill(0);
      const trendLan = new Array<number>(30).fill(0);
      const sourceTrend = (status?.trend_blocked || []).slice(-30);
      const sourceLan = (status?.trend_lan_blocked || []).slice(-30);
      sourceTrend.forEach((value, index) => {
        trend[30 - sourceTrend.length + index] = Math.max(0, value);
      });
      sourceLan.forEach((value, index) => {
        trendLan[30 - sourceLan.length + index] = Math.max(0, value);
      });
      const raw = info.enabled ? status?.status || "normal" : "disabled";
      return {
        id,
        name: info.name,
        hostname: info.hostname,
        wildcard: info.wildcard,
        enabled: info.enabled,
        letter: (info.name.trim()[0] || "?").toUpperCase(),
        total: { ok, bad, lanOk, lanBad },
        trend,
        trendLan,
        usual: status?.usual ?? null,
        status: resolveStatus(id, raw),
      };
    });
  }

  function sorted(apps: AppView[]) {
    return [...apps].sort((a, b) => {
      const diff =
        (STATUS_ORDER[a.status] ?? STATUS_ORDER.normal) -
        (STATUS_ORDER[b.status] ?? STATUS_ORDER.normal);
      if (diff) return diff;
      return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    });
  }

  // Rows move only when a status changes, and never while a row is open, has
  // the focus or is under the pointer, or while updates are paused.
  function unfilteredOrder(apps: AppView[]) {
    const wanted = sorted(apps).map((app) => app.id);
    const existing = new Set(apps.map((app) => app.id));
    const frozen =
      !!selected ||
      paused ||
      pointerInApps ||
      focusInApps ||
      held ||
      document.hidden;
    if (!frozen) return wanted;
    const kept = order.filter((id) => existing.has(id));
    for (const id of wanted) {
      if (kept.includes(id)) continue;
      const wantedIndex = wanted.indexOf(id);
      let insertAt = kept.length;
      for (let index = 0; index < kept.length; index++) {
        if (wanted.indexOf(kept[index]) > wantedIndex) {
          insertAt = index;
          break;
        }
      }
      kept.splice(insertAt, 0, id);
    }
    return kept;
  }

  function filteredIds(all: number[]) {
    if (!query) return all;
    const needle = query.toLowerCase();
    return all.filter((id) => {
      const info = siteInfo.get(id);
      if (!info) return false;
      return (
        info.name.toLowerCase().includes(needle) ||
        info.hostname.toLowerCase().includes(needle)
      );
    });
  }

  function ensureRow(app: AppView) {
    let row = rows.get(app.id);
    if (row) return row;
    const li = document.createElement("li");
    li.className = "local-flow-app";
    li.dataset.flowApp = String(app.id);
    li.innerHTML = `<button type="button" class="local-flow-row" data-flow-filter="${app.id}" aria-expanded="false"><span class="local-flow-tile" aria-hidden="true"></span><span class="local-flow-name"><b></b><span class="local-flow-status"><svg viewBox="0 0 16 16" width="13" height="13" fill="currentColor" aria-hidden="true"></svg><span data-flow-status-text></span></span></span><svg class="local-flow-spark" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><path class="local-flow-spark-fill" fill="currentColor" opacity=".13"/><path class="local-flow-spark-line" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg><span class="local-flow-num local-flow-allowed"><strong></strong>allowed</span><span class="local-flow-num local-flow-blocked"><strong></strong>blocked</span>${iconChevron}</button><div class="local-flow-why" hidden><h3 data-flow-headline></h3><p class="local-flow-say" data-flow-sentence></p><div class="local-flow-two"><div class="local-flow-details" data-flow-details></div><div class="local-flow-chart"><h4>Blocked per minute</h4><svg class="local-flow-chart-svg" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><path class="local-flow-chart-fill" fill="currentColor" opacity=".13"/><path class="local-flow-chart-line" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/><path class="local-flow-chart-usual" fill="none" stroke="var(--muted)" stroke-dasharray="4 4" vector-effect="non-scaling-stroke"/></svg><div class="local-flow-axis"><span>30 min ago</span><span data-flow-usual></span><span>Now</span></div></div></div><div class="local-flow-acts"><button type="button" class="local-flow-btn local-flow-log-btn" data-flow-log hidden aria-expanded="false">View blocked requests</button><a data-flow-open target="_blank" rel="noopener noreferrer"></a></div><div class="local-flow-log" data-flow-log-panel hidden><ul class="local-flow-log-list" data-flow-log-list aria-label="Newest blocked requests"></ul><a class="local-flow-log-all" data-flow-log-all href="#activity">View all blocked requests</a></div></div>`;
    row = {
      id: app.id,
      li,
      button: li.querySelector<HTMLButtonElement>(".local-flow-row")!,
      tile: li.querySelector<HTMLElement>(".local-flow-tile")!,
      name: li.querySelector<HTMLElement>(".local-flow-name b")!,
      statusIcon: li.querySelector<SVGSVGElement>(".local-flow-status svg")!,
      statusText: li.querySelector<HTMLElement>("[data-flow-status-text]")!,
      sparkFill: li.querySelector<SVGPathElement>(".local-flow-spark-fill")!,
      sparkLine: li.querySelector<SVGPathElement>(".local-flow-spark-line")!,
      allowed: li.querySelector<HTMLElement>(".local-flow-allowed strong")!,
      blocked: li.querySelector<HTMLElement>(".local-flow-blocked strong")!,
      why: li.querySelector<HTMLElement>(".local-flow-why")!,
      headline: li.querySelector<HTMLElement>("[data-flow-headline]")!,
      sentence: li.querySelector<HTMLElement>("[data-flow-sentence]")!,
      breakdown: li.querySelector<HTMLElement>("[data-flow-details]")!,
      chartFill: li.querySelector<SVGPathElement>(".local-flow-chart-fill")!,
      chartLine: li.querySelector<SVGPathElement>(".local-flow-chart-line")!,
      chartUsual: li.querySelector<SVGPathElement>(".local-flow-chart-usual")!,
      usualText: li.querySelector<HTMLElement>("[data-flow-usual]")!,
      logButton: li.querySelector<HTMLButtonElement>("[data-flow-log]")!,
      logPanel: li.querySelector<HTMLElement>("[data-flow-log-panel]")!,
      logList: li.querySelector<HTMLUListElement>("[data-flow-log-list]")!,
      logLink: li.querySelector<HTMLAnchorElement>("[data-flow-log-all]")!,
      openLink: li.querySelector<HTMLAnchorElement>("[data-flow-open]")!,
      detailUnavailable: false,
      logOpen: false,
    };
    row.button.addEventListener("click", () => {
      const id = String(row!.id);
      const closing = selected === id;
      selected = closing ? "" : id;
      row!.logOpen = false;
      row!.detail = undefined;
      row!.detailUnavailable = false;
      if (closing) stopDetail();
      filter(selected);
      render();
      syncDetail();
      rows.get(row!.id)?.button.focus({ preventScroll: true });
    });
    row.logButton.addEventListener("click", () => {
      row!.logOpen = !row!.logOpen;
      const view = views.find((item) => item.id === row!.id);
      if (view) updateDetail(row!, view);
    });
    rows.set(app.id, row);
    return row;
  }

  function updateRow(row: Row, app: AppView) {
    const status = app.status;
    const counts = viewCounts(app);
    const open = selected === String(app.id);
    const dim =
      (!!source && quiet(app)) ||
      (!!selected && !open && status === "normal");
    row.li.className = `local-flow-app ${statusClass(status)}${open ? " is-on" : ""}${dim ? " is-dim" : ""}`;
    row.li.dataset.flowStatus = status;
    row.button.setAttribute("aria-expanded", String(open));
    row.button.title = `${app.name}${app.hostname ? " — " + app.hostname : ""}`;
    row.tile.textContent = app.letter;
    row.name.textContent = app.name;
    row.statusIcon.innerHTML = STATUS_ICON[status] || STATUS_ICON.normal;
    row.statusText.textContent = statusName(status);
    row.allowed.textContent = n0(counts.ok);
    row.blocked.textContent = n0(counts.bad);
    row.blocked.parentElement!.classList.toggle("is-bad", counts.bad > 0);
    const spark = trendPaths(trendFor(app), usualFor(app));
    row.sparkLine.setAttribute("d", spark.line);
    row.sparkFill.setAttribute("d", spark.fill);
    row.why.hidden = !open;
    if (open) {
      const big = trendPaths(trendFor(app), usualFor(app));
      row.chartLine.setAttribute("d", big.line);
      row.chartFill.setAttribute("d", big.fill);
      if (big.usualY === null) {
        row.chartUsual.removeAttribute("d");
        row.usualText.textContent =
          source === "lan" ? "" : "Dashed: usual, not known yet";
      } else {
        row.chartUsual.setAttribute("d", `M0,${big.usualY}H100`);
        row.usualText.textContent = `Dashed: usual, about ${Math.round(app.usual ?? 0)}`;
      }
      if (app.hostname && !app.wildcard) {
        row.openLink.hidden = false;
        row.openLink.href = `https://${app.hostname}`;
        row.openLink.textContent = `Open ${clipDisplay(app.hostname, 120)}`;
      } else {
        row.openLink.hidden = true;
        row.openLink.removeAttribute("href");
        row.openLink.textContent = "";
      }
      updateDetail(row, app);
    }
  }

  function detailSource(): "" | "internet" | "lan" {
    if (source === "lan") return "lan";
    if (source === "internet" || hideLan) return "internet";
    return "";
  }

  function stopDetail() {
    if (detailTimer) clearTimeout(detailTimer);
    detailTimer = undefined;
    detailSerial += 1;
    detailKey = "";
    detailBusy = false;
  }

  function barGroup(
    title: string,
    entries: { label: string; count: number }[],
    total: number,
  ) {
    const group = document.createElement("div");
    group.className = "local-flow-bargroup";
    const heading = document.createElement("h4");
    heading.textContent = title;
    group.append(heading);
    for (const entry of entries) {
      const bar = document.createElement("div");
      bar.className = "local-flow-bar";
      const label = document.createElement("span");
      label.textContent = entry.label;
      const count = document.createElement("span");
      count.textContent = n0(entry.count);
      const fill = document.createElement("i");
      const share = total > 0 ? (entry.count / total) * 100 : 0;
      fill.style.setProperty("--w", `${Math.max(0, Math.min(100, share))}%`);
      bar.append(label, count, fill);
      group.append(bar);
    }
    return group;
  }

  function timeAgo(at: string, now: string) {
    const elapsed = Date.parse(now) - Date.parse(at);
    if (!Number.isFinite(elapsed) || elapsed <= 0) return "now";
    const seconds = Math.max(1, Math.round(elapsed / 1000));
    return `${seconds}s ago`;
  }

  function renderRecentLog(row: Row, detail: FlowDetail) {
    row.logList.replaceChildren();
    for (const item of (detail.recent || []).slice(0, 5)) {
      const li = document.createElement("li");
      const time = document.createElement("span");
      time.textContent = timeAgo(item.at, detail.at);
      const address = document.createElement("b");
      address.textContent = addressLabel(item.address, item.names, item.lan);
      const request = document.createElement("code");
      request.textContent = `${item.method} ${item.path_class}`;
      const type = document.createElement("span");
      type.textContent = item.type;
      li.append(time, address, request, type);
      row.logList.append(li);
    }
  }

  function updateDetail(row: Row, app: AppView) {
    const detail = row.detail;
    if (!detail) {
      row.headline.textContent = row.detailUnavailable
        ? "Blocked details are unavailable"
        : "";
      row.sentence.textContent = row.detailUnavailable
        ? "The blocked requests could not be read right now."
        : "";
      row.breakdown.replaceChildren();
      row.logButton.hidden = true;
      row.logPanel.hidden = true;
      return;
    }
    const text = describeDetail(detail, app.status, sharedPrivate);
    row.headline.textContent = text.headline;
    row.sentence.textContent = text.sentence;
    row.logLink.href = `#activity?site_id=${encodeURIComponent(String(app.id))}&blocked=true`;
    row.breakdown.replaceChildren();
    if (detail.blocked > 0) {
      const columns = document.createElement("div");
      columns.className = "local-flow-breakdown";
      const tried = (detail.types || [])
        .filter((item) => item.count > 0)
        .map((item) => ({ label: item.name, count: item.count }));
      const from = (detail.sources || [])
        .filter((item) => item.count > 0)
        .map((item) => ({ label: sourceLabel(item), count: item.count }));
      if (tried.length)
        columns.append(barGroup("What was tried", tried, detail.blocked));
      if (from.length)
        columns.append(barGroup("Where it came from", from, detail.blocked));
      row.breakdown.append(columns);
    }
    const showLog = detail.blocked > 0;
    row.logButton.hidden = !showLog;
    row.logButton.setAttribute("aria-expanded", String(showLog && row.logOpen));
    row.logButton.textContent =
      showLog && row.logOpen
        ? "Hide blocked requests"
        : "View blocked requests";
    row.logPanel.hidden = !(showLog && row.logOpen);
    if (showLog && row.logOpen) renderRecentLog(row, detail);
  }

  function fetchDetail(
    key: string,
    id: number,
    wanted: "" | "internet" | "lan",
  ) {
    if (disposed || !controls.loadDetail || detailKey !== key) return;
    if (detailTimer) clearTimeout(detailTimer);
    detailTimer = undefined;
    detailBusy = true;
    const serial = ++detailSerial;
    const settle = (detail?: FlowDetail) => {
      if (disposed || serial !== detailSerial || detailKey !== key) return;
      detailBusy = false;
      const row = rows.get(id);
      if (!row) return;
      if (detail) {
        row.detail = detail;
        row.detailUnavailable = false;
      } else if (!row.detail) {
        row.detailUnavailable = true;
      }
      const view = views.find((item) => item.id === id);
      if (view) updateDetail(row, view);
      if (!paused)
        detailTimer = setTimeout(() => fetchDetail(key, id, wanted), 3000);
    };
    controls
      .loadDetail(id, wanted)
      .then((detail) => settle(detail))
      .catch(() => settle());
  }

  function syncDetail() {
    if (disposed) return;
    if (!selected || !controls.loadDetail) {
      stopDetail();
      return;
    }
    const id = Number(selected);
    const wanted = detailSource();
    const key = `${selected}|${wanted}`;
    const row = rows.get(id);
    if (paused && row?.detail) {
      stopDetail();
      return;
    }
    if (key === detailKey) {
      if (!paused && !detailBusy && !detailTimer) fetchDetail(key, id, wanted);
      return;
    }
    stopDetail();
    detailKey = key;
    fetchDetail(key, id, wanted);
  }

  function lineNumbers() {
    const scoped = selected
      ? views.filter((app) => app.id === Number(selected))
      : views;
    let netAllowed = 0,
      netBlocked = 0,
      lanAllowed = 0,
      lanBlocked = 0,
      bad = 0,
      ok = 0;
    for (const app of scoped) {
      netAllowed += Math.max(0, app.total.ok - app.total.lanOk);
      netBlocked += Math.max(0, app.total.bad - app.total.lanBad);
      lanAllowed += app.total.lanOk;
      lanBlocked += app.total.lanBad;
      const view = viewCounts(app);
      bad += view.bad;
      ok += view.ok;
    }
    return {
      net: netAllowed + netBlocked,
      netBlocked,
      lan: lanAllowed + lanBlocked,
      lanBlocked,
      bad,
      ok,
    };
  }

  function draw() {
    if (disposed || !flow.isConnected) return;
    const box = flow.getBoundingClientRect();
    if (!box.width || !box.height) return;
    const rel = (element: Element) => {
      const rect = element.getBoundingClientRect();
      return {
        left: rect.left - box.left,
        top: rect.top - box.top,
        right: rect.right - box.left,
        bottom: rect.bottom - box.top,
        y: rect.top - box.top + rect.height / 2,
        x: rect.left - box.left + rect.width / 2,
      };
    };
    const hubBox = rel(hub);
    const netBox = rel(netButton);
    const lanBox = rel(lanIcon);
    const stopBox = rel(stopIcon);
    const appsBox = rel(appsEl);
    narrow = container.clientWidth <= 900;
    paths.internet = roundedPath(
      [
        [hubBox.x, netBox.bottom + 5],
        [hubBox.x, hubBox.top],
      ],
      0,
    );
    paths.lan = roundedPath(
      [
        [lanBox.right + 4, lanBox.y],
        [hubBox.left, lanBox.y],
      ],
      0,
    );
    paths.bad = narrow
      ? roundedPath(
          [
            [hubBox.right, stopBox.y],
            [stopBox.left - 3, stopBox.y],
          ],
          0,
        )
      : roundedPath(
          [
            [hubBox.x, hubBox.bottom],
            [hubBox.x, stopBox.top - 3],
          ],
          0,
        );
    appPaths.clear();
    const pageRows = pageIds
      .map((id) => rows.get(id))
      .filter((row): row is Row => !!row);
    for (const row of pageRows) {
      const rowBox = rel(row.button);
      if (narrow) {
        const x = rowBox.left - 14;
        appPaths.set(
          row.id,
          roundedPath(
            [
              [hubBox.x, hubBox.bottom],
              [hubBox.x, appsBox.top - 16],
              [x, appsBox.top - 16],
              [x, rowBox.y],
              [rowBox.left, rowBox.y],
            ],
            10,
          ),
        );
      } else {
        const mid = (hubBox.right + rowBox.left) / 2;
        appPaths.set(
          row.id,
          roundedPath(
            [
              [hubBox.right, hubBox.y],
              [mid, hubBox.y],
              [mid, rowBox.y],
              [rowBox.left, rowBox.y],
            ],
            10,
          ),
        );
      }
    }
    const numbers = lineNumbers();
    const one = selected ? views.find((app) => app.id === Number(selected)) : undefined;
    const any = !!(one || source);
    const lanRequests = hideLan ? 0 : source === "internet" ? 0 : numbers.lan;
    const netRequests = source === "lan" ? 0 : numbers.net;
    const entries: { key: string; d: string; width: number; on: boolean; extra: string }[] = [];
    entries.push({
      key: "internet",
      d: paths.internet,
      width: lineWidth(netRequests),
      on:
        source === "internet" ||
        (!!one && source !== "lan" && numbers.net > 0),
      extra: "",
    });
    entries.push({
      key: "lan",
      d: paths.lan,
      width: lineWidth(lanRequests),
      on:
        !hideLan &&
        (source === "lan" ||
          (!!one && source !== "internet" && numbers.lan > 0)),
      extra: hideLan ? ' stroke-dasharray="3 5"' : "",
    });
    for (const row of pageRows) {
      const app = views.find((view) => view.id === row.id);
      if (!app) continue;
      const view = viewCounts(app);
      entries.push({
        key: String(row.id),
        d: appPaths.get(row.id) || "",
        width: lineWidth(view.ok),
        on: one ? one.id === app.id : !!source && !quiet(app),
        extra: "",
      });
    }
    entries.sort((a, b) => Number(a.on) - Number(b.on));
    let markup = entries
      .filter((entry) => entry.d)
      .map(
        (entry) =>
          `<path class="local-flow-route${entry.on ? " is-on" : any ? " is-away" : ""}" data-flow-line="${entry.key}" d="${entry.d}" stroke-width="${entry.width.toFixed(1)}"${entry.extra}/>`,
      )
      .join("");
    if (numbers.bad > 0 && paths.bad) {
      markup += `<path class="local-flow-route local-flow-route-bad" data-flow-line="bad" d="${paths.bad}" stroke-width="${lineWidth(numbers.bad).toFixed(1)}"/>`;
    }
    linesLayer.innerHTML = markup;
  }

  function queuePulses(fresh: FlowEvent[]) {
    if (!fresh.length || !moving || paused || reduced.matches || document.hidden)
      return;
    fresh.slice(0, 4).forEach((event, index) => {
      setTimeout(() => startPulse(event), index * pulseStaggerMs);
    });
  }

  function startPulse(event: FlowEvent) {
    if (disposed || !moving || paused || reduced.matches || document.hidden)
      return;
    const eventSource: "internet" | "lan" =
      event.source_network === "lan" ? "lan" : "internet";
    if (hideLan && eventSource === "lan") return;
    if (source && source !== eventSource) return;
    if (selected && String(event.site_id) !== selected) return;
    if (!pageIds.includes(event.site_id)) return;
    if (activeDots >= maxDots) return;
    const startPath = eventSource === "lan" ? paths.lan : paths.internet;
    if (!startPath) return;
    activeDots++;
    run(startPath, event.blocked ? "no" : "ok", 650, (point) => {
      if (event.blocked) {
        burst(point);
        if (paths.bad) run(paths.bad, "no", 420, () => undefined);
      } else {
        const tail = appPaths.get(event.site_id);
        if (tail) run(tail, "ok", 850, () => undefined);
      }
    }).finally(() => {
      activeDots = Math.max(0, activeDots - 1);
    });
  }

  function run(
    d: string,
    kind: "ok" | "no",
    duration: number,
    done: (point: Point) => void,
  ) {
    return new Promise<void>((resolve) => {
      if (disposed || !d) {
        resolve();
        return;
      }
      const probe = document.createElementNS(svgNS, "path");
      probe.setAttribute("d", d);
      const length = probe.getTotalLength();
      const dot = document.createElementNS(svgNS, "circle");
      dot.setAttribute("r", "5");
      dot.setAttribute("class", `local-flow-dot local-flow-dot-${kind}`);
      dotsLayer.append(dot);
      const started = performance.now();
      const step = (time: number) => {
        if (disposed || !dot.isConnected) {
          resolve();
          return;
        }
        const progress = Math.min(1, Math.max(0, (time - started) / duration));
        const point = probe.getPointAtLength(length * progress);
        dot.setAttribute("cx", point.x.toFixed(1));
        dot.setAttribute("cy", point.y.toFixed(1));
        if (progress < 1) {
          animations.add(requestAnimationFrame(step));
        } else {
          dot.remove();
          if (!disposed) done([point.x, point.y]);
          resolve();
        }
      };
      animations.add(requestAnimationFrame(step));
    });
  }

  function burst(point: Point) {
    if (disposed) return;
    const ring = document.createElementNS(svgNS, "circle");
    ring.setAttribute("class", "local-flow-burst");
    ring.setAttribute("cx", point[0].toFixed(1));
    ring.setAttribute("cy", point[1].toFixed(1));
    dotsLayer.append(ring);
    const started = performance.now();
    const step = (time: number) => {
      if (disposed || !ring.isConnected) return;
      const progress = Math.min(1, Math.max(0, (time - started) / 420));
      ring.setAttribute("r", (4 + progress * 15).toFixed(1));
      ring.setAttribute("opacity", (1 - progress).toFixed(2));
      if (progress < 1) requestAnimationFrame(step);
      else ring.remove();
    };
    requestAnimationFrame(step);
  }

  function clearDots() {
    animations.forEach((frame) => cancelAnimationFrame(frame));
    animations.clear();
    dotsLayer.replaceChildren();
    activeDots = 0;
  }

  function render() {
    if (disposed) return;
    buildViews();
    order = unfilteredOrder(views);
    const visible = filteredIds(order);
    if (selected) {
      let index = visible.indexOf(Number(selected));
      if (index < 0 && query) {
        query = "";
        searchInput.value = "";
        visible.splice(0, visible.length, ...filteredIds(order));
        index = visible.indexOf(Number(selected));
      }
      if (index >= 0) page = Math.floor(index / pageSize);
    }
    const pages = Math.max(1, Math.ceil(visible.length / pageSize));
    page = Math.min(Math.max(0, page), pages - 1);
    pageIds = visible.slice(page * pageSize, page * pageSize + pageSize);
    const pageSet = new Set(pageIds);
    for (const view of views) {
      const row = ensureRow(view);
      updateRow(row, view);
    }
    for (const [id, row] of [...rows]) {
      if (!siteInfo.has(id)) {
        row.li.remove();
        rows.delete(id);
        statusShown.delete(id);
      } else if (!pageSet.has(id)) {
        row.li.remove();
      }
    }
    if (!focusInApps) {
      pageIds.forEach((id, index) => {
        const row = rows.get(id);
        if (!row) return;
        const target = appsEl.children[index] || null;
        if (target !== row.li) appsEl.insertBefore(row.li, target);
      });
    }
    updateSummary();
    updateSources();
    updateTools(visible.length, pages);
    draw();
  }

  function updateSummary() {
    let tb = 0,
      to = 0,
      usualSum = 0;
    let usualKnown = true;
    for (const app of views) {
      const lanBad = hideLan ? app.total.lanBad : 0;
      const lanOk = hideLan ? app.total.lanOk : 0;
      tb += app.total.bad - lanBad;
      to += app.total.ok - lanOk;
      if (app.usual === null) usualKnown = false;
      else usualSum += app.usual;
    }
    const statuses = views.map((app) => app.status);
    const attack = statuses.filter((status) => status === "under_attack").length;
    const toCheck = statuses.filter(
      (status) => status !== "normal" && status !== "disabled",
    ).length;
    sum("requests").innerHTML = `${n0(tb + to)}<small>${n0(to)} allowed</small>`;
    sum("blocked").innerHTML = `${n0(tb)}<small>${
      usualKnown ? `usually about ${Math.round(usualSum)}` : "usually not known yet"
    }</small>`;
    sum("check").innerHTML = `${toCheck} of ${views.length}<small>${
      attack ? `${attack} under attack` : "none under attack"
    }</small>`;
    const time = stamp.toLocaleTimeString([], {
      hour: "numeric",
      minute: "2-digit",
      second: "2-digit",
    });
    const state = paused
      ? "Paused, not live"
      : current
        ? "Live"
        : "Not current, data cannot be read";
    sum("updated").innerHTML = `${time}<small class="${paused || !current ? "is-warn" : ""}">${state}</small>`;
  }

  function updateSources() {
    const numbers = lineNumbers();
    netCounts.innerHTML = `${n0(numbers.net)} requests${numbers.netBlocked ? `<br><i>${numbers.netBlocked} blocked</i>` : ""}`;
    lanCounts.innerHTML = hideLan
      ? "Hidden"
      : `${n0(numbers.lan)} requests${numbers.lanBlocked ? `<br><i>${numbers.lanBlocked} blocked</i>` : ""}`;
    lanButton.classList.toggle("is-off", hideLan);
    for (const key of ["internet", "lan"] as const) {
      const button = key === "internet" ? netButton : lanButton;
      button.setAttribute("aria-pressed", String(source === key));
      button.classList.toggle("is-dim", !!source && source !== key);
    }
    const scopeAll = numbers.ok + numbers.bad;
    const share =
      scopeAll > 0
        ? numbers.bad > 0 && numbers.bad / scopeAll < 0.01
          ? "<1"
          : String(Math.round((numbers.bad / scopeAll) * 100))
        : "0";
    percent.textContent = `${share}%`;
    const one = selected
      ? views.find((app) => app.id === Number(selected))
      : undefined;
    hubNote.textContent = one
      ? `of ${one.name} traffic blocked`
      : source
        ? `of ${source === "lan" ? "LAN" : "internet"} traffic blocked`
        : "of traffic blocked";
    stopCount.textContent = `${n0(numbers.bad)} blocked`;
    stop.classList.toggle("is-zero", numbers.bad === 0);
    showAll.hidden = !selected && !source;
    pauseButton.setAttribute("aria-pressed", String(paused));
    pauseButton.textContent = paused ? "Resume updates" : "Pause updates";
    hideBox.checked = hideLan;
    dotsBox.checked = moving;
    hint.hidden = !sharedPrivate;
    if (sharedPrivate) {
      hintText.textContent = `Every request in this sample came from ${sharedPrivate}. A proxy or container network probably hides the real clients.`;
    }
  }

  function updateTools(count: number, pages: number) {
    const needSearch = count > pageSize || !!query;
    search.hidden = !needSearch;
    pager.hidden = pages <= 1;
    tools.hidden = !needSearch && pages <= 1;
    if (!tools.hidden && count) {
      const from = page * pageSize + 1;
      const to = Math.min(count, (page + 1) * pageSize);
      range.textContent = `${from}–${to} of ${count}`;
    }
    prev.disabled = page <= 0;
    next.disabled = page >= pages - 1;
  }

  function applyControls() {
    panel.classList.toggle("is-paused", paused);
    updateSummary();
    updateSources();
    if (paused || !moving || reduced.matches) clearDots();
  }

  showAll.addEventListener("click", () => {
    selected = "";
    source = "";
    filter("");
    render();
    syncDetail();
    pauseButton.focus({ preventScroll: true });
  });
  for (const key of ["internet", "lan"] as const) {
    const button = key === "internet" ? netButton : lanButton;
    button.addEventListener("click", () => {
      source = source === key ? "" : key;
      selected = "";
      filter("");
      render();
      syncDetail();
    });
  }
  dotsBox.addEventListener("change", () => {
    moving = dotsBox.checked;
    saveDotsPreference(moving);
    if (!moving) clearDots();
  });
  hideBox.addEventListener("change", () => {
    controls.onHideLan(hideBox.checked);
  });
  pauseButton.addEventListener("click", () => {
    controls.onPause(!paused);
  });
  searchInput.addEventListener("input", () => {
    query = searchInput.value.trim();
    page = 0;
    render();
  });
  prev.addEventListener("click", () => {
    page = Math.max(0, page - 1);
    render();
  });
  next.addEventListener("click", () => {
    page += 1;
    render();
  });
  appsEl.addEventListener("pointerdown", () => {
    held = true;
    pointerInApps = true;
  });
  appsEl.addEventListener("pointerenter", () => {
    pointerInApps = true;
  });
  appsEl.addEventListener("pointerleave", () => {
    pointerInApps = false;
  });
  appsEl.addEventListener("focusin", () => {
    focusInApps = true;
  });
  appsEl.addEventListener("focusout", (event) => {
    if (!appsEl.contains(event.relatedTarget as Node | null)) focusInApps = false;
  });
  const releasePointer = () => {
    held = false;
  };
  document.addEventListener("pointerup", releasePointer, true);
  document.addEventListener("pointercancel", releasePointer, true);
  const motionListener = () => {
    if (reduced.matches) clearDots();
  };
  reduced.addEventListener("change", motionListener);

  const sizing = new ResizeObserver(() => {
    const nextNarrow = container.clientWidth <= 900;
    const nextSize = nextNarrow ? 6 : 12;
    if (nextNarrow !== narrow || nextSize !== pageSize) {
      narrow = nextNarrow;
      pageSize = nextSize;
      render();
    } else {
      draw();
    }
  });
  sizing.observe(container);
  const flowSizing = new ResizeObserver(() => draw());
  flowSizing.observe(flow);

  function dispose() {
    if (disposed) return;
    disposed = true;
    stopDetail();
    for (const entry of statusShown.values())
      if (entry.timer) clearTimeout(entry.timer);
    clearDots();
    document.removeEventListener("pointerup", releasePointer, true);
    document.removeEventListener("pointercancel", releasePointer, true);
    reduced.removeEventListener("change", motionListener);
    sizing.disconnect();
    flowSizing.disconnect();
    panel.remove();
  }

  render();

  return {
    update(nextEvents, nextSelected, fresh, meta) {
      if (disposed) return;
      void nextEvents;
      selected = nextSelected || "";
      totals = new Map((meta.totals || []).map((total) => [total.site_id, total]));
      statusData = new Map(
        (meta.statuses || []).map((status) => [status.site_id, status]),
      );
      sharedPrivate = meta.sharedPrivateClient || "";
      current = meta.current !== false;
      if (current) stamp = new Date();
      render();
      queuePulses(fresh);
      syncDetail();
    },
    setControls(nextHideLan, nextPaused) {
      if (disposed) return;
      if (nextHideLan && source === "lan") source = "";
      hideLan = nextHideLan;
      if (nextPaused && !paused) {
        for (const entry of statusShown.values()) {
          if (entry.timer) clearTimeout(entry.timer);
          entry.timer = undefined;
          entry.pending = undefined;
        }
        clearDots();
      }
      paused = nextPaused;
      applyControls();
      syncDetail();
    },
    dispose,
  };
}
