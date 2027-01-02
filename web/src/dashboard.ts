import {
  classifyFailure,
  drawSection,
  isSessionEnded,
  loadSection,
  loadingMarkup,
  logFailure,
  sectionFailure,
  type FailureKind,
  type SectionResult,
} from "./failure";
import {
  botChallengeMarkup,
  readBotChallenge,
  type BotChallenge,
} from "./bot-challenge";
import type { ReadOptions } from "./data-store";
import { hideLocalTraffic, saveHideLocalTraffic } from "./map-preferences";
import { pageHeader } from "./page-header";
import { underAttackNotices, type UnderAttackView } from "./under-attack";
import { emptyState } from "./empty-state";
import { responseStatusPanel, type ResponseStatus } from "./response-status";
import {
  healthVerdict,
  healthVerdictMarkup,
  type HealthSite,
} from "./dashboard-health";
import { recentRequestsMarkup } from "./dashboard-recent";
import type { Certificate } from "./types";
import type {
  AddressSelection,
  AddressObject,
  AddressGroup,
} from "./address-objects";
import {
  regionPanels,
  geoSyncStatus,
  makeGeoSyncForm,
  type GeoSource,
  type RegionReport,
} from "./geo-dashboard";
import type { ManagedSignatureResult } from "./signature-sets";
import { policySummary, type PolicySummary } from "./policy-page";
import { protectionOptions, readProtectionOptions } from "./protection-options";
import { world } from "./world";
import { button, icon } from "./ui";
import type { Column, TableRowInput, TableOptions } from "./ui";
import { firstApplicationGuide } from "./first-application";
import {
  countProtectionTotals,
  protectionFixButtons,
  protectionStatusBadge,
  protectionTotalsMarkup,
  watchingOnlyNotice,
  type ProtectionApplication,
  type ProtectionStatus,
  type ProtectionTotals,
} from "./protection-status";
type Site = {
  id: number;
  name: string;
  enabled?: boolean;
  redirect_https?: boolean;
  certificate_id?: number | null;
  policies?: PolicySummary[];
  protection_status?: ProtectionStatus;
};
export type Protection = {
  bot_challenge?: BotChallenge;
  trusted_addresses?: AddressSelection;
  flood_exempt_addresses?: AddressSelection;
  bot_exempt_addresses?: AddressSelection;
  mode: string;
  requests_per_second: number;
  burst: number;
  site_requests_per_second: number;
  site_burst: number;
  bot_mode: string;
  block_empty_user_agent: boolean;
  client_fingerprinting?: boolean;
  trusted_proxies: string[];
  client_ip_header?: string;
  flood_exempt_cidrs?: string[];
  bot_exempt_cidrs?: string[];
};
export type Report = {
  geo_sources?: GeoSource[];
  systems?: {
    id: string;
    cpu_percent: number | null;
    cpu_cores: number;
    memory_bytes: number | null;
    memory_limit_bytes: number | null;
    source: string;
  }[];
  dropped_logs: number;
  at: string;
  minutes: number;
  site_id: number;
  connections: number;
  inflight: number;
  reporting_replicas: number;
  geo_updated_at: string | null;
  totals: {
    requests: number;
    blocked: number;
    flagged: number;
    exempt: number;
    errors: number;
    rps: number;
    clients: number;
    mean_duration_ms: number;
  };
  series: { at: string; requests: number; blocked: number }[];
  countries: { country: string; requests: number; blocked: number }[];
  statuses: { status: number; requests: number }[];
  response_statuses: ResponseStatus[];
  signals: { signal: string; requests: number }[];
  protection_totals?: ProtectionTotals;
  application_statuses?: ProtectionApplication[];
  recent: {
    id: number;
    at: string;
    site_id: number;
    method: string;
    path_class?: string;
    status: number;
    peer: string;
    client_objects?: string[];
    location_source?: string;
    location_reference_ip?: string;
    country: string;
    blocked: boolean;
    observed?: boolean;
    signals: string[];
    response_source?: string;
    bot?: { decision?: string } | null;
    rule_results?: { action?: string; result?: string }[];
    managed_signatures?: ManagedSignatureResult;
    policy_name?: string;
    policy_revision?: number;
    protection_exemptions?: string[];
  }[];
};
export type EndpointCost = {
  path_class: string;
  requests: number;
  blocked: number;
  forwarded: number;
  total_p50_ms: number;
  total_p95_ms: number;
  added_p50_ms: number;
  added_p95_ms: number;
  top_rules: { rule_id: number; group?: string; count: number }[];
};
export type EndpointCostReport = {
  site_id: number;
  hours: number;
  endpoints: EndpointCost[];
};
type Deps = {
  api: <T>(
    path: string,
    method?: string,
    body?: unknown,
    options?: ReadOptions,
  ) => Promise<T>;
  esc: (v: unknown) => string;
  table: (
    headers: Column[],
    rows: TableRowInput[],
    label: string,
    options?: TableOptions,
  ) => string;
  openEditor: (title: string, html: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, submit: (f: FormData) => Promise<void>) => void;
  notice: (message: string, error?: boolean) => void;
  handleError: (error: unknown) => Promise<void>;
};
export const defaultProtection: Protection = {
  mode: "off",
  requests_per_second: 20,
  burst: 60,
  site_requests_per_second: 1000,
  site_burst: 2000,
  bot_mode: "off",
  block_empty_user_agent: false,
  trusted_proxies: [],
  client_ip_header: "x-forwarded-for",
  flood_exempt_cidrs: [],
  bot_exempt_cidrs: [],
};
const signalNames: Record<string, string> = {
  client_rate: "Client request rate",
  application_rate: "Application request rate",
  endpoint_rate: "Endpoint rate override",
  fingerprint_rate: "Client fingerprint rate",
  flood_capacity_exceeded: "Flood limiter capacity exceeded",
  bot_rate_capacity_exceeded: "Bot limiter capacity exceeded",
  automation_user_agent: "Automation user agent",
  empty_user_agent: "Missing user agent",
  bot_challenge_required: "Bot verification required",
  bot_challenge_passed: "Bot verification passed",
  application_session: "Signed-in session",
  bot_challenge_failed: "Bot verification failed",
  bot_would_challenge: "Bot verification recommended (Observe)",
  canary_trip: "Harvested canary credential",
};
const format = (n: number) =>
  new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(n);
const countryName = (code: string) => {
  if (!code) return "Unknown / private network";
  try {
    return (
      new Intl.DisplayNames(undefined, { type: "region" }).of(code) || code
    );
  } catch {
    return code;
  }
};
const milliseconds = (n: number) => `${format(n)} ms`;
function costPanel(
  scope: string,
  costs: EndpointCostReport | null,
  sites: Site[],
  table: Deps["table"],
  esc: (v: unknown) => string,
  format: (n: number) => string,
) {
  const appName = sites.find((s) => String(s.id) === scope)?.name;
  const body = costs
    ? costs.endpoints.length
      ? table(
          [
            "Endpoint",
            { label: "Requests", align: "right" },
            { label: "Blocked", align: "right" },
            { label: "Total p50 / p95", align: "right" },
            { label: "WAF-added p50 / p95", align: "right" },
            "Top rules",
          ],
          costs.endpoints.map((e) => [
            `<code>${esc(e.path_class)}</code>`,
            format(e.requests),
            `${format(e.blocked)}`,
            `${milliseconds(e.total_p50_ms)} / ${milliseconds(e.total_p95_ms)}`,
            `${milliseconds(e.added_p50_ms)} / ${milliseconds(e.added_p95_ms)}`,
            e.top_rules.length
              ? e.top_rules
                  .map(
                    (rule) =>
                      `${esc(rule.group || `rule ${rule.rule_id}`)} ×${format(rule.count)}`,
                  )
                  .join(", ")
              : "—",
          ]),
          "Cost of protection",
        )
      : emptyState({
          description:
            "No requests reached this application in the trailing hour. Endpoint timings appear here once requests arrive.",
        })
    : '<p class="muted">Select a single application to see what protection costs per endpoint.</p>';
  return `<section class="dashboard-panel"><div class="section-heading"><h2>Cost of protection</h2><span class="muted">${scope ? `Trailing hour${appName ? ` · ${esc(appName)}` : ""}` : "Per application"}</span></div>${body}<p class="muted">Total is the full request duration; WAF-added is total minus the measured upstream service time, over forwarded requests. Endpoints group dynamic segments ({id}, {uuid}, {hash}); query strings are excluded and at most 256 classes are tracked per application, with the rest folded into <code>other</code>.</p></section>`;
}
export function makeDashboardUI(d: Deps) {
  const { api, esc, table } = d;
  let selectedCountry = "",
    selectedRegion = "";
  let hideLocal = hideLocalTraffic();
  const geoSyncForm = makeGeoSyncForm(d);
  let site = "",
    minutes = "15",
    serial = 0,
    canManageActions = false,
    sites: Site[] = [],
    certs: Certificate[] = [];
  async function mount(
    view: HTMLElement,
    apps: Site[],
    initialSite?: string,
    managementPlaintextNonLoopback?: boolean,
    canManage = false,
    certificates: Certificate[] = [],
  ) {
    hideLocal = hideLocalTraffic();
    canManageActions = canManage;
    sites = apps;
    certs = certificates;
    if (initialSite !== undefined) site = initialSite;
    if (site && !sites.some((s) => String(s.id) === site)) site = "";
    view.innerHTML =
      pageHeader({
        title: "Dashboard",
        description: "A live view of your applications and the traffic reaching them.",
        secondary: sites.length
          ? [
              '<button class="secondary" data-action="live-map">Live traffic</button>',
              '<button class="secondary" data-action="protection">Protection settings</button>',
            ]
          : [],
      }) +
      (managementPlaintextNonLoopback
        ? `<div class="notice error" role="alert"><span><strong>Management connection is not encrypted.</strong> This replica serves the management listener over plaintext HTTP on a non-loopback address, so administrator credentials, session cookies and agent keys can be read on the network. Keep the listener on loopback, front it with a TLS-terminating proxy, or enable MANAGEMENT_TLS with a stored certificate.</span></div>`
        : "") +
      (sites.length
        ? `<div class="dashboard-controls"><label>Application<select id="dashboard-site" aria-label="Application"><option value="">All applications</option>${sites.map((s) => `<option value="${s.id}" ${site === String(s.id) ? "selected" : ""}>${esc(s.name)}</option>`).join("")}</select></label><label>Time range<select id="dashboard-range" aria-label="Time range">${[5, 15, 60].map((n) => `<option value="${n}" ${minutes === String(n) ? "selected" : ""}>Last ${n} minutes</option>`).join("")}</select></label><label class="check"><input type="checkbox" id="dashboard-hide-local" ${hideLocal ? "checked" : ""}><span>Hide LAN traffic on maps</span></label><span id="dashboard-freshness" class="muted" role="status">Loading traffic…</span></div>`
        : "") +
      `<div id="dashboard-data" class="page-stack" aria-busy="true">${loadingMarkup("Dashboard traffic", 6)}</div>`;
    view
      .querySelector<HTMLSelectElement>("#dashboard-site")
      ?.addEventListener("change", (e) => {
        site = (e.target as HTMLSelectElement).value;
        const params = new URLSearchParams(location.hash.split("?")[1]);
        if (site) params.set("site_id", site);
        else params.delete("site_id");
        history.replaceState(
          null,
          "",
          `#dashboard${params.size ? "?" + params : ""}`,
        );
        void update().catch(d.handleError);
      });
    view
      .querySelector<HTMLSelectElement>("#dashboard-range")
      ?.addEventListener("change", (e) => {
        minutes = (e.target as HTMLSelectElement).value;
        void update().catch(d.handleError);
      });
    const hideLocalInput = view.querySelector<HTMLInputElement>(
      "#dashboard-hide-local",
    );
    if (hideLocalInput)
      hideLocalInput.onchange = (event) => {
        hideLocal = (event.target as HTMLInputElement).checked;
        saveHideLocalTraffic(hideLocal);
        void update().catch(d.handleError);
      };
    await update();
  }
  async function update(options: ReadOptions = {}) {
    const target = document.getElementById("dashboard-data");
    if (!target) return;
    const stamp = ++serial;
    const scope = site;
    try {
      const country = selectedCountry,
        region = selectedRegion;
      const query = `minutes=${minutes}${scope ? `&site_id=${scope}` : ""}`;
      const regionsPromise: Promise<SectionResult<RegionReport | null>> =
        country
          ? loadSection("Regional traffic", () =>
              api<RegionReport>(
                `/dashboard/regions?${query}&country=${country}${hideLocal ? "&exclude_local=true" : ""}${region ? `&region=${encodeURIComponent(region)}` : ""}`,
                "GET",
                undefined,
                options,
              ),
            )
          : Promise.resolve({ ok: true, value: null });
      const costsPromise: Promise<SectionResult<EndpointCostReport | null>> =
        scope
          ? loadSection("Cost of protection", () =>
              api<EndpointCostReport>(
                `/endpoint-costs?site_id=${scope}&hours=1`,
                "GET",
                undefined,
                options,
              ),
            )
          : Promise.resolve({ ok: true, value: null });
      const underAttackPromise: Promise<SectionResult<UnderAttackView[]>> =
        loadSection("Under attack", () =>
          api<UnderAttackView[]>("/under-attack", "GET", undefined, options),
        );
      const [dashboardResult, regionsResult, costsResult, underAttackResult] = await Promise.all([
        loadSection("Traffic overview", () =>
          api<Report>(
            `/dashboard?${query}${hideLocal ? "&map_exclude_local=true" : ""}`,
            "GET",
            undefined,
            options,
          ),
        ),
        regionsPromise,
        costsPromise,
        underAttackPromise,
      ]);
      if (stamp !== serial || !target.isConnected) return;
      if (!dashboardResult.ok) {
        target.innerHTML = sectionFailure(
          dashboardResult.kind,
          "Traffic overview",
        );
        target.removeAttribute("aria-busy");
        const freshness = document.getElementById("dashboard-freshness");
        if (freshness)
          freshness.textContent =
            dashboardResult.kind === "gateway"
              ? "Gateway unreachable"
              : "Traffic could not be loaded";
        return;
      }
      const r = dashboardResult.value;
      if (!sites.length) {
        if (!target.querySelector(".application-start"))
          target.innerHTML = firstApplicationGuide({
            heading: "Add your first application",
            action: button("new-site", `${icon("plus")}Add application`),
          });
        target.removeAttribute("aria-busy");
        return;
      }
      let regions: ReturnType<typeof regionPanels> | null = null;
      let regionFailure: FailureKind | null = regionsResult.ok
        ? null
        : regionsResult.kind;
      if (regionsResult.ok && regionsResult.value) {
        try {
          regions = regionPanels(
            regionsResult.value,
            countryName(country),
            esc,
          );
        } catch (error) {
          logFailure("Regional traffic", error);
          regionFailure = "internal";
        }
      }
      const resourcesOpen =
        target.querySelector<HTMLDetailsElement>("[data-replica-resources]")
          ?.open || false;
      const t = r.totals;
      const systems = r.systems || [];
      const cpus = systems.filter(
        (s) =>
          typeof s.cpu_percent === "number" &&
          Number.isFinite(s.cpu_percent) &&
          s.cpu_cores > 0,
      );
      const cpuCores = cpus.reduce((n, s) => n + s.cpu_cores, 0);
      const cpu = cpuCores
        ? cpus.reduce((n, s) => n + (s.cpu_percent || 0) * s.cpu_cores, 0) /
          cpuCores
        : null;
      const memory = systems
        .filter((s) => typeof s.memory_bytes === "number")
        .reduce((n, s) => n + (s.memory_bytes || 0), 0);
      const bytes = (n: number) =>
        n >= 1073741824
          ? `${format(n / 1073741824)} GiB`
          : `${format(n / 1048576)} MiB`;
      const resources = `<section class="dashboard-panel resources-panel"><div class="section-heading"><h2>System performance</h2><span class="muted">All replicas · live</span></div><div class="resource-body"><div class="resource-metrics"><div><small>CPU usage</small><strong>${cpu === null ? "Unavailable" : `${format(cpu)}%`}</strong></div><div><small>RAM usage</small><strong>${systems.some((s) => typeof s.memory_bytes === "number") ? bytes(memory) : "Unavailable"}</strong></div></div><details class="advanced" data-replica-resources ${resourcesOpen ? "open" : ""}><summary>Per-replica resources</summary>${
        systems.length
          ? table(
              [
                "Replica",
                { label: "CPU", align: "right" },
                { label: "RAM", align: "right" },
                { label: "Memory limit", align: "right" },
              ],
              systems.map((s) => [
                esc(s.id),
                typeof s.cpu_percent !== "number"
                  ? "Unavailable"
                  : `${format(s.cpu_percent)}%`,
                typeof s.memory_bytes !== "number"
                  ? "Unavailable"
                  : bytes(s.memory_bytes),
                s.memory_limit_bytes
                  ? bytes(s.memory_limit_bytes)
                  : "Not configured",
              ]),
              "Replica resources",
            )
          : emptyState({
              description:
                "Replica resource usage appears here once replicas report.",
            })
      }</details></div></section>`;

      const metric = (title: string, value: string, note: string, tone = "") =>
        `<article class="metric-card${tone ? ` metric-card--${tone}` : ""}"><span>${title}</span><strong>${value}</strong><small>${note}</small></article>`;
      const geo = new Map(r.countries.map((c) => [c.country, c]));
      const largest = Math.max(1, ...r.countries.map((c) => c.requests));
      const map = world
        .filter((c) => c.code !== "AQ")
        .map((c) => {
          const value = geo.get(c.code);
          const level = value
            ? Math.min(
                4,
                1 +
                  Math.floor(
                    (3 * Math.log1p(value.requests)) / Math.log1p(largest),
                  ),
              )
            : 0;
          return `<path d="${c.path}" class="map-level-${level}" ${/^[A-Z]{2}$/.test(c.code) ? `tabindex="0" role="button" data-map-country="${c.code}" aria-label="View regions in ${esc(c.name)}"` : ""}><title>${esc(c.name)}: ${format(value?.requests || 0)} requests · ${format(value?.blocked || 0)} blocked</title></path>`;
        })
        .join("");
      const now = Date.parse(r.at);
      const start = Math.floor((now - r.minutes * 60000) / 10000) * 10000;
      const end = Math.floor(now / 10000) * 10000;
      const bins = new Map(
        r.series.map((b) => [Math.floor(Date.parse(b.at) / 10000) * 10000, b]),
      );
      const points: { at: number; requests: number; blocked: number }[] = [];
      for (let at = start; at <= end; at += 10000)
        points.push({
          at,
          requests: bins.get(at)?.requests || 0,
          blocked: bins.get(at)?.blocked || 0,
        });
      const peak = Math.max(1, ...points.map((p) => p.requests / 10));
      const path = (key: "requests" | "blocked") =>
        points
          .map(
            (p, i) =>
              `${i ? "L" : "M"}${((i / (points.length - 1)) * 700).toFixed(2)},${(130 - (p[key] / 10 / peak) * 120).toFixed(2)}`,
          )
          .join(" ");
      const rateChart = `<svg class="traffic-chart" viewBox="0 0 700 145" preserveAspectRatio="none" role="img" aria-label="Completed requests and blocks per second over the selected time range"><path class="chart-baseline" d="M0 130H700 M0 70H700 M0 10H700"/><path class="chart-requests" d="${path("requests")}"/><path class="chart-blocks" d="${path("blocked")}"/></svg><div class="chart-labels"><span>${esc(new Date(start).toLocaleTimeString())}</span><span>Peak ${format(peak)} req/s · 10-second buckets</span><span>Now</span></div>`;
      const topCountries = r.countries.slice(0, 6);
      const rowList = (rows: string[], empty: string) =>
        rows.length ? rows.join("") : empty;
      const scoped = scope
        ? sites.filter((s) => String(s.id) === scope)
        : sites;
      const statusBySite = new Map<number, ProtectionStatus | undefined>();
      for (const s of sites) statusBySite.set(s.id, s.protection_status);
      for (const a of r.application_statuses || [])
        statusBySite.set(a.site_id, a.protection_status);
      const protectionTotals =
        r.protection_totals ||
        countProtectionTotals([...statusBySite.values()]);
      const statusRank: Record<string, number> = {
        unprotected: 0,
        partial: 1,
        watching: 2,
        protected: 3,
        off: 4,
      };
      const protectionRank = (status?: ProtectionStatus) =>
        status?.state && status.state in statusRank
          ? statusRank[status.state]
          : 0;
      const protectionRows = scoped
        .map((site) => ({
          site,
          status: statusBySite.get(site.id),
        }))
        .sort((a, b) => protectionRank(a.status) - protectionRank(b.status))
        .slice(0, 8);
      const scopedTotals = scope
        ? countProtectionTotals(scoped.map((s) => statusBySite.get(s.id)))
        : protectionTotals;
      const verdict = healthVerdict({
        reportingReplicas: r.reporting_replicas,
        droppedLogs: r.dropped_logs,
        totals: t,
        minutes: r.minutes,
        protectionTotals: scopedTotals,
        sites: scoped as HealthSite[],
        certs,
      });
      const focused = document.activeElement as HTMLElement | null;
      const focusKeys = [
        "data-map-country",
        "data-map-region",
        "data-map-back",
        "data-map-clear-region",
        "data-action",
      ];
      const focusKey =
        focused && target.contains(focused)
          ? focusKeys.find((key) => focused.hasAttribute(key))
          : undefined;
      const focusValue = focusKey ? focused!.getAttribute(focusKey) : null;
      const focusID = focused?.dataset.id;
      const statusScroll =
        target.querySelector(".response-status-table")?.scrollTop || 0;
      const metrics = `<div class="metric-grid">${metric("Requests / second", format(t.rps), "Completed · trailing 10s")}${metric("Open connections", format(r.connections), `${r.reporting_replicas} reporting replica${r.reporting_replicas === 1 ? "" : "s"}`)}${metric("In-flight requests", format(r.inflight), "Being processed")}${metric("Total requests", format(t.requests), `Last ${r.minutes} min · ${format(t.clients)} clients`)}${metric("Blocked requests", format(t.blocked), `${t.requests ? format((t.blocked / t.requests) * 100) : "0"}% of traffic`, "danger")}${metric("Flagged requests", format(t.flagged), `${format(t.exempt || 0)} exempt`, "warning")}</div>`;
      const trafficPanel = `<section class="dashboard-panel traffic-panel"><div class="section-heading"><div class="chart-heading"><h2>Traffic over time</h2><a class="text-button" href="#live-map">Open live traffic</a></div><div class="chart-legend"><span>● Requests</span><span>● Blocked</span></div></div><div class="traffic-body">${rateChart}${!t.requests ? emptyState({ description: "No traffic in this time range. Connect an application to start seeing requests." }) : ""}${scope ? "" : '<p class="dashboard-hint">Cost of protection: select an application to see per-endpoint timings.</p>'}</div></section>`;
      const worldPanel = regionFailure
        ? sectionFailure(regionFailure, "Incoming traffic")
        : `<section class="dashboard-panel world-panel">${
            regions
              ? `<div class="map-body">${regions.mapPanel}</div>`
              : `<div class="section-heading"><h2>Incoming traffic</h2>${r.geo_updated_at ? `<span class="muted">Updated ${esc(new Date(r.geo_updated_at).toLocaleDateString())}</span>` : ""}</div><div class="map-body"><svg class="world-map" viewBox="0 5 360 160" role="group" aria-label="World map of incoming requests by country">${map}</svg><div class="map-caption"><span>Lower <span class="map-scale" aria-hidden="true">▁▃▅▇</span> Higher</span><small>${hideLocal ? "LAN traffic hidden · " : ""}Approx. · <a href="https://db-ip.com" target="_blank" rel="noreferrer">DB-IP</a> · Natural Earth</small></div><div class="map-foot"><button class="text-button" data-action="geo-update">${r.geo_updated_at ? "Update database" : "Enable map locations"}</button><button class="text-button" data-action="geo-sync">Database sync &amp; regions</button>${geoSyncStatus(r.geo_sources || [], esc)}</div></div>`
          }</section>`;
      const originsPanel = `<section class="dashboard-panel origins-panel"><h2>${regions ? "Regional traffic" : "Traffic origins"}</h2><div class="origin-list">${
        regions
          ? regions.counts
          : rowList(
              topCountries.map(
                (c) =>
                  `<div class="dashboard-row"><span>${esc(countryName(c.country))}</span><strong>${format(c.requests)}</strong><small>${format(c.blocked)} blocked</small></div>`,
              ),
              emptyState({
                description:
                  "Traffic origins appear here once requests arrive.",
              }),
            )
      }</div><p class="muted">Private IPs and unresolved locations are counted as unknown.</p></section>`;
      const protectionPanel = `<section class="dashboard-panel dashboard-protection"><div class="section-heading"><h2>Protection status</h2><button class="text-button" data-action="protection">Configure local settings</button></div><div class="protection-body">${protectionTotalsMarkup(protectionTotals)}<div class="protection-rows">${rowList(
        protectionRows.map(
          ({ site: app, status }) =>
            `<div class="dashboard-row protection-row"><div class="protection-row-main"><strong>${esc(app.name)}</strong>${protectionStatusBadge(status)}<small>${esc(status?.reason || "Status unavailable")}</small></div><div class="protection-row-actions">${protectionFixButtons(app.id, status, canManageActions)}<a href="#applications/${app.id}">Open</a></div></div>`,
        ),
        emptyState({
          description:
            "Applications appear here with their protection status. Add an application to see protection status.",
          link: { href: "#applications", label: "Open applications" },
        }),
      )}</div>${protectionRows.length ? '<p class="protection-all"><a class="text-button" href="#applications">View all applications</a></p>' : ""}</div></section>`;
      const signalsPanel = `<section class="dashboard-panel signals-panel"><h2>Bot &amp; flood signals</h2><div class="signals-body">${rowList(
        r.signals.map(
          (s) =>
            `<div class="dashboard-row"><span>${esc(signalNames[s.signal.replace(/:[0-9]+$/, "")] || s.signal)}</span><strong>${format(s.requests)}</strong></div>`,
        ),
        emptyState({
          description:
            "Bot and flood signals appear here when traffic triggers them.",
        }),
      )}</div></section>`;
      const costSection = scope
        ? costsResult.ok
          ? drawSection("Cost of protection", costsResult.value, (costs) =>
              costPanel(scope, costs, sites, table, esc, format),
            )
          : sectionFailure(costsResult.kind, "Cost of protection")
        : "";
      const watchingNotice = watchingOnlyNotice(
        scoped.map((app) => ({
          id: app.id,
          name: app.name,
          protection_status: statusBySite.get(app.id),
        })),
        canManageActions,
      );
      const underAttackSection = underAttackResult.ok && Array.isArray(underAttackResult.value)
        ? underAttackNotices(underAttackResult.value, canManageActions)
        : "";
      target.innerHTML = `${underAttackSection}${watchingNotice}${healthVerdictMarkup(verdict, esc)}${metrics}<div class="dashboard-columns dashboard-row-traffic">${trafficPanel}${responseStatusPanel(r.response_statuses || [], t.requests, scope ? sites.find((s) => String(s.id) === scope)?.name || "Selected application" : "All applications")}</div><div class="dashboard-columns dashboard-row-map">${worldPanel}${originsPanel}</div>${regions?.recent || ""}<div class="dashboard-columns dashboard-row-shared">${protectionPanel}<div class="dashboard-stack">${resources}${signalsPanel}</div></div>${costSection}${recentRequestsMarkup(r.recent, sites, scope, { esc, table })}`;
      const mapAction = (event: Event) => {
        if (
          event.type === "keydown" &&
          !["Enter", " "].includes((event as KeyboardEvent).key)
        )
          return;
        const element = (event.target as Element).closest<HTMLElement>(
          "[data-map-country],[data-map-region],[data-map-back],[data-map-clear-region]",
        );
        if (!element) return;
        event.preventDefault();
        if (element.hasAttribute("data-map-back")) {
          selectedCountry = "";
          selectedRegion = "";
        } else if (element.hasAttribute("data-map-clear-region")) {
          selectedRegion = "";
        } else if (element.dataset.mapCountry) {
          selectedCountry = element.dataset.mapCountry;
          selectedRegion = "";
        } else if (element.dataset.mapRegion) {
          selectedRegion = element.dataset.mapRegion;
        }
        void update().catch(d.handleError);
      };
      const statusTable = target.querySelector(".response-status-table");
      if (statusTable) statusTable.scrollTop = statusScroll;
      if (focusKey) {
        const selector = `[${focusKey}="${CSS.escape(focusValue || "")}"]${focusID ? `[data-id="${CSS.escape(focusID)}"]` : ""}`;
        (
          target.querySelector<HTMLElement>(selector) ||
          target.querySelector<HTMLElement>("#region-title")
        )?.focus();
      }
      target.onclick = mapAction;
      target.onkeydown = mapAction;
      target.removeAttribute("aria-busy");
      const freshness = document.getElementById("dashboard-freshness");
      if (freshness)
        freshness.textContent = `Updated ${new Date(r.at).toLocaleTimeString()} · ${r.reporting_replicas ? "Live" : "Waiting for replica telemetry"}`;
    } catch (e) {
      if (isSessionEnded(e)) throw e;
      const kind = classifyFailure(e);
      logFailure("Dashboard", e);
      if (stamp === serial && target.isConnected) {
        target.innerHTML = sectionFailure(kind, "Traffic overview");
        target.removeAttribute("aria-busy");
        const freshness = document.getElementById("dashboard-freshness");
        if (freshness)
          freshness.textContent =
            kind === "gateway"
              ? "Gateway unreachable"
              : "This section failed to display";
      }
    }
  }
  async function protectionForm() {
    if (!sites.length) {
      d.notice("Add an application before configuring protection.", true);
      return;
    }
    const [objects, groups] = await Promise.all([
      api<AddressObject[]>("/address-objects"),
      api<AddressGroup[]>("/address-groups"),
    ]);
    const settings = await api<{ site_id: number; settings: Protection }[]>(
      "/protection-settings",
    );
    d.openEditor(
      "Application protection",
      `<form id="protection-form"><label class="field">Application<select name="site_id" aria-label="Application">${sites.map((s) => `<option value="${s.id}" ${site === String(s.id) ? "selected" : ""}>${esc(s.name)}</option>`).join("")}</select></label><div id="protection-fields"></div><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Save protection">Save protection</button></div></form>`,
    );
    const form = document.getElementById("protection-form") as HTMLFormElement;
    const select = form.elements.namedItem("site_id") as HTMLSelectElement;
    const mode = (key: string, label: string, value: string) =>
      `<label class="field">${label}<select name="${key}" aria-label="${label}">${["off", "observe", "block"].map((m) => `<option value="${m}" ${value === m ? "selected" : ""}>${m === "off" ? "Off" : m === "observe" ? "Observe · log and allow" : "Block · reject matching requests"}</option>`).join("")}</select></label>`;
    const number = (key: string, label: string, value: number, max: number) =>
      `<label class="field">${label}<input name="${key}" type="number" min="1" max="${max}" value="${value}" required></label>`;
    const fill = () => {
      const p =
        settings.find((s) => String(s.site_id) === select.value)?.settings ||
        defaultProtection;
      const assigned =
        sites.find((site) => String(site.id) === select.value)?.policies || [];
      document.getElementById("protection-fields")!.innerHTML =
        `${policySummary(assigned, esc)}<div ${assigned.length ? "hidden" : ""}><h3>HTTP flood protection</h3>${mode("mode", "Flood mode", p.mode)}<div class="form-grid">${number("requests_per_second", "Requests / second per client", p.requests_per_second, 100000)}${number("burst", "Client burst allowance", p.burst, 1000000)}${number("site_requests_per_second", "Requests / second per application", p.site_requests_per_second, 1000000)}${number("site_burst", "Application burst allowance", p.site_burst, 2000000)}</div><p class="muted">Token buckets permit short bursts, then block with HTTP 429 and Retry-After. Local-mode budgets increase with replica count. System can select Redis/Dragonfly for shared budgets.</p><h3>Bot signals</h3>${mode("bot_mode", "Bot mode", p.bot_mode)}<label class="check"><input name="block_empty_user_agent" type="checkbox" ${p.block_empty_user_agent ? "checked" : ""}><span>Flag requests without a User-Agent header</span></label><p class="muted">Detects declared scanner and headless-browser user agents. Observe first: APIs, monitoring tools and test browsers can be legitimate. Enable selective verification to challenge only requests that reach the configured suspicion threshold.</p>${botChallengeMarkup(p.bot_challenge)}</div>${protectionOptions(p, { objects, groups })}`;
    };
    fill();
    select.addEventListener("change", fill);
    d.formHandler("protection-form", async (f) => {
      const p: Protection = {
        mode: String(f.get("mode")),
        requests_per_second: Number(f.get("requests_per_second")),
        burst: Number(f.get("burst")),
        site_requests_per_second: Number(f.get("site_requests_per_second")),
        site_burst: Number(f.get("site_burst")),
        bot_mode: String(f.get("bot_mode")),
        bot_challenge: readBotChallenge(f),
        block_empty_user_agent: f.has("block_empty_user_agent"),
        ...readProtectionOptions(f),
      };
      await api(`/protection-settings/${f.get("site_id")}`, "PUT", p);
      d.closeEditor();
      await update();
      d.notice(
        "Protection saved. Changes propagate to all replicas automatically.",
      );
    });
  }
  function geoForm() {
    d.openEditor(
      "Enable country locations",
      `<form id="geo-form"><p>Download the current DB-IP Lite country database. It is stored in PostgreSQL and cached by every replica. Visitor IPs stay on your server.</p><p>Location is approximate. Private networks and missing records remain unknown.</p><label class="check"><input type="checkbox" name="accept" required><span>I accept the <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noreferrer">CC BY 4.0 license</a> and DB-IP attribution.</span></label><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Download country database">Download country database</button></div></form>`,
    );
    d.formHandler("geo-form", async (f) => {
      await api("/geolocation/update", "POST", {
        accept_license: f.has("accept"),
      });
      d.closeEditor();
      await update();
      d.notice(
        "Country database updated. New requests will include country estimates.",
      );
    });
  }
  return { mount, update, protectionForm, geoForm, geoSyncForm };
}
