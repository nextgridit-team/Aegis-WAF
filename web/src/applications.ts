import {
  actions,
  badge,
  button,
  date,
  dateTime,
  esc,
  heading,
  icon,
  table,
} from "./ui";
import type { State, Site, Certificate, RecoveryDependency } from "./types";
import type { Policy, PolicySummary } from "./policy-page";
import type { Report } from "./dashboard";
import { defaultProtection } from "./dashboard";
import { APIError } from "./api-error";
import {
  classifyFailure,
  failureDetail,
  loadArray,
  logFailure,
  type FailureKind,
  UserError,
} from "./failure";
import {
  emptyProtectionTotals,
  protectionFixButtons,
  protectionLabels,
  protectionScopeList,
  protectionStates,
  protectionStatusBadge,
  protectionTotalsMarkup,
} from "./protection-status";
import { recoveryLabel } from "./config-backup";

type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  state: () => State;
  esc: (v: unknown) => string;
  openEditor: (title: string, html: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, f: (d: FormData) => Promise<void>) => void;
  notice: (m: string, e?: boolean) => void;
  refresh: () => Promise<void>;
  canManage: () => boolean;
};
type Tone = "neutral" | "info" | "success" | "warning" | "danger";
type Status = { label: string; tone: Tone; note: string };
type Issue = { title: string; note: string; action: string };
type FieldDeclaration = {
  path_prefix: string;
  location: string;
  field_name: string;
  content_type: string;
};
const link = (href: string, label: string) =>
  `<a class="application-link" href="${href}">${label}${icon("arrow")}</a>`;
const mode = (value?: string) =>
  value === "block" ? "Block" : value === "observe" ? "Observe" : "Off";
const effective = (parent?: string, child?: string) =>
  !parent || parent === "off" || !child || child === "off"
    ? "off"
    : parent === "observe"
      ? "observe"
      : child;
const modeBadge = (value?: string) =>
  badge(
    mode(value),
    value === "block" ? "success" : value === "observe" ? "info" : "neutral",
  );
const selectionCount = (s?: { object_ids: number[]; group_ids: number[] }) =>
  (s?.object_ids?.length || 0) + (s?.group_ids?.length || 0);
const recoveryDeps = (s: Site): RecoveryDependency[] =>
  s.recovery_dependencies || [];

function certificateStatus(site: Site, cert?: Certificate): Status {
  if (recoveryDeps(site).some((d) => d.kind === "certificate_key"))
    return {
      label: "TLS key missing",
      tone: "warning",
      note: "Certificate private key not restored",
    };
  if (site.certificate_id === null)
    return {
      label: "HTTP only",
      tone: "warning",
      note: "No TLS certificate assigned",
    };
  if (!cert)
    return {
      label: "Certificate unavailable",
      tone: "danger",
      note: "Review the certificate assignment",
    };
  const until = cert.not_after ? new Date(cert.not_after).getTime() : NaN;
  const from = cert.not_before ? new Date(cert.not_before).getTime() : NaN;
  if (cert.validity === "expired" || until <= Date.now())
    return { label: "Certificate expired", tone: "danger", note: cert.name };
  if (from > Date.now())
    return { label: "Not yet valid", tone: "warning", note: cert.name };
  if (cert.validity !== "valid" || !Number.isFinite(until))
    return { label: "Certificate not ready", tone: "warning", note: cert.name };
  const days = Math.ceil((until - Date.now()) / 86400000);
  return {
    label: days <= 14 ? "Expiring soon" : "TLS valid",
    tone: days <= 14 ? "warning" : "success",
    note: `Expires ${date(cert.not_after)}`,
  };
}

function components(policy: Policy) {
  const s = policy.spec,
    m = s.managed_signatures;
  const signatures = effective(s.mode, m?.set_id ? m.mode : "off");
  const community = s.community_mitigations;
  const communityCount = community?.enabled ? community.rules?.length || 0 : 0;
  const customCount = (s.groups || []).reduce(
    (n, g) => n + (g.rules || []).filter((r) => !community || !r.feed).length,
    0,
  );
  const network = s.network_access;
  const cidrs =
    (network?.block_cidrs?.length || 0) +
    selectionCount(network?.block_addresses);
  const exceptions =
    (m?.excluded_rule_ids?.length || 0) + (m?.scoped_exclusions?.length || 0);
  return [
    {
      label: "Request signatures",
      mode: signatures,
      note: m?.set_id
        ? `Paranoia ${m.paranoia_level} · threshold ${m.inbound_threshold}${exceptions ? ` · ${exceptions} exceptions` : ""}`
        : "No signature set selected",
    },
    {
      label: "Response inspection",
      mode: effective(signatures, m?.response_mode),
      note: "Subject to response type and inspection limits",
    },
    {
      label: "HTTP flood",
      mode: s.flood_enabled ? s.mode : "off",
      note: s.flood_enabled
        ? `${s.requests_per_second} req/s per client · ${s.burst} burst`
        : "Rate controls disabled",
    },
    {
      label: "Bot signals",
      mode: s.bot_enabled ? s.mode : "off",
      note: s.bot_challenge?.enabled
        ? "Selective verification configured"
        : "No browser challenge configured",
    },
    {
      label: "Community mitigations",
      mode: communityCount ? s.mode : "off",
      note: `${communityCount} pinned rules`,
    },
    {
      label: "Custom rule groups",
      mode: customCount ? s.mode : "off",
      note: `${customCount} rules · group paths and methods apply`,
    },
    {
      label: "CIDR blocking",
      mode: cidrs ? s.mode : "off",
      note: `${cidrs} ranges / address selections`,
    },
    {
      label: "Geo blocking",
      mode: effective(s.mode, network?.geo_mode),
      note: `${network?.countries?.length || 0} countries selected`,
    },
    {
      label: "Connection limits",
      mode: s.connection_limits?.enabled ? s.mode : "off",
      note: "Per application, policy and replica",
    },
  ];
}

export function makeApplications(c: Context) {
  let query = "",
    filter = "all",
    protectionFilter = "all";
  async function mount(view: HTMLElement, id?: number) {
    const state = c.state();
    let policies: Policy[] | null = null;
    let policiesFailure: FailureKind | null = null;
    const policiesResult = await loadArray("Assigned policy details", () =>
      c.api<Policy[]>("/policies"),
    );
    if (policiesResult.ok) policies = policiesResult.value;
    else policiesFailure = policiesResult.kind;
    if (!view.isConnected) return;
    const policyFor = (b: PolicySummary) =>
      policies?.find((p) => p.id === b.id && p.revision === b.revision);
    const bindings = (s: Site) =>
      [...(s.policies || [])].sort((a, b) => a.priority - b.priority);
    const certFor = (s: Site) =>
      state.certs.find((cert) => cert.id === s.certificate_id);
    const issues = (s: Site): Issue[] => {
      const result: Issue[] = [],
        tls = certificateStatus(s, certFor(s));
      if (s.recovery_pending)
        result.push({
          title: "Recovery pending",
          note: `Restored disabled. Missing: ${
            recoveryDeps(s)
              .map((d) => recoveryLabel(d.kind).toLowerCase())
              .join(", ") || "security dependency"
          }.`,
          action: button(
            "waive-recovery",
            "Review recovery",
            "secondary compact",
            s.id,
          ),
        });
      if (s.enabled && s.protection_status?.state === "unprotected")
        result.push({
          title: "Not protected",
          note:
            s.protection_status.reason ||
            "No client scope has active request inspection.",
          action: "",
        });
      if (
        (tls.tone === "warning" || tls.tone === "danger") &&
        !(s.recovery_pending && tls.label === "TLS key missing")
      )
        result.push({
          title: tls.label,
          note: tls.note,
          action: certFor(s)
            ? button(
                "view-cert",
                "Review certificate",
                "secondary compact",
                s.certificate_id!,
              )
            : button("edit-site", "Configure TLS", "secondary compact", s.id),
        });
      if (!s.protection_status)
        result.push({
          title: "Protection status unavailable",
          note: "Refresh to load the gateway's protection status.",
          action: button("refresh", "Retry", "secondary compact"),
        });
      if (s.upstream_problem)
        result.push({
          title: "Upstream problem",
          note: s.upstream_problem,
          action: button(
            "edit-site",
            "Review upstream",
            "secondary compact",
            s.id,
          ),
        });
      return result;
    };
    if (id !== undefined) {
      const site = state.sites.find((s) => s.id === id);
      if (!site) {
        view.innerHTML = `${link("#applications", "All applications")}<section class="empty-state"><h1>Application unavailable</h1><p>It may have been removed. Return to the application list to continue.</p></section>`;
        return;
      }
      let declarations: FieldDeclaration[] = [];
      let declarationsFailure: FailureKind | null = null;
      try {
        const current = await c.api<{
          revision: number;
          declarations: FieldDeclaration[] | null;
        }>(`/application-declarations/${id}`);
        declarations = current.declarations || [];
      } catch (error) {
        if (error instanceof APIError && error.status === 401) throw error;
        declarationsFailure = classifyFailure(error);
        logFailure("Field declarations", error);
      }
      if (!view.isConnected) return;
      const tls = certificateStatus(site, certFor(site)),
        attention = issues(site).filter((i) => i.title !== "Recovery pending"),
        assigned = bindings(site);
      const local = site.protection || defaultProtection;
      const exemptionCount =
        (local.flood_exempt_cidrs?.length || 0) +
        (local.bot_exempt_cidrs?.length || 0) +
        selectionCount(local.flood_exempt_addresses) +
        selectionCount(local.bot_exempt_addresses);
      const recovery = recoveryDeps(site);
      const recoveryPanel = site.recovery_pending
        ? `<section class="application-attention" aria-label="Recovery pending"><h2>Recovery pending</h2><p class="muted">Restore each item, then enable this application — or waive it to serve without it.</p>${recovery.map((dep) => `<div class="application-issue"><div><h3>${esc(recoveryLabel(dep.kind))}</h3><p>${esc(dep.detail)}</p><p class="muted">${esc(dep.action)}</p></div></div>`).join("")}<div class="application-issue"><div><p class="muted">Waiving is recorded in the audit log with your name and reason.</p></div>${button("waive-recovery", "Waive missing dependencies", "secondary compact", site.id)}</div></section>`
        : "";
      view.innerHTML =
        `<div class="application-back">${link("#applications", "All applications")}</div>` +
        heading(
          esc(site.name),
          site.hostnames.map(esc).join(" · "),
          button("refresh", `${icon("refresh")}Refresh`, "secondary") +
            button("edit-site", "Edit application", "primary", site.id),
        ) +
        `<div class="application-status-strip">${site.recovery_pending ? badge("Recovery pending", "warning") : ""}${badge(site.enabled ? "Routing enabled" : "Routing paused", site.enabled ? "info" : "neutral")}${protectionStatusBadge(site.protection_status)}${badge(tls.label, tls.tone)}${site.upstream_problem ? badge("Upstream problem", "danger") : ""}<span>${site.traffic_profile === "api" ? "API" : site.traffic_profile === "streaming" ? "SSE / streaming API" : "Website"}</span></div>
        <div id="application-activity-summary" class="application-activity-summary" role="status">Loading recorded traffic…</div>
        <nav class="application-sections" aria-label="Application sections"><button type="button" class="text-button" data-application-section="application-routing">Connection</button><button type="button" class="text-button" data-application-section="application-declarations">Field declarations</button><button type="button" class="text-button" data-application-section="application-protection">Protection</button><button type="button" class="text-button" data-application-section="application-traffic">Recent traffic</button></nav>
        ${recoveryPanel}
        ${site.recovery_pending ? "" : !site.enabled ? '<div class="notice">Routing is paused. The protection settings below are saved but this application is not accepting routed traffic.</div>' : ""}
        ${attention.length ? `<section class="application-attention" aria-label="Needs attention"><h2>Needs attention <span class="count">${attention.length}</span></h2>${attention.map((i) => `<div class="application-issue"><div><h3>${esc(i.title)}</h3><p>${esc(i.note)}</p></div>${i.action}</div>`).join("")}</section>` : ""}
        <section class="application-panel application-protection-summary" id="application-protection-summary"><div class="section-heading"><div><h2>Protection status</h2><p class="muted">${esc(site.protection_status?.reason || "Refresh to load protection status.")}</p></div>${protectionFixButtons(site.id, site.protection_status, c.canManage())}</div>${protectionScopeList(site.protection_status)}</section>
        <div class="application-detail-grid"><section class="application-panel" id="application-routing" tabindex="-1"><div class="section-heading"><h2>Routing &amp; TLS</h2>${button("edit-site", "Edit routing", "secondary compact", site.id)}</div><dl class="application-facts"><div><dt>Public domains</dt><dd>${site.hostnames.map(esc).join("<br>")}</dd></div><div><dt>Upstream</dt><dd class="domain">${esc(site.upstream)}</dd></div><div><dt>Certificate</dt><dd>${esc(certFor(site)?.name || "None assigned")}<small>${esc(tls.note)}</small></dd></div><div><dt>Application access</dt><dd>${site.access_required ? "Sign-in required" : "Public"}<small>${link(`#application-access?site_id=${site.id}`, "Configure access")}</small></dd></div><div><dt>HTTP behavior</dt><dd>${site.redirect_https ? "Redirect to HTTPS" : "HTTP allowed"}</dd></div></dl><p class="muted">Routing enabled describes saved configuration. Use Test upstream in Edit routing to check connectivity; it does not verify public DNS.</p></section>
        <section class="application-panel"><div class="section-heading"><h2>Client identity &amp; exemptions</h2>${button("edit-site", "Review settings", "secondary compact", site.id)}</div><dl class="application-facts"><div><dt>Client IP source</dt><dd>${local.trusted_proxies?.length || selectionCount(local.trusted_addresses) ? esc(local.client_ip_header || "x-forwarded-for") : "Direct connection peer"}</dd></div><div><dt>Trusted proxies</dt><dd>${local.trusted_proxies?.map(esc).join(", ") || "No inline ranges"}<small>${selectionCount(local.trusted_addresses)} address selections</small></dd></div><div><dt>Bot / flood exemptions</dt><dd>${exemptionCount ? `${exemptionCount} ranges / address selections` : "None configured"}</dd></div></dl><p class="muted">Exempt clients can bypass individual components. CIDR policy selection requires a reliable client identity.</p></section></div>
        <section class="application-panel" id="application-declarations" tabindex="-1"><div class="section-heading"><h2>Field declarations</h2>${button("edit-declarations", "Edit declarations", "secondary compact", site.id)}</div>${
          declarationsFailure
            ? `<div class="simple-empty" data-section-state="error" data-failure-kind="${declarationsFailure}" role="alert">Declarations could not be loaded. ${failureDetail(declarationsFailure)} <button type="button" class="secondary compact" data-action="refresh">Retry</button></div>`
            : declarations.length
              ? table(
                  ["Path prefix", "Location", "Field", "Content type"],
                  declarations.map((d) => [
                    `<code>${esc(d.path_prefix)}</code>`,
                    esc(d.location),
                    `<code>${esc(d.field_name)}</code>`,
                    esc(d.content_type),
                  ]),
                  `Field declarations for ${site.name}`,
                )
              : '<p class="muted">No fields declared. Applications that accept rich text, code, shell commands or SQL declare those fields here.</p>'
        }<p class="muted">Declared fields carry content whose type you know: rich text from editors, shell commands, SQL, source code, markdown or theme custom CSS. Each content type sets aside only its fixed rule families; every other rule still counts, and the waived hits stay logged. A theme custom CSS declaration also names the hosts its remote imports may load. The assigned policy decides whether declarations are honoured.</p></section>
        <section class="application-panel" id="application-protection" tabindex="-1"><div class="section-heading"><div><h2>Assigned policy details</h2><p class="muted">Effective component modes from saved policies. Smaller priorities match first; assignments sharing a scope stack and compose; Observe caps blocking.</p></div>${link("#policies", "Manage assignments")}</div>
        ${
          policies === null
            ? `<div class="simple-empty" data-section-state="error" data-failure-kind="${policiesFailure ?? "internal"}" role="alert">Protection could not be loaded. ${failureDetail(policiesFailure ?? "internal")} <button type="button" class="secondary compact" data-action="refresh">Retry</button></div>`
            : assigned.length
              ? assigned
                  .map((b) => {
                    const p = policyFor(b);
                    if (!p)
                      return `<div class="simple-empty">${esc(b.name)} changed while loading. Refresh for its current protection.</div>`;
                    const network = p.spec.network_access;
                    const allowCount =
                      (network?.allow_cidrs?.length || 0) +
                      selectionCount(network?.allow_addresses);
                    const shared = new Set(p.applications.map((a) => a.site_id))
                      .size;
                    const scopeKey = b.source_cidrs.join(",");
                    const stacked = bindings(site).filter(
                      (other) => other.source_cidrs.join(",") === scopeKey,
                    ).length;
                    return `<article class="application-policy"><div class="section-heading"><div><span class="application-eyebrow">${b.source_cidrs.length ? `Priority ${b.priority} · ${esc(b.source_cidrs.join(", "))}` : "Default · all other clients"}</span><h3>${esc(p.spec.name)} <span class="muted">v${p.revision}</span></h3></div>${button("edit-policy", "Edit policy", "secondary compact", p.id)}</div><div class="application-components">${components(
                      p,
                    )
                      .map(
                        (part) =>
                          `<div><span>${part.label}</span>${modeBadge(part.mode)}<small>${esc(part.note)}</small></div>`,
                      )
                      .join(
                        "",
                      )}</div>${allowCount ? `<p class="application-policy-note">${allowCount} allow ranges / address selections bypass ${network?.allow_scope === "all" ? "all WAF protection" : "Geo checks"} when this policy is active.</p>` : ""}${stacked > 1 ? `<p class="application-policy-note">Stacked: composes with ${stacked - 1} other polic${stacked === 2 ? "y" : "ies"} in this client scope — most protective settings win, exclusions union.</p>` : ""}<p class="application-policy-note">Shared by ${shared} application${shared === 1 ? "" : "s"}. Changes apply to every assignment. Body limits, scoped exceptions and request conditions still apply.</p></article>`;
                  })
                  .join("")
              : `<div class="application-local"><h3>Local application settings</h3><p>HTTP flood ${modeBadge(local.mode)} · Bot signals ${modeBadge(local.bot_mode)}</p><p>Managed signatures require an assigned policy. Standalone custom rules are managed in Rules.</p>${link("#rules", "Review standalone rules")}</div>`
        }</section>
        <section class="application-panel" id="application-traffic" tabindex="-1" aria-busy="true"><div class="loading">Loading this application's traffic…</div></section>
        <div class="application-footer"><span class="muted">Saved configuration · gateway version ${state.gateway.configuration_version}. Replica loading may take additional time.</span>${button("delete-site", "Delete application", "danger compact", site.id)}</div>`;
      view
        .querySelectorAll<HTMLButtonElement>("[data-application-section]")
        .forEach((button) => {
          button.addEventListener("click", () => {
            const section = view.querySelector<HTMLElement>(
              "#" + button.dataset.applicationSection,
            )!;
            section.scrollIntoView({ block: "start" });
            section.focus({ preventScroll: true });
          });
        });
      const activity = view.querySelector<HTMLElement>(
        "#application-activity-summary",
      )!;
      const target = view.querySelector<HTMLElement>("#application-traffic")!;
      try {
        const report = await c.api<Report>(
          `/dashboard?site_id=${id}&minutes=15`,
        );
        if (!target.isConnected) return;
        activity.textContent = `${report.totals.requests.toLocaleString()} requests recorded · ${report.totals.blocked.toLocaleString()} blocked · ${report.totals.flagged.toLocaleString()} flagged · last 15 minutes${report.dropped_logs ? " · counts may be incomplete" : ""}`;
        target.innerHTML = `<div class="section-heading"><div><h2>Recent traffic</h2><p class="muted">Last 15 minutes · ${esc(dateTime(report.at))}</p></div>${link(`#dashboard?site_id=${id}`, "Open traffic dashboard")}</div>
          ${report.dropped_logs ? '<div class="notice error">Some access logs were dropped. These counts may be incomplete.</div>' : ""}
          <div class="application-traffic-totals"><div><strong>${report.totals.requests.toLocaleString()}</strong><span>Requests</span></div><div><strong>${report.totals.blocked.toLocaleString()}</strong><span>Blocked</span></div><div><strong>${report.totals.flagged.toLocaleString()}</strong><span>Flagged</span></div></div>
          ${
            report.recent.length
              ? table(
                  ["Time", "Client / method", "Response", "Outcome", ""],
                  report.recent.map((event) => [
                    esc(dateTime(event.at)),
                    `${esc(event.peer)}<small>${esc(event.method)}</small>`,
                    `HTTP ${event.status}`,
                    badge(
                      event.blocked
                        ? "Blocked"
                        : event.signals.length
                          ? "Flagged · allowed"
                          : "Allowed",
                      event.blocked
                        ? "danger"
                        : event.signals.length
                          ? "warning"
                          : "neutral",
                    ),
                    button(
                      "request-details",
                      "View details",
                      "secondary compact",
                      event.id,
                    ),
                  ]),
                  "Application recent requests",
                )
              : `<div class="simple-empty"><h3>No requests recorded in this window</h3><p>Check client DNS, your listener ports and upstream connectivity, then send a request to this application's domain. An empty window does not establish whether it is reachable.</p>${button("edit-site", "Check routing", "secondary compact", id)}</div>`
          }`;
      } catch (error) {
        if (error instanceof APIError && error.status === 401) throw error;
        const trafficFailure = classifyFailure(error);
        logFailure("Recent traffic", error);
        if (activity.isConnected)
          activity.textContent =
            "Recorded traffic is unavailable. Refresh to try again.";
        if (target.isConnected)
          target.innerHTML = `<div data-section-state="error" data-failure-kind="${trafficFailure}" role="alert"><h2>Traffic unavailable</h2><p>Request data could not be loaded. ${failureDetail(trafficFailure)} Your saved settings are shown above.</p>${button("refresh", "Retry", "secondary")}</div>`;
      } finally {
        target.removeAttribute("aria-busy");
      }
      return;
    }

    const attentionCount = state.sites.filter((s) => issues(s).length).length;
    view.innerHTML =
      heading(
        "Applications",
        "See what is connected, how it is protected, and what needs your attention.",
        button("refresh", `${icon("refresh")}Refresh`, "secondary") +
          button("new-site", `${icon("plus")}Add application`),
      ) +
      `<div class="application-overview-stats"><div><strong>${state.sites.length}</strong><span>Applications</span></div><div><strong>${state.sites.filter((s) => s.enabled).length}</strong><span>Routing enabled</span></div><div><strong>${attentionCount}</strong><span>Need attention</span></div></div>` +
      `<div class="application-protection-totals"><span class="application-eyebrow">PROTECTION STATUS</span>${protectionTotalsMarkup(state.protection_totals || emptyProtectionTotals())}</div>` +
      (!state.sites.length
        ? `<section class="application-panel application-start"><span class="application-eyebrow">YOUR FIRST APPLICATION</span><h2>Connect it. Choose protection. Verify traffic.</h2><p>Bring your domain, upstream address and certificate together, then review what your application receives.</p><ol><li><strong>Prepare TLS</strong><p>Request a certificate or upload one you already have.</p>${button("issue", "Request certificate", "secondary")}${button("upload", "Upload PEM", "subtle")}</li><li><strong>Connect your application</strong><p>Set its domains and upstream, test the connection, and choose an initial policy. Review its mode before saving.</p>${button("new-site", "Add application", "primary")}</li><li><strong>Verify and tune</strong><p>Point client DNS at Aegis, send a request and inspect the result here. Observe records matches while allowing traffic.</p></li></ol></section>`
        : `<div class="application-list-region"><div class="application-toolbar"><label class="application-search">Find an application<input type="search" id="application-search" placeholder="Search names, domains or upstreams" value="${esc(query)}"></label><label>Show<select id="application-filter" aria-label="Filter applications"><option value="all">All applications</option><option value="attention">Needs attention</option><option value="paused">Routing paused</option></select></label><label>Protection<select id="protection-filter" aria-label="Filter by protection status"><option value="all">All protection states</option>${protectionStates.map((state) => `<option value="${state}">${protectionLabels[state]}</option>`).join("")}</select></label><span id="application-result-count" class="muted" role="status"></span><span id="application-clear-filter"></span></div><div id="application-list"></div></div>`) +
      `<p class="page-note">${icon("shield")}Routing and protection are separate. Open an application to review component modes, client scopes and exceptions.</p>`;
    if (!state.sites.length) return;
    const search = view.querySelector<HTMLInputElement>("#application-search")!;
    const select = view.querySelector<HTMLSelectElement>(
      "#application-filter",
    )!;
    const protectionSelect =
      view.querySelector<HTMLSelectElement>("#protection-filter")!;
    const initialProtection = new URLSearchParams(
      location.hash.split("?")[1] || "",
    ).get("protection");
    protectionFilter =
      initialProtection &&
      (protectionStates as string[]).includes(initialProtection)
        ? initialProtection
        : "all";
    select.value = filter;
    protectionSelect.value = protectionFilter;
    const syncProtectionURL = () => {
      const params = new URLSearchParams(location.hash.split("?")[1] || "");
      if (protectionFilter === "all") params.delete("protection");
      else params.set("protection", protectionFilter);
      history.replaceState(
        null,
        "",
        `#applications${params.size ? "?" + params : ""}`,
      );
    };
    const draw = () => {
      query = search.value;
      filter = select.value;
      const shown = state.sites.filter(
        (s) =>
          [s.name, ...s.hostnames, s.upstream]
            .join(" ")
            .toLowerCase()
            .includes(query.trim().toLowerCase()) &&
          (filter === "all" ||
            (filter === "paused" && !s.enabled) ||
            (filter === "attention" && issues(s).length)) &&
          (protectionFilter === "all" ||
            s.protection_status?.state === protectionFilter),
      );
      view.querySelector("#application-result-count")!.textContent =
        `${shown.length} of ${state.sites.length} applications`;
      view.querySelector("#application-clear-filter")!.innerHTML =
        protectionFilter === "all"
          ? ""
          : `<a class="text-button" href="#applications" id="clear-protection-filter">Clear filter</a>`;
      view
        .querySelector("#clear-protection-filter")
        ?.addEventListener("click", (event) => {
          event.preventDefault();
          protectionFilter = "all";
          protectionSelect.value = "all";
          syncProtectionURL();
          draw();
          protectionSelect.focus();
        });
      view.querySelector("#application-list")!.innerHTML = shown.length
        ? table(
            ["Application", "Routing & TLS", "Protection", "Attention", ""],
            shown.map((s) => {
              const tls = certificateStatus(s, certFor(s)),
                attention = issues(s);
              return [
                `<a class="application-name" href="#applications/${s.id}">${esc(s.name)}</a><small class="domain">${s.hostnames.map(esc).join(", ")}</small><small>${s.traffic_profile === "api" ? "API" : s.traffic_profile === "streaming" ? "SSE / streaming" : "Website"}</small>`,
                `${badge(s.enabled ? "Enabled" : "Paused", s.enabled ? "info" : "neutral")}<small>${badge(tls.label, tls.tone)}</small>${s.upstream_problem ? `<small>${badge("Upstream problem", "danger")}</small>` : ""}`,
                `<div class="application-protection-cell">${protectionStatusBadge(s.protection_status)}<small>${esc(s.protection_status?.reason || "Status unavailable")}</small>${protectionFixButtons(s.id, s.protection_status, c.canManage())}</div>`,
                attention.length
                  ? `<span class="application-attention-label">${esc(attention[0].title)}</span>${attention.length > 1 ? `<small>+${attention.length - 1} more to review</small>` : ""}`
                  : '<span class="muted">No attention items</span>',
                `<div class="row-actions">${link(`#applications/${s.id}`, "Open")}${button("edit-site", "Edit", "secondary compact", s.id)}</div>`,
              ];
            }),
            "Applications",
          )
        : '<div class="simple-empty"><h2>No applications match</h2><p>Try another search, clear the protection filter or choose All applications.</p></div>';
    };
    search.addEventListener("input", draw);
    select.addEventListener("change", draw);
    protectionSelect.addEventListener("change", () => {
      protectionFilter = protectionSelect.value;
      syncProtectionURL();
      draw();
    });
    draw();
  }
  async function declarationsForm(site: Site) {
    let current: { revision: number; declarations: FieldDeclaration[] | null };
    try {
      current = await c.api<{
        revision: number;
        declarations: FieldDeclaration[] | null;
      }>(`/application-declarations/${site.id}`);
    } catch (error) {
      if (error instanceof APIError && error.status === 401) throw error;
      c.notice("Field declarations could not be loaded.", true);
      return;
    }
    c.openEditor(
      `Field declarations · ${site.name}`,
      `<p class="form-intro">Declare the fields this application submits and the content type each one holds, scoped by URL path.</p><form id="declarations-form"><label class="field">Declarations (JSON)<textarea name="declarations" aria-label="Declarations (JSON)" rows="8">${esc(JSON.stringify(current.declarations || [], null, 2))}</textarea></label><small>Example: [{"path_prefix":"/kb/articles","location":"form","field_name":"body","content_type":"rich-text"}]. location is form, query or json; a json field nests by name ("post.content" matches {"post":{"content":…}}). content_type is rich-text (941100, 941160, 932235, 932370), markdown (CRS 930 and 932 plus 941100 and 941160), shell (CRS 930 and 932), code (CRS 930 and 932; XSS is not waived) or sql (CRS 942). Every other rule still counts, and waived hits stay logged. Maximum 32 entries. The assigned policy decides whether declarations are honoured.</small>${actions("Save declarations")}</form>`,
    );
    c.formHandler("declarations-form", async (f) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(String(f.get("declarations") || "[]"));
      } catch {
        throw new UserError("Declarations must be valid JSON.");
      }
      await c.api(`/application-declarations/${site.id}`, "PUT", {
        declarations: parsed,
        revision: current.revision,
      });
      c.closeEditor();
      await c.refresh();
      c.notice("Field declarations saved.");
    });
  }
  async function recoveryForm(site: Site) {
    const deps = recoveryDeps(site);
    if (!deps.length) {
      c.notice("This application has no recovery-pending dependencies.");
      return;
    }
    c.openEditor(
      `Recovery · ${site.name}`,
      `<p class="form-intro">Waiving a missing item lets this application serve traffic without it. Each waiver is recorded in the audit log with your name and reason.</p><form id="recovery-form">${deps.map((dep) => `<label class="check"><input type="checkbox" name="kind" value="${esc(dep.kind)}" checked><span><strong>${esc(recoveryLabel(dep.kind))}</strong> — ${esc(dep.action)}</span></label>`).join("")}<label class="field">Reason<input name="reason" required maxlength="500" placeholder="Why traffic may be served without it"></label><small>Waiving every item clears recovery; an application the bundle restored enabled starts routing. A waived certificate key turns off HTTPS redirect.</small>${actions("Record waiver")}</form>`,
    );
    c.formHandler("recovery-form", async (f) => {
      const kinds = f.getAll("kind").map(String);
      if (!kinds.length)
        throw new UserError("Select at least one item to waive.");
      await c.api(`/sites/${site.id}/recovery/waive`, "POST", {
        reason: String(f.get("reason") || ""),
        kinds,
      });
      c.closeEditor();
      await c.refresh();
      c.notice(
        "Waiver recorded. Changes reach replicas during their next configuration refresh.",
      );
    });
  }
  return { mount, declarationsForm, recoveryForm };
}
