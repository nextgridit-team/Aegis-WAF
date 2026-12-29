import {
  upstreamCheckMarkup,
  bindUpstreamCheck,
  readUpstreamTLS,
} from "./upstream-check";
import { makeApplicationAccess } from "./application-access";
import { makeActivityPage } from "./activity";
import { makeApplications } from "./applications";
import {
  countProtectionTotals,
  emptyProtectionTotals,
  protectionFixButtons,
  type ProtectionStatus,
  type ProtectionTotals,
} from "./protection-status";
import { installContextHelp } from "./context-help";
import { installFieldLayout } from "./field-layout";
import { botChallengeMarkup, readBotChallenge } from "./bot-challenge";
import { makeLivePage } from "./live-page";
import {
  makeAddressObjects,
  emptyInventory,
  type AddressInventory,
} from "./address-objects";
import { makeRequestDetails } from "./request-details";
import { certificateValidityLabel } from "./plain-labels";
import { installRowMenus } from "./row-menu";
import { installTableScrollCues } from "./table-scroll";
import { parseRoute, routeLabel, routeTitle, type AppRoute } from "./routes";
import { makeSignatureSetsUI } from "./signature-sets";
import type {
  Site,
  Certificate,
  Account,
  DNSCredential,
  Job,
  Gateway,
  State,
} from "./types";
import {
  esc,
  date,
  dateTime,
  icon,
  button,
  badge,
  field,
  check,
  actions,
  names,
  authority,
  table,
} from "./ui";
import { pageHeader } from "./page-header";
import { createDataStore, type ReadOptions } from "./data-store";
import { APIError, GatewayUnavailableError } from "./api-error";
import {
  classifyFailure,
  gatewayFallbackMarkup,
  isSessionEnded,
  loadingMarkup,
  logFailure,
  noticeText,
  pageFailureMarkup,
  signInDetail,
  signInTitle,
  UserError,
} from "./failure";
import { makeCertificateForms } from "./certificate-forms";
import { confirmDialog } from "./confirm-dialog";
import {
  makePoliciesPage,
  policySummary,
  type PolicySummary,
} from "./policy-page";
import { makeAlertsPage } from "./alerts";
import { makeSystemPage } from "./system";
import { makeCloudflarePage } from "./cloudflare";
import { makeAccountPage } from "./account";
import { makeAgentAccess } from "./agent-access";
import { makeProposalsPage } from "./proposals";
import { makeSuggestionsPage } from "./suggestions";
import {
  headerMarkup,
  bindHeaderEditor,
  readHeaders,
  type HeaderSettings,
} from "./headers";
import { protectionOptions, readProtectionOptions } from "./protection-options";
import { makeFeedsUI } from "./feeds";
import {
  makeDashboardUI,
  defaultProtection,
  type Protection,
} from "./dashboard";
import { themeControl, toggleTheme } from "./theme";
import {
  closeSidebarMenu,
  groupTabsMarkup,
  locationMarkup,
  sidebarMarkup,
  toggleSidebarMenu,
} from "./navigation";
import { makePolicyUI } from "./policies";
export {};
const root = document.querySelector<HTMLDivElement>("#app")!;
let addressInventory: AddressInventory = emptyInventory;
let state: State = {
  dns: [],
  protection_totals: emptyProtectionTotals(),
  sites: [],
  certs: [],
  accounts: [],
  jobs: [],
  gateway: {
    configuration_version: 0,
    database_available: false,
    propagation_seconds: 2,
    dropped_access_logs: 0,
    management_plaintext_non_loopback: false,
  },
};
let csrf = "",
  username = "",
  role = "",
  page = "dashboard",
  route: AppRoute = parseRoute(location.hash),
  epoch = 0,
  polling = false,
  lastSignature = "",
  returnFocus: HTMLElement | null = null,
  lastRoutedKey = "",
  navTimer = 0,
  lastClick: { el: HTMLElement; at: number } | null = null,
  refreshWaiters: (() => void)[] = [];
const newestJob = (id: number) =>
  state.jobs.find((j) => j.certificate_id === id);
const roleNames: Record<string, string> = {
  owner: "Owner",
  operator: "Operator",
  read_only: "Read-only",
};
let reachable: boolean | null = null;
let stateLoaded = false;
let gatewayDown = false;
const dataStore = createDataStore();
// Identity and setup state is never shared between views or kept past its
// answer: a cached /me would hide a session that ended on the server.
const uncachedReadPaths = new Set(["/setup", "/login/sso", "/me"]);
function noteReachability(ok: boolean) {
  reachable = ok;
  updateConnection();
}
async function request<T>(
  path: string,
  method = "GET",
  body?: unknown,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch("/api" + path, {
      method,
      credentials: "same-origin",
      signal: AbortSignal.timeout(
        (path === "/acme/accounts" || path === "/geolocation/update") &&
          method === "POST"
          ? 90000
          : path.startsWith("/rule-feeds/") && path.endsWith("/sync")
            ? 45000
            : 20000,
      ),
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "aegis-waf",
        "X-CSRF-Token": csrf,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (error) {
    noteReachability(false);
    throw new GatewayUnavailableError(error);
  }
  noteReachability(response.status < 500);
  let data: unknown;
  try {
    data = await response.json();
  } catch (error) {
    if (!response.ok)
      throw new APIError(
        "The request could not be completed.",
        response.status,
      );
    noteReachability(false);
    throw new GatewayUnavailableError(error);
  }
  const payload = (data ?? {}) as {
    error?: string;
    operator_message?: boolean;
  };
  if (!response.ok)
    throw new APIError(
      payload.error || "The request could not be completed.",
      response.status,
      payload.operator_message === true && Boolean(payload.error),
    );
  return data as T;
}
async function api<T>(
  path: string,
  method = "GET",
  body?: unknown,
  options: ReadOptions = {},
): Promise<T> {
  if (method !== "GET") {
    try {
      return await request<T>(path, method, body);
    } finally {
      // A mutation may change anything the views have read.
      dataStore.clear();
    }
  }
  if (uncachedReadPaths.has(path)) return request<T>(path);
  return dataStore.read(path, () => request<T>(path), options);
}
async function fetchState(options: ReadOptions = {}): Promise<State> {
  const read = <T>(path: string) => api<T>(path, "GET", undefined, options);
  const [siteResponse, certs, accounts, jobs, gateway, dns] = await Promise.all(
    [
      read<
        Site[] | { applications: Site[]; protection_totals: ProtectionTotals }
      >("/sites?include_totals=1"),
      read<Certificate[]>("/certificates"),
      read<Account[]>("/acme/accounts"),
      read<Job[]>("/acme/jobs"),
      read<Gateway>("/status"),
      read<DNSCredential[]>("/dns/credentials"),
    ],
  );
  let sites: Site[];
  let protection_totals: ProtectionTotals;
  if (Array.isArray(siteResponse)) {
    sites = siteResponse;
    protection_totals = countProtectionTotals(
      sites.map((site) => site.protection_status),
    );
  } else {
    sites = siteResponse.applications || [];
    protection_totals =
      siteResponse.protection_totals ||
      countProtectionTotals(sites.map((site) => site.protection_status));
  }
  try {
    addressInventory = await addressUI.load(options);
  } catch (error) {
    if (error instanceof APIError && error.status === 401) throw error;
    logFailure("Address inventory", error);
  }
  return { sites, protection_totals, certs, accounts, jobs, gateway, dns };
}
function notice(message: string, error: boolean | "warning" = false) {
  const area =
    document.querySelector<HTMLDivElement>("#editor[open] #form-message") ||
    document.querySelector<HTMLDivElement>("#view #route-message") ||
    document.querySelector<HTMLDivElement>("#message");
  if (area) {
    const isError = error === true;
    const isWarning = error === "warning";
    const cls = isError ? "error" : isWarning ? "warning" : "";
    const mark = isError ? icon("activity") : isWarning ? "" : icon("check");
    area.innerHTML = `<div class="notice ${cls}" role="${isError ? "alert" : "status"}">${mark}<span>${esc(message)}</span></div>`;
  }
}
function historyState(): Record<string, unknown> {
  return history.state && typeof history.state === "object"
    ? (history.state as Record<string, unknown>)
    : {};
}
function focusSelector(el: HTMLElement | null): string | null {
  if (!el || !el.isConnected) return null;
  if (el.dataset.requestRule)
    return `[data-request-rule="${CSS.escape(el.dataset.requestRule)}"]`;
  if (el.hasAttribute("data-request-policy")) return "[data-request-policy]";
  if (el.dataset.action) {
    let selector = `[data-action="${CSS.escape(el.dataset.action)}"]`;
    if (el.dataset.id) selector += `[data-id="${CSS.escape(el.dataset.id)}"]`;
    if (el.dataset.version)
      selector += `[data-version="${CSS.escape(el.dataset.version)}"]`;
    return selector;
  }
  if (el.id) return `#${CSS.escape(el.id)}`;
  return null;
}
function restoreFocus(selector: string) {
  let attempts = 0;
  const attempt = () => {
    let candidates: HTMLElement[] = [];
    try {
      candidates = Array.from(document.querySelectorAll<HTMLElement>(selector));
    } catch {
      return;
    }
    const target = candidates.find(
      (el) => el.isConnected && el.getClientRects().length > 0,
    );
    if (target) {
      target.focus({ preventScroll: true });
      return;
    }
    attempts++;
    if (attempts < 20 && document.activeElement === document.body)
      window.setTimeout(attempt, 100);
  };
  attempt();
}
// replaceView installs new view markup without dropping focus from a control
// that survives the repaint (same action and id). A background poll repaint
// can land after route focus restoration; removing the focused element moves
// focus to the body, and the return-focus state is already consumed by then.
function replaceView(view: HTMLElement, html: string) {
  const active = document.activeElement;
  const selector =
    active instanceof HTMLElement && view.contains(active)
      ? focusSelector(active)
      : null;
  view.innerHTML = html;
  if (!selector) return;
  let target: HTMLElement | undefined;
  try {
    target = Array.from(view.querySelectorAll<HTMLElement>(selector)).find(
      (el) => el.getClientRects().length > 0,
    );
  } catch {
    return;
  }
  target?.focus({ preventScroll: true });
}
function waitForRefresh(): Promise<void> {
  return new Promise((resolve) => refreshWaiters.push(resolve));
}
function boundedRefreshWait(): Promise<void> {
  return Promise.race([
    waitForRefresh(),
    new Promise<void>((resolve) => window.setTimeout(resolve, 5000)),
  ]);
}
function onLocationChange() {
  if (!username) return;
  clearTimeout(navTimer);
  navTimer = window.setTimeout(() => {
    if (username) void refresh();
  }, 0);
}
function navigate(hash: string, state?: unknown) {
  const target = hash.startsWith("#") ? hash : `#${hash}`;
  if (location.hash === target) {
    void refresh();
    return;
  }
  const clicked =
    lastClick && Date.now() - lastClick.at < 1500 ? lastClick.el : null;
  const trigger =
    clicked && clicked.isConnected
      ? clicked
      : (document.activeElement as HTMLElement | null);
  const selector = focusSelector(trigger);
  if (selector)
    history.replaceState({ ...historyState(), aegisReturnFocus: selector }, "");
  const extra =
    state && typeof state === "object"
      ? (state as Record<string, unknown>)
      : {};
  history.pushState(
    { ...extra, aegisFrom: location.hash || "#dashboard" },
    "",
    target,
  );
  void refresh();
}
function replaceRoute(hash: string, state?: unknown) {
  const target = hash.startsWith("#") ? hash : `#${hash}`;
  const extra =
    state && typeof state === "object"
      ? (state as Record<string, unknown>)
      : {};
  history.replaceState(extra, "", target);
  void refresh();
}
async function leaveRouted(fallback: string): Promise<void> {
  if (route.page !== "policy-editor" && route.page !== "requests") return;
  const state = historyState();
  const current = location.hash;
  if (typeof state.aegisFrom === "string" && state.aegisFrom) {
    const done = boundedRefreshWait();
    history.back();
    await done;
    if (
      location.hash === current &&
      (route.page === "policy-editor" || route.page === "requests")
    ) {
      const next = boundedRefreshWait();
      replaceRoute(fallback);
      await next;
    }
    return;
  }
  const done = boundedRefreshWait();
  replaceRoute(fallback);
  await done;
}
function back(fallback = "activity") {
  void leaveRouted(fallback);
}
function applyRouteFocus() {
  const state = historyState();
  const selector = state.aegisReturnFocus;
  if (typeof selector === "string") {
    const next = { ...state };
    delete next.aegisReturnFocus;
    history.replaceState(next, "");
    restoreFocus(selector);
    lastRoutedKey = route.raw;
    return;
  }
  if (route.page === "requests" || route.page === "policy-editor") {
    if (lastRoutedKey !== route.raw) {
      const view = document.getElementById("view");
      const active = document.activeElement;
      if (
        view &&
        (!active || active === document.body || !view.contains(active))
      ) {
        const heading = view.querySelector<HTMLElement>("h1");
        if (heading) {
          if (!heading.hasAttribute("tabindex")) heading.tabIndex = -1;
          heading.focus();
        }
      }
    }
  }
  lastRoutedKey = route.raw;
}
async function handleError(error: unknown) {
  if (error instanceof APIError && error.status === 401) {
    username = "";
    csrf = "";
    stateLoaded = false;
    dataStore.clear();
    epoch++;
    await start();
    notice("Your session ended. Sign in to continue.", true);
    return;
  }
  if (error instanceof UserError || error instanceof APIError) {
    notice(noticeText(error), true);
    return;
  }
  logFailure("Dashboard action", error);
  notice(noticeText(error), true);
}
function formHandler(id: string, submit: (data: FormData) => Promise<void>) {
  const form = document.getElementById(id) as HTMLFormElement;
  let busy = false;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (busy) return;
    busy = true;
    const submitButton = form.querySelector<HTMLButtonElement>(
      "button[type=submit]",
    )!;
    submitButton.disabled = true;
    submitButton.textContent = "Please wait…";
    form.setAttribute("aria-busy", "true");
    try {
      await submit(new FormData(form));
    } catch (error) {
      await handleError(error);
    } finally {
      busy = false;
      form.removeAttribute("aria-busy");
      submitButton.disabled = false;
      submitButton.textContent = submitButton.dataset.label || "Save";
    }
  });
}
function shell() {
  root.innerHTML = `<div class="app-shell"><aside class="sidebar" id="sidebar"><div class="sidebar-head"><a class="brand" href="#dashboard">${icon("shield")}<span>Aegis<span class="brand-suffix">WAF</span></span></a><button type="button" class="icon-button drawer-close" data-action="close-menu" aria-label="Close menu" title="Close menu">${icon("close")}</button></div>${sidebarMarkup(page, state.certs.length)}<div class="sidebar-footer"><div class="avatar">${esc(username.slice(0, 1).toUpperCase())}</div><div><strong>${esc(username)}</strong><small>${esc(roleNames[role] ?? "Administrator")}</small></div><button class="icon-button" data-action="logout" aria-label="Sign out" title="Sign out">${icon("logout")}</button></div></aside><button type="button" class="sidebar-scrim" data-action="close-menu" aria-hidden="true" tabindex="-1"></button><div class="workspace"><header class="topbar"><div class="topbar-lead"><button type="button" class="icon-button menu-button" data-action="toggle-menu" aria-controls="sidebar" aria-expanded="false" aria-label="Open menu" title="Open menu">${icon("menu")}</button>${locationMarkup(page)}</div><div class="header-tools"><a class="header-help" href="/help.html" target="_blank" rel="noopener noreferrer">Help &amp; glossary</a>${themeControl()}<div id="connection" class="connection${connectionLabel() !== "Gateway connected" ? " degraded" : ""}"><span></span>${connectionLabel()}</div></div></header><main id="content"><div id="message" aria-live="polite"></div>${groupTabsMarkup(page)}<div id="view" class="page-stack"><div class="loading">Loading workspace…</div></div></main><footer class="workspace-footer"><span>Aegis WAF · Self-hosted application gateway</span></footer></div></div><dialog id="editor" aria-labelledby="editor-title"></dialog>`;
  closeSidebarMenu();
  document.getElementById("editor")!.addEventListener("close", () => {
    if (returnFocus?.isConnected) returnFocus.focus();
  });
}
function onboarding() {
  const ready = state.certs.some((c) => c.validity === "valid"),
    connected = state.sites.some((s) => s.enabled && s.certificate_id !== null);
  if (ready && connected) return "";
  return `<section class="onboarding" aria-label="Getting started"><div class="onboarding-title">A secure connection in two steps<small>Start with a certificate. Then connect your application.</small></div><div class="setup-step ${ready ? "complete" : ""}"><span>${ready ? icon("check") : "1"}</span><div><strong>Get a certificate</strong><small>${ready ? "Your certificate is ready." : "Issue with ACME or upload a PEM."}</small></div></div><div class="step-divider"></div><div class="setup-step ${connected ? "complete" : ""}"><span>${connected ? icon("check") : "2"}</span><div><strong>Connect an application</strong><small>${connected ? "Your application is connected." : "Choose a domain and upstream."}</small></div></div></section>`;
}
function certStatus(c: Certificate) {
  const job = newestJob(c.id);
  if (c.validity === "valid") {
    const days = Math.ceil(
      (new Date(c.not_after!).getTime() - Date.now()) / 86400000,
    );
    return badge(
      days <= 14 ? "Expiring soon" : "Valid",
      days <= 14 ? "warning" : "success",
    );
  }
  if (job?.status === "retry") return badge("Needs attention", "danger");
  if (job?.status === "running") return badge("Issuing", "info");
  return badge(
    certificateValidityLabel(c.validity),
    c.validity === "pending" ? "info" : "danger",
  );
}
function certificateExpiry(c: Certificate): string {
  if (!c.not_after) return "";
  const remaining = new Date(c.not_after).getTime() - Date.now();
  if (c.validity === "expired" || remaining <= 0)
    return `Expired on ${date(c.not_after)}`;
  const days = Math.ceil(remaining / 86400000);
  return days <= 1 ? "Expires today" : `${days} days remaining`;
}
function renewalSourceLabel(c: Certificate) {
  if (c.renewal_source === "ca") return "CA suggestion";
  if (c.renewal_source === "manual") return "Manual window";
  return "Default window";
}
function certificateList() {
  if (!state.certs.length)
    return `<section class="empty-state"><div class="empty-icon">${icon("certificate")}</div><h2>Your first certificate starts here</h2><p>Request a certificate with automatic renewal,<br class="desktop-only"> or bring your own certificate and private key.</p><div class="empty-note">${icon("key")}Private keys stay encrypted and never leave the server.</div></section>`;
  return table(
    ["Certificate", "Status", "Expires", "Renewal", ""],
    state.certs.map((c) => {
      const job = newestJob(c.id);
      const connect =
        c.validity === "valid" && !c.assigned_sites.length
          ? { label: "Connect application", action: "connect", id: c.id }
          : null;
      const retry =
        job?.status === "retry"
          ? { label: "Retry", action: "retry", id: job.id }
          : null;
      const visible = connect || retry;
      const menu: {
        label: string;
        action: string;
        id: number;
        danger?: boolean;
      }[] = [{ label: "Details", action: "view-cert", id: c.id }];
      if (connect && visible !== connect) menu.unshift(connect);
      if (retry && visible !== retry) menu.unshift(retry);
      return {
        cells: [
          `<div class="resource"><span class="resource-icon">${icon("certificate")}</span><div><button class="text-button" data-action="view-cert" data-id="${c.id}">${esc(c.name)}</button><small class="domain">${c.domains.map(esc).join(", ")}</small>${c.assigned_sites.length ? `<small>${c.assigned_sites.length} connected ${c.assigned_sites.length === 1 ? "application" : "applications"}</small>` : ""}</div></div>`,
          `${certStatus(c)}${job?.status === "retry" ? `<small class="error-text">${esc(job.error)}</small>` : ""}`,
          `<span>${esc(date(c.not_after))}</span>${c.not_after ? `<small>${esc(certificateExpiry(c))}</small>` : ""}`,
          c.origin === "acme"
            ? `<span class="renewal">${icon("refresh")}Automatic</span><small>${c.renewal_due_at ? `Planned ${esc(date(c.renewal_due_at))} · ${renewalSourceLabel(c)}` : c.renew_before_days == null ? "Default window" : `${c.renew_before_days} days before expiry`}</small>`
            : "<span>Manual</span><small>Uploaded PEM</small>",
        ],
        actions: visible
          ? [{ ...visible, visible: true }, ...menu]
          : menu,
      };
    }),
    "Certificates",
  );
}
function jobsList() {
  if (!state.jobs.length) return "";
  return `<section class="section"><div class="section-heading"><div><h2>Issuance & renewal</h2><p>Live status from your certificate authority.</p></div><span class="live-caption"><span></span>Updates automatically</span></div><div class="job-list">${state.jobs
    .slice(0, 8)
    .map(
      (j) =>
        `<article class="job-row"><div class="job-icon ${j.status === "retry" ? "warning" : ""}">${icon(j.status === "succeeded" ? "check" : j.status === "retry" ? "activity" : "clock")}</div><div class="job-copy"><strong>${esc(j.name)}</strong><small>${j.status === "succeeded" ? "Certificate issued. Ready to connect to an application." : j.status === "queued" ? "Queued. The certificate worker will start shortly." : j.status === "running" ? "Your authority is validating domains and preparing the certificate." : esc(j.error)}</small>${j.status === "retry" ? `<small>Attempt ${j.attempts} · Next retry ${esc(dateTime(j.next_attempt))}</small>` : ""}</div>${badge(({ succeeded: "Issued", queued: "Queued", running: "In progress", retry: "Retry scheduled" } as Record<string, string>)[j.status] || j.status, j.status === "succeeded" ? "success" : j.status === "retry" ? "warning" : "info")}${j.status === "retry" ? button("retry", "Retry now", "secondary compact", j.id) : ""}</article>`,
    )
    .join("")}</div></section>`;
}
async function render() {
  const view = document.getElementById("view");
  if (!view) return;
  view.classList.toggle("applications-view", page === "applications");
  view.classList.toggle("policy-editor-view", page === "policy-editor");
  view.classList.toggle("request-view", page === "requests");
  document.title = `${routeTitle(route)} · Aegis WAF`;
  if (page === "requests") {
    const stamp = epoch;
    try {
      await requestDetails(view, route.requestID!);
    } catch (error) {
      if (stamp !== epoch) return;
      if (error instanceof APIError && error.status === 401) throw error;
      view.innerHTML = pageHeader({
        title: "Request unavailable",
        description: "This request could not be loaded.",
        secondary: ['<a class="text-button" href="#activity">Back to activity</a>'],
      });
      await handleError(error);
    }
  }
  if (page === "policy-editor") {
    const stamp = epoch;
    view.innerHTML = '<div class="loading">Loading policy editor…</div>';
    try {
      await policyPage.renderEditor(view, route.policyID ?? undefined, history.state);
    } catch (error) {
      if (stamp !== epoch) return;
      if (error instanceof APIError && error.status === 401) throw error;
      view.innerHTML = pageHeader({
        title: "Policy unavailable",
        description: "This policy could not be loaded.",
        secondary: ['<a class="text-button" href="#policies">Back to policies</a>'],
      });
      await handleError(error);
    }
  }
  if (page === "dashboard")
    await dashboardUI.mount(
      view,
      state.sites,
      new URLSearchParams(location.hash.split("?")[1]).get("site_id") ??
        undefined,
      state.gateway.management_plaintext_non_loopback,
      role !== "read_only",
      state.certs,
    );
  if (page === "applications") {
    await applicationsUI.mount(view, route.applicationID);
  }
  if (page === "policies") {
    const stamp = epoch;
    const html = await policyPage.render();
    if (stamp === epoch) replaceView(view, html);
  }
  if (page !== "live-map") livePageUI.stop();
  if (page === "live-map") await livePageUI.mount(view);
  if (page === "application-access") await applicationAccessPage.render(view);
  if (page === "ai") await aiPage.render(view);
  if (page === "cloudflare") await cloudflarePage.render(view);
  if (page === "proposals") await proposalsPage.render(view);
  if (page === "suggestions") await suggestionsPage.render(view);
  if (page === "system") await systemPage.render(view);
  if (page === "account") await accountPage.render(view);
  if (page === "alerts") await alertsPage.render(view);
  if (page === "address-objects") {
    const stamp = epoch;
    const html = await addressUI.render();
    if (stamp === epoch) replaceView(view, html);
  }
  if (page === "signature-sets") {
    const stamp = epoch;
    const html = await signatureSetsUI.render();
    if (stamp === epoch) replaceView(view, html);
  }
  if (page === "rule-feeds") {
    const stamp = epoch;
    const html = await feedsUI.render();
    if (stamp === epoch) replaceView(view, html);
  }
  if (page === "certificates")
    view.innerHTML =
      pageHeader({
        title: "Certificates",
        description: "Secure your domains. Let ACME take care of renewal.",
        secondary: [button("upload", `${icon("upload")}Upload PEM`, "secondary")],
        primary: button("issue", `${icon("plus")}Request certificate`),
      }) +
      onboarding() +
      `<section class="inventory"><div class="inventory-heading"><h2>Certificate inventory <span class="count">${state.certs.length}</span></h2><span class="muted">${state.certs.filter((c) => c.origin === "acme").length} automatically managed</span></div><div id="certificate-list">${certificateList()}</div></section><div id="job-list">${jobsList()}</div><div class="page-note">${icon("shield")}<span>Issue and renew TLS certificates for your applications. <a href="/help.html#acme" target="_blank" rel="noopener noreferrer">About certificate renewal</a></span></div>`;
  if (page === "authorities")
    view.innerHTML =
      pageHeader({
        title: "Certificate authorities",
        description: "Accounts used to request and renew your ACME certificates.",
        primary: button("new-account", `${icon("plus")}Add authority`),
      }) +
      (!state.accounts.length
        ? `<section class="empty-state"><div class="empty-icon">${icon("key")}</div><h2>Choose your certificate authority</h2><p>Connect to Let’s Encrypt or a custom ACME server.<br class="desktop-only"> You’ll review its terms before creating an account.</p>${button("new-account", "Set up ACME", "secondary")}</section>`
        : `<div class="authority-list">${state.accounts.map((a) => `<article class="authority-card"><span class="resource-icon">${icon("key")}</span><div><h2>${esc(authority(a))}</h2><p>${esc(a.email)}</p><span class="domain muted">${esc(a.directory)}</span><small>Terms accepted ${esc(date(a.tos_accepted_at))}</small></div>${badge(a.directory.includes("staging") ? "Test certificates" : "Registered", a.directory.includes("staging") ? "warning" : "success")}</article>`).join("")}</div>`) +
      `<div class="info-panel"><h3>Start with staging</h3><p>Use Let’s Encrypt staging to check DNS and HTTP-01 reachability. Switch to production for certificates trusted by browsers.</p></div><section class="section"><div class="section-heading"><div><h2>DNS providers</h2><p>Cloudflare DNS-01 verifies domains without inbound port 80.</p></div>${button("new-dns", "Connect Cloudflare", "secondary")}</div>${
        state.dns.length
          ? table(
              ["Name", "Provider", ""],
              state.dns.map((d) => ({
                cells: [esc(d.name), "Cloudflare"],
                actions: [
                  {
                    label: "Edit",
                    action: "edit-dns",
                    id: d.id,
                    visible: true,
                  },
                  {
                    label: "Delete",
                    action: "delete-dns",
                    id: d.id,
                    danger: true,
                  },
                ],
              })),
              "DNS providers",
            )
          : '<div class="simple-empty">Connect a scoped Cloudflare API token, then select DNS-01 when requesting a certificate.</div>'
      }</section>`;
  if (page === "activity") await activityPage.render(view, state.sites);
  if (page === "rules" || page === "traffic") {
    const stamp = epoch;
    view.innerHTML = '<div class="loading">Loading policy workspace…</div>';
    const html =
      page === "rules"
        ? await policyUI.renderRules()
        : await policyUI.renderTraffic();
    if (stamp !== epoch) return;
    replaceView(view, html);
  }
  updateConnection();
}
function connectionLabel() {
  if (gatewayDown || reachable === false) return "Gateway unreachable";
  if (reachable === null) return "Connecting…";
  if (!stateLoaded) return "Gateway connected";
  return state.gateway.database_available
    ? "Gateway connected"
    : "Database unavailable";
}
function updateConnection() {
  const el = document.getElementById("connection");
  if (!el) return;
  const label = connectionLabel();
  el.classList.toggle("degraded", label !== "Gateway connected");
  el.innerHTML = `<span></span>${label}`;
}
async function refresh() {
  route = parseRoute(location.hash);
  page = route.page;
  const stamp = ++epoch;
  shell();
  const view = document.getElementById("view");
  if (view) view.innerHTML = loadingMarkup(routeLabel(route), 4);
  try {
    // After an outage the retry must reach the gateway, not a cached answer.
    const next = await fetchState({
      fresh: gatewayDown || reachable === false,
    });
    if (stamp !== epoch || !username) return;
    state = next;
    stateLoaded = true;
    gatewayDown = false;
    lastSignature = JSON.stringify(next);
    await render();
    if (stamp !== epoch) return;
    applyRouteFocus();
  } catch (error) {
    if (stamp !== epoch) return;
    if (isSessionEnded(error)) {
      await handleError(error);
      return;
    }
    const kind = classifyFailure(error);
    logFailure(`Page "${page}"`, error);
    const target = document.getElementById("view");
    if (kind === "gateway") {
      reachable = false;
      gatewayDown = true;
      if (target) target.innerHTML = gatewayFallbackMarkup();
    } else if (target) {
      target.innerHTML = pageFailureMarkup(kind);
    }
    updateConnection();
  } finally {
    if (stamp === epoch) {
      const waiters = refreshWaiters;
      refreshWaiters = [];
      waiters.forEach((resolve) => resolve());
    }
  }
}
async function poll() {
  if (
    polling ||
    !username ||
    document.hidden ||
    (document.getElementById("editor") as HTMLDialogElement | null)?.open ||
    document.querySelector("[data-row-menu][aria-expanded='true']") ||
    page === "applications" ||
    page === "activity" ||
    page === "traffic" ||
    page === "live-map" ||
    page === "ai" ||
    page === "cloudflare" ||
    page === "system" ||
    page === "alerts" ||
    page === "suggestions" ||
    page === "requests" ||
    page === "policy-editor"
  )
    return;
  polling = true;
  const stamp = epoch;
  try {
    if (page === "dashboard") {
      await dashboardUI.update({ fresh: true });
      updateConnection();
      return;
    }
    const next = await fetchState({ fresh: true });
    if (
      stamp !== epoch ||
      !username ||
      (document.getElementById("editor") as HTMLDialogElement | null)?.open
    )
      return;
    state = next;
    const wasDown = gatewayDown;
    gatewayDown = false;
    updateConnection();
    const signature = JSON.stringify(next);
    if (
      wasDown ||
      signature !== lastSignature ||
      page === "rules" ||
      page === "rule-feeds" ||
      page === "signature-sets" ||
      page === "policies"
    ) {
      lastSignature = signature;
      const focus = document.activeElement as HTMLElement;
      const focusAction = focus?.dataset.action,
        focusID = focus?.dataset.id;
      await render();
      if (focusAction) {
        const target = document.querySelector<HTMLElement>(
          `[data-action="${CSS.escape(focusAction)}"]${focusID ? `[data-id="${CSS.escape(focusID)}"]` : ""}`,
        );
        target?.focus();
      }
    }
  } catch (error) {
    if (stamp !== epoch) return;
    if (error instanceof APIError && error.status === 401) {
      await handleError(error);
      return;
    }
    const kind = classifyFailure(error);
    if (kind === "gateway") reachable = false;
    else logFailure("Background refresh", error);
    updateConnection();
  } finally {
    polling = false;
  }
}
function openEditor(title: string, html: string, step = 0) {
  const dialog = document.getElementById("editor") as HTMLDialogElement;
  if (!dialog.open) returnFocus = document.activeElement as HTMLElement;
  dialog.innerHTML = `<div class="dialog-heading"><div>${step ? `<div class="step-label">STEP ${step} OF 2 · ${step === 1 ? "AUTHORITY" : "DOMAINS"}</div>` : ""}<h2 id="editor-title">${esc(title)}</h2></div><button class="icon-button" data-action="cancel" aria-label="Close dialog">${icon("close")}</button></div><div id="form-message" aria-live="polite"></div><div class="dialog-body">${html}</div>`;
  if (!dialog.open) dialog.showModal();
  dialog.querySelector<HTMLElement>("input,select,textarea")?.focus();
}
async function closeEditor() {
  const dialog = document.getElementById("editor") as HTMLDialogElement | null;
  if (dialog?.open) {
    dialog.close();
    return;
  }
  if (route.page === "policy-editor") {
    await leaveRouted("policies");
    return;
  }
  if (route.page === "requests") await leaveRouted("activity");
}
function siteProtectionMarkup(p: Protection, policies: PolicySummary[] = []) {
  const mode = (name: string, label: string, value: string) =>
    `<label class="field" for="site-${name}">${label}</label><select id="site-${name}" name="${name}">${["off", "observe", "block"].map((m) => `<option value="${m}" ${m === value ? "selected" : ""}>${m === "off" ? "Off" : m === "observe" ? "Observe · log and allow" : "Block · reject matching requests"}</option>`).join("")}</select>`;
  return `<div class="form-divider"></div><h3>Application protection</h3>${policySummary(policies, esc)}<div ${policies.length ? "hidden" : ""}><p class="muted">Choose protection for this application. Observe helps you check impact before blocking.</p>${mode("flood_mode", "HTTP flood protection", p.mode)}<div id="site-flood-rates" ${p.mode === "off" ? "hidden" : ""}>${field("client_rate", "Requests / second per client", String(p.requests_per_second), "number", 'required min="1" max="100000"')}${field("client_burst", "Client burst allowance", String(p.burst), "number", 'required min="1" max="1000000"')}${field("application_rate", "Requests / second per application", String(p.site_requests_per_second), "number", 'required min="1" max="1000000"')}${field("application_burst", "Application burst allowance", String(p.site_burst), "number", 'required min="1" max="2000000"')}<small>Rate budgets follow System rate-state settings: Local is per replica; Redis/Dragonfly is shared. Burst must be at least the configured requests per second.</small></div>${mode("bot_mode", "Anti-bot protection", p.bot_mode)}<small>Observe first and tune for your application; legitimate tools can look automated.</small>${botChallengeMarkup(p.bot_challenge)}</div><details class="advanced"><summary>Client identity, trusted proxies and bypass list</summary><div ${policies.length ? "hidden" : ""}>${check("empty_user_agent", "Flag requests without a User-Agent header", p.block_empty_user_agent)}</div>${protectionOptions(p, addressInventory)}</details>`;
}
async function siteForm(site?: Site, certificate?: Certificate) {
  const initialPolicies = site
    ? []
    : await api<
        {
          id: number;
          built_in?: boolean;
          built_in_key?: string;
          spec: { name: string; mode: string };
        }[]
      >("/policies");
  const defaultInitialPolicy =
    initialPolicies.find(
      (p) => p.built_in_key === "baseline-protection-observe",
    ) || initialPolicies.find((p) => p.built_in && p.spec.mode === "observe");
  const c = site
    ? state.certs.find((c) => c.id === site.certificate_id)
    : certificate;
  openEditor(
    site ? "Edit application" : "Connect an application",
    `<p class="form-intro">Choose the domain visitors will use and the address where your application runs.</p><form id="site-form">${site?.recovery_pending ? '<div class="notice">Recovery pending: restore the missing items or waive them in the application recovery checklist before enabling routing.</div>' : ""}${field("name", "Name", site?.name || c?.name || "", "text", 'required maxlength="120" placeholder="My application"')}${field("hostnames", "Domains", site?.hostnames.join(", ") || c?.domains.filter((h) => !h.includes("*")).join(", ") || "", "text", 'required placeholder="app.example.com"')}<small>Separate multiple domains with commas.</small>${field("upstream", "Upstream URL", site?.upstream || "", "url", 'required placeholder="http://192.168.1.20:3000"')}${upstreamCheckMarkup(site?.upstream_tls)}<label class="field" for="site-traffic-profile">Endpoint type</label><select id="site-traffic-profile" name="traffic_profile"><option value="web" ${!site?.traffic_profile || site.traffic_profile === "web" ? "selected" : ""}>Website · browser protection and optional CAPTCHA</option><option value="api" ${site?.traffic_profile === "api" ? "selected" : ""}>API · JSON denials, no browser CAPTCHA</option><option value="streaming" ${site?.traffic_profile === "streaming" ? "selected" : ""}>SSE / streaming API · immediate chunk forwarding</option></select><small>Website adds browser challenges; API and SSE return JSON denials; WebSocket client text messages are inspected in Observe and blocked on a match in Block; binary WebSocket and gRPC bodies are not inspected. <a href="/help.html#endpoint-type" target="_blank" rel="noopener noreferrer">Details</a></small><p class="muted">Streaming inspection windows and connection limits are configured in the assigned policy.${site && site.stream_window_bytes !== 8192 ? ` Legacy host window: ${(site.stream_window_bytes || 8192) / 1024} KiB, used only when the policy has no override.` : ""}</p><div class="form-divider"></div><label class="field" for="site-certificate">TLS certificate</label><select id="site-certificate" name="certificate_id"><option value="">HTTP only · no certificate</option>${state.certs
      .filter((v) => v.validity === "valid" || v.id === site?.certificate_id)
      .map(
        (v) =>
          `<option value="${v.id}" ${v.id === c?.id ? "selected" : ""}>${esc(v.name)} · ${esc(v.domains.join(", "))}${v.validity !== "valid" ? " (expired)" : ""}</option>`,
      )
      .join(
        "",
      )}</select>${check("redirect_https", "Redirect HTTP to HTTPS", site?.redirect_https ?? Boolean(c), c ? "" : "disabled")}${!site ? `<label class="field">Initial protection policy<select name="initial_policy_id" aria-label="Initial protection policy"><option value="0" ${defaultInitialPolicy ? "" : "selected"}>Local application settings · no policy assignment</option>${initialPolicies.map((p) => `<option value="${p.id}" ${p.id === defaultInitialPolicy?.id ? "selected" : ""}>${esc(p.spec.name)} · ${esc(p.spec.mode)}</option>`).join("")}</select></label><small>New applications start with Baseline protection (Observe), which records matches without blocking. Choose another policy or no policy before saving. Policy assignment replaces local bot/flood and standalone-rule activation. Manage later assignments in Policies.</small>` : ""}${siteProtectionMarkup(site?.protection || defaultProtection, site?.policies || [])}${headerMarkup(site?.headers)}<details class="advanced"><summary>Advanced settings</summary>${check("preserve_host", "Preserve the original Host header", site?.preserve_host ?? true)}${check("enabled", "Enable routing", site?.enabled ?? true)}<div class="form-divider"></div><label class="field" for="site-block-title">Visitor block page</label><small>Website visitors denied by a security policy see a small page carrying a request ID they can quote for support. Add optional contact details in plain text.</small>${field("block_title", "Page title", site?.block_title || "", "text", 'maxlength="80" placeholder="Access denied — example service"')}${field("block_contact", "Contact line", site?.block_contact || "", "text", 'maxlength="200" placeholder="security@example.com"')}${field("block_reference", "Reference line", site?.block_reference || "", "text", 'maxlength="80" placeholder="Reference to quote when contacting support"')}</details>${actions("Save application")}</form>`,
  );
  const select = document.getElementById(
    "site-certificate",
  ) as HTMLSelectElement;
  select.addEventListener("change", () => {
    const redirect = document.querySelector<HTMLInputElement>(
      "[name=redirect_https]",
    )!;
    redirect.disabled = !select.value;
    redirect.checked = Boolean(select.value);
  });
  document
    .getElementById("site-flood_mode")!
    .addEventListener("change", (e) => {
      document.getElementById("site-flood-rates")!.hidden =
        (e.target as HTMLSelectElement).value === "off";
    });
  bindHeaderEditor(document.getElementById("site-form") as HTMLFormElement);
  bindUpstreamCheck(
    document.getElementById("site-form") as HTMLFormElement,
    api,
  );
  formHandler("site-form", async (f) => {
    await api("/sites" + (site ? "/" + site.id : ""), site ? "PUT" : "POST", {
      ...(!site
        ? { initial_policy_id: Number(f.get("initial_policy_id")) || 0 }
        : {}),
      name: f.get("name"),
      hostnames: names(f.get("hostnames")),
      upstream: f.get("upstream"),
      upstream_tls: readUpstreamTLS(f),
      traffic_profile: f.get("traffic_profile"),
      stream_window_bytes: site?.stream_window_bytes || 8192,
      block_title: String(f.get("block_title") || ""),
      block_contact: String(f.get("block_contact") || ""),
      block_reference: String(f.get("block_reference") || ""),
      certificate_id: f.get("certificate_id")
        ? Number(f.get("certificate_id"))
        : null,
      redirect_https: f.has("redirect_https"),
      preserve_host: f.has("preserve_host"),
      enabled: f.has("enabled"),
      headers: readHeaders(
        document.getElementById("site-form") as HTMLFormElement,
      ),
      protection: {
        mode: String(f.get("flood_mode")),
        bot_mode: String(f.get("bot_mode")),
        bot_challenge: readBotChallenge(f),
        requests_per_second: Number(f.get("client_rate")),
        burst: Number(f.get("client_burst")),
        site_requests_per_second: Number(f.get("application_rate")),
        site_burst: Number(f.get("application_burst")),
        block_empty_user_agent: f.has("empty_user_agent"),
        ...readProtectionOptions(f),
      },
    });
    closeEditor();
    await refresh();
    notice(
      "Application saved. Changes reach replicas during their next configuration refresh.",
    );
  });
}
type FixPolicy = {
  id: number;
  revision: number;
  spec: { name: string; mode: string };
  applications: { site_id: number; source_cidrs: string[] }[];
};
async function protectionFix(
  siteID: number,
  fix: string,
  addresses: string[] | null,
) {
  const site = state.sites.find((s) => s.id === siteID);
  if (!site) return;
  let policies: FixPolicy[] = [];
  try {
    policies = await api<FixPolicy[]>("/policies");
  } catch {
    policies = [];
  }
  const revisions = policies.map((p) => ({ id: p.id, revision: p.revision }));
  const apply = async () => {
    await api(`/sites/${siteID}/protection/fix`, "POST", {
      action: fix,
      ...(addresses ? { addresses } : {}),
      revisions,
    });
    closeEditor();
    await refresh();
    notice(
      fix === "watch"
        ? "Started watching. The gateway now reports this application's protection status."
        : "Started blocking. The gateway now reports this application's protection status.",
    );
  };
  if (fix === "watch") {
    await apply();
    return;
  }
  const watching = (site.protection_status?.scopes || []).filter(
    (scope) => scope.level === "watching",
  );
  const scopedClients = watching
    .filter((scope) => scope.addresses.length)
    .map((scope) => scope.addresses.join(", "));
  const scopeText =
    watching.some((scope) => !scope.addresses.length) || !scopedClients.length
      ? "every client"
      : `clients in ${scopedClients.join(" and ")}`;
  const sharedNotes: string[] = [];
  for (const scope of watching) {
    for (const policy of scope.policies) {
      const full = policies.find((p) => p.id === policy.id);
      if (!full) continue;
      const others = full.applications
        .filter((a) => a.site_id !== siteID)
        .map(
          (a) =>
            state.sites.find((s) => s.id === a.site_id)?.name ||
            `Application ${a.site_id}`,
        );
      if (others.length && !sharedNotes.includes(policy.name)) {
        sharedNotes.push(
          `<p><strong>${esc(policy.name)} is shared.</strong> This application moves to a matching blocking policy; the shared policy is not switched to Block. Other applications: ${others.map(esc).join(", ")}.</p>`,
        );
      }
    }
  }
  openEditor(
    "Start blocking",
    `<p>This changes <strong>${esc(site.name)}</strong> only and starts blocking matching attacks for ${esc(scopeText)}. Real visitors may now be blocked.</p>${sharedNotes.join("")}<form id="protection-fix-form"><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Start blocking">Start blocking</button></div></form>`,
  );
  formHandler("protection-fix-form", apply);
}
root.addEventListener(
  "click",
  (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>(
      "button,a,tr[data-action]",
    );
    if (el) lastClick = { el, at: Date.now() };
  },
  true,
);
root.addEventListener("click", async (e) => {
  const clicked = e.target as HTMLElement;
  if (clicked.closest("a")) {
    closeSidebarMenu();
    return;
  }
  if (clicked.closest("button") && !clicked.closest("button[data-action]"))
    return;
  const b = clicked.closest<HTMLElement>("button[data-action], tr[data-action]");
  if (!b) return;
  const action = b.dataset.action,
    id = Number(b.dataset.id);
  try {
    if (await addressUI.handle(action, id)) return;
    if (await cloudflarePage.handle(action, id)) return;
    if (await policyPage.handle(action, id, b)) return;
    if (await signatureSetsUI.handle(action, b.dataset.id || "")) return;
    if (await feedsUI.handle(action, id)) return;
    if (await policyUI.handleAction(action, id, b.dataset.id)) return;
    switch (action) {
      case "live-map":
        location.hash = "live-map";
        break;
      case "request-details":
        navigate(`requests/${id}`);
        break;
      case "protection":
        await dashboardUI.protectionForm();
        break;
      case "geo-sync":
        await dashboardUI.geoSyncForm();
        break;
      case "geo-update":
        dashboardUI.geoForm();
        break;
      case "toggle-theme":
        toggleTheme();
        break;
      case "toggle-menu":
        toggleSidebarMenu();
        break;
      case "close-menu":
        closeSidebarMenu();
        break;
      case "new-dns":
        dnsCredentialForm();
        break;
      case "edit-dns":
        dnsCredentialForm(state.dns.find((d) => d.id === id));
        break;
      case "delete-dns": {
        const credential = state.dns.find((d) => d.id === id);
        if (!credential) break;
        const confirmed = await confirmDialog({
          title: "Delete Cloudflare credential",
          body: `<p>Delete <strong>${esc(credential.name)}</strong>? Certificates that renew through it need another DNS provider.</p>`,
          action: "Delete credential",
        });
        if (confirmed) {
          await api(`/dns/credentials/${id}`, "DELETE");
          await refresh();
          notice("Cloudflare credential deleted.");
        }
        break;
      }
      case "cancel":
        void closeEditor();
        break;
      case "logout":
        await api("/logout", "POST", {});
        username = "";
        csrf = "";
        epoch++;
        await start();
        break;
      case "refresh":
        // An explicit Refresh or Retry asks the gateway again, not the store.
        dataStore.clear();
        await refresh();
        break;
      case "issue":
        issueForm();
        break;
      case "new-account":
        accountForm();
        break;
      case "review-terms":
        await loadTerms(
          document.getElementById("issue-form") ? "issue-form" : "account-form",
        );
        break;
      case "new-site":
        await siteForm();
        break;
      case "edit-declarations": {
        const site = state.sites.find((s) => s.id === id);
        if (site) await applicationsUI.declarationsForm(site);
        break;
      }
      case "waive-recovery": {
        const site = state.sites.find((s) => s.id === id);
        if (site) await applicationsUI.recoveryForm(site);
        break;
      }
      case "edit-site":
        await siteForm(state.sites.find((s) => s.id === id));
        break;
      case "protection-fix": {
        const addresses = b.dataset.addresses
          ? (JSON.parse(decodeURIComponent(b.dataset.addresses)) as string[])
          : null;
        await protectionFix(id, b.dataset.fix || "watch", addresses);
        break;
      }
      case "connect": {
        const c = state.certs.find((c) => c.id === id);
        if (page !== "applications") {
          closeEditor();
          history.pushState(null, "", "#applications");
          await refresh();
        }
        await siteForm(undefined, c);
        break;
      }
      case "upload":
        uploadForm();
        break;
      case "replace":
        uploadForm(state.certs.find((c) => c.id === id));
        break;
      case "view-cert": {
        const c = state.certs.find((c) => c.id === id);
        if (c) certificateDetails(c);
        break;
      }
      case "renew-cert":
        if (b instanceof HTMLButtonElement) b.disabled = true;
        await api(`/certificates/${id}/renew`, "POST", {});
        closeEditor();
        await refresh();
        notice(
          "Renewal queued. Your current certificate remains active until a replacement is ready.",
        );
        break;
      case "retry":
        if (b instanceof HTMLButtonElement) b.disabled = true;
        await api(`/acme/jobs/${id}/retry`, "POST", {});
        closeEditor();
        await refresh();
        notice("Retry queued. Progress will update automatically.");
        break;
      case "delete-site":
      case "delete-cert": {
        const site = state.sites.find((s) => s.id === id);
        const cert = state.certs.find((c) => c.id === id);
        const confirmed = await confirmDialog(
          action === "delete-site"
            ? {
                title: "Delete application",
                body: `<p>Delete <strong>${esc(site?.name || `application #${id}`)}</strong> and stop routing its traffic?</p>`,
                action: "Delete application",
              }
            : {
                title: "Delete certificate",
                body: `<p>Delete <strong>${esc(cert?.name || `certificate #${id}`)}</strong>? Attached certificates must be disconnected first.</p>`,
                action: "Delete certificate",
              },
        );
        if (confirmed) {
          await api(
            `/${action === "delete-site" ? "sites" : "certificates"}/${id}`,
            "DELETE",
          );
          closeEditor();
          await refresh();
          notice(
            action === "delete-site"
              ? "Application deleted."
              : "Certificate deleted.",
          );
        }
        break;
      }
      case "reconnect":
        await start();
        break;
    }
  } catch (error) {
    await handleError(error);
  } finally {
    if (b instanceof HTMLButtonElement) b.disabled = false;
  }
});
const {
  uploadForm,
  dnsCredentialForm,
  accountForm,
  loadTerms,
  issueForm,
  certificateDetails,
} = makeCertificateForms({
  state: () => state,
  reloadState: async () => {
    state = await fetchState();
  },
  currentPage: () => page,
  handleError,
  api,
  openEditor,
  closeEditor,
  formHandler,
  refresh,
  notice,
  certStatus,
  newestJob,
});
const policyPage = makePoliciesPage({
  api,
  sites: () => state.sites,
  esc,
  table,
  openEditor,
  closeEditor,
  navigate,
  formHandler,
  refresh,
  notice,
  canManage: () => role !== "read_only",
  handleError,
});
const applicationsUI = makeApplications({
  api,
  state: () => state,
  esc,
  openEditor,
  closeEditor,
  formHandler,
  notice,
  refresh,
  canManage: () => role !== "read_only",
});
const requestDetails = makeRequestDetails({
  api,
  esc,
  table,
  openPolicy: policyPage.openCurrentPolicy,
  back,
  handleError,
});
const alertsPage = makeAlertsPage({
  api,
  formHandler,
  notice,
  handleError,
  openEditor,
  closeEditor,
});
const activityPage = makeActivityPage({
  api,
  handleError,
  canManage: () => role !== "read_only",
});
const applicationAccessPage = makeApplicationAccess({
  api,
  formHandler,
  notice,
  handleError,
  openEditor,
  closeEditor,
});
const systemPage = makeSystemPage({ api, formHandler, notice, handleError });
const cloudflarePage = makeCloudflarePage({
  api,
  formHandler,
  notice,
  handleError,
  openEditor,
  closeEditor,
  refresh,
  canManage: () => role !== "read_only",
});
const accountPage = makeAccountPage({
  api,
  formHandler,
  notice,
  handleError,
  signOut: () => void start(),
});
const aiPage = makeAgentAccess({
  api,
  notice,
  handleError,
  openEditor,
  formHandler,
  closeEditor,
});
const proposalsPage = makeProposalsPage({
  api,
  notice,
  handleError,
  openEditor,
  formHandler,
  closeEditor,
  canManage: () => role !== "read_only",
});
const suggestionsPage = makeSuggestionsPage({
  api,
  notice,
  handleError,
  openEditor,
  formHandler,
  closeEditor,
  canManage: () => role !== "read_only",
});
const signatureSetsUI = makeSignatureSetsUI({
  closeEditor,
  formHandler,
  api,
  esc,
  table,
  refresh,
  notice,
  openEditor,
  applyToPolicy: (set) => policyPage.applySignatureSet(set),
});
const feedsUI = makeFeedsUI({
  api,
  sites: () => state.sites,
  esc,
  table,
  openEditor,
  closeEditor,
  formHandler,
  refresh,
  notice,
});
const dashboardUI = makeDashboardUI({
  api,
  esc,
  table,
  openEditor,
  closeEditor,
  formHandler,
  notice,
  handleError,
});
window.addEventListener("hashchange", onLocationChange);
window.addEventListener("popstate", onLocationChange);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeSidebarMenu();
});
setInterval(() => void poll(), 4000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) void poll();
});
async function start() {
  root.innerHTML =
    '<main class="auth-loading">Connecting to your gateway…</main>';
  try {
    const setup = await api<{ setup_required: boolean }>("/setup");
    const sso = setup.setup_required
      ? { enabled: false }
      : await api<{ enabled: boolean }>("/login/sso");
    if (!setup.setup_required) {
      try {
        const me = await api<{
          username: string;
          csrf: string;
          role: string;
        }>("/me");
        username = me.username;
        role = me.role;
        csrf = me.csrf;
        await refresh();
        return;
      } catch (error) {
        if (!(error instanceof APIError) || error.status !== 401) throw error;
      }
    }
    document.title = setup.setup_required
      ? "Set up your gateway · Aegis WAF"
      : "Sign in · Aegis WAF";
    root.innerHTML = `<div class="auth-shell"><aside class="auth-story"><a href="#dashboard" class="brand">${icon("shield")}<span>Aegis<span class="brand-suffix">WAF</span></span></a><div><div class="eyebrow">YOUR APPLICATIONS. YOUR EDGE.</div><h2>A secure home for<br>every application.</h2><p>Manage your certificates.<br>Connect your domains.<br>Keep your infrastructure yours.</p></div><small>Self-hosted · Application gateway</small></aside><main class="auth-main" id="content"><div class="auth-theme">${themeControl()}</div><div class="auth-card"><span class="auth-symbol">${icon("shield")}</span><h1>${setup.setup_required ? "Set up your gateway" : "Welcome back"}</h1><p class="muted">${setup.setup_required ? "Create the administrator account for your Aegis workspace." : "Sign in to manage certificates and applications."}</p><div id="message" aria-live="polite"></div><form id="auth-form">${setup.setup_required ? field("secret", "Bootstrap secret", "", "text", 'required autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false"') : ""}${field("username", "Username", "", "text", 'required minlength="3" maxlength="64" autocomplete="username"')}${field("password", "Password", "", "password", `required ${setup.setup_required ? 'minlength="14" maxlength="72" autocomplete="new-password"' : 'autocomplete="current-password"'}`)}${setup.setup_required ? "<small>Use a unique password of 14–72 bytes. Your bootstrap secret comes from deployment setup.</small><small>A new installation starts with three cautious alert rules (blocked requests, certificates close to expiry, failed certificate renewals); without a destination, alerts only appear in the inbox and nobody is notified.</small>" : ""}<button class="primary auth-submit" type="submit" data-label="${setup.setup_required ? "Create administrator" : "Sign in"}">${setup.setup_required ? "Create administrator" : "Sign in"}${icon("arrow")}</button></form>${!setup.setup_required && sso.enabled ? `<button type="button" class="secondary auth-submit" id="sso-signin">Sign in with single sign-on</button>` : ""}${setup.setup_required ? "" : `<button type="button" class="text-button" id="recover-access">Recover access with a reset token</button>`}<div class="auth-footnote">${icon("key")}Your workspace. Your infrastructure.</div></div></main></div>`;
    formHandler("auth-form", async (f) => {
      if (setup.setup_required) {
        f.set("secret", String(f.get("secret") || "").trim());
        await api("/setup", "POST", Object.fromEntries(f));
        await start();
        notice("Administrator created. Sign in to get started.");
      } else {
        const out = await api<{
          mfa_required?: boolean;
          ticket?: string;
          username?: string;
          csrf?: string;
          role?: string;
        }>("/login", "POST", Object.fromEntries(f));
        if (out.mfa_required && out.ticket) {
          renderMFAStep(out.ticket);
          return;
        }
        username = out.username ?? "";
        role = out.role ?? "owner";
        csrf = out.csrf ?? "";
        await refresh();
      }
    });
    document
      .getElementById("recover-access")
      ?.addEventListener("click", renderRecover);
    document.getElementById("sso-signin")?.addEventListener("click", () => {
      window.location.assign("/api/login/sso/redirect");
    });
  } catch (error) {
    const kind = classifyFailure(error);
    if (kind === "gateway") {
      reachable = false;
      gatewayDown = true;
    } else logFailure("Sign-in", error);
    root.innerHTML = `<main id="content" class="auth-loading"><h1>${signInTitle(kind)}</h1><div id="message" aria-live="polite"></div><p>${signInDetail(kind)}</p>${button("reconnect", "Retry connection", "secondary")}</main>`;
    if (kind === "data") notice(noticeText(error), true);
  }
}
// The second factor step of administrator sign-in: the password was accepted
// but MFA is enrolled, so a ticket-bound code (or recovery code) completes it.
function renderMFAStep(ticket: string) {
  const card = document.querySelector<HTMLElement>(".auth-card");
  if (!card) return;
  card.innerHTML = `<span class="auth-symbol">${icon("shield")}</span><h1>Two-factor authentication</h1><p class="muted">Enter the current six-digit code from your authenticator app, or one of your unused recovery codes.</p><div id="message" aria-live="polite"></div><form id="mfa-form">${field("code", "Authenticator or recovery code", "", "text", 'required maxlength="16" autocomplete="one-time-code" inputmode="numeric" autofocus')}<button class="primary auth-submit" type="submit" data-label="Verify">Verify${icon("arrow")}</button></form><button type="button" class="text-button" id="mfa-cancel">Back to sign in</button>`;
  formHandler("mfa-form", async (f) => {
    const out = await api<{
      username: string;
      csrf: string;
      role: string;
    }>("/login/mfa", "POST", { ticket, code: f.get("code") });
    username = out.username;
    role = out.role;
    csrf = out.csrf;
    await refresh();
  });
  card
    .querySelector("#mfa-cancel")
    ?.addEventListener("click", () => void start());
}
// Password recovery with a host-minted reset token; there is no email or
// unauthenticated token creation path.
function renderRecover() {
  const card = document.querySelector<HTMLElement>(".auth-card");
  if (!card) return;
  card.innerHTML = `<span class="auth-symbol">${icon("key")}</span><h1>Recover access</h1><p class="muted">Paste the single-use reset token generated host-side by <code>aegis-waf reset-admin-password</code>, then choose a new password. Redemption revokes every session and clears MFA for that account.</p><div id="message" aria-live="polite"></div><form id="recover-form">${field("token", "Reset token", "", "text", 'required maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false"')}${field("new_password", "New password", "", "password", 'required minlength="14" maxlength="72" autocomplete="new-password"')}<button class="primary auth-submit" type="submit" data-label="Reset password">Reset password${icon("arrow")}</button></form><button type="button" class="text-button" id="recover-cancel">Back to sign in</button>`;
  formHandler("recover-form", async (f) => {
    await api("/reset-password", "POST", {
      token: f.get("token"),
      new_password: f.get("new_password"),
    });
    await start();
    notice("Password reset. Sign in with your new password.");
  });
  card
    .querySelector("#recover-cancel")
    ?.addEventListener("click", () => void start());
}
const policyUI = makePolicyUI({
  api,
  sites: () => state.sites,
  openEditor,
  closeEditor,
  formHandler,
  refresh,
  notice,
});
const livePageUI = makeLivePage({ api, sites: () => state.sites, handleError });
const addressUI = makeAddressObjects({
  api,
  openEditor,
  closeEditor,
  formHandler,
  refresh,
  notice,
});
installFieldLayout(root);
installContextHelp(root);
installRowMenus();
installTableScrollCues();
void start();
