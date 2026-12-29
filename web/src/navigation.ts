import { esc, icon } from "./ui";

export interface NavPage {
  id: string;
  label: string;
  icon: string;
}

export interface NavGroup {
  id: string;
  label: string;
  icon: string;
  pages: NavPage[];
}

// The task groups from the "Information architecture" table in
// docs/dashboard-redesign.md. Every existing address stays a page inside a
// group; Proposals sits with Access because it is part of reviewing what an
// agent may change, and Suggestions sits with Alerts because both ask for
// operator attention.
export const navGroups: NavGroup[] = [
  {
    id: "overview",
    label: "Overview",
    icon: "dashboard",
    pages: [{ id: "dashboard", label: "Dashboard", icon: "dashboard" }],
  },
  {
    id: "applications",
    label: "Applications",
    icon: "layers",
    pages: [
      { id: "applications", label: "Applications", icon: "layers" },
      { id: "cloudflare", label: "Cloudflare", icon: "cloud" },
    ],
  },
  {
    id: "investigate",
    label: "Investigate",
    icon: "activity",
    pages: [
      { id: "traffic", label: "Traffic", icon: "activity" },
      { id: "activity", label: "Audit & requests", icon: "history" },
    ],
  },
  {
    id: "policies",
    label: "Policies",
    icon: "book",
    pages: [
      { id: "policies", label: "Policies", icon: "book" },
      { id: "rules", label: "Rules", icon: "list" },
    ],
  },
  {
    id: "access",
    label: "Access",
    icon: "lock",
    pages: [
      { id: "address-objects", label: "Address objects", icon: "pin" },
      { id: "application-access", label: "Application access", icon: "lock" },
      { id: "ai", label: "Agent access", icon: "agent" },
      { id: "proposals", label: "Proposals", icon: "check" },
    ],
  },
  {
    id: "certificates",
    label: "Certificates",
    icon: "certificate",
    pages: [
      { id: "certificates", label: "Certificates", icon: "certificate" },
      { id: "authorities", label: "Certificate authorities", icon: "building" },
    ],
  },
  {
    id: "alerts",
    label: "Alerts",
    icon: "bell",
    pages: [
      { id: "alerts", label: "Alerts", icon: "bell" },
      { id: "suggestions", label: "Suggestions", icon: "globe" },
    ],
  },
  {
    id: "system",
    label: "System",
    icon: "settings",
    pages: [{ id: "system", label: "System", icon: "settings" }],
  },
  {
    id: "account",
    label: "Account",
    icon: "user",
    pages: [{ id: "account", label: "Account", icon: "user" }],
  },
];

// Secondary addresses whose page lives inside another page's workspace.
const nestedPages: Record<string, string> = {
  "rule-feeds": "rules",
  "signature-sets": "rules",
  requests: "activity",
  "policy-editor": "policies",
};
const extraLabels: Record<string, string> = {
  "rule-feeds": "Rules",
  "signature-sets": "Rules",
  "live-map": "Live traffic",
  requests: "Request details",
  "policy-editor": "Policy editor",
};

export function activePage(page: string): string {
  return nestedPages[page] ?? page;
}

export function pageLabel(page: string): string {
  if (extraLabels[page]) return extraLabels[page];
  const active = activePage(page);
  for (const group of navGroups)
    for (const entry of group.pages)
      if (entry.id === active) return entry.label;
  return "Dashboard";
}

export function currentGroup(page: string): NavGroup {
  const active = activePage(page);
  for (const group of navGroups)
    if (group.pages.some((entry) => entry.id === active)) return group;
  return navGroups[0];
}

function groupCurrent(page: string, group: NavGroup): string {
  if (group.id !== currentGroup(page).id) return "";
  if (activePage(page) === group.pages[0].id) return 'aria-current="page"';
  return 'aria-current="true"';
}

function pageCurrent(page: string, id: string): string {
  if (page === "live-map") return "";
  return activePage(page) === id ? 'aria-current="page"' : "";
}

export function sidebarMarkup(page: string, certCount: number): string {
  const groups = navGroups
    .map((group) => {
      const count =
        group.id === "certificates" && certCount
          ? `<span class="nav-count" aria-hidden="true">${certCount}</span>`
          : "";
      const pages = group.pages
        .map(
          (entry) =>
            `<a class="nav-page-link" href="#${entry.id}" ${pageCurrent(page, entry.id)}>${esc(entry.label)}</a>`,
        )
        .join("");
      const label =
        group.pages.length === 1 && group.pages[0].label === group.label
          ? ""
          : `<span class="nav-group-label">${esc(group.label)}</span>`;
      return `<div class="nav-group">${label}<a class="nav-group-link" href="#${group.pages[0].id}" ${groupCurrent(page, group)}>${icon(group.icon)}<span>${esc(group.label)}</span>${count}</a><div class="nav-group-pages">${pages}</div></div>`;
    })
    .join("");
  return `<nav aria-label="Main navigation">${groups}</nav>`;
}

export function groupTabsMarkup(page: string): string {
  if (page === "live-map") return "";
  const group = currentGroup(page);
  if (group.pages.length < 2) return "";
  const active = activePage(page);
  const tabs = group.pages
    .map(
      (entry) =>
        `<a href="#${entry.id}" ${entry.id === active ? 'aria-current="page"' : ""}>${esc(entry.label)}</a>`,
    )
    .join("");
  return `<nav class="workspace-tabs group-tabs" aria-label="${esc(group.label)} pages">${tabs}</nav>`;
}

export function locationMarkup(page: string): string {
  const label = pageLabel(page);
  const group = currentGroup(page);
  const prefix =
    group.label !== label
      ? `<span class="topbar-group">${esc(group.label)}</span><span class="breadcrumb">/</span>`
      : "";
  return `<span class="topbar-location">${prefix}<strong>${esc(label)}</strong></span>`;
}

export function setSidebarMenu(open: boolean) {
  document.body.classList.toggle("menu-open", open);
  const sidebar = document.getElementById("sidebar");
  const button = document.querySelector<HTMLButtonElement>(
    '[data-action="toggle-menu"]',
  );
  if (!sidebar || !button) return;
  const wasOpen = sidebar.classList.contains("open");
  sidebar.classList.toggle("open", open);
  button.setAttribute("aria-expanded", String(open));
  if (open && !wasOpen) {
    const first = Array.from(
      sidebar.querySelectorAll<HTMLElement>("nav a, nav button"),
    ).find(
      (el) =>
        el.getClientRects().length > 0 &&
        getComputedStyle(el).visibility !== "hidden",
    );
    first?.focus();
  } else if (!open && wasOpen && sidebar.contains(document.activeElement)) {
    button.focus();
  }
}

export function toggleSidebarMenu() {
  const sidebar = document.getElementById("sidebar");
  setSidebarMenu(!sidebar?.classList.contains("open"));
}

export function closeSidebarMenu() {
  setSidebarMenu(false);
}
