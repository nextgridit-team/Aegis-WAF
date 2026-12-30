// Activity filters: the access and audit filter forms, the URL hash they read
// and write (#activity?site_id=2&blocked=true), and the saved-search query.
// Common filters sit in one visible row; the rest open on demand, and every
// active filter is shown as a chip that removes it (#470).
import type { Site } from "../types";
import { esc, icon } from "../ui";
import type { SavedSearch } from "./types";
import { viewBase } from "./views";

export type FilterKind = "site" | "decision" | "tier" | "datetime" | "text";
export type Filter = {
  key: string;
  label: string;
  kind: FilterKind;
  common?: boolean;
};

export const accessFilters: readonly Filter[] = [
  { key: "site_id", label: "Application", kind: "site", common: true },
  { key: "blocked", label: "Decision", kind: "decision", common: true },
  { key: "from", label: "From", kind: "datetime", common: true },
  { key: "to", label: "To", kind: "datetime", common: true },
  { key: "status", label: "Status", kind: "text" },
  { key: "client_ip", label: "Client IP / CIDR", kind: "text" },
  { key: "request_id", label: "Request ID", kind: "text" },
  { key: "host", label: "Host", kind: "text" },
  { key: "rule_id", label: "Rule ID", kind: "text" },
  { key: "policy_id", label: "Policy ID", kind: "text" },
  { key: "path_class", label: "Path class", kind: "text" },
  { key: "min_risk_tier", label: "Risk tier", kind: "tier" },
];
export const auditFilters: readonly Filter[] = [
  { key: "actor", label: "Actor", kind: "text", common: true },
  { key: "action", label: "Action", kind: "text", common: true },
  { key: "from", label: "From", kind: "datetime", common: true },
  { key: "to", label: "To", kind: "datetime", common: true },
];
const tierLabels: Record<string, string> = {
  log: "Elevated (log) or higher",
  challenge: "Challenge or higher",
  block: "Block or higher",
  long_block: "Long block",
};

// datetime-local values are local wall time; the API takes RFC3339 UTC.
export function toRFC3339(value: string): string {
  return value ? new Date(value).toISOString() : "";
}
export function toLocalInput(value: string): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function params(): URLSearchParams {
  return new URLSearchParams(location.hash.split("?")[1]);
}
export function filterValue(key: string): string {
  return (params().get(key) || "").trim();
}
export function buildQuery(
  filters: readonly { key: string }[],
  extra: Record<string, string> = {},
): string {
  const values = new URLSearchParams();
  for (const filter of filters) {
    const value = filterValue(filter.key);
    if (value) values.set(filter.key, value);
  }
  for (const [key, value] of Object.entries(extra))
    if (value) values.set(key, value);
  return values.toString();
}
function filterInput(filter: Filter, sites: Site[]): string {
  const value = filterValue(filter.key);
  if (filter.kind === "site")
    return `<label class="field">${filter.label}<select name="${filter.key}" aria-label="${filter.label}"><option value="">All applications</option>${sites.map((site) => `<option value="${site.id}" ${String(site.id) === value ? "selected" : ""}>${esc(site.name)}</option>`).join("")}</select></label>`;
  if (filter.kind === "decision")
    return `<label class="field">${filter.label}<select name="${filter.key}" aria-label="${filter.label}"><option value="">Allowed and blocked</option><option value="true" ${value === "true" ? "selected" : ""}>Blocked</option><option value="false" ${value === "false" ? "selected" : ""}>Allowed</option></select></label>`;
  if (filter.kind === "tier")
    return `<label class="field">${filter.label}<select name="${filter.key}" aria-label="${filter.label}"><option value="">Any risk tier</option>${Object.entries(
      tierLabels,
    )
      .map(
        ([tier, label]) =>
          `<option value="${tier}" ${value === tier ? "selected" : ""}>${label}</option>`,
      )
      .join("")}</select></label>`;
  if (filter.kind === "datetime")
    return `<label class="field">${filter.label}<input name="${filter.key}" type="datetime-local" value="${esc(toLocalInput(value))}"></label>`;
  return `<label class="field">${filter.label}<input name="${filter.key}" type="text" value="${esc(value)}" placeholder="${filter.key === "client_ip" ? "198.51.100.0/24" : ""}"></label>`;
}
// filterDisplay is one filter's value as the operator reads it: the
// application name, the decision wording or the local time.
function filterDisplay(filter: Filter, value: string, sites: Site[]): string {
  if (filter.kind === "site")
    return sites.find((site) => String(site.id) === value)?.name || value;
  if (filter.kind === "decision")
    return value === "true" ? "Blocked only" : "Allowed only";
  if (filter.kind === "tier") return tierLabels[value] || value;
  if (filter.kind === "datetime") return toLocalInput(value);
  return value;
}
// extraFiltersActive reports whether any filter in the on-demand panel is set,
// so the panel opens on load instead of hiding an applied filter.
export function extraFiltersActive(filters: readonly Filter[]): boolean {
  return filters.some((filter) => !filter.common && filterValue(filter.key));
}
export function filterForm(
  id: string,
  filters: readonly Filter[],
  sites: Site[],
  moreOpen = false,
): string {
  const common = filters.filter((filter) => filter.common);
  const extra = filters.filter((filter) => !filter.common);
  const morePanel = extra.length
    ? `<div class="filter-grid activity-more-filters" id="${id}-more"${moreOpen ? "" : " hidden"}>${extra.map((filter) => filterInput(filter, sites)).join("")}</div>`
    : "";
  const moreButton = extra.length
    ? `<button type="button" class="secondary" data-activity-action="toggle-filters" aria-expanded="${moreOpen}" aria-controls="${id}-more">More filters</button>`
    : "";
  return `<form id="${id}" class="filter-grid activity-filter-form">${common.map((filter) => filterInput(filter, sites)).join("")}${morePanel}<div class="filter-actions"><button type="submit" class="secondary">Apply filters</button><button type="button" class="secondary" data-activity-action="clear">Clear</button>${moreButton}</div></form>`;
}
// filterChips renders one removable chip per active filter, in the operator's
// own wording, so a filter set in the URL is visible and clears in one click.
export function filterChips(filters: readonly Filter[], sites: Site[]): string {
  const active = filters.filter((filter) => filterValue(filter.key));
  if (!active.length) return "";
  const chips = active
    .map((filter) => {
      const shown = filterDisplay(filter, filterValue(filter.key), sites);
      const text = `${esc(filter.label)}: ${esc(shown)}`;
      return `<button type="button" class="filter-chip" data-activity-action="remove-filter" data-filter="${filter.key}" aria-label="Remove filter ${text}">${text}${icon("close")}</button>`;
    })
    .join("");
  return `<div class="filter-chips" role="group" aria-label="Active filters">${chips}</div>`;
}
export function applyFilters(
  form: HTMLFormElement,
  keys: readonly string[],
  rerender: () => void,
): void {
  const data = new FormData(form);
  const values = new URLSearchParams();
  for (const key of keys) {
    const raw = String(data.get(key) || "").trim();
    if (!raw) continue;
    values.set(key, key === "from" || key === "to" ? toRFC3339(raw) : raw);
  }
  const next = viewBase() + (values.toString() ? `?${values}` : "");
  if (location.hash === "#" + next) rerender();
  else location.hash = next;
}
// removeFilterHash is the current view's address with one filter removed and
// every other active filter kept as it is.
export function removeFilterHash(key: string): string {
  const values = params();
  values.delete(key);
  const query = values.toString();
  return viewBase() + (query ? `?${query}` : "");
}

// Saved searches re-enter the stored filters into the URL hash: the same
// mechanism as the filter form, so applying is indistinguishable from
// typing the filters by hand and survives reload.
export function savedSearchQuery(search: SavedSearch): string {
  const values = new URLSearchParams();
  for (const filter of accessFilters) {
    const value = (search.filters[filter.key] || "").trim();
    if (value) values.set(filter.key, value);
  }
  return values.toString();
}
export function filterSummary(
  filters: Record<string, string>,
  sites: Site[],
): string {
  const parts: string[] = [];
  for (const filter of accessFilters) {
    const value = filters[filter.key];
    if (!value) continue;
    const shown = filterDisplay(filter, value, sites);
    parts.push(filter.key === "blocked" ? shown : `${filter.label}: ${shown}`);
  }
  return parts.join(" · ");
}
