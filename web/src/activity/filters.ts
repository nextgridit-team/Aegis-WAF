// Activity filters: the access and audit filter forms, the URL hash they read
// and write (#activity?site_id=2&blocked=true), and the saved-search query.
import type { Site } from "../types";
import { esc } from "../ui";
import type { SavedSearch } from "./types";

export type FilterKind = "site" | "decision" | "tier" | "datetime" | "text";
export type Filter = { key: string; label: string; kind: FilterKind };

export const accessFilters: readonly Filter[] = [
  { key: "site_id", label: "Application", kind: "site" },
  { key: "blocked", label: "Decision", kind: "decision" },
  { key: "status", label: "Status", kind: "text" },
  { key: "client_ip", label: "Client IP / CIDR", kind: "text" },
  { key: "request_id", label: "Request ID", kind: "text" },
  { key: "host", label: "Host", kind: "text" },
  { key: "rule_id", label: "Rule ID", kind: "text" },
  { key: "policy_id", label: "Policy ID", kind: "text" },
  { key: "path_class", label: "Path class", kind: "text" },
  { key: "min_risk_tier", label: "Risk tier", kind: "tier" },
  { key: "from", label: "From", kind: "datetime" },
  { key: "to", label: "To", kind: "datetime" },
];
export const auditFilters: readonly Filter[] = [
  { key: "actor", label: "Actor", kind: "text" },
  { key: "action", label: "Action", kind: "text" },
  { key: "from", label: "From", kind: "datetime" },
  { key: "to", label: "To", kind: "datetime" },
];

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
    return `<label class="field">${filter.label}<select name="${filter.key}" aria-label="${filter.label}"><option value="">Any risk tier</option>${["log", "challenge", "block", "long_block"].map((tier) => `<option value="${tier}" ${value === tier ? "selected" : ""}>${tier === "log" ? "Elevated (log) or higher" : tier === "challenge" ? "Challenge or higher" : tier === "block" ? "Block or higher" : "Long block"}</option>`).join("")}</select></label>`;
  if (filter.kind === "datetime")
    return `<label class="field">${filter.label}<input name="${filter.key}" type="datetime-local" value="${esc(toLocalInput(value))}"></label>`;
  return `<label class="field">${filter.label}<input name="${filter.key}" type="text" value="${esc(value)}" placeholder="${filter.key === "client_ip" ? "198.51.100.0/24" : ""}"></label>`;
}
export function filterForm(
  id: string,
  filters: readonly Filter[],
  sites: Site[],
): string {
  return `<form id="${id}" class="filter-grid">${filters.map((filter) => filterInput(filter, sites)).join("")}<div class="filter-actions"><button type="submit" class="secondary">Apply filters</button><button type="button" class="secondary" data-activity-action="clear">Clear</button></div></form>`;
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
  const next = "activity" + (values.toString() ? `?${values}` : "");
  if (location.hash === "#" + next) rerender();
  else location.hash = next;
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
    if (filter.kind === "site") {
      const site = sites.find((s) => String(s.id) === value);
      parts.push(`${filter.label}: ${site ? site.name : value}`);
    } else if (filter.key === "blocked") {
      parts.push(value === "true" ? "Blocked only" : "Allowed only");
    } else if (filter.kind === "datetime") {
      parts.push(`${filter.label}: ${toLocalInput(value)}`);
    } else {
      parts.push(`${filter.label}: ${value}`);
    }
  }
  return parts.join(" · ");
}
