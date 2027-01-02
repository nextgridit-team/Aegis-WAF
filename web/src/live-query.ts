// One filter set for the whole Live page. The same values build the summary
// and event-tail queries, the active chips and the incident shortcuts.
import type { LiveSummary } from "./live-types";
import { joinNames } from "./live-format";

export type LiveFilters = {
  src: string;
  app: string;
  kind: string;
  ip: string;
  rule: string;
  res: string;
};
export type LiveFilterState = {
  filters: LiveFilters;
  q: string;
  range: number;
};

export const EMPTY_FILTERS: LiveFilters = {
  src: "",
  app: "",
  kind: "",
  ip: "",
  rule: "",
  res: "",
};
export const SUMMARY_PARTS =
  "incidents,applications,sources,top,groups";

export function hasFilter(state: LiveFilterState): boolean {
  return (
    !!state.q.trim() ||
    Object.values(state.filters).some((value) => value !== "")
  );
}

export function filterParams(
  state: LiveFilterState,
  forSummary: boolean,
): URLSearchParams {
  const query = new URLSearchParams();
  if (forSummary) {
    query.set("minutes", String(state.range));
    query.set("parts", SUMMARY_PARTS);
  }
  appendLiveFilters(query, state);
  return query;
}

// attackerParams builds the query of the attacker view: the same window and
// filters as the summary, without the summary-only parts parameter.
export function attackerParams(state: LiveFilterState): URLSearchParams {
  const query = new URLSearchParams();
  query.set("minutes", String(state.range));
  appendLiveFilters(query, state);
  return query;
}

function appendLiveFilters(query: URLSearchParams, state: LiveFilterState): void {
  const f = state.filters;
  if (f.src === "LAN") query.set("source", "lan");
  else if (f.src) query.set("country", f.src);
  if (f.app !== "") query.set("site_id", f.app);
  if (f.kind) query.set("kind", f.kind);
  if (f.ip) query.set("client_ip", f.ip);
  if (f.rule) query.set("rule_id", f.rule);
  if (f.res) query.set("result", f.res);
  if (state.q.trim()) query.set("q", state.q.trim());
}

export type Chip = { key: string; text: string; remove: string };

export function filterChips(
  state: LiveFilterState,
  summary: LiveSummary | null,
): Chip[] {
  const chips: Chip[] = [];
  const f = state.filters;
  if (f.src === "LAN") chips.push({ key: "src", text: "From: Your network", remove: "src" });
  else if (f.src) {
    const country =
      summary?.sources.countries.find((c) => c.country === f.src)?.name ||
      summary?.top.countries.find((c) => c.country === f.src)?.name ||
      f.src;
    chips.push({ key: "src", text: `From: ${country}`, remove: "src" });
  }
  if (f.app !== "") {
    const id = Number(f.app);
    const name =
      summary?.applications.items.find((a) => a.site_id === id)?.name ||
      summary?.applications.idle.find((a) => a.site_id === id)?.name ||
      (id === 0 ? "No matching application" : `Application ${f.app}`);
    chips.push({ key: "app", text: `App: ${name}`, remove: "app" });
  }
  if (f.kind) {
    const name =
      summary?.top.kinds.find((k) => k.kind === f.kind)?.name || f.kind;
    chips.push({ key: "kind", text: `Kind: ${name}`, remove: "kind" });
  }
  if (f.ip) chips.push({ key: "ip", text: `Address: ${f.ip}`, remove: "ip" });
  if (f.rule)
    chips.push({ key: "rule", text: `Rule: ${f.rule}`, remove: "rule" });
  if (f.res) {
    const label = { blocked: "Blocked", allowed: "Allowed", observed: "Watched only" }[f.res] || f.res;
    chips.push({ key: "res", text: `Result: ${label}`, remove: "res" });
  }
  if (state.q.trim())
    chips.push({ key: "q", text: `Search: ${state.q.trim()}`, remove: "q" });
  return chips;
}

export function incidentShortcut(kind: string, lan: boolean): LiveFilters {
  return {
    ...EMPTY_FILTERS,
    kind,
    src: lan ? "LAN" : "",
  };
}

export function appNameList(names: string[]): string {
  return names.length ? joinNames(names) : "";
}
