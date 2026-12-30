import { actorLabel, type AgentKeyName } from "./actor-name";
import { clientAddress } from "./response-status";
import { confirmDialog } from "./confirm-dialog";
import { managedSignatureSummary } from "./signature-sets";
import { auditActionLabel, ruleActionLabel, ruleResultLabel, exemptionLabel } from "./plain-labels";
import { button, dateTime, esc, requestCell, table } from "./ui";
import { pageHeader } from "./page-header";
import {
  drawSection,
  loadArray,
  loadSection,
  sectionFailure,
  type FailureKind,
} from "./failure";
import type { Access, Audit, Site } from "./types";
import { emptyState } from "./empty-state";

/* Activity: investigation history over access logs and the administrative
   audit trail. Filters live in the URL hash (#activity?site_id=2&blocked=true)
   so an investigation view survives reload and sharing; "Load more" follows
   the stable (at,id) cursor so new traffic never shifts the window. Saved
   searches persist the current request filters under a name, private to the
   signed-in administrator; applying one re-enters the filters into the URL
   hash, so the view is identical to typing them by hand. */
type Context = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  handleError: (error: unknown) => Promise<void>;
  canManage: () => boolean;
};
type AccessPage = { rows: Access[]; next_cursor: string };
type AuditPage = { rows: Audit[]; next_cursor: string };
type SavedSearch = {
  id: number;
  name: string;
  filters: Record<string, string>;
};
type PolicyName = { id: number; name: string };

const accessFilters = [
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
] as const;
const auditFilters = [
  { key: "actor", label: "Actor", kind: "text" },
  { key: "action", label: "Action", kind: "text" },
  { key: "from", label: "From", kind: "datetime" },
  { key: "to", label: "To", kind: "datetime" },
] as const;

// riskSignals renders the client-risk signals one access row carries: tier
// signals first (the column's headline), then the operational degradation
// notes. Non-risk signals stay in their own columns and exports.
const riskSignalLabels: Record<string, string> = {
  risk_elevated: "Elevated",
  risk_challenge: "Challenge tier",
  risk_block: "Block tier",
  risk_state_unavailable: "State unavailable",
  risk_capacity_exceeded: "Capacity exceeded",
};
function riskColumn(row: Access): string {
  const labels = (row.signals || [])
    .filter((signal) => signal.startsWith("risk_"))
    .map((signal) => riskSignalLabels[signal] || signal);
  return labels.length ? esc(labels.join(", ")) : "—";
}

// datetime-local values are local wall time; the API takes RFC3339 UTC.
function toRFC3339(value: string): string {
  return value ? new Date(value).toISOString() : "";
}
function toLocalInput(value: string): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function makeActivityPage(c: Context) {
  let accessRows: Access[] = [],
    auditRows: Audit[] = [],
    savedSearches: SavedSearch[] = [],
    renamingId = 0,
    accessCursor = "",
    auditCursor = "",
    serial = 0,
    sites: Site[] = [],
    agentKeys: AgentKeyName[] = [],
    policyNames: PolicyName[] = [],
    currentView: HTMLElement | null = null,
    auditFailure: FailureKind | null = null,
    accessFailure: FailureKind | null = null,
    searchesFailure: FailureKind | null = null;

  function params(): URLSearchParams {
    return new URLSearchParams(location.hash.split("?")[1]);
  }
  function filterValue(key: string): string {
    return (params().get(key) || "").trim();
  }
  function buildQuery(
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
  function filterInput(filter: {
    key: string;
    label: string;
    kind: string;
  }): string {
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
  function filterForm(
    id: string,
    filters: readonly { key: string; label: string; kind: string }[],
  ): string {
    return `<form id="${id}" class="filter-grid">${filters.map(filterInput).join("")}<div class="filter-actions"><button type="submit" class="secondary">Apply filters</button><button type="button" class="secondary" data-activity-action="clear">Clear</button></div></form>`;
  }
  function applyFilters(form: HTMLFormElement, keys: readonly string[]) {
    const data = new FormData(form);
    const values = new URLSearchParams();
    for (const key of keys) {
      const raw = String(data.get(key) || "").trim();
      if (!raw) continue;
      values.set(key, key === "from" || key === "to" ? toRFC3339(raw) : raw);
    }
    const next = "activity" + (values.toString() ? `?${values}` : "");
    if (location.hash === "#" + next) void render();
    else location.hash = next;
  }
  async function loadMore(page: "access" | "audit") {
    // Applying a filter re-enters the view from scratch (render() bumps
    // serial). If that happens while a Load-more request is in flight, the
    // response belongs to the superseded filter: appending its rows would
    // mix two datasets in one table, and storing its cursor would send the
    // next Load more into the previous filter's sequence. Drop it instead.
    const stamp = serial;
    try {
      if (page === "access") {
        const next = await c.api<AccessPage>(
          `/access-logs?${buildQuery(accessFilters, { cursor: accessCursor })}`,
        );
        if (stamp !== serial) return;
        accessRows = accessRows.concat(next.rows);
        accessCursor = next.next_cursor;
      } else {
        const next = await c.api<AuditPage>(
          `/audit?${buildQuery(auditFilters, { cursor: auditCursor })}`,
        );
        if (stamp !== serial) return;
        auditRows = auditRows.concat(next.rows);
        auditCursor = next.next_cursor;
      }
      paint();
    } catch (error) {
      await c.handleError(error);
    }
  }

  // auditResource links an audit row's policy resource to that policy's
  // history. Rows write the policy either as "policy:<id>" or as the bare
  // policy id for policy actions; anything else stays plain text.
  function auditResource(row: Audit): string {
    const raw = row.resource.trim();
    const named = /^policy:(\d+)\s*(.*)$/.exec(raw);
    const bare =
      !named && row.action.startsWith("policy.") && /^\d+$/.test(raw)
        ? [raw, ""]
        : null;
    if (!named && !bare) return esc(row.resource);
    const id = Number(named ? named[1] : bare![0]);
    const detail = (named ? named[2] : bare![1]).trim();
    const policy = policyNames.find((item) => item.id === id);
    const label = policy ? esc(policy.name) : `Policy ${id}`;
    const suffix = detail ? ` · ${esc(detail)}` : "";
    return `<a href="#policies?history=${id}" title="Open policy history">${label}${suffix} · history</a>`;
  }
  function auditMarkup(): string {
    if (auditFailure)
      return sectionFailure(auditFailure, "Administrative audit", "section");
    const filtered = auditFilters.some((filter) => filterValue(filter.key));
    return `<section class="section"><div class="section-heading"><h2>Administrative audit</h2><span class="muted">${auditRows.length} events${auditCursor ? " · more available" : ""}</span></div>${
      auditRows.length
        ? table(
            ["Time", "Administrator", "Action", "Resource"],
            auditRows.map((row) => [
              esc(dateTime(row.at)),
              actorLabel(row.actor, agentKeys),
              `<span title="${esc(row.action)}">${esc(auditActionLabel(row.action))}</span>`,
              auditResource(row),
            ]),
            "Administrative audit",
          )
        : emptyState({
            filtered,
            description: filtered
              ? "Adjust or clear the filters to see administrative events from a wider window."
              : "Administrative changes appear here as they are recorded.",
          })
    }${auditCursor ? activityButton("audit-load-more") : ""}</section>`;
  }
  function accessMarkup(): string {
    if (accessFailure)
      return sectionFailure(accessFailure, "Application requests", "section");
    const applied = buildQuery(accessFilters);
    const filtered = accessFilters.some((filter) => filterValue(filter.key));
    const exportBase = `/api/access-logs/export${applied ? "?" + applied : ""}`;
    const joiner = applied ? "&" : "?";
    return `<section class="section"><div class="section-heading"><h2>Application requests</h2><span class="muted">${accessRows.length} requests${accessCursor ? " · more available" : ""}</span></div>${
      accessRows.length
        ? table(
            [
              "Time",
              "Application / sender",
              "Request",
              "Rule outcomes",
              "Risk",
              { label: "Duration", align: "right" },
            ],
            accessRows.map((row) => ({
              cells: [
                esc(dateTime(row.at)),
                `${row.site_id}<div>${clientAddress(row.peer, row.client_objects)}</div>${row.policy_name ? `<small class="cell-detail">${esc(row.policy_name)} · v${row.policy_revision}</small>` : ""}${managedSignatureSummary(row.managed_signatures, esc)}`,
                `${requestCell(row.method, row.path_class)} · ${row.status}`,
                [
                  ...(row.rule_results || []).map(
                    (result) =>
                      `#${result.rule_id} · <span title="${esc(result.action)} · ${esc(result.result)}">${esc(ruleActionLabel(result.action))} · ${esc(ruleResultLabel(result.result))}</span>`,
                  ),
                  ...(row.protection_exemptions || []).map((value) =>
                    esc(exemptionLabel(value)),
                  ),
                ].join("<br>") || "—",
                riskColumn(row),
                `${row.duration_ms} ms`,
              ],
              open: { action: "request-details", id: row.id },
            })),
            "Application requests",
          )
        : emptyState({
            filtered,
            description: filtered
              ? "Adjust or clear the filters to see requests from a wider window."
              : "Recorded requests appear here as traffic reaches your applications.",
          })
    }${accessCursor ? activityButton("access-load-more") : ""}<p class="muted">Export the filtered window as <a href="${exportBase}${joiner}format=csv">CSV</a> or <a href="${exportBase}${joiner}format=json">JSON</a> — bounded to 10,000 rows; larger windows are rejected rather than truncated.</p></section>`;
  }
  function activityButton(name: string): string {
    return `<div class="load-more"><button type="button" class="secondary" data-activity-action="${name}">Load more</button></div>`;
  }

  // Saved searches re-enter the stored filters into the URL hash: the same
  // mechanism as the filter form, so applying is indistinguishable from
  // typing the filters by hand and survives reload.
  function savedSearchQuery(search: SavedSearch): string {
    const values = new URLSearchParams();
    for (const filter of accessFilters) {
      const value = (search.filters[filter.key] || "").trim();
      if (value) values.set(filter.key, value);
    }
    return values.toString();
  }
  function filterSummary(filters: Record<string, string>): string {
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
  function savedSearchesMarkup(): string {
    if (searchesFailure)
      return sectionFailure(searchesFailure, "Saved searches", "section");
    const rows = savedSearches.map((search) => {
      const actions = [
        {
          label: "Apply",
          attrs: { "data-activity-action": "saved-search-apply" },
          id: search.id,
          visible: true,
        },
        ...(c.canManage()
          ? [
              {
                label: "Rename",
                attrs: { "data-activity-action": "saved-search-rename" },
                id: search.id,
              },
              {
                label: "Delete",
                attrs: { "data-activity-action": "saved-search-delete" },
                id: search.id,
                danger: true,
              },
            ]
          : []),
      ];
      if (renamingId === search.id)
        return {
          cells: [
            `<form id="saved-search-rename" class="filter-grid"><label class="field">Name<input name="name" maxlength="120" value="${esc(search.name)}" aria-label="Saved search name" required></label><div class="filter-actions"><button type="submit" class="secondary">Save name</button><button type="button" class="secondary" data-activity-action="saved-search-rename-cancel">Cancel</button></div></form>`,
            "",
          ],
          actions: [],
        };
      return {
        cells: [
          esc(search.name),
          esc(filterSummary(search.filters)) || "All requests",
        ],
        actions,
      };
    });
    return `<section class="section"><div class="section-heading"><h2>Saved searches</h2><span class="muted">Private to your account · applies the request filters</span></div>${c.canManage() ? `<form id="saved-search-form" class="filter-grid"><label class="field">Name<input name="name" maxlength="120" placeholder="Blocked requests on checkout" required></label><div class="filter-actions"><button type="submit" class="secondary">Save current request filters</button></div></form>` : ""}${savedSearches.length ? table(["Name", "Filters", ""], rows, "Saved searches") : emptyState({ description: c.canManage() ? "Set request filters and save them under a name to reopen them later." : "Saved searches appear here when an administrator saves request filters." })}</section>`;
  }
  async function loadSavedSearches() {
    savedSearches = await c.api<SavedSearch[]>("/saved-searches");
    searchesFailure = null;
    renamingId = 0;
  }
  async function saveCurrentSearch(form: HTMLFormElement) {
    try {
      const data = new FormData(form);
      const name = String(data.get("name") || "").trim();
      if (!name) return;
      const filters: Record<string, string> = {};
      for (const filter of accessFilters) {
        const value = filterValue(filter.key);
        if (value) filters[filter.key] = value;
      }
      await c.api("/saved-searches", "POST", { name, filters });
      await loadSavedSearches();
      paint();
    } catch (error) {
      await c.handleError(error);
    }
  }
  async function renameSavedSearch(form: HTMLFormElement) {
    try {
      const data = new FormData(form);
      const name = String(data.get("name") || "").trim();
      if (!name || !renamingId) return;
      await c.api(`/saved-searches/${renamingId}`, "PUT", { name });
      await loadSavedSearches();
      paint();
    } catch (error) {
      await c.handleError(error);
    }
  }
  async function deleteSavedSearch(id: number) {
    try {
      await c.api(`/saved-searches/${id}`, "DELETE");
      await loadSavedSearches();
      paint();
    } catch (error) {
      await c.handleError(error);
    }
  }

  // viewMarkup composes the full activity view: filter forms, both tables and
  // the saved-search panel. paint() re-renders this same composition so a
  // mid-view refresh (load more, saved-search changes) never drops the filter
  // forms from the page.
  function viewMarkup(): string {
    return (
      pageHeader({
        title: "Audit & requests",
        description:
          "Administrative changes and requests to your applications, filtered by the investigation view.",
        refresh: true,
      }) +
      `<section class="section"><div class="section-heading"><h2>Administrative audit</h2><span class="muted">Filters</span></div>${filterForm("audit-filters", auditFilters)}</section>` +
      drawSection(
        "Administrative audit",
        auditRows,
        () => auditMarkup(),
        "section",
      ) +
      `<section class="section"><div class="section-heading"><h2>Application requests</h2><span class="muted">Filters</span></div>${filterForm("access-filters", accessFilters)}</section>` +
      drawSection(
        "Application requests",
        accessRows,
        () => accessMarkup(),
        "section",
      ) +
      drawSection(
        "Saved searches",
        savedSearches,
        () => savedSearchesMarkup(),
        "section",
      )
    );
  }
  function paint() {
    if (!currentView || !currentView.isConnected) return;
    currentView.innerHTML = viewMarkup();
    wire();
  }
  function wire() {
    const forms =
      document.querySelectorAll<HTMLFormElement>("form[id$=-filters]");
    forms.forEach((form) => {
      form.onsubmit = (event) => {
        event.preventDefault();
        const keys =
          form.id === "access-filters"
            ? accessFilters.map((filter) => filter.key)
            : auditFilters.map((filter) => filter.key);
        applyFilters(form, keys);
      };
    });
    if (currentView)
      currentView.onclick = async (event) => {
        const target = (event.target as HTMLElement).closest<HTMLButtonElement>(
          "[data-activity-action]",
        );
        if (!target) return;
        const action = target.dataset.activityAction;
        const id = Number(target.dataset.id);
        if (action === "clear") {
          if (location.hash === "#activity") void render();
          else location.hash = "activity";
        }
        if (action === "access-load-more" || action === "audit-load-more")
          void loadMore(action === "access-load-more" ? "access" : "audit");
        if (action === "saved-search-apply") {
          const search = savedSearches.find((s) => s.id === id);
          if (!search) return;
          const query = savedSearchQuery(search);
          const next = "activity" + (query ? `?${query}` : "");
          if (location.hash === "#" + next) void render();
          else location.hash = next;
        }
        if (action === "saved-search-rename") {
          renamingId = id;
          paint();
        }
        if (action === "saved-search-rename-cancel") {
          renamingId = 0;
          paint();
        }
        if (action === "saved-search-delete") {
          const search = savedSearches.find((s) => s.id === id);
          if (!search) return;
          const confirmed = await confirmDialog({
            title: "Delete saved search",
            body: `<p>Delete saved search <strong>${esc(search.name)}</strong>? Other saved searches and the request history stay as they are.</p>`,
            action: "Delete saved search",
          });
          if (confirmed) void deleteSavedSearch(id);
        }
      };
    const saveForm =
      document.querySelector<HTMLFormElement>("#saved-search-form");
    if (saveForm)
      saveForm.onsubmit = (event) => {
        event.preventDefault();
        void saveCurrentSearch(saveForm);
      };
    const renameForm = document.querySelector<HTMLFormElement>(
      "#saved-search-rename",
    );
    if (renameForm)
      renameForm.onsubmit = (event) => {
        event.preventDefault();
        void renameSavedSearch(renameForm);
      };
  }

  async function render(view?: HTMLElement, siteList?: Site[]) {
    if (view) currentView = view;
    if (siteList) sites = siteList;
    if (!currentView) return;
    const stamp = ++serial;
    const target = currentView;
    target.innerHTML =
      pageHeader({
        title: "Audit & requests",
        description:
          "Administrative changes and requests to your applications.",
        refresh: true,
      }) + '<div class="loading">Loading activity…</div>';
    try {
      const [
        auditResult,
        accessResult,
        searchesResult,
        keysResult,
        policiesResult,
      ] = await Promise.all([
        loadSection("Administrative audit", () =>
          c.api<AuditPage>(`/audit?${buildQuery(auditFilters)}`),
        ),
        loadSection("Application requests", () =>
          c.api<AccessPage>(`/access-logs?${buildQuery(accessFilters)}`),
        ),
        loadSection("Saved searches", () =>
          c.api<SavedSearch[]>("/saved-searches"),
        ),
        loadArray("Agent API keys", () =>
          c.api<AgentKeyName[]>("/agent-keys"),
        ),
        loadArray("Protection policies", () =>
          c.api<{ id: number; spec: { name: string } }[]>("/policies"),
        ),
      ]);
      if (stamp !== serial || !target.isConnected) return;
      auditFailure = auditResult.ok ? null : auditResult.kind;
      accessFailure = accessResult.ok ? null : accessResult.kind;
      searchesFailure = searchesResult.ok ? null : searchesResult.kind;
      auditRows = auditResult.ok ? auditResult.value.rows : [];
      auditCursor = auditResult.ok ? auditResult.value.next_cursor : "";
      accessRows = accessResult.ok ? accessResult.value.rows : [];
      accessCursor = accessResult.ok ? accessResult.value.next_cursor : "";
      savedSearches = searchesResult.ok ? searchesResult.value : [];
      agentKeys = keysResult.ok ? keysResult.value : [];
      policyNames = policiesResult.ok
        ? policiesResult.value.map((policy) => ({
            id: policy.id,
            name: policy.spec?.name || `Policy ${policy.id}`,
          }))
        : [];
      renamingId = 0;
      target.innerHTML = viewMarkup();
      wire();
    } catch (error) {
      await c.handleError(error);
    }
  }
  return { render };
}
