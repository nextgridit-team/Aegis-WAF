import type { AgentKeyName } from "./actor-name";
import { confirmDialog } from "./confirm-dialog";
import { esc } from "./ui";
import { pageHeader, viewTabs, type ViewTab } from "./page-header";
import { drawSection, loadArray, loadSection } from "./failure";
import type { Site } from "./types";
import {
  accessFilters,
  applyFilters,
  auditFilters,
  buildQuery,
  extraFiltersActive,
  filterChips,
  filterForm,
  removeFilterHash,
  savedSearchQuery,
  type Filter,
} from "./activity/filters";
import { accessMarkup } from "./activity/requests";
import { auditMarkup } from "./activity/audit";
import {
  deleteSavedSearch,
  renameSavedSearch,
  saveCurrentSearch,
  savedSearchesMarkup,
} from "./activity/saved-searches";
import { activityViews, viewBase, viewFromAddress } from "./activity/views";
import type {
  AccessPage,
  ActivityContext,
  ActivityState,
  AuditPage,
  SavedSearch,
} from "./activity/types";

/* Activity: investigation history over access logs and the administrative
   audit trail. The request search and the audit trail are two addressed
   views (#activity and #activity/audit) so each keeps its own filters, data
   and first screen. Filters live in the URL hash (#activity?site_id=2)
   so an investigation view survives reload and sharing; the common filters
   stay in one row, the rest open on demand, and active filters show as
   removable chips. "Load more" follows the stable (at,id) cursor so new
   traffic never shifts the window. Saved searches persist the current
   request filters under a name, private to the signed-in administrator;
   applying one re-enters the filters into the URL hash, so the view is
   identical to typing them by hand. */
export function makeActivityPage(c: ActivityContext) {
  const state: ActivityState = {
    accessRows: [],
    auditRows: [],
    savedSearches: [],
    renamingId: 0,
    accessCursor: "",
    auditCursor: "",
    sites: [],
    agentKeys: [],
    policyNames: [],
    auditFailure: null,
    accessFailure: null,
    searchesFailure: null,
    moreOpen: false,
  };
  let serial = 0;
  let currentView: HTMLElement | null = null;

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
          `/access-logs?${buildQuery(accessFilters, { cursor: state.accessCursor })}`,
        );
        if (stamp !== serial) return;
        state.accessRows = state.accessRows.concat(next.rows);
        state.accessCursor = next.next_cursor;
      } else {
        const next = await c.api<AuditPage>(
          `/audit?${buildQuery(auditFilters, { cursor: state.auditCursor })}`,
        );
        if (stamp !== serial) return;
        state.auditRows = state.auditRows.concat(next.rows);
        state.auditCursor = next.next_cursor;
      }
      paint();
    } catch (error) {
      await c.handleError(error);
    }
  }

  async function loadRequests(): Promise<void> {
    const [accessResult, searchesResult] = await Promise.all([
      loadSection("Application requests", () =>
        c.api<AccessPage>(`/access-logs?${buildQuery(accessFilters)}`),
      ),
      loadSection("Saved searches", () =>
        c.api<SavedSearch[]>("/saved-searches"),
      ),
    ]);
    state.accessFailure = accessResult.ok ? null : accessResult.kind;
    state.searchesFailure = searchesResult.ok ? null : searchesResult.kind;
    state.accessRows = accessResult.ok ? accessResult.value.rows : [];
    state.accessCursor = accessResult.ok ? accessResult.value.next_cursor : "";
    state.savedSearches = searchesResult.ok ? searchesResult.value : [];
  }

  async function loadAudit(): Promise<void> {
    const [auditResult, keysResult, policiesResult] = await Promise.all([
      loadSection("Administrative audit", () =>
        c.api<AuditPage>(`/audit?${buildQuery(auditFilters)}`),
      ),
      loadArray("Agent API keys", () => c.api<AgentKeyName[]>("/agent-keys")),
      loadArray("Protection policies", () =>
        c.api<{ id: number; spec: { name: string } }[]>("/policies"),
      ),
    ]);
    state.auditFailure = auditResult.ok ? null : auditResult.kind;
    state.auditRows = auditResult.ok ? auditResult.value.rows : [];
    state.auditCursor = auditResult.ok ? auditResult.value.next_cursor : "";
    state.agentKeys = keysResult.ok ? keysResult.value : [];
    state.policyNames = policiesResult.ok
      ? policiesResult.value.map((policy) => ({
          id: policy.id,
          name: policy.spec?.name || `Policy ${policy.id}`,
        }))
      : [];
  }

  function filterSection(
    id: string,
    label: string,
    filters: readonly Filter[],
  ): string {
    return `<section class="section activity-filters" aria-label="${label}">${filterForm(id, filters, state.sites, state.moreOpen)}${filterChips(filters, state.sites)}</section>`;
  }

  function requestsViewMarkup(): string {
    return (
      filterSection("access-filters", "Request filters", accessFilters) +
      drawSection(
        "Application requests",
        state.accessRows,
        () => accessMarkup(state),
        "section",
      ) +
      drawSection(
        "Saved searches",
        state.savedSearches,
        () => savedSearchesMarkup(state, c.canManage()),
        "section",
      )
    );
  }

  function auditViewMarkup(): string {
    return (
      filterSection("audit-filters", "Audit trail filters", auditFilters) +
      drawSection(
        "Administrative audit",
        state.auditRows,
        () => auditMarkup(state),
        "section",
      )
    );
  }

  // viewMarkup composes the active view: the shared header and addressed
  // tabs, then the request search or the audit trail. paint() re-renders this
  // same composition so a mid-view refresh (load more, saved-search changes)
  // never drops the filter forms from the page.
  function viewMarkup(): string {
    const view = viewFromAddress();
    const tabs: ViewTab[] = activityViews.map((item) => ({
      href: item.href,
      label: item.label,
      current: item.key === view,
    }));
    return (
      pageHeader({
        title: "Audit & requests",
        description:
          "Administrative changes and requests to your applications.",
        refresh: true,
      }) +
      viewTabs("Activity views", tabs) +
      (view === "audit" ? auditViewMarkup() : requestsViewMarkup())
    );
  }

  function paint() {
    if (!currentView || !currentView.isConnected) return;
    currentView.innerHTML = viewMarkup();
    wire();
  }

  function toggleFilters(button: HTMLButtonElement) {
    const panel = document.getElementById(
      button.getAttribute("aria-controls") || "",
    );
    if (!panel) return;
    state.moreOpen = panel.hidden;
    panel.hidden = !panel.hidden;
    button.setAttribute("aria-expanded", String(state.moreOpen));
  }

  async function savedSearchAction(action: string, id: number): Promise<void> {
    if (action === "saved-search-apply") {
      const search = state.savedSearches.find((s) => s.id === id);
      if (!search) return;
      const query = savedSearchQuery(search);
      const next = "activity" + (query ? `?${query}` : "");
      if (location.hash === "#" + next) void render();
      else location.hash = next;
    }
    if (action === "saved-search-rename") {
      state.renamingId = id;
      paint();
    }
    if (action === "saved-search-rename-cancel") {
      state.renamingId = 0;
      paint();
    }
    if (action === "saved-search-delete") {
      const search = state.savedSearches.find((s) => s.id === id);
      if (!search) return;
      const confirmed = await confirmDialog({
        title: "Delete saved search",
        body: `<p>Delete saved search <strong>${esc(search.name)}</strong>? Other saved searches and the request history stay as they are.</p>`,
        action: "Delete saved search",
      });
      if (confirmed) void deleteSavedSearch(c, state, id, paint);
    }
  }

  async function handleAction(target: HTMLButtonElement): Promise<void> {
    const action = target.dataset.activityAction || "";
    const id = Number(target.dataset.id);
    if (action === "clear") {
      const base = viewBase();
      if (location.hash === "#" + base) void render();
      else location.hash = base;
    }
    if (action === "remove-filter") {
      const next = removeFilterHash(target.dataset.filter || "");
      if (location.hash === "#" + next) void render();
      else location.hash = next;
    }
    if (action === "toggle-filters") toggleFilters(target);
    if (action === "access-load-more" || action === "audit-load-more")
      void loadMore(action === "access-load-more" ? "access" : "audit");
    if (action.startsWith("saved-search-")) await savedSearchAction(action, id);
  }

  function wireFilters() {
    const forms =
      document.querySelectorAll<HTMLFormElement>("form[id$=-filters]");
    forms.forEach((form) => {
      form.onsubmit = (event) => {
        event.preventDefault();
        const keys =
          form.id === "access-filters"
            ? accessFilters.map((filter) => filter.key)
            : auditFilters.map((filter) => filter.key);
        applyFilters(form, keys, () => void render());
      };
    });
  }

  function wireSavedSearches() {
    const saveForm =
      document.querySelector<HTMLFormElement>("#saved-search-form");
    if (saveForm)
      saveForm.onsubmit = (event) => {
        event.preventDefault();
        void saveCurrentSearch(c, state, saveForm, paint);
      };
    const renameForm = document.querySelector<HTMLFormElement>(
      "#saved-search-rename",
    );
    if (renameForm)
      renameForm.onsubmit = (event) => {
        event.preventDefault();
        void renameSavedSearch(c, state, renameForm, paint);
      };
  }

  function wire() {
    wireFilters();
    if (currentView)
      currentView.onclick = (event) => {
        const target = (event.target as HTMLElement).closest<HTMLButtonElement>(
          "[data-activity-action]",
        );
        if (!target) return;
        void handleAction(target);
      };
    wireSavedSearches();
  }

  async function render(view?: HTMLElement, siteList?: Site[]) {
    if (view) currentView = view;
    if (siteList) state.sites = siteList;
    if (!currentView) return;
    const stamp = ++serial;
    const target = currentView;
    const tab = viewFromAddress();
    const filters = tab === "audit" ? auditFilters : accessFilters;
    target.innerHTML =
      pageHeader({
        title: "Audit & requests",
        description:
          "Administrative changes and requests to your applications.",
        refresh: true,
      }) + '<div class="loading">Loading activity…</div>';
    try {
      if (tab === "audit") await loadAudit();
      else await loadRequests();
      if (stamp !== serial || !target.isConnected) return;
      state.renamingId = 0;
      state.moreOpen = extraFiltersActive(filters);
      target.innerHTML = viewMarkup();
      wire();
    } catch (error) {
      await c.handleError(error);
    }
  }
  return { render };
}
