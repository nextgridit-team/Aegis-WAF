import type { AgentKeyName } from "./actor-name";
import { confirmDialog } from "./confirm-dialog";
import { esc } from "./ui";
import { pageHeader } from "./page-header";
import { drawSection, loadArray, loadSection } from "./failure";
import type { Site } from "./types";
import {
  accessFilters,
  applyFilters,
  auditFilters,
  buildQuery,
  filterForm,
  savedSearchQuery,
} from "./activity/filters";
import { accessMarkup } from "./activity/requests";
import { auditMarkup } from "./activity/audit";
import {
  deleteSavedSearch,
  renameSavedSearch,
  saveCurrentSearch,
  savedSearchesMarkup,
} from "./activity/saved-searches";
import type {
  AccessPage,
  ActivityContext,
  ActivityState,
  AuditPage,
  SavedSearch,
} from "./activity/types";

/* Activity: investigation history over access logs and the administrative
   audit trail. Filters live in the URL hash (#activity?site_id=2&blocked=true)
   so an investigation view survives reload and sharing; "Load more" follows
   the stable (at,id) cursor so new traffic never shifts the window. Saved
   searches persist the current request filters under a name, private to the
   signed-in administrator; applying one re-enters the filters into the URL
   hash, so the view is identical to typing them by hand. */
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
      `<section class="section"><div class="section-heading"><h2>Administrative audit</h2><span class="muted">Filters</span></div>${filterForm("audit-filters", auditFilters, state.sites)}</section>` +
      drawSection(
        "Administrative audit",
        state.auditRows,
        () => auditMarkup(state),
        "section",
      ) +
      `<section class="section"><div class="section-heading"><h2>Application requests</h2><span class="muted">Filters</span></div>${filterForm("access-filters", accessFilters, state.sites)}</section>` +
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
        applyFilters(form, keys, () => void render());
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
      };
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

  async function render(view?: HTMLElement, siteList?: Site[]) {
    if (view) currentView = view;
    if (siteList) state.sites = siteList;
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
        loadArray("Agent API keys", () => c.api<AgentKeyName[]>("/agent-keys")),
        loadArray("Protection policies", () =>
          c.api<{ id: number; spec: { name: string } }[]>("/policies"),
        ),
      ]);
      if (stamp !== serial || !target.isConnected) return;
      state.auditFailure = auditResult.ok ? null : auditResult.kind;
      state.accessFailure = accessResult.ok ? null : accessResult.kind;
      state.searchesFailure = searchesResult.ok ? null : searchesResult.kind;
      state.auditRows = auditResult.ok ? auditResult.value.rows : [];
      state.auditCursor = auditResult.ok ? auditResult.value.next_cursor : "";
      state.accessRows = accessResult.ok ? accessResult.value.rows : [];
      state.accessCursor = accessResult.ok
        ? accessResult.value.next_cursor
        : "";
      state.savedSearches = searchesResult.ok ? searchesResult.value : [];
      state.agentKeys = keysResult.ok ? keysResult.value : [];
      state.policyNames = policiesResult.ok
        ? policiesResult.value.map((policy) => ({
            id: policy.id,
            name: policy.spec?.name || `Policy ${policy.id}`,
          }))
        : [];
      state.renamingId = 0;
      target.innerHTML = viewMarkup();
      wire();
    } catch (error) {
      await c.handleError(error);
    }
  }
  return { render };
}
