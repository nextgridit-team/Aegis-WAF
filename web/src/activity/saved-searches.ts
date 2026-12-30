// Saved searches in the activity view: the request filters an administrator
// stores under a name, private to their account.
import { emptyState } from "../empty-state";
import { sectionFailure } from "../failure";
import { esc, table } from "../ui";
import { accessFilters, filterSummary, filterValue } from "./filters";
import type { ActivityContext, ActivityState, SavedSearch } from "./types";

export function savedSearchesMarkup(
  state: ActivityState,
  canManage: boolean,
): string {
  if (state.searchesFailure)
    return sectionFailure(state.searchesFailure, "Saved searches", "section");
  const rows = state.savedSearches.map((search) => {
    const actions = [
      {
        label: "Apply",
        attrs: { "data-activity-action": "saved-search-apply" },
        id: search.id,
        visible: true,
      },
      ...(canManage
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
    if (state.renamingId === search.id)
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
        esc(filterSummary(search.filters, state.sites)) || "All requests",
      ],
      actions,
    };
  });
  return `<section class="section"><div class="section-heading"><h2>Saved searches</h2><span class="muted">Private to your account · applies the request filters</span></div>${canManage ? `<form id="saved-search-form" class="filter-grid"><label class="field">Name<input name="name" maxlength="120" placeholder="Blocked requests on checkout" required></label><div class="filter-actions"><button type="submit" class="secondary">Save current request filters</button></div></form>` : ""}${state.savedSearches.length ? table(["Name", "Filters", ""], rows, "Saved searches") : emptyState({ description: canManage ? "Set request filters and save them under a name to reopen them later." : "Saved searches appear here when an administrator saves request filters." })}</section>`;
}

export async function loadSavedSearches(
  c: ActivityContext,
  state: ActivityState,
): Promise<void> {
  state.savedSearches = await c.api<SavedSearch[]>("/saved-searches");
  state.searchesFailure = null;
  state.renamingId = 0;
}
export async function saveCurrentSearch(
  c: ActivityContext,
  state: ActivityState,
  form: HTMLFormElement,
  repaint: () => void,
): Promise<void> {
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
    await loadSavedSearches(c, state);
    repaint();
  } catch (error) {
    await c.handleError(error);
  }
}
export async function renameSavedSearch(
  c: ActivityContext,
  state: ActivityState,
  form: HTMLFormElement,
  repaint: () => void,
): Promise<void> {
  try {
    const data = new FormData(form);
    const name = String(data.get("name") || "").trim();
    if (!name || !state.renamingId) return;
    await c.api(`/saved-searches/${state.renamingId}`, "PUT", { name });
    await loadSavedSearches(c, state);
    repaint();
  } catch (error) {
    await c.handleError(error);
  }
}
export async function deleteSavedSearch(
  c: ActivityContext,
  state: ActivityState,
  id: number,
  repaint: () => void,
): Promise<void> {
  try {
    await c.api(`/saved-searches/${id}`, "DELETE");
    await loadSavedSearches(c, state);
    repaint();
  } catch (error) {
    await c.handleError(error);
  }
}
