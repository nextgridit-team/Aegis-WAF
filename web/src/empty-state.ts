// Shared empty state for every dashboard list (issue #471).
//
// One component gives every empty list the same card and the same two
// messages: "Nothing yet" when the list has no data, and "No match for these
// filters" when active filters hide every row. Callers state what would
// appear here and the next step, using a link for a step on another page or
// section; the component never renders the page's main (primary) button.
import { esc } from "./ui";

export const NOTHING_YET = "Nothing yet";
export const NO_MATCH = "No match for these filters";

export type EmptyStateOptions = {
  /** What would be here and the next step, in one short sentence. */
  description: string;
  /** True when active filters exclude every row. */
  filtered?: boolean;
  /** Link to the page or section that holds the next step. */
  link?: { href: string; label: string };
};

/** Markup for the shared empty state. */
export function emptyState(options: EmptyStateOptions): string {
  const kind = options.filtered ? "filtered" : "empty";
  const title = options.filtered ? NO_MATCH : NOTHING_YET;
  const link = options.link
    ? `<a class="empty-link" href="${esc(options.link.href)}">${esc(options.link.label)}</a>`
    : "";
  return `<section class="empty-state" data-empty-state data-empty-kind="${kind}"><h2 class="empty-state-title">${esc(title)}</h2><p>${esc(options.description)}</p>${link}</section>`;
}
