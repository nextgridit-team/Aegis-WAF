// Shared page header and view tabs (issue #468).
//
// Every dashboard page opens with the same header: one title, one short
// description and one action area. The action area holds the small Refresh
// icon button first, then secondary actions and at most one main (primary)
// button. Views that switch content use addressed tabs with the shared
// workspace-tabs style, so each view has its own address and the back button
// works.
import { esc, icon } from "./ui";

export type PageHeaderOptions = {
  title: string;
  description: string;
  /** The view's single main action, rendered as the last (primary) button. */
  primary?: string;
  /** Other header actions, already rendered as secondary buttons or links. */
  secondary?: string[];
  /** Show the small Refresh icon button first in the action area. */
  refresh?: boolean;
};

/** The one Refresh control: a small icon button in the page header. */
export const refreshButton = () =>
  `<button type="button" class="icon-button" data-action="refresh" aria-label="Refresh" title="Refresh">${icon("refresh")}</button>`;

/** Markup for the shared page header. */
export const pageHeader = (options: PageHeaderOptions) => {
  const actions = [
    ...(options.refresh ? [refreshButton()] : []),
    ...(options.secondary ?? []),
    ...(options.primary ? [options.primary] : []),
  ];
  return `<div class="page-heading"><div><h1>${options.title}</h1><p>${options.description}</p></div><div class="heading-actions">${actions.join("")}</div></div>`;
};

export type ViewTab = { href: string; label: string; current: boolean };

/** Addressed view tabs: each tab is a link to its own hash address. */
export const viewTabs = (label: string, tabs: ViewTab[]) =>
  `<nav class="workspace-tabs" aria-label="${esc(label)}">${tabs
    .map(
      (tab) =>
        `<a href="${tab.href}"${tab.current ? ' aria-current="page"' : ""}>${esc(tab.label)}</a>`,
    )
    .join("")}</nav>`;
