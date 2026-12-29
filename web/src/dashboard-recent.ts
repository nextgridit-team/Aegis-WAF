// Recent requests on the overview: client identity in its own cell, the
// match summary (policy and detection rules) in another, at most eight rows
// with a link to the full request list in Audit & requests. Each row opens the
// request page when clicked or activated with Enter or Space.
import { localLocationNote } from "./location";
import { requestCell, type Column, type TableRowInput, type TableOptions } from "./ui";
import type { ManagedSignatureResult } from "./signature-sets";
import { outcomeBadge } from "./status";

export type RecentRequest = {
  id: number;
  at: string;
  site_id: number;
  method: string;
  path_class?: string;
  status: number;
  peer: string;
  client_objects?: string[];
  location_source?: string;
  location_reference_ip?: string;
  blocked: boolean;
  observed?: boolean;
  signals: string[];
  response_source?: string;
  bot?: { decision?: string } | null;
  rule_results?: { action?: string; result?: string }[];
  managed_signatures?: ManagedSignatureResult;
  policy_name?: string;
  policy_revision?: number;
  protection_exemptions?: string[];
};

export type RecentHelpers = {
  esc: (value: unknown) => string;
  table: (
    headers: Column[],
    rows: TableRowInput[],
    label: string,
    options?: TableOptions,
  ) => string;
};

export const RECENT_ROWS = 8;

const exemptionLabel = (value: string) =>
  value === "http_flood"
    ? "HTTP flood exempt"
    : value === "anti_bot"
      ? "Anti-bot exempt"
      : value;

function clientCell(event: RecentRequest, esc: RecentHelpers["esc"]) {
  const note = localLocationNote(event);
  const detail = `${esc(event.peer)}${note ? ` · ${esc(note)}` : ""}`;
  const body = event.client_objects?.length
    ? `<strong>${event.client_objects.map(esc).join(", ")}</strong><small class="cell-detail">${detail}</small>`
    : esc(event.peer) + (note ? `<small class="cell-detail">${esc(note)}</small>` : "");
  return `<span class="recent-client">${body}</span>`;
}

function outcomeCell(event: RecentRequest, esc: RecentHelpers["esc"]) {
  const exemptions = event.protection_exemptions?.length
    ? `<small>${event.protection_exemptions
        .map((value) => esc(exemptionLabel(value)))
        .join(" · ")}</small>`
    : "";
  return outcomeBadge(event) + exemptions;
}

function matchCell(event: RecentRequest, esc: RecentHelpers["esc"]) {
  const parts: string[] = [];
  if (event.policy_name) parts.push(event.policy_name);
  const matched = event.managed_signatures?.matched_count || 0;
  const rules = event.managed_signatures?.rule_ids?.length || 0;
  const count = matched > 0 ? matched : rules;
  if (count > 0) parts.push(`${count} matched`);
  return parts.length ? `<small class="cell-detail">${esc(parts.join(" · "))}</small>` : "";
}

export function recentRequestsMarkup(
  events: RecentRequest[],
  sites: { id: number; name: string }[],
  scope: string,
  helpers: RecentHelpers,
) {
  const { esc, table } = helpers;
  const rows = events.slice(0, RECENT_ROWS);
  const more = `#activity${scope ? `?site_id=${esc(scope)}` : ""}`;
  const body = rows.length
    ? table(
        [
          "Time",
          "Application",
          "Request",
          "Client",
          { label: "Status", align: "right" },
          "Outcome",
          "Match",
        ],
        rows.map((event) => ({
          cells: [
            esc(new Date(event.at).toLocaleTimeString()),
            esc(
              sites.find((site) => site.id === event.site_id)?.name ||
                `Application ${event.site_id}`,
            ),
            requestCell(event.method, event.path_class),
            clientCell(event, esc),
            String(event.status),
            outcomeCell(event, esc),
            matchCell(event, esc),
          ],
          open: { action: "request-details", id: event.id },
        })),
        "Recent requests",
        { attributes: "data-context-help-ignore" },
      )
    : '<p class="muted">Requests will appear here as traffic arrives.</p>';
  return `<section class="dashboard-panel dashboard-recent"><div class="section-heading"><h2>Recent requests</h2><span class="muted">Latest ${RECENT_ROWS} in this scope</span><a class="text-button" href="${more}">View all requests</a></div>${body}</section>`;
}
