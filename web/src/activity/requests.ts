// Application requests list in the activity view: one row per recorded
// request, with the risk column rendered from the row's risk signals.
import { emptyState } from "../empty-state";
import { sectionFailure } from "../failure";
import {
  exemptionLabel,
  ruleActionLabel,
  ruleResultLabel,
} from "../plain-labels";
import { clientAddress } from "../response-status";
import { managedSignatureSummary } from "../signature-sets";
import type { Access } from "../types";
import { dateTime, esc, requestCell, table } from "../ui";
import { accessFilters, buildQuery, filterValue } from "./filters";
import { activityButton } from "./parts";
import type { ActivityState } from "./types";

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
export function riskColumn(row: Access): string {
  const labels = (row.signals || [])
    .filter((signal) => signal.startsWith("risk_"))
    .map((signal) => riskSignalLabels[signal] || signal);
  return labels.length ? esc(labels.join(", ")) : "—";
}

export function accessMarkup(state: ActivityState): string {
  if (state.accessFailure)
    return sectionFailure(
      state.accessFailure,
      "Application requests",
      "section",
    );
  const applied = buildQuery(accessFilters);
  const filtered = accessFilters.some((filter) => filterValue(filter.key));
  const exportBase = `/api/access-logs/export${applied ? "?" + applied : ""}`;
  const joiner = applied ? "&" : "?";
  return `<section class="section"><div class="section-heading"><h2>Application requests</h2><span class="muted">${state.accessRows.length} requests${state.accessCursor ? " · more available" : ""}</span></div>${
    state.accessRows.length
      ? table(
          [
            "Time",
            "Application / sender",
            "Request",
            "Rule outcomes",
            "Risk",
            { label: "Duration", align: "right" },
          ],
          state.accessRows.map((row) => ({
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
  }${state.accessCursor ? activityButton("access-load-more") : ""}<p class="muted">Export the filtered window as <a href="${exportBase}${joiner}format=csv">CSV</a> or <a href="${exportBase}${joiner}format=json">JSON</a> — bounded to 10,000 rows; larger windows are rejected rather than truncated.</p></section>`;
}
