// Administrative audit list in the activity view: one row per recorded
// administrative change, with policy resources linked to their history.
import { actorLabel } from "../actor-name";
import { emptyState } from "../empty-state";
import { sectionFailure } from "../failure";
import { auditActionLabel } from "../plain-labels";
import type { Audit } from "../types";
import { dateTime, esc, table } from "../ui";
import { auditFilters, filterValue } from "./filters";
import { activityButton } from "./parts";
import type { ActivityState, PolicyName } from "./types";

// auditResource links an audit row's policy resource to that policy's
// history. Rows write the policy either as "policy:<id>" or as the bare
// policy id for policy actions; anything else stays plain text.
function auditResource(row: Audit, policyNames: PolicyName[]): string {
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

export function auditMarkup(state: ActivityState): string {
  if (state.auditFailure)
    return sectionFailure(
      state.auditFailure,
      "Administrative audit",
      "section",
    );
  const filtered = auditFilters.some((filter) => filterValue(filter.key));
  return `<section class="section"><div class="section-heading"><h2>Administrative audit</h2><span class="muted">${state.auditRows.length} events${state.auditCursor ? " · more available" : ""}</span></div>${
    state.auditRows.length
      ? table(
          ["Time", "Administrator", "Action", "Resource"],
          state.auditRows.map((row) => [
            esc(dateTime(row.at)),
            actorLabel(row.actor, state.agentKeys),
            `<span title="${esc(row.action)}">${esc(auditActionLabel(row.action))}</span>`,
            auditResource(row, state.policyNames),
          ]),
          "Administrative audit",
        )
      : emptyState({
          filtered,
          description: filtered
            ? "Adjust or clear the filters to see administrative events from a wider window."
            : "Administrative changes appear here as they are recorded.",
        })
  }${state.auditCursor ? activityButton("audit-load-more") : ""}</section>`;
}
