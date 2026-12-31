import { esc } from "./ui";
import { statusBadge, statusIcon, statusTable } from "./status";
import { emptyState } from "./empty-state";

export type ProtectionState =
  | "protected"
  | "watching"
  | "partial"
  | "unprotected"
  | "off";

export type ProtectionScopePolicy = {
  id: number;
  name: string;
  revision: number;
  mode: string;
  priority: number;
};

export type ProtectionScope = {
  addresses: string[];
  level: ProtectionState | "unprotected";
  reason?: string;
  policies: ProtectionScopePolicy[];
};

export type ProtectionStatus = {
  state: ProtectionState;
  reason: string;
  scopes: ProtectionScope[];
};

export type ProtectionTotals = Record<ProtectionState, number>;

export type ProtectionApplication = {
  site_id: number;
  name: string;
  protection_status: ProtectionStatus;
};

export const protectionStates: ProtectionState[] = [
  "protected",
  "watching",
  "partial",
  "unprotected",
  "off",
];

export const protectionLabels: Record<ProtectionState, string> = {
  protected: statusTable.protected.label,
  watching: statusTable.watching.label,
  partial: statusTable.partial.label,
  unprotected: statusTable.unprotected.label,
  off: statusTable.off.label,
};

export const emptyProtectionTotals = (): ProtectionTotals => ({
  protected: 0,
  watching: 0,
  partial: 0,
  unprotected: 0,
  off: 0,
});

export function countProtectionTotals(
  statuses: (ProtectionStatus | undefined)[],
): ProtectionTotals {
  const totals = emptyProtectionTotals();
  for (const status of statuses) {
    if (!status) continue;
    if (status.state in totals) totals[status.state]++;
  }
  return totals;
}

function isState(value: unknown): value is ProtectionState {
  return typeof value === "string" && (protectionStates as string[]).includes(value);
}

function protectionBadge(state: ProtectionState) {
  return statusBadge(
    state,
    `protection-status protection-status--${state}`,
  );
}

export function protectionStatusBadge(status?: ProtectionStatus | null) {
  if (!status || !isState(status.state)) {
    return statusBadge(
      "unavailable",
      "protection-status protection-status--unavailable",
    );
  }
  return protectionBadge(status.state);
}

export function protectionTotalsMarkup(totals: ProtectionTotals) {
  return `<nav class="protection-totals" aria-label="Applications by protection status">${protectionStates
    .map(
      (state) =>
        `<a href="#applications?protection=${state}" class="${state === "unprotected" && totals[state] > 0 ? "has-items" : ""}" data-protection-total="${state}">${statusIcon(statusTable[state].icon)}<strong>${totals[state]}</strong><span>${protectionLabels[state]}</span></a>`,
    )
    .join("")}</nav>`;
}

export function scopeLabel(addresses: string[]) {
  return addresses.length ? addresses.join(", ") : "All other clients";
}

export function protectionScopeList(status?: ProtectionStatus | null) {
  if (!status?.scopes?.length)
    return emptyState({
      description:
        "Client scopes appear here once the gateway computes this application's protection status.",
    });
  return `<div class="protection-scopes">${status.scopes
    .map((scope) => {
      const level = isState(scope.level) ? scope.level : "unprotected";
      return `<div class="protection-scope"><div class="protection-scope-head"><strong>${esc(scopeLabel(scope.addresses))}</strong>${protectionBadge(level)}</div>${scope.reason ? `<small>${esc(scope.reason)}</small>` : ""}<small>${scope.policies.length ? `Policies: ${scope.policies.map((p) => esc(p.name)).join(", ")}` : "No policy assigned"}</small></div>`;
    })
    .join("")}</div>`;
}

export function protectionFixButtons(
  siteID: number,
  status: ProtectionStatus | undefined,
  canManage: boolean,
) {
  if (!canManage || !status) return "";
  const gaps = (status.scopes || []).filter(
    (scope) => scope.level === "unprotected",
  );
  const watching = (status.scopes || []).filter(
    (scope) => scope.level === "watching",
  );
  if (status.state === "protected" || status.state === "off") return "";
  const buttons: string[] = [];
  if (
    (status.state === "unprotected" || status.state === "partial") &&
    gaps.length
  ) {
    buttons.push(
      `<button type="button" class="secondary compact" data-action="protection-fix" data-fix="watch" data-id="${siteID}">Start watching</button>`,
    );
  }
  if (
    (status.state === "watching" || status.state === "partial") &&
    watching.length
  ) {
    const scope = watching.length === 1 ? watching[0] : null;
    const addresses = scope
      ? ` data-addresses="${encodeURIComponent(JSON.stringify(scope.addresses))}"`
      : "";
    buttons.push(
      `<button type="button" class="secondary compact" data-action="protection-fix" data-fix="block" data-id="${siteID}"${addresses}>Start blocking</button>`,
    );
  }
  return buttons.length
    ? `<div class="protection-fixes">${buttons.join("")}</div>`
    : "";
}

/** Says plainly that an application records attacks without blocking them. */
export function watchingOnlyNotice(
  sites: {
    id: number;
    name: string;
    protection_status?: ProtectionStatus | null;
  }[],
  canManage: boolean,
): string {
  const rows = sites
    .filter((site) => site.protection_status?.state === "watching")
    .map(
      (site) =>
        `<div><p><strong>${esc(site.name)}</strong> is watching only. Attacks are recorded but <strong>not blocked yet</strong>.</p>${protectionFixButtons(site.id, site.protection_status ?? undefined, canManage)}</div>`,
    );
  return rows.length
    ? `<section class="notice warning watching-only-notice" aria-label="Watching only">${rows.join("")}</section>`
    : "";
}
