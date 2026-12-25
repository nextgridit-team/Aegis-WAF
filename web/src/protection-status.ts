import { esc } from "./ui";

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
  protected: "Protected",
  watching: "Watching",
  partial: "Partly protected",
  unprotected: "Not protected",
  off: "Off",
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

const stateIcons: Record<ProtectionState, string> = {
  protected:
    "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M8.5 12l2.5 2.5 4.5-5",
  watching:
    "M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z",
  partial:
    "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M12 7v6 M12 16v.5",
  unprotected:
    "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 9l6 6 M15 9l-6 6",
  off: "M12 3v9 M6.3 6.8a8 8 0 1 0 11.4 0",
};

function statusIcon(state: ProtectionState) {
  return `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${stateIcons[state]}"/></svg>`;
}

function isState(value: unknown): value is ProtectionState {
  return typeof value === "string" && (protectionStates as string[]).includes(value);
}

export function protectionStatusBadge(status?: ProtectionStatus | null) {
  if (!status || !isState(status.state)) {
    return `<span class="protection-status protection-status--unavailable"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6l16 12 M12 8v5 M12 16v.5"/></svg><span>Status unavailable</span></span>`;
  }
  return `<span class="protection-status protection-status--${status.state}" data-protection-state="${status.state}">${statusIcon(status.state)}<span>${protectionLabels[status.state]}</span></span>`;
}

export function protectionTotalsMarkup(totals: ProtectionTotals) {
  return `<nav class="protection-totals" aria-label="Applications by protection status">${protectionStates
    .map(
      (state) =>
        `<a href="#applications?protection=${state}" class="${state === "unprotected" && totals[state] > 0 ? "has-items" : ""}" data-protection-total="${state}">${statusIcon(state)}<strong>${totals[state]}</strong><span>${protectionLabels[state]}</span></a>`,
    )
    .join("")}</nav>`;
}

export function scopeLabel(addresses: string[]) {
  return addresses.length ? addresses.join(", ") : "All other clients";
}

export function protectionScopeList(status?: ProtectionStatus | null) {
  if (!status?.scopes?.length)
    return '<p class="muted">No client scopes are configured.</p>';
  return `<div class="protection-scopes">${status.scopes
    .map((scope) => {
      const level = isState(scope.level) ? scope.level : "unprotected";
      return `<div class="protection-scope"><div class="protection-scope-head"><strong>${esc(scopeLabel(scope.addresses))}</strong><span class="protection-status protection-status--${level}">${statusIcon(level)}<span>${protectionLabels[level]}</span></span></div>${scope.reason ? `<small>${esc(scope.reason)}</small>` : ""}<small>${scope.policies.length ? `Policies: ${scope.policies.map((p) => esc(p.name)).join(", ")}` : "No policy assigned"}</small></div>`;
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
