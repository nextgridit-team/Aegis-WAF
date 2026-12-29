// One shared status component and meanings table for every page.
//
// Colour, icon and text are fixed per status here and documented in
// docs/design.md under "Status meanings". Colour is never the only signal:
// every badge carries its own icon and text. Protection states, policy modes
// and request outcomes are separate families so a mode never looks like an
// outcome.
import { esc } from "./ui";

export type StatusKind = "protection" | "outcome" | "mode" | "health";
export type StatusTone = "success" | "warning" | "danger" | "info" | "neutral";

export type StatusDefinition = {
  kind: StatusKind;
  label: string;
  meaning: string;
  tone: StatusTone;
  icon: string;
};

const iconPaths: Record<string, string> = {
  "shield-check":
    "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M8.5 12l2.5 2.5 4.5-5",
  eye: "M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z",
  "shield-alert": "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M12 7v6 M12 16v.5",
  "shield-x": "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9 9l6 6 M15 9l-6 6",
  power: "M12 3v9 M6.3 6.8a8 8 0 1 0 11.4 0",
  alert: "M12 4 2 20h20L12 4Z M12 10v4 M12 17v.5",
  check: "M4 12l5 5L20 6",
  flag: "M5 21V4 M5 5h12l-2 4 2 4H5",
  "shield-question":
    "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z M9.5 9.5a2.5 2.5 0 1 1 4 2c-.9.6-1.5 1.3-1.5 2.5 M12 17v.5",
  "user-check":
    "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Z M2 20a7 7 0 0 1 12-4.9 M16 19l2 2 4-4",
  ban: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z M5.6 5.6l12.8 12.8",
  server: "M4 5h16v6H4z M4 15h16v4H4z M8 8h.01 M8 17h.01",
  lock: "M5 11h14v9H5z M8 11V8a4 4 0 0 1 8 0v3",
};

export const statusTable = {
  protected: {
    kind: "protection",
    label: "Protected",
    meaning: "Every client scope is inspected and blocks attacks.",
    tone: "success",
    icon: "shield-check",
  },
  watching: {
    kind: "protection",
    label: "Watching",
    meaning: "Every client scope is inspected, but nothing blocks.",
    tone: "warning",
    icon: "eye",
  },
  partial: {
    kind: "protection",
    label: "Partly protected",
    meaning: "At least one client scope is inspected and scopes differ.",
    tone: "warning",
    icon: "shield-alert",
  },
  unprotected: {
    kind: "protection",
    label: "Not protected",
    meaning:
      "The application is enabled but no client scope has active inspection.",
    tone: "danger",
    icon: "shield-x",
  },
  off: {
    kind: "protection",
    label: "Off",
    meaning: "The application is disabled.",
    tone: "neutral",
    icon: "power",
  },
  unavailable: {
    kind: "protection",
    label: "Status unavailable",
    meaning: "The protection state could not be computed.",
    tone: "neutral",
    icon: "alert",
  },
  "mode-off": {
    kind: "mode",
    label: "Off",
    meaning: "Protection settings are kept, but the policy pauses protection.",
    tone: "neutral",
    icon: "power",
  },
  "mode-observe": {
    kind: "mode",
    label: "Observe",
    meaning: "Matches are recorded and traffic is allowed.",
    tone: "neutral",
    icon: "eye",
  },
  "mode-block": {
    kind: "mode",
    label: "Block",
    meaning: "Configured rule actions are enforced.",
    tone: "neutral",
    icon: "lock",
  },
  allowed: {
    kind: "outcome",
    label: "Allowed",
    meaning: "Aegis let the request through to the application.",
    tone: "success",
    icon: "check",
  },
  flagged: {
    kind: "outcome",
    label: "Flagged · allowed",
    meaning: "A signal matched; the request was let through.",
    tone: "warning",
    icon: "flag",
  },
  watched: {
    kind: "outcome",
    label: "Watched only",
    meaning:
      "Aegis let the request in although a policy in Observe would have blocked it.",
    tone: "warning",
    icon: "eye",
  },
  "verification-required": {
    kind: "outcome",
    label: "Verification required",
    meaning:
      "The client must pass bot verification before the request continues.",
    tone: "info",
    icon: "shield-question",
  },
  "verification-passed": {
    kind: "outcome",
    label: "Verification passed",
    meaning: "The client passed bot verification.",
    tone: "info",
    icon: "user-check",
  },
  blocked: {
    kind: "outcome",
    label: "Blocked",
    meaning: "Aegis stopped the request.",
    tone: "danger",
    icon: "ban",
  },
  "upstream-error": {
    kind: "outcome",
    label: "Upstream error",
    meaning:
      "Aegis let the request through; the application returned a server error.",
    tone: "danger",
    icon: "server",
  },
  "gateway-error": {
    kind: "outcome",
    label: "Gateway error",
    meaning: "Aegis could not complete the request.",
    tone: "danger",
    icon: "alert",
  },
  "health-healthy": {
    kind: "health",
    label: "Healthy",
    meaning: "Nothing on this view needs attention right now.",
    tone: "success",
    icon: "shield-check",
  },
  "health-degraded": {
    kind: "health",
    label: "Degraded",
    meaning: "One or more items may need attention.",
    tone: "warning",
    icon: "shield-alert",
  },
  "health-attention": {
    kind: "health",
    label: "Needs attention",
    meaning: "At least one item needs attention now.",
    tone: "danger",
    icon: "shield-x",
  },
} as const satisfies Record<string, StatusDefinition>;

export type StatusKey = keyof typeof statusTable;

export function statusIcon(name: string): string {
  const path = iconPaths[name] || iconPaths.alert;
  return `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${path}"/></svg>`;
}

export function statusBadge(
  key: StatusKey,
  extraClass = "",
  title = "",
): string {
  const def = statusTable[key];
  const classes = [
    "badge",
    "status",
    `status--${def.kind}`,
    `status--${def.tone}`,
    extraClass,
  ]
    .filter(Boolean)
    .join(" ");
  const attr =
    def.kind === "protection"
      ? ` data-protection-state="${key}"`
      : def.kind === "mode"
        ? ` data-mode="${key.slice(5)}"`
        : ` data-status="${key}"`;
  const titleAttr = title ? ` title="${esc(title)}"` : "";
  return `<span class="${classes}"${attr}${titleAttr}>${statusIcon(def.icon)}<span>${esc(def.label)}</span></span>`;
}

export type OutcomeEvent = {
  blocked?: boolean;
  observed?: boolean;
  signals?: string[];
  status?: number;
  response_source?: string;
  bot?: { decision?: string } | null;
  rule_results?: { action?: string; result?: string }[];
};

// requestOutcome names one recorded request's outcome for every surface.
// `observed` is the server's would-block classification (liveObservedSQL):
// a request let in although a policy in Observe would have blocked it. It
// takes precedence over a matched signal, so the same record shows the same
// outcome in request lists, the Live log and request details.
export function requestOutcome(event: OutcomeEvent): StatusKey {
  const decision = event.bot?.decision;
  if (decision === "challenge") return "verification-required";
  if (event.blocked) return "blocked";
  if (decision === "passed") return "verification-passed";
  if (typeof event.status === "number" && event.status >= 500) {
    return event.response_source === "gateway_error"
      ? "gateway-error"
      : "upstream-error";
  }
  if (event.observed) return "watched";
  if (
    (event.signals?.length || 0) > 0 ||
    (event.rule_results || []).some(
      (rule) => rule.result === "matched" && rule.action === "observe",
    )
  )
    return "flagged";
  return "allowed";
}

export function outcomeBadge(event: OutcomeEvent): string {
  return statusBadge(requestOutcome(event));
}

export function modeBadge(value?: string, title = ""): string {
  return statusBadge(
    value === "block"
      ? "mode-block"
      : value === "observe"
        ? "mode-observe"
        : "mode-off",
    "",
    title,
  );
}
