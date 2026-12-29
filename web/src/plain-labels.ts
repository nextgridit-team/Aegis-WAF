// Plain-word labels for values the management API returns, so the dashboard
// never shows an internal spelling. A value without a label is shown as it is.
type Labels = Record<string, string>;

const plain = (value: string, labels: Labels): string =>
  Object.hasOwn(labels, value) ? labels[value] : value;

export const ruleActionLabel = (value: string): string =>
  plain(value, {
    allow: "Allowed",
    block: "Blocked",
    observe: "Observed",
    divert: "Diverted",
    tarpit: "Tarpit",
    decoy: "Decoy response",
  });

export const ruleResultLabel = (value: string): string =>
  plain(value, { matched: "matched", not_matched: "not matched" });

export const modeLabel = (value?: string): string =>
  plain(value || "", { off: "Off", observe: "Observe", block: "Block" });

export const networkDecisionLabel = (value: string): string =>
  plain(value, {
    allow: "Allowed",
    block: "Blocked",
    cidr_allow: "Allowed by CIDR",
    cidr_block: "Blocked by CIDR",
    geo_allow: "Allowed by country",
    geo_block: "Blocked by country",
  });

export const networkModeLabel = (value?: string): string =>
  plain(value || "", {
    policy: "by policy",
    block: "Block",
    observe: "Observe",
    off: "Off",
  });

export const botDecisionLabel = (value: string): string =>
  plain(value, {
    allow: "Allowed",
    challenge: "Challenge required",
    passed: "Verification passed",
    failed: "Verification failed",
    blocked: "Blocked",
    observe: "Observed",
    cleared: "Cleared",
    risk_block: "Blocked by risk score",
    risk_challenge: "Challenge required by risk score",
    state_unavailable: "State unavailable",
    unavailable: "Unavailable",
  });

export const emergencyStatusLabel = (value: string): string =>
  plain(value, {
    active: "Active",
    permanent: "Permanent",
    expired: "Expired",
    cancelled: "Cancelled",
  });

export const temporaryBlockStatusLabel = (value: string): string =>
  plain(value, {
    active: "Active",
    expired: "Expired",
    cancelled: "Cancelled",
  });

export const certificateValidityLabel = (value: string): string =>
  plain(value, {
    valid: "Valid",
    pending: "Queued",
    expired: "Expired",
    "not yet valid": "Not yet valid",
  });

export const geoSourceStatusLabel = (value: string): string =>
  plain(value, {
    ready: "Ready",
    queued: "Queued",
    running: "Updating",
    retry: "Retry scheduled",
    manual: "Manual upload",
    not_configured: "Not configured",
    disabled: "Disabled",
  });

export const plural = (count: number, one: string, many = `${one}s`): string =>
  `${count} ${count === 1 ? one : many}`;

export const exemptionLabel = (value: string): string =>
  plain(value, {
    http_flood: "HTTP flood exempt",
    anti_bot: "Anti-bot exempt",
  });
