// Client risk scoring: the per-policy tuning object (design part 7). Absence
// from the spec means the feature is off, so the editor omits the object
// entirely when mode is off. Block mode arrives with stage 3 enforcement;
// the API rejects it today, so the editor offers off and observe only.
export type ClientRisk = {
  mode: string;
  weights?: {
    managed_rule_hit: number;
    scanner_path: number;
    upstream_4xx: number;
    challenge_failure: number;
    rate_denial: number;
    trap_path: number;
    canary_trip: number;
    robots_ignored: number;
    honeypot_field: number;
  };
  half_life_s?: number;
  thresholds?: {
    log: number;
    challenge: number;
    block: number;
    long_block: number;
  };
  block_minutes?: number;
  escalation_factor?: number;
};
const defaults = {
  weights: {
    managed_rule_hit: 2,
    scanner_path: 1,
    upstream_4xx: 1,
    challenge_failure: 8,
    rate_denial: 1,
    trap_path: 8,
    canary_trip: 100,
    robots_ignored: 4,
    honeypot_field: 8,
  },
  half_life_s: 1800,
  thresholds: { log: 10, challenge: 25, block: 50, long_block: 100 },
  block_minutes: 10,
  escalation_factor: 2,
};
export function clientRiskMarkup(saved?: ClientRisk) {
  const w = { ...defaults.weights, ...saved?.weights };
  const t = { ...defaults.thresholds, ...saved?.thresholds };
  const number = (name: string, title: string, value: number, min: number, max: number) =>
    `<label class="field">${title}<input name="${name}" type="number" min="${min}" max="${max}" required value="${value}"></label>`;
  return `<details class="advanced"><summary>Client risk scoring</summary><label class="field">Client risk mode<select name="client_risk_mode" aria-label="Client risk mode"><option value="off" ${!saved || saved.mode === "off" ? "selected" : ""}>Off</option><option value="observe" ${saved?.mode === "observe" ? "selected" : ""}>Observe · score and log only</option></select></label><p class="muted">Scores decayed per client from nine signal classes — allowed managed-signature hits, scanner paths, upstream 4xx responses, failed challenges, rate denials, deception trap paths, robots.txt-disallowed paths, canary-credential trips and honeypot-field submissions — with the thresholds naming each client's tier. Observe records evidence without changing any response; block arrives with enforcement.</p><div class="form-grid" data-client-risk>${number("client_risk_weight_managed_rule_hit", "Weight · managed rule hit", w.managed_rule_hit, 0, 100)}${number("client_risk_weight_scanner_path", "Weight · scanner path request", w.scanner_path, 0, 100)}${number("client_risk_weight_upstream_4xx", "Weight · upstream 4xx response", w.upstream_4xx, 0, 100)}${number("client_risk_weight_challenge_failure", "Weight · failed challenge", w.challenge_failure, 0, 100)}${number("client_risk_weight_rate_denial", "Weight · rate denial", w.rate_denial, 0, 100)}${number("client_risk_weight_trap_path", "Weight · deception trap path", w.trap_path, 0, 100)}${number("client_risk_weight_robots_ignored", "Weight · robots.txt-disallowed path", w.robots_ignored, 0, 100)}${number("client_risk_weight_honeypot_field", "Weight · honeypot form field", w.honeypot_field, 0, 100)}${number("client_risk_weight_canary_trip", "Weight · canary credential trip", w.canary_trip, 0, 100)}</div><small>Weak single-request signals that the policy already handles keep their own action; the score adds on top of them. A zero weight disables that signal's contribution. Weights are 0–100.</small><div class="form-grid" data-client-risk-tiers>${number("client_risk_half_life_s", "Score half-life (seconds)", saved?.half_life_s || defaults.half_life_s, 300, 86400)}${number("client_risk_threshold_log", "Elevated (log) threshold", t.log, 1, 100000)}${number("client_risk_threshold_challenge", "Challenge threshold", t.challenge, 1, 100000)}${number("client_risk_threshold_block", "Block threshold", t.block, 1, 100000)}${number("client_risk_threshold_long_block", "Long block threshold", t.long_block, 1, 100000)}${number("client_risk_block_minutes", "Block duration (minutes)", saved?.block_minutes || defaults.block_minutes, 1, 1440)}${number("client_risk_escalation_factor", "Escalation factor per repeat block", saved?.escalation_factor || defaults.escalation_factor, 1, 10)}</div><small>Thresholds must not decrease from log to long block. Half-life is 5 minutes to 24 hours; records expire after ten half-lives. The half-life, block duration and escalation factor apply when enforcement is active; the operator routes forgive a client's record at any time.</small></details>`;
}
export function readClientRisk(f: FormData): ClientRisk | undefined {
  if (String(f.get("client_risk_mode") || "off") === "off") return undefined;
  const num = (name: string) => Number(f.get(name) || 0);
  return {
    mode: "observe",
    weights: {
      managed_rule_hit: num("client_risk_weight_managed_rule_hit"),
      scanner_path: num("client_risk_weight_scanner_path"),
      upstream_4xx: num("client_risk_weight_upstream_4xx"),
      challenge_failure: num("client_risk_weight_challenge_failure"),
      rate_denial: num("client_risk_weight_rate_denial"),
      trap_path: num("client_risk_weight_trap_path"),
      robots_ignored: num("client_risk_weight_robots_ignored"),
      honeypot_field: num("client_risk_weight_honeypot_field"),
      canary_trip: num("client_risk_weight_canary_trip"),
    },
    half_life_s: num("client_risk_half_life_s"),
    thresholds: {
      log: num("client_risk_threshold_log"),
      challenge: num("client_risk_threshold_challenge"),
      block: num("client_risk_threshold_block"),
      long_block: num("client_risk_threshold_long_block"),
    },
    block_minutes: num("client_risk_block_minutes"),
    escalation_factor: num("client_risk_escalation_factor"),
  };
}
