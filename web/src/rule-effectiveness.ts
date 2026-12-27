export type RuleEffectPolicy = {
  id: number;
  name: string;
  mode: string;
  source_cidrs: string[];
  uses_rule: boolean;
};

export type RuleEffect = {
  effective: boolean;
  effective_scope: string;
  effective_source?: string;
  effective_reason?: string;
  effective_policies?: RuleEffectPolicy[];
};

export const ruleEffectRemedy =
  "Add the rule to the policy or attach it as an emergency rule under Policies → Emergency rules.";

const policyMode = (mode: string) =>
  mode === "off" ? "Off" : mode === "observe" ? "Observe" : mode === "block" ? "Block" : mode;

const policyLabel = (policy: RuleEffectPolicy) => {
  const suffix = ` (${policyMode(policy.mode)})`;
  return policy.name.endsWith(suffix) ? policy.name : `${policy.name}${suffix}`;
};

function policyList(policies: RuleEffectPolicy[]): string {
  const labels = policies.map(policyLabel);
  if (labels.length === 1) return `the policy ${labels[0]}`;
  if (labels.length === 2) return `the policies ${labels[0]} and ${labels[1]}`;
  return `the policies ${labels[0]}, ${labels[1]} and ${labels.length - 2} more`;
}

function cidrList(policies: RuleEffectPolicy[]): string {
  const ranges: string[] = [];
  for (const policy of policies)
    for (const cidr of policy.source_cidrs || [])
      if (!ranges.includes(cidr)) ranges.push(cidr);
  if (ranges.length <= 3) return ranges.join(", ");
  return `${ranges.slice(0, 3).join(", ")} and ${ranges.length - 3} more`;
}

const blockingPolicies = (effect: RuleEffect) =>
  (effect.effective_policies || []).filter(
    (policy) => !policy.uses_rule || policy.mode === "off",
  );

const applyingPolicies = (effect: RuleEffect) =>
  (effect.effective_policies || []).filter(
    (policy) => policy.uses_rule && policy.mode !== "off",
  );

function notUsedScope(policies: RuleEffectPolicy[]): string {
  const ranges = cidrList(policies);
  const other = policies.some((policy) => !(policy.source_cidrs || []).length);
  if (ranges && other) return `clients ${ranges} and other clients`;
  if (ranges) return `clients ${ranges}`;
  return "other clients";
}

/** One sentence saying whether and where an application's rule takes effect. */
export function ruleEffectSentence(effect: RuleEffect, appName: string): string {
  const blocking = blockingPolicies(effect);
  const applying = applyingPolicies(effect);
  if (effect.effective && effect.effective_scope === "all") {
    if (effect.effective_source === "emergency_rule")
      return `In use as an emergency rule for ${appName}.`;
    if (effect.effective_source === "mixed" && applying.length)
      return `In use through ${policyList(applying)} and standalone activation.`;
    if (applying.length) return `In use through ${policyList(applying)}.`;
    return "In use for every client.";
  }
  if (effect.effective) {
    if (blocking.length)
      return `Not in use for ${notUsedScope(blocking)}: ${appName} uses ${policyList(blocking)}.`;
    const ranges = cidrList(applying);
    const where = ranges ? `clients ${ranges}` : "clients covered by its policies";
    return `In use only for ${where} through ${policyList(applying)}.`;
  }
  if (effect.effective_reason === "not_activated") return "Not active yet.";
  const used = blocking.length ? policyList(blocking) : "an assigned policy";
  return `Not in use: ${appName} uses ${used}.`;
}

/** What to do instead when an assigned policy replaces or narrows the rule. */
export function ruleEffectRemedyFor(effect: RuleEffect): string {
  if (effect.effective_reason === "policy_mode_off")
    return "Set the policy to Observe or Block, or attach the rule as an emergency rule under Policies → Emergency rules.";
  return ruleEffectRemedy;
}

/** Whether the verdict needs a visible warning before the rule is activated. */
export function ruleEffectNeedsWarning(effect: RuleEffect): boolean {
  return (
    effect.effective_scope !== "all" &&
    effect.effective_reason !== "not_activated"
  );
}
