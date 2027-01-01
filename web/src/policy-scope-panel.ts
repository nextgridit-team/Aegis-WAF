import { button, esc, icon } from "./ui";
import { modeBadge, statusBadge } from "./status";
import { scopeLabel } from "./protection-status";
import type { Policy, PolicySummary } from "./policy-sections/types";
import type { Site } from "./types";
import { defaultManagedSignatures } from "./signature-sets";
import { failureDetail, type FailureKind } from "./failure";

// Which policy applies to which client scope, and which detection-rule
// exclusions each of those policies carries. The panel groups the
// application's policy assignments by client scope (the same scopes the
// traffic matches against, smallest priority first) so one screen answers
// "can this client bypass inspection, and under which policy".

type ScopeGroup = {
  key: string;
  addresses: string[];
  bindings: PolicySummary[];
};

const selectionCount = (s?: { object_ids?: number[]; group_ids?: number[] }) =>
  (s?.object_ids?.length || 0) + (s?.group_ids?.length || 0);

const effective = (parent?: string, child?: string) =>
  !parent || parent === "off" || !child || child === "off"
    ? "off"
    : parent === "observe"
      ? "observe"
      : child;

export function groupByScope(assignments: PolicySummary[]): ScopeGroup[] {
  const groups: ScopeGroup[] = [];
  const sorted = [...assignments].sort((a, b) => a.priority - b.priority);
  for (const binding of sorted) {
    const key = [...binding.source_cidrs].sort().join(",");
    const existing = groups.find((group) => group.key === key);
    if (existing) existing.bindings.push(binding);
    else
      groups.push({
        key,
        addresses: [...binding.source_cidrs],
        bindings: [binding],
      });
  }
  return groups;
}

function components(policy: Policy) {
  const s = policy.spec,
    m = s.managed_signatures;
  const signatures = effective(s.mode, m?.set_id ? m.mode : "off");
  const community = s.community_mitigations;
  const communityCount = community?.enabled ? community.rules?.length || 0 : 0;
  const customCount = (s.groups || []).reduce(
    (n, g) => n + (g.rules || []).filter((r) => !community || !r.feed).length,
    0,
  );
  const network = s.network_access;
  const cidrs =
    (network?.block_cidrs?.length || 0) +
    selectionCount(network?.block_addresses);
  const exceptions =
    (m?.excluded_rule_ids?.length || 0) + (m?.scoped_exclusions?.length || 0);
  return [
    {
      label: "Request signatures",
      mode: signatures,
      note: m?.set_id
        ? `Paranoia ${m.paranoia_level} · threshold ${m.inbound_threshold}${exceptions ? ` · ${exceptions} exclusion${exceptions === 1 ? "" : "s"}` : ""}`
        : "No signature set selected",
    },
    {
      label: "Response inspection",
      mode: effective(signatures, m?.response_mode),
      note: "Subject to response type and inspection limits",
    },
    {
      label: "HTTP flood",
      mode: s.flood_enabled ? s.mode : "off",
      note: s.flood_enabled
        ? `${s.requests_per_second} req/s per client · ${s.burst} burst`
        : "Rate controls disabled",
    },
    {
      label: "Bot signals",
      mode: s.bot_enabled ? s.mode : "off",
      note: s.bot_challenge?.enabled
        ? "Selective verification configured"
        : "No browser challenge configured",
    },
    {
      label: "Community mitigations",
      mode: communityCount ? s.mode : "off",
      note: `${communityCount} pinned rules`,
    },
    {
      label: "Custom rule groups",
      mode: customCount ? s.mode : "off",
      note: `${customCount} rules · group paths and methods apply`,
    },
    {
      label: "CIDR blocking",
      mode: cidrs ? s.mode : "off",
      note: `${cidrs} range${cidrs === 1 ? "" : "s"} / address selection${cidrs === 1 ? "" : "s"}`,
    },
    {
      label: "Geo blocking",
      mode: effective(s.mode, network?.geo_mode),
      note: `${network?.countries?.length || 0} countries selected`,
    },
    {
      label: "Connection limits",
      mode: s.connection_limits?.enabled ? s.mode : "off",
      note: "Per application, policy and replica",
    },
  ];
}

// exclusionsMarkup lists the rule exclusions the policy carries: whole-rule
// exclusions for every client and scoped exclusions with their own path,
// parameter and client boundaries.
export function exclusionsMarkup(policy: Policy): string {
  const managed = {
    ...defaultManagedSignatures(),
    ...(policy.spec.managed_signatures || {}),
  };
  if (!managed.set_id || managed.mode === "off")
    return '<p class="application-policy-note">Detection rules are off, so no rule exclusions apply.</p>';
  const global = managed.excluded_rule_ids || [];
  const scoped = managed.scoped_exclusions || [];
  if (!global.length && !scoped.length)
    return '<p class="application-policy-note">No detection rule exclusions.</p>';
  const items: string[] = [];
  if (global.length)
    items.push(
      `<li>Every client: ${global.map((id) => `#${esc(id)}`).join(", ")}</li>`,
    );
  for (const exclusion of scoped) {
    const parts = [
      exclusion.rule_ids.map((id) => `#${esc(id)}`).join(", "),
      exclusion.path_prefix ? `path ${esc(exclusion.path_prefix)}` : "",
      exclusion.parameters?.length
        ? `parameters ${esc(exclusion.parameters.join(", "))}`
        : "",
      exclusion.client_cidrs?.length
        ? `clients ${esc(exclusion.client_cidrs.join(", "))}`
        : "every client",
    ].filter(Boolean);
    items.push(`<li>${parts.join(" · ")}</li>`);
  }
  return `<div class="scope-exclusions"><h4>Detection rule exclusions</h4><ul>${items.join("")}</ul></div>`;
}

function scopeLevel(site: Site, addresses: string[]): string {
  const key = [...addresses].sort().join(",");
  const scope = site.protection_status?.scopes?.find(
    (entry) => [...entry.addresses].sort().join(",") === key,
  );
  const level = scope?.level;
  if (!level) return "";
  return statusBadge(level, `protection-status protection-status--${level}`);
}

function policyCard(
  site: Site,
  binding: PolicySummary,
  policies: Policy[],
  stacked: number,
): string {
  const policy = policies.find(
    (item) => item.id === binding.id && item.revision === binding.revision,
  );
  if (!policy)
    return `<div class="section-notice">${esc(binding.name)} changed while loading. Refresh for its current protection.</div>`;
  const network = policy.spec.network_access;
  const allowCount =
    (network?.allow_cidrs?.length || 0) +
    selectionCount(network?.allow_addresses);
  const shared = new Set(policy.applications.map((a) => a.site_id)).size;
  const eyebrow = binding.source_cidrs.length
    ? `Priority ${binding.priority} · ${esc(binding.source_cidrs.join(", "))}`
    : "Default · all other clients";
  return `<article class="application-policy"><div class="section-heading"><div><span class="application-eyebrow">${eyebrow}</span><h3>${esc(policy.spec.name)} <span class="muted">v${policy.revision}</span></h3></div>${button("edit-policy", "Edit policy", "secondary compact", policy.id)}</div><div class="application-components">${components(
    policy,
  )
    .map(
      (part) =>
        `<div><span>${part.label}</span>${modeBadge(part.mode)}<small>${esc(part.note)}</small></div>`,
    )
    .join("")}</div>${allowCount ? `<p class="application-policy-note">${allowCount} allow range${allowCount === 1 ? "" : "s"} / address selection${allowCount === 1 ? "" : "s"} bypass${allowCount === 1 ? "es" : ""} ${network?.allow_scope === "all" ? "all WAF protection" : "Geo checks"} when this policy is active.</p>` : ""}${
    stacked > 1
      ? `<p class="application-policy-note">Stacked: composes with ${stacked - 1} other polic${stacked === 2 ? "y" : "ies"} in this client scope — most protective settings win, exclusions union.</p>`
      : ""
  }<p class="application-policy-note">Shared by ${shared} application${shared === 1 ? "" : "s"}. Changes apply to every assignment. Body limits, scoped exceptions and request conditions still apply.</p>${exclusionsMarkup(policy)}</article>`;
}

export function policyScopePanel(
  site: Site,
  policies: Policy[] | null,
  failure: FailureKind | null,
): string {
  const link = `<a class="application-link" href="#policies">Manage assignments${icon("arrow")}</a>`;
  const head = `<div class="section-heading"><div><h2>Who gets which policy</h2><p class="muted">Smallest priority matches first; policies sharing a client scope stack and compose.</p></div>${link}</div>`;
  if (policies === null)
    return `<section class="application-panel" id="application-protection" tabindex="-1">${head}<div class="section-notice" data-section-state="error" data-failure-kind="${failure ?? "internal"}" role="alert">Protection could not be loaded. ${failureDetail(failure ?? "internal")} <button type="button" class="secondary compact" data-action="refresh">Retry</button></div></section>`;
  const local = site.protection || defaultLocal();
  const assignments = site.policies || [];
  const groups = groupByScope(assignments);
  const body = groups.length
    ? groups
        .map((group) => {
          const level = scopeLevel(site, group.addresses);
          return `<section class="scope-group"><div class="scope-group-heading"><div><span class="application-eyebrow">Client scope</span><h3>${esc(scopeLabel(group.addresses))}</h3></div>${level}</div>${group.bindings
            .map((binding) =>
              policyCard(site, binding, policies, group.bindings.length),
            )
            .join("")}</section>`;
        })
        .join("")
    : `<div class="application-local"><h3>Local application settings</h3><p>HTTP flood ${modeBadge(local.mode)} · Bot signals ${modeBadge(local.bot_mode)}</p><p>Detection rules require an assigned policy. Standalone custom rules are managed in Rules.</p><a class="application-link" href="#rules">Review standalone rules${icon("arrow")}</a></div>`;
  return `<section class="application-panel" id="application-protection" tabindex="-1">${head}${body}</section>`;
}

// defaultLocal is the fallback local-settings shape when the application has
// no stored protection record; only the two mode values are read here.
function defaultLocal() {
  return { mode: "off", bot_mode: "off" };
}
