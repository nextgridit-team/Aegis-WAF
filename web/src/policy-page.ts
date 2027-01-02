import { actorLabel, type AgentKeyName } from "./actor-name";
import { mountPolicyForm } from "./policy-sections/form";
import { pageHeader } from "./page-header";
import { chooseDialog, confirmDialog } from "./confirm-dialog";
import { drawSection, loadArray, sectionFailure, UserError } from "./failure";
import { emptyState } from "./empty-state";
import { modeBadge } from "./status";
import type { Column, TableRowInput } from "./ui";
import { plural } from "./plain-labels";
import { makeTemporaryBlocks } from "./temporary-blocks";
import { makeEmergencyRules } from "./emergency-rules";
import basics from "./policy-sections/basics";
import managedSignatures from "./policy-sections/managed-signatures";
import sensitivity from "./policy-sections/sensitivity";
import detectionPack from "./policy-sections/detection-pack";
import apiSettings from "./policy-sections/api-settings";
import applicationPresets from "./policy-sections/application-presets";
import signatureInspection from "./policy-sections/signature-inspection";
import signatureExceptions from "./policy-sections/signature-exceptions";
import advancedSignatureTuning from "./policy-sections/advanced-signature-tuning";
import floodProtection from "./policy-sections/flood-protection";
import endpointRates from "./policy-sections/endpoint-rates";
import deception from "./policy-sections/deception";
import botProtection from "./policy-sections/bot-protection";
import connectionLimits from "./policy-sections/connection-limits";
import websocket from "./policy-sections/websocket";
import clientRisk from "./policy-sections/client-risk";
import access from "./policy-sections/access";
import community from "./policy-sections/community";
import ruleGroups from "./policy-sections/rule-groups";
import applicationAssignments from "./policy-sections/application-assignments";
import type {
  ApplicationPresetView,
  CapacityCheck,
  CapacityReport,
  CommunityOfferRule,
  ExceptionDraft,
  Policy,
  PolicyFormContext,
  PolicySection,
  PolicySummary,
  Rule,
  RuleSetRollback,
  RuleSetUpdate,
  RuleSetWatch,
  Site,
  Spec,
} from "./policy-sections/types";
import type { AddressGroup, AddressObject } from "./address-objects";
import type { CommunityRule } from "./policy-community";
import {
  defaultManagedSignatures,
  type ManagedSignatures,
  type SignatureSet,
} from "./signature-sets";
export type {
  ApplicationPresetView,
  ExceptionDraft,
  Policy,
  PolicySummary,
  RuleSetRollback,
  RuleSetUpdate,
  RuleSetWatch,
} from "./policy-sections/types";

// An access row inspected with the detection pack records the derived set
// identifier <set>+pack:<digest>; compare the stored curated set id behind it.
const storedSetID = (id: string) => id.split("+pack:")[0];
const applicationCount = (applications: { site_id: number }[]) =>
  new Set(applications.map((assignment) => assignment.site_id)).size;
const applicationCountText = (count: number) =>
  `${count} application${count === 1 ? "" : "s"}`;
const applicationImpactText = (count: number) =>
  count === 0
    ? "Affects 0 applications"
    : `Shared by ${applicationCountText(count)}`;
// Compare scoped exceptions by their typed scope fields so a reordered key or
// a normalized empty field still reads as the same exception on save.
function scopedExceptionFingerprint(list: unknown): string {
  if (!Array.isArray(list)) return "[]";
  return JSON.stringify(
    list.map((entry: unknown) => {
      const value =
        entry && typeof entry === "object"
          ? (entry as Record<string, unknown>)
          : {};
      return [
        value.rule_ids ?? [],
        value.path_prefix ?? "",
        value.parameters ?? [],
        value.client_cidrs ?? [],
      ];
    }),
  );
}

type RuleSetExclusionDrop = {
  rule_id?: number;
  category?: string;
  path_prefix?: string;
  parameters?: string[];
  client_cidrs?: string[];
};
type RuleSetPreview = {
  policy_id: number;
  revision: number;
  current: {
    set_id: string;
    name: string;
    version: string;
    source_version?: string;
    curated: boolean;
  };
  available: {
    set_id: string;
    name: string;
    version: string;
    curated: boolean;
  };
  notice: boolean;
  security_fixes: boolean;
  switch_available: boolean;
  needs_review: boolean;
  review_reason?: string;
  incompatible_exclusions: RuleSetExclusionDrop[];
  recorded_traffic?: {
    lookback_minutes: number;
    covered_applications: number;
    sampled_requests: number;
    sample_truncated: boolean;
    evaluated_requests: number;
    newly_blocked: number;
    newly_unblocked: number;
    unknown_requests: number;
    unknown_path_not_recorded: number;
    warnings: string[];
  };
  rollback?: RuleSetRollback;
};

const sections: PolicySection[] = [
  basics,
  managedSignatures,
  sensitivity,
  detectionPack,
  apiSettings,
  applicationPresets,
  signatureInspection,
  signatureExceptions,
  advancedSignatureTuning,
  floodProtection,
  endpointRates,
  deception,
  botProtection,
  connectionLimits,
  websocket,
  clientRisk,
  access,
  community,
  ruleGroups,
  applicationAssignments,
];

type C = {
  api: <T>(p: string, m?: string, b?: unknown) => Promise<T>;
  sites: () => Site[];
  esc: (v: unknown) => string;
  table: (h: Column[], r: TableRowInput[], label: string) => string;
  openEditor: (t: string, h: string) => void;
  closeEditor: () => void | Promise<void>;
  navigate: (hash: string, state?: unknown) => void;
  formHandler: (id: string, f: (d: FormData) => Promise<void>) => void;
  refresh: () => Promise<void>;
  notice: (m: string, e?: boolean) => void;
  canManage: () => boolean;
  handleError: (error: unknown) => Promise<void>;
};
export type PolicyEditorState = {
  assignmentFocus: boolean;
  exceptionDraft?: ExceptionDraft;
  signaturePreset?: SignatureSet;
};
function readEditorState(raw: unknown): PolicyEditorState {
  if (!raw || typeof raw !== "object") return { assignmentFocus: false };
  const value = raw as Record<string, unknown>;
  const draft = value.exceptionDraft as Record<string, unknown> | undefined;
  const exceptionDraft =
    draft &&
    typeof draft.ruleID === "number" &&
    Number.isFinite(draft.ruleID) &&
    typeof draft.requestID === "number" &&
    Number.isFinite(draft.requestID) &&
    typeof draft.setID === "string"
      ? {
          ruleID: draft.ruleID,
          requestID: draft.requestID,
          setID: draft.setID,
        }
      : undefined;
  const preset = value.signaturePreset as Record<string, unknown> | undefined;
  const signaturePreset =
    preset &&
    typeof preset.id === "string" &&
    typeof preset.name === "string" &&
    typeof preset.version === "string" &&
    typeof preset.digest === "string" &&
    typeof preset.rule_count === "number"
      ? (preset as unknown as SignatureSet)
      : undefined;
  return {
    assignmentFocus: value.assignmentFocus === true,
    exceptionDraft,
    signaturePreset,
  };
}
export function policySummary(
  policies: PolicySummary[],
  esc: (v: unknown) => string,
) {
  return policies.length
    ? `<div class="info-panel"><strong>Managed by policies</strong><p>${policies.map((p) => `${esc(p.name)} · ${modeBadge(p.mode)} · ${p.source_cidrs.length ? esc(p.source_cidrs.join(", ")) : "Default / all other clients"}`).join("<br>")}</p><a href="#policies">Manage policies and application assignments</a></div>`
    : "";
}
type RuleSetWatchDraft = {
  enabled: boolean;
  window: string;
  min: string;
  result: string;
};
// The Policies page re-renders on each background poll. The watch setting is
// a form, so edits that are still being made are kept across that render and
// dropped once they match the stored setting again.
const ruleSetWatchDrafts = new Map<number, RuleSetWatchDraft>();

function captureRuleSetWatchDrafts(): void {
  for (const box of document.querySelectorAll<HTMLElement>(
    "[data-rule-set-watch]",
  )) {
    const id = Number(box.dataset.ruleSetWatch);
    const enabled = box.querySelector<HTMLInputElement>(
      'input[name="rule-set-watch-enabled"]',
    );
    const windowInput = box.querySelector<HTMLInputElement>(
      'input[name="rule-set-watch-window"]',
    );
    const minInput = box.querySelector<HTMLInputElement>(
      'input[name="rule-set-watch-min"]',
    );
    const resultInput = box.querySelector<HTMLSelectElement>(
      'select[name="rule-set-watch-result"]',
    );
    if (
      !Number.isFinite(id) ||
      !enabled ||
      !windowInput ||
      !minInput ||
      !resultInput
    )
      continue;
    ruleSetWatchDrafts.set(id, {
      enabled: enabled.checked,
      window: windowInput.value,
      min: minInput.value,
      result: resultInput.value,
    });
  }
}

function settleRuleSetWatchDrafts(policies: Policy[]): void {
  for (const [id, draft] of ruleSetWatchDrafts) {
    const saved = policies.find((p) => p.id === id)?.rule_set_watch;
    if (
      !saved ||
      (draft.enabled === saved.enabled &&
        draft.window === String(saved.window_minutes) &&
        draft.min === String(saved.min_compared_requests) &&
        draft.result === saved.allowed_result)
    )
      ruleSetWatchDrafts.delete(id);
  }
}

function ruleSetWatchNotice(p: Policy, esc: (v: unknown) => string): string {
  const w: RuleSetWatch | undefined = p.rule_set_watch;
  if (!w) return "";
  const draft = ruleSetWatchDrafts.get(p.id);
  const enabled = draft ? draft.enabled : w.enabled;
  const windowValue = draft ? draft.window : String(w.window_minutes);
  const minValue = draft ? draft.min : String(w.min_compared_requests);
  const resultValue = draft ? draft.result : w.allowed_result;
  const latest = w.latest;
  const state = w.state;
  const cost = w.cost;
  const from = latest?.from_version || p.rule_set_update?.current_version || "";
  const to = latest?.to_version || p.rule_set_update?.available_version || "";
  let title = `${p.spec.name} · watch a newer rule set before switching`;
  let summary =
    "The newer set only watches beside the current one; the current set keeps protecting until the switch.";
  if (state === "watching" && latest) {
    title = `${p.spec.name} · watching ${to} beside ${from}`;
    const inactive =
      w.comparison === "inactive"
        ? w.comparison_reason === "pending_revision_inspects_nothing"
          ? " The comparison is inactive: the newer set inspects no detection rules."
          : " The comparison is inactive: the current policy inspects no detection rules."
        : "";
    const dropped =
      latest.dropped > 0
        ? ` ${latest.dropped} comparisons were dropped before they could be counted.`
        : "";
    summary = `Compared ${latest.compared} requests: ${latest.newly_blocked} would be newly blocked and ${latest.newly_allowed} blocked today would get through.${latest.decision_reason ? ` ${latest.decision_reason}` : ""}${dropped}${inactive}`;
  } else if (state === "kept" && latest) {
    title = `${p.spec.name} · did not switch to ${to}`;
    summary = `${latest.decision_reason || "The watch result did not allow the switch."} Automatic switching is paused for this rule set; turn it on again to watch once more.`;
  } else if (state === "switched" && latest) {
    title = `${p.spec.name} · switched to ${to} automatically`;
    summary = `${latest.decision_reason || "No newly blocked or newly allowed request was found."} Returning to the previous set turns automatic switching off.`;
  } else if (state === "waiting") {
    title = `${p.spec.name} · waiting for a newer rule set`;
    summary =
      "A newer rule set starts watching on live traffic as soon as one is bundled.";
  } else if (state === "stopped" && w.disabled_reason === "rolled_back") {
    title = `${p.spec.name} · automatic rule set switches are off`;
    summary =
      "Going back to the previous rule set stopped automatic switches until you turn them on again.";
  }
  const costText = `Watching a second set adds about ${cost.per_request_ms} ms of inspection per watched request and about ${cost.engine_memory_mib} MiB of engine memory per watched policy, per replica.`;
  return `<div class="notice rule-set-watch-notice" role="status" data-rule-set-watch="${p.id}"><div><strong>${esc(title)}</strong><p>${esc(summary)}</p><label class="check"><input type="checkbox" name="rule-set-watch-enabled" ${enabled ? "checked" : ""}><span>Watch a newer rule set before switching</span></label><div class="form-grid"><label class="field">Watch for (minutes)<input type="number" name="rule-set-watch-window" min="1" max="1440" step="1" required value="${esc(windowValue)}"></label><label class="field">Switch only after compared requests<input type="number" name="rule-set-watch-min" min="1" max="1000000" step="1" required value="${esc(minValue)}"></label><label class="field">Result that allows the switch<select name="rule-set-watch-result"><option value="clean" ${resultValue === "clean" ? "selected" : ""}>No request changes outcome</option><option value="exact" ${resultValue === "exact" ? "selected" : ""}>No rule matches change either</option></select></label></div><small>${esc(costText)}</small><div class="row-actions"><button type="button" class="secondary compact" data-action="save-rule-set-watch" data-id="${p.id}">Save watch setting</button></div></div></div>`;
}
export function makePoliciesPage(c: C) {
  const { api, esc } = c;
  let policies: Policy[] = [];
  // The policy id whose history the current #policies?history=<id> address asked
  // for; cleared when the dialog closes so the same link can be followed again.
  let openedHistory = 0;
  const tempBlocks = makeTemporaryBlocks(c);
  const emergencyRules = makeEmergencyRules(c);
  const btn = (action: string, label: string, id?: number) =>
    `<button type="button" class="secondary compact" data-action="${action}" ${id ? `data-id="${id}"` : ""}>${label}</button>`;
  async function render() {
    const requestedHistory = Number(
      new URLSearchParams(location.hash.split("?")[1]).get("history"),
    );
    if (!requestedHistory) openedHistory = 0;
    const result = await loadArray("Protection policies", () =>
      api<Policy[]>("/policies"),
    );
    const tempSection = await tempBlocks.renderSection();
    const emergencySection = await emergencyRules.renderSection();
    // Capture after every fetch: edits typed while a response was in flight
    // are still in the DOM here, and no await sits between this capture and
    // the swap.
    captureRuleSetWatchDrafts();
    policies = result.ok ? result.value : [];
    if (result.ok) settleRuleSetWatchDrafts(policies);
    if (requestedHistory && requestedHistory !== openedHistory) {
      openedHistory = requestedHistory;
      void history(requestedHistory).catch(c.handleError);
    }
    const assignments = c.sites().map((site) => {
      const bindings = policies
        .flatMap((p) =>
          p.applications
            .filter((a) => a.site_id === site.id)
            .map((a) => ({ p, a })),
        )
        .sort((x, y) => x.a.priority - y.a.priority);
      return [
        `<strong>${esc(site.name)}</strong>`,
        bindings.length
          ? bindings
              .map(
                ({ p, a }) =>
                  `<strong>${esc(p.spec.name)}</strong>${p.built_in ? "<small>Included baseline · editable</small>" : ""}<small>${a.source_cidrs.length ? `${esc(a.source_cidrs.join(", "))} · priority ${a.priority}` : "Default for all other clients"} · ${modeBadge(p.spec.mode)} · v${p.revision}</small>`,
              )
              .join("<br>")
          : '<span class="muted">Local application settings</span>',
      ];
    });
    const clientRiskNotices = policies
      .filter((p) => p.client_risk_zero_weights_notice)
      .map(
        (p) =>
          `<div class="notice warning client-risk-notice" role="status" data-client-risk-zero-notice="${p.id}"><div><strong>${esc(p.spec.name)} · deception client-risk signals are off</strong><p>Trap-path weight scores requests to decoy routes that legitimate clients never ask for; canary-trip weight scores requests carrying a planted decoy credential. Both weights are 0 now, so these signals add nothing to a client's risk score. Restoring sets them to 8 and 100. The earlier policy editor saved these zeros silently.</p><div class="row-actions"><button type="button" class="secondary compact" data-action="client-risk-restore-defaults" data-id="${p.id}">Restore defaults</button><button type="button" class="secondary compact" data-action="client-risk-keep-off" data-id="${p.id}">Keep them off</button></div></div></div>`,
      )
      .join("");
    const communityNotices = policies
      .map((p) => {
        const parts: string[] = [];
        if (p.community_selection_notice && p.spec.community_mitigations) {
          parts.push(
            `<div class="notice warning community-selection-notice" role="status" data-community-selection-notice="${p.id}"><div><strong>${esc(p.spec.name)} · community rules moved to Recommended</strong><p>The last update limited this policy to ${p.spec.community_mitigations.rules.length} rules. Use All available to restore every active rule.</p><div class="row-actions"><button type="button" class="secondary compact" data-action="community-selection-use-all" data-id="${p.id}">Use All available</button><button type="button" class="secondary compact" data-action="community-selection-keep" data-id="${p.id}">Keep recommended</button></div></div></div>`,
          );
        }
        const offer = p.community_selection_offer;
        const gone = offer
          ? (offer.rules_that_would_go_count ??
            offer.rules_that_would_go?.length ??
            0)
          : 0;
        if (offer && gone > 0) {
          parts.push(
            `<div class="notice community-selection-offer" role="status" data-community-selection-offer="${p.id}"><div><strong>${esc(p.spec.name)} · Recommended community set offered</strong><p>Recommended (${offer.recommended_count}) removes ${gone} rules from this policy.</p><div class="muted" data-community-offer-rules="${p.id}" hidden></div><div class="row-actions"><button type="button" class="secondary compact" data-action="community-offer-rules" data-id="${p.id}">Show rules that would go</button><button type="button" class="secondary compact" data-action="community-offer-preview" data-id="${p.id}">Preview effect</button><button type="button" class="secondary compact" data-action="community-offer-use-recommended" data-id="${p.id}">Use Recommended</button></div></div></div>`,
          );
        }
        return parts.join("");
      })
      .join("");
    const ruleSetNotices = policies
      .filter((p) => p.rule_set_update)
      .map((p) => {
        const u = p.rule_set_update!;
        const security = u.security_fixes
          ? "The newer set includes security fixes."
          : "The newer set does not list security fixes.";
        const curved = u.curated
          ? ` ${esc(u.review_reason || "Curated sets need review before switching.")}`
          : "";
        return `<div class="notice warning rule-set-update-notice" role="status" data-rule-set-update-notice="${p.id}"><div><strong>${esc(p.spec.name)} · uses older rule set ${esc(u.current_version)}</strong><p>Bundled set is ${esc(u.available_version)}. ${security}${curved}</p><div class="row-actions">${u.switch_available ? `<button type="button" class="secondary compact" data-action="review-rule-set-switch" data-id="${p.id}">Review switch</button>` : ""}</div></div></div>`;
      })
      .join("");
    const watchNotices = policies
      .filter(
        (p) =>
          p.rule_set_watch &&
          (p.rule_set_update?.switch_available ||
            p.rule_set_watch.state !== "off" ||
            p.rule_set_watch.enabled),
      )
      .map((p) => ruleSetWatchNotice(p, esc))
      .join("");
    const rollbackNotices = policies
      .filter((p) => p.rule_set_rollback)
      .map((p) => {
        const r = p.rule_set_rollback!;
        return `<div class="notice rule-set-rollback-notice" role="status" data-rule-set-rollback-notice="${p.id}"><div><strong>${esc(p.spec.name)} · switched from ${esc(r.from_version)} to ${esc(r.to_version)}</strong><p>Return to the previous set and settings in one step.</p><div class="row-actions"><button type="button" class="secondary compact" data-action="rollback-rule-set" data-id="${p.id}">Return to ${esc(r.from_version)}</button></div></div></div>`;
      })
      .join("");
    const policiesSection = result.ok
      ? drawSection(
          "Protection policies",
          policies,
          () =>
            policies.length
              ? c.table(
                  ["Policy", "Mode", "Groups / rules", "Applications", ""],
                  policies.map((p) => ({
                    cells: [
                      `<strong>${esc(p.spec.name)}</strong>${p.built_in ? "<small>Included baseline · editable</small>" : ""}<small>${esc(p.spec.description)}</small><small>Version ${p.revision}</small>`,
                      modeBadge(p.spec.mode),
                      `${p.spec.community_mitigations?.enabled ? `${plural(p.spec.community_mitigations.rules.length, "community mitigation")} · ` : ""}${plural(p.spec.groups.length, "group")} · ${plural(
                        p.spec.groups.reduce((n, g) => n + g.rules.length, 0),
                        "rule",
                      )}${p.spec.managed_signatures && p.spec.managed_signatures.mode !== "off" ? `<small>OWASP CRS · ${modeBadge(p.spec.managed_signatures.mode)}</small>` : ""}`,
                      `<span>${p.applications.length} assigned</span>`,
                    ],
                    actions: [
                      {
                        label: "Edit",
                        action: "edit-policy",
                        id: p.id,
                        visible: true,
                      },
                      {
                        label: "Assign applications",
                        action: "assign-policy",
                        id: p.id,
                      },
                      {
                        label: "History",
                        action: "policy-history",
                        id: p.id,
                      },
                      {
                        label: "Duplicate",
                        action: "duplicate-policy",
                        id: p.id,
                      },
                      {
                        label: "Delete",
                        action: "delete-policy",
                        id: p.id,
                        danger: true,
                      },
                    ],
                  })),
                  "Protection policies",
                )
              : emptyState({
                  description:
                    "Policies you create appear here. Use Create policy to add one and assign it to your applications.",
                }),
          "section",
        )
      : sectionFailure(result.kind, "Protection policies", "section");
    return (
      pageHeader({
        title: "Policies",
        description:
          "Reusable protection, rule groups and source-based application assignments.",
        primary:
          '<button type="button" class="primary" data-action="new-policy">Create policy</button>',
      }) +
      `<div class="info-panel"><h3>Match the client, then choose its policy</h3><p>Assign an External default policy first, then add Internal or trusted-office CIDRs at a higher priority. Smaller numbers match first. A CIDR assignment selects a policy; it does not automatically allow all traffic.</p></div>` +
      clientRiskNotices +
      communityNotices +
      ruleSetNotices +
      rollbackNotices +
      watchNotices +
      policiesSection +
      `<section class="section"><h2>Who gets which policy</h2><p class="muted">CIDR selection uses verified client identity. Unresolved proxy identity uses only the default policy. Headers, proxy trust and the bypass list remain application-specific.</p>${assignments.length ? c.table(["Application", "First-match policy order"], assignments, "Application policy assignments") : emptyState({ description: "Applications appear here with their assigned policies. Add an application before assigning a policy.", link: { href: "#applications", label: "Open applications" } })}</section>` +
      tempSection +
      emergencySection
    );
  }
  function exceptionDraftError(p: Policy | undefined, draft: ExceptionDraft) {
    if (!p)
      return "This policy is no longer available. Refresh the application to review its assignments.";
    const managed = {
      ...defaultManagedSignatures(),
      ...p.spec.managed_signatures,
    };
    if (storedSetID(managed.set_id) !== storedSetID(draft.setID))
      return "The policy now uses a different signature set. Review its current rules before adding an exception.";
    if ((managed.scoped_exclusions?.length || 0) >= 32)
      return "This policy already has 32 scoped exceptions. Review existing exceptions before adding another.";
    return "";
  }
  async function renderEditor(
    view: HTMLElement,
    id?: number,
    rawState: unknown = {},
  ) {
    const { assignmentFocus, signaturePreset, exceptionDraft } =
      readEditorState(rawState);
    policies = await api<Policy[]>("/policies");
    const p = policies.find((p) => p.id === id);
    if (id !== undefined && !p)
      throw new UserError(
        "This policy is no longer available. Refresh the application to review its assignments.",
      );
    if (exceptionDraft) {
      const problem = exceptionDraftError(p, exceptionDraft);
      if (problem) throw new UserError(problem);
    }
    const [
      localRules,
      sets,
      objects,
      addressGroups,
      catalogue,
      capacity,
      applicationPresets,
    ] = await Promise.all([
      api<Rule[]>("/rules"),
      api<SignatureSet[]>("/signature-sets"),
      api<AddressObject[]>("/address-objects"),
      api<AddressGroup[]>("/address-groups"),
      api<CommunityRule[]>("/rule-catalog"),
      api<CapacityReport>("/policy-capacity"),
      api<ApplicationPresetView[]>("/application-presets").then(
        (presets) => presets,
        () => [] as ApplicationPresetView[],
      ),
    ]);
    if (!view.isConnected) return;
    const rules = localRules;
    const spec: Spec = structuredClone(
      p?.spec || {
        name: "",
        description: "",
        mode: "observe",
        flood_enabled: false,
        bot_enabled: false,
        block_empty_user_agent: false,
        requests_per_second: 20,
        burst: 60,
        site_requests_per_second: 1000,
        site_burst: 2000,
        groups: [],
      },
    );
    const legacy = spec.groups.flatMap((g) => g.rules.filter((r) => r.feed));
    const community = spec.community_mitigations || {
      enabled: legacy.length > 0,
      rules: legacy,
    };
    const savedManaged = {
      ...defaultManagedSignatures(),
      ...(!p && sets.length
        ? {
            set_id: [...sets].reverse().find((set) => !set.curation)?.id || "",
            mode: "observe",
          }
        : {}),
      ...spec.managed_signatures,
    };
    const managed = signaturePreset
      ? {
          ...savedManaged,
          set_id: signaturePreset.id,
          mode:
            savedManaged.set_id === signaturePreset.id &&
            savedManaged.mode !== "off"
              ? savedManaged.mode
              : "observe",
        }
      : savedManaged;
    if (exceptionDraft) {
      managed.scoped_exclusions = [
        ...(managed.scoped_exclusions || []),
        { rule_ids: [exceptionDraft.ruleID] },
      ];
    }
    view.innerHTML =
      pageHeader({
        title: p ? "Edit policy" : "Create policy",
        description: p
          ? `${p.spec.name} · version ${p.revision}`
          : "New protection policy",
      }) +
      '<div id="route-message" aria-live="polite"></div>' +
      '<form id="policy-form"></form>';
    const form = document.getElementById(
      "policy-form",
    ) as HTMLFormElement | null;
    if (!form) return;
    const context: PolicyFormContext = {
      api,
      esc,
      sites: c.sites,
      notice: c.notice,
      policy: p,
      spec,
      sets,
      catalogue,
      capacity,
      applicationPresets,
      objects,
      addressGroups,
      community,
      managed,
      rules,
      assignmentFocus,
      exceptionDraft,
    };
    const mounted = mountPolicyForm(form, sections, context);
    c.formHandler("policy-form", async (f) => {
      const {
        spec: nextSpec,
        managed: managedRecord,
        request,
      } = mounted.read(f);
      const policyModeBefore = String(nextSpec.mode);
      const managedSignatures = managedRecord as unknown as ManagedSignatures;
      const assignments = Array.isArray(request.applications)
        ? (request.applications as { site_id: number }[])
        : [];
      const scopedExceptions = managedSignatures.scoped_exclusions || [];
      let policyMode = policyModeBefore;
      let observeFirst = false;
      if (
        policyMode === "block" &&
        managedSignatures.mode === "block" &&
        scopedExceptionFingerprint(scopedExceptions) !==
          scopedExceptionFingerprint(
            p?.spec.managed_signatures?.scoped_exclusions,
          )
      ) {
        const affected = applicationImpactText(
          applicationCount(assignments),
        ).toLowerCase();
        const choice = await chooseDialog({
          title: "Save with Observe first?",
          body: `<p><strong>${esc(p?.spec.name || String(nextSpec.name || "This policy"))}</strong> is in Block mode and ${affected}. The scoped-exception change takes effect as soon as you save.</p><p>Save in Observe mode to record matches without blocking, then switch to Block once the change is verified.</p>`,
          choices: [
            { value: "block", label: "Save in Block mode" },
            {
              value: "observe",
              label: "Save in Observe mode",
              tone: "primary",
            },
          ],
          initialFocus: 1,
        });
        if (!choice) return;
        if (choice === "observe") {
          nextSpec.mode = "observe";
          policyMode = "observe";
          observeFirst = true;
        }
      }
      // A new distinct managed-signature configuration compiles an engine
      // per replica under a memory budget: warn before save, and name the
      // nearest reusable one. Over-budget is guidance, not a save gate.
      if (managedSignatures.mode !== "off" && policyMode !== "off") {
        const check = await api<CapacityCheck>(
          "/policy-capacity/check",
          "POST",
          {
            policy_id: p?.id || 0,
            mode: policyMode,
            options: managedSignatures,
          },
        );
        if (check.would_create_new) {
          const nearest = check.nearest_policy
            ? ` The nearest reusable configuration is policy "${check.nearest_policy}", differing only by ${check.differing_fields.join(", ")}.`
            : "";
          const summary = check.blocked
            ? `This policy starts managed-signature configuration ${check.distinct_after}; the active engine set would use roughly ${Math.round(check.estimated_bytes / 1048576)} MiB against this replica's ${Math.round(check.memory_budget / 1048576)} MiB engine budget. Engines evict and recompile under memory pressure, so inspection keeps working, but a persistently over-budget set costs recompiles. Raise MANAGED_ENGINE_MEMORY or consolidate configurations.`
            : `This policy starts managed-signature configuration ${check.distinct + 1}, roughly ${Math.round(check.candidate_bytes / 1048576)} MiB per replica.`;
          const confirmed = await confirmDialog({
            title: check.blocked
              ? "Save over the engine memory budget"
              : "Save a new signature configuration",
            body: `<p>${esc(summary)}${nearest ? ` ${esc(nearest.trim())}` : ""}</p>`,
            action: "Save anyway",
            tone: "primary",
          });
          if (!confirmed) return;
        }
      }
      await api(`/policies${p ? `/${p.id}` : ""}`, p ? "PUT" : "POST", {
        revision: p?.revision || 0,
        refresh_rules: request.refresh_rules,
        refresh_rule_ids: request.refresh_rule_ids,
        spec: nextSpec,
        applications: request.applications,
      });
      await c.closeEditor();
      c.notice(
        observeFirst
          ? "Policy saved in Observe mode. Switch to Block once the change is verified."
          : "Policy saved. Assigned applications update automatically.",
      );
    });
  }
  async function history(id: number) {
    const p = policies.find((p) => p.id === id);
    if (!p) return;
    const [versions, keysResult] = await Promise.all([
      api<{ revision: number; spec: Spec; at: string; actor: string }[]>(
        `/policies/${id}/history`,
      ),
      loadArray<AgentKeyName>("Agent API keys", () =>
        api<AgentKeyName[]>("/agent-keys"),
      ),
    ]);
    const keys = keysResult.ok ? keysResult.value : [];
    c.openEditor(
      `${p.spec.name} · history`,
      c.table(
        ["Version", "Mode", "Saved", "Changed by", ""],
        versions.map((v) =>
          v.revision === p.revision
            ? [
                String(v.revision),
                modeBadge(v.spec.mode),
                esc(new Date(v.at).toLocaleString()),
                actorLabel(v.actor, keys),
                '<span class="muted">Current</span>',
              ]
            : {
                cells: [
                  String(v.revision),
                  modeBadge(v.spec.mode),
                  esc(new Date(v.at).toLocaleString()),
                  actorLabel(v.actor, keys),
                ],
                actions: [
                  {
                    label: "Restore",
                    action: "rollback-policy",
                    attrs: { "data-version": String(v.revision) },
                    id,
                    visible: true,
                  },
                ],
              },
        ),
        "Policy versions",
      ) +
        `<p class="muted">Restore changes the policy's protection and rule snapshots for its current assignments. It does not restore old assignments.</p>`,
    );
    document.getElementById("editor")?.addEventListener(
      "close",
      () => {
        openedHistory = 0;
        if (location.hash.includes("history="))
          window.history.replaceState(null, "", "#policies");
      },
      { once: true },
    );
  }
  async function reviewRuleSetSwitch(id: number) {
    const p = policies.find((item) => item.id === id);
    if (!p || !p.rule_set_update) return;
    const u: RuleSetUpdate = p.rule_set_update;
    const preview = await api<RuleSetPreview>(
      `/policies/${id}/rule-set-update`,
    );
    const drops = preview.incompatible_exclusions.length
      ? `<div class="notice warning" role="status"><div><strong>Exclusions that no longer fit ${esc(preview.available.version)}</strong><p>${preview.incompatible_exclusions
          .map(
            (drop: RuleSetExclusionDrop) =>
              `${drop.rule_id !== undefined ? `#${drop.rule_id}` : esc(drop.category ?? "")}${drop.path_prefix ? ` on ${esc(drop.path_prefix)}` : ""}${drop.parameters?.length ? ` (${esc(drop.parameters.join(", "))})` : ""}`,
          )
          .join(", ")}</p><p>They are removed by the switch.</p></div></div>`
      : `<p class="muted">No exclusions need to be dropped.</p>`;
    const traffic = preview.recorded_traffic;
    const coveredApps = traffic
      ? `${traffic.covered_applications} application${traffic.covered_applications === 1 ? "" : "s"}`
      : "";
    const trafficText = traffic
      ? traffic.sampled_requests
        ? `${traffic.evaluated_requests} of ${traffic.sampled_requests} recorded requests in the last ${traffic.lookback_minutes} minutes were re-evaluated for ${coveredApps}: ${traffic.newly_blocked} newly blocked, ${traffic.newly_unblocked} newly allowed, ${traffic.unknown_requests} unknown.${traffic.sample_truncated ? " The sample was truncated." : ""}`
        : `No recorded requests in the last ${traffic.lookback_minutes} minutes for the ${coveredApps} using this policy.`
      : "";
    const warnings = traffic?.warnings?.length
      ? `<small>${traffic.warnings.map(esc).join(" ")}</small>`
      : "";
    const action = preview.switch_available
      ? `<form id="rule-set-switch-form"><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Switch to ${esc(preview.available.version)}">Switch to ${esc(preview.available.version)}</button></div></form>`
      : `<div class="form-actions"><button type="button" class="secondary" data-action="cancel">Close</button></div>`;
    const review = preview.needs_review
      ? `<div class="notice warning" role="status"><div><strong>Review before switching</strong><p>${esc(preview.review_reason || "Curated sets need review before switching.")}</p></div></div>`
      : "";
    c.openEditor(
      `Rule set update · ${p.spec.name}`,
      `<p class="form-intro">${esc(u.current_version)} → ${esc(preview.available.version)} · ${preview.security_fixes ? "The newer set includes security fixes." : "The newer set does not list security fixes."}</p>${review}${drops}<div class="info-panel"><h3>Recorded traffic</h3><p>${esc(trafficText)}</p>${warnings}</div>${action}`,
    );
    if (preview.switch_available)
      c.formHandler("rule-set-switch-form", async () => {
        await api(`/policies/${id}/rule-set/switch`, "POST", {
          revision: p.revision,
        });
        c.closeEditor();
        await c.refresh();
        c.notice(`Policy switched to ${preview.available.version}.`);
      });
  }
  async function loadCommunityOfferRules(id: number): Promise<CommunityOfferRule[]> {
    const p = policies.find((item) => item.id === id);
    if (!p) return [];
    let rules = p.community_selection_offer?.rules_that_would_go;
    if (!rules) {
      const full = await api<Policy>(`/policies/${id}`);
      rules = full.community_selection_offer?.rules_that_would_go ?? [];
      if (p.community_selection_offer && full.community_selection_offer)
        p.community_selection_offer = full.community_selection_offer;
    }
    return rules;
  }
  async function previewCommunityOffer(id: number) {
    const p = policies.find((item) => item.id === id);
    const offer = p?.community_selection_offer;
    if (!p || !offer) return;
    const rules = await loadCommunityOfferRules(id);
    const current = p.community_selection_offer ?? offer;
    const gone = current.rules_that_would_go_count ?? rules.length;
    const query = current.preview?.query ?? "community_selection=recommended";
    const preview = await api<RuleSetPreview>(
      `/policies/${id}/rule-set-update?${query}`,
    );
    const traffic = preview.recorded_traffic;
    const coveredApps = traffic
      ? `${traffic.covered_applications} application${traffic.covered_applications === 1 ? "" : "s"}`
      : "";
    const trafficText = traffic
      ? traffic.sampled_requests
        ? `${traffic.evaluated_requests} of ${traffic.sampled_requests} recorded requests in the last ${traffic.lookback_minutes} minutes were re-evaluated for ${coveredApps}: ${traffic.newly_blocked} newly blocked, ${traffic.newly_unblocked} newly allowed, ${traffic.unknown_requests} unknown.${traffic.sample_truncated ? " The sample was truncated." : ""}`
        : `No recorded requests in the last ${traffic.lookback_minutes} minutes for the ${coveredApps} using this policy.`
      : "";
    const warnings = traffic?.warnings?.length
      ? `<small>${traffic.warnings.map(esc).join(" ")}</small>`
      : "";
    c.openEditor(
      `Recommended community set · ${p.spec.name}`,
      `<p class="form-intro">Recommended (${offer.recommended_count}) removes ${gone} rules from this policy.</p><details class="advanced"><summary>Rules that would go</summary><p>${esc(rules.map((rule) => rule.name).join(", "))}</p></details><div class="info-panel"><h3>Recorded traffic</h3><p>${esc(trafficText)}</p>${warnings}</div><form id="community-offer-form"><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Close</button><button type="submit" class="primary" data-label="Use Recommended">Use Recommended</button></div></form>`,
    );
    c.formHandler("community-offer-form", async () => {
      const spec = structuredClone(p.spec);
      if (spec.community_mitigations)
        spec.community_mitigations.selection = "recommended";
      await api(`/policies/${id}`, "PUT", {
        revision: p.revision,
        spec,
        applications: p.applications,
      });
      await c.closeEditor();
      await c.refresh();
      c.notice("Policy now uses the Recommended community set.");
    });
  }
  async function handle(
    action: string | undefined,
    id: number,
    button: HTMLElement,
  ) {
    if (await emergencyRules.handle(action, id)) return true;
    if (await tempBlocks.handle(action, id)) return true;
    const p = policies.find((p) => p.id === id);
    switch (action) {
      case "new-policy":
        c.navigate("policies/new");
        return true;
      case "edit-policy":
        await openCurrentPolicy(id);
        return true;
      case "assign-policy":
        await openPolicy(id, { assignmentFocus: true });
        return true;
      case "policy-history":
        await history(id);
        return true;
      case "duplicate-policy": {
        if (!p) return true;
        const copy = await api<{ name?: string }>(
          `/policies/${id}/duplicate`,
          "POST",
          { revision: p.revision },
        );
        await c.refresh();
        c.notice(
          `Policy duplicated${copy.name ? ` as ${copy.name}` : ""}. The copy has no applications.`,
        );
        return true;
      }
      case "review-rule-set-switch":
        await reviewRuleSetSwitch(id);
        return true;
      case "save-rule-set-watch": {
        if (!p) return true;
        const box = button.closest(
          "[data-rule-set-watch]",
        ) as HTMLElement | null;
        if (!box) return true;
        const checked = box.querySelector<HTMLInputElement>(
          'input[name="rule-set-watch-enabled"]',
        );
        const windowInput = box.querySelector<HTMLInputElement>(
          'input[name="rule-set-watch-window"]',
        );
        const minInput = box.querySelector<HTMLInputElement>(
          'input[name="rule-set-watch-min"]',
        );
        const resultInput = box.querySelector<HTMLSelectElement>(
          'select[name="rule-set-watch-result"]',
        );
        if (!checked || !windowInput || !minInput || !resultInput) return true;
        const enabled = checked.checked;
        await api(`/policies/${id}/rule-set-watch`, "PUT", {
          revision: p.revision,
          enabled,
          window_minutes: Number(windowInput.value),
          min_compared_requests: Number(minInput.value),
          allowed_result: resultInput.value,
        });
        await c.refresh();
        c.notice(
          enabled ? "Rule set watch setting saved." : "Rule set watch stopped.",
        );
        return true;
      }
      case "rollback-rule-set": {
        const rollback = p?.rule_set_rollback;
        if (!p || !rollback) return true;
        const choice = await chooseDialog({
          title: `Return to ${rollback.from_version}`,
          body: `<p>Return <strong>${esc(p.spec.name)}</strong> to ${esc(rollback.from_version)} with its previous set and settings?</p>`,
          choices: [
            {
              value: "return",
              label: `Return to ${rollback.from_version}`,
              tone: "primary",
            },
          ],
        });
        if (choice === "return") {
          await api(`/policies/${id}/rule-set/rollback`, "POST", {
            revision: p.revision,
          });
          await c.refresh();
          c.notice(
            `Policy returned to ${rollback.from_version} with its previous set and settings.`,
          );
        }
        return true;
      }
      case "client-risk-restore-defaults": {
        const weights = p?.spec.client_risk?.weights;
        if (!p || !weights) return true;
        const spec = structuredClone(p.spec);
        if (spec.client_risk)
          spec.client_risk.weights = {
            ...weights,
            trap_path: 8,
            canary_trip: 100,
          };
        await api(`/policies/${id}`, "PUT", {
          revision: p.revision,
          spec,
          applications: p.applications,
        });
        await c.refresh();
        c.notice(
          "Trap-path and canary-trip defaults restored. The policy was saved with a new revision.",
        );
        return true;
      }
      case "client-risk-keep-off": {
        if (!p) return true;
        await api(`/policies/${id}/client-risk-zero-weights/keep-off`, "POST", {
          revision: p.revision,
        });
        await c.refresh();
        c.notice("Trap-path and canary-trip weights kept off for this policy.");
        return true;
      }
      case "community-selection-use-all": {
        if (!p?.spec.community_mitigations) return true;
        const catalogue = await api<
          { id: number; official?: boolean; retired?: boolean }[]
        >("/rule-catalog?summary=true&limit=200");
        const spec = structuredClone(p.spec);
        if (spec.community_mitigations) {
          spec.community_mitigations.selection = "all";
          spec.community_mitigations.rule_ids = catalogue
            .filter((rule) => rule.official && !rule.retired)
            .map((rule) => rule.id);
        }
        await api(`/policies/${id}`, "PUT", {
          revision: p.revision,
          spec,
          applications: p.applications,
        });
        await c.refresh();
        c.notice(
          "All available community rules restored. The policy was saved with a new revision.",
        );
        return true;
      }
      case "community-selection-keep": {
        if (!p) return true;
        await api(
          `/policies/${id}/community-selection-notice/keep-recommended`,
          "POST",
          { revision: p.revision },
        );
        await c.refresh();
        c.notice("Recommended community rules kept for this policy.");
        return true;
      }
      case "community-offer-use-recommended": {
        if (!p?.spec.community_mitigations) return true;
        const spec = structuredClone(p.spec);
        if (spec.community_mitigations)
          spec.community_mitigations.selection = "recommended";
        await api(`/policies/${id}`, "PUT", {
          revision: p.revision,
          spec,
          applications: p.applications,
        });
        await c.refresh();
        c.notice("Policy now uses the Recommended community set.");
        return true;
      }
      case "community-offer-rules": {
        const rules = await loadCommunityOfferRules(id);
        const list = document.querySelector<HTMLElement>(
          `[data-community-offer-rules="${id}"]`,
        );
        if (list) {
          list.hidden = false;
          list.textContent = rules.map((rule) => rule.name).join(", ");
        }
        button.hidden = true;
        return true;
      }
      case "community-offer-preview":
        await previewCommunityOffer(id);
        return true;
      case "rollback-policy": {
        if (!p) return true;
        const target = Number(button.dataset.version);
        const affected = applicationImpactText(
          applicationCount(p.applications),
        );
        const choice = await chooseDialog({
          title: `Restore version ${target}`,
          body: `<p>Restore <strong>${esc(p.spec.name)}</strong> to this version? Protection and rule snapshots change for its current applications; assignments stay as they are.</p><p class="muted">${affected}.</p>`,
          choices: [
            { value: "restore", label: "Restore version", tone: "primary" },
          ],
        });
        if (choice === "restore") {
          await api(`/policies/${id}/rollback`, "POST", {
            revision: p.revision,
            target_revision: target,
          });
          await c.closeEditor();
          await c.refresh();
          c.notice(
            "Policy version restored. Current application assignments were retained.",
          );
        }
        return true;
      }
      case "delete-policy": {
        if (!p) return true;
        const confirmed = await confirmDialog({
          title: "Delete policy",
          body: `<p>Delete <strong>${esc(p.spec.name)}</strong>? Applications without a policy return to local protection settings.</p>`,
          action: "Delete policy",
        });
        if (confirmed) {
          await api(`/policies/${id}`, "DELETE", { revision: p.revision });
          await c.refresh();
          c.notice("Policy removed.");
        }
        return true;
      }
      default:
        return false;
    }
  }
  async function applySignatureSet(set: SignatureSet) {
    policies = await api<Policy[]>("/policies");
    if (!policies.length) {
      c.navigate("policies/new", { signaturePreset: set });
      return;
    }
    c.openEditor(
      "Apply signature set to a policy",
      `<p>Choose where to configure ${esc(set.name)} ${esc(set.version)}. The next form preserves existing application assignments and rule groups. Nothing changes until you save it.</p><form id="signature-policy-form"><label class="field">Policy<select name="policy" aria-label="Policy"><option value="">Create a new policy</option>${policies.map((policy) => `<option value="${policy.id}">${esc(policy.spec.name)}</option>`).join("")}</select></label><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Configure policy">Configure policy</button></div></form>`,
    );
    c.formHandler("signature-policy-form", async (data) => {
      const id = Number(data.get("policy")) || undefined;
      await c.closeEditor();
      c.navigate(id === undefined ? "policies/new" : `policies/${id}/edit`, {
        signaturePreset: set,
      });
    });
  }
  async function openPolicy(
    id: number | undefined,
    state: Record<string, unknown> = {},
  ) {
    policies = await api<Policy[]>("/policies");
    const p = id === undefined ? undefined : policies.find((p) => p.id === id);
    if (id !== undefined && !p)
      throw new UserError(
        "This policy is no longer available. Refresh the application to review its assignments.",
      );
    const draft = state.exceptionDraft as ExceptionDraft | undefined;
    if (draft) {
      const problem = exceptionDraftError(p, draft);
      if (problem) throw new UserError(problem);
    }
    c.navigate(
      id === undefined ? "policies/new" : `policies/${id}/edit`,
      state,
    );
  }
  async function openCurrentPolicy(id: number, draft?: ExceptionDraft) {
    await openPolicy(id, draft ? { exceptionDraft: draft } : {});
  }
  return { render, renderEditor, handle, applySignatureSet, openCurrentPolicy };
}
