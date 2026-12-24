import {
  policyAPIMarkup,
  connectionLimitsMarkup,
  mountPolicyAPI,
  type ConnectionLimits,
} from "./policy-api-settings";
import { mountPolicyExceptions } from "./policy-exceptions-editor";
import { mountPolicyEndpointRates } from "./policy-endpoint-rates-editor";
import { mountPolicyDeception } from "./policy-deception-editor";
import { mountPolicyPickers } from "./policy-editor-pickers";
import { mountPolicyLayout } from "./policy-editor-layout";
import { mountPolicyControls } from "./policy-editor-controls";
import { sensitivityMarkup, mountSensitivity } from "./signature-sensitivity";
import {
  communityMarkup,
  mountCommunity,
  type CommunitySelection,
  type CommunityRule,
} from "./policy-community";
import {
  botChallengeMarkup,
  readBotChallenge,
  type BotChallenge,
} from "./bot-challenge";
import {
  clientRiskMarkup,
  readClientRisk,
  type ClientRisk,
} from "./policy-client-risk";
import type { AddressObject, AddressGroup } from "./address-objects";
import {
  networkAccessMarkup,
  readNetworkAccess,
  type NetworkAccess,
} from "./network-access";
import {
  clearSignatureBrowser,
  mountSignatureBrowser,
} from "./signature-browser";
import {
  defaultManagedSignatures,
  type ManagedSignatures,
  type SignatureSet,
} from "./signature-sets";
export type ApplicationPresetView = {
  id: string;
  name: string;
  description: string;
};
const mib = (bytes: number): number => Math.round(bytes / 1048576);
export type PolicySummary = {
  id: number;
  name: string;
  mode: string;
  revision: number;
  source_cidrs: string[];
  priority: number;
};
type CapacityReport = {
  memory_budget: number;
  estimated_bytes: number;
  distinct: number;
  engines: number;
  evictions: number;
  recompiles: number;
  community_rules: {
    limit: number;
    stored: number;
    remaining: number;
    per_source_limit: number;
    sources: number;
  };
  configurations: {
    id: string;
    options: ManagedSignatures;
    policies: { id: number; name: string; mode: string }[];
  }[];
};
type CapacityCheck = {
  memory_budget: number;
  estimated_bytes: number;
  candidate_bytes: number;
  distinct: number;
  distinct_after: number;
  would_create_new: boolean;
  blocked: boolean;
  nearest_policy_id: number;
  nearest_policy: string;
  differing_fields: string[];
};
type Rule = {
  id: number;
  spec: { name: string; [key: string]: unknown };
  revision?: number;
  pack?: string;
  cves?: string[];
};
type Group = {
  name: string;
  path_prefix: string;
  methods: string[];
  rules: {
    rule_id: number;
    spec: Rule["spec"];
    feed?: { revision: number; digest: string; pack: string };
  }[];
};
type Spec = {
  connection_limits?: ConnectionLimits;
  community_mitigations?: CommunitySelection;
  bot_challenge?: BotChallenge;
  network_access?: NetworkAccess;
  client_risk?: ClientRisk;
  managed_signatures?: ManagedSignatures;
  name: string;
  description: string;
  mode: string;
  flood_enabled: boolean;
  bot_enabled: boolean;
  block_empty_user_agent: boolean;
  requests_per_second: number;
  burst: number;
  site_requests_per_second: number;
  site_burst: number;
  endpoint_rates?: EndpointRateOverride[];
  deception?: DeceptionSettings;
  groups: Group[];
};
type DeceptionSettings = {
  traps?: TrapRule[];
  decoy_response?: string;
  decoy_content?: string;
};
type TrapRule = {
  method?: string;
  path_pattern: string;
  match?: string;
};
type EndpointRateOverride = {
  path_pattern: string;
  match?: string;
  requests_per_second: number;
  burst: number;
  scope?: string;
};
type Assignment = { site_id: number; source_cidrs: string[]; priority: number };
export type ExceptionDraft = {
  ruleID: number;
  requestID: number;
  setID: string;
};
export type Policy = {
  built_in?: boolean;
  id: number;
  revision: number;
  spec: Spec;
  applications: Assignment[];
};
type Site = { id: number; name: string; policies?: PolicySummary[] };
type C = {
  api: <T>(p: string, m?: string, b?: unknown) => Promise<T>;
  sites: () => Site[];
  esc: (v: unknown) => string;
  heading: (t: string, p: string, b?: string) => string;
  table: (h: string[], r: string[][], label: string) => string;
  openEditor: (t: string, h: string) => void;
  closeEditor: () => void;
  formHandler: (id: string, f: (d: FormData) => Promise<void>) => void;
  refresh: () => Promise<void>;
  notice: (m: string, e?: boolean) => void;
};
export function policySummary(
  policies: PolicySummary[],
  esc: (v: unknown) => string,
) {
  return policies.length
    ? `<div class="info-panel"><strong>Managed by policies</strong><p>${policies.map((p) => `${esc(p.name)} · ${esc(p.mode)} · ${p.source_cidrs.length ? esc(p.source_cidrs.join(", ")) : "Default / all other clients"}`).join("<br>")}</p><a href="#policies">Manage policies and application assignments</a></div>`
    : "";
}
export function makePoliciesPage(c: C) {
  const { api, esc } = c;
  let policies: Policy[] = [];
  const btn = (action: string, label: string, id?: number) =>
    `<button type="button" class="secondary compact" data-action="${action}" ${id ? `data-id="${id}"` : ""}>${label}</button>`;
  async function render() {
    policies = await api<Policy[]>("/policies");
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
                  `<strong>${esc(p.spec.name)}</strong>${p.built_in ? "<small>Included baseline · editable</small>" : ""}<small>${a.source_cidrs.length ? `${esc(a.source_cidrs.join(", "))} · priority ${a.priority}` : "Default for all other clients"} · ${esc(p.spec.mode)} · v${p.revision}</small>`,
              )
              .join("<br>")
          : '<span class="muted">Local application settings</span>',
      ];
    });
    return (
      c.heading(
        "Policies",
        "Reusable protection, rule groups and source-based application assignments.",
        btn("new-policy", "Create policy"),
      ) +
      `<div class="info-panel"><h3>Match the client, then choose its policy</h3><p>Assign an External default policy first, then add Internal or trusted-office CIDRs at a higher priority. Smaller numbers match first. A CIDR assignment selects a policy; it does not automatically allow all traffic.</p></div>` +
      (policies.length
        ? c.table(
            ["Policy", "Mode", "Groups / rules", "Applications", ""],
            policies.map((p) => [
              `<strong>${esc(p.spec.name)}</strong>${p.built_in ? "<small>Included baseline · editable</small>" : ""}<small>${esc(p.spec.description)}</small><small>Version ${p.revision}</small>`,
              esc(p.spec.mode),
              `${p.spec.community_mitigations?.enabled ? `${p.spec.community_mitigations.rules.length} community mitigations · ` : ""}${p.spec.groups.length} groups · ${p.spec.groups.reduce((n, g) => n + g.rules.length, 0)} rules${p.spec.managed_signatures && p.spec.managed_signatures.mode !== "off" ? `<small>OWASP CRS · ${esc(p.spec.managed_signatures.mode)}</small>` : ""}`,
              `<span>${p.applications.length} assigned</span>`,
              `<div class="row-actions">${btn("edit-policy", "Edit", p.id)}${btn("assign-policy", "Assign applications", p.id)}${btn("policy-history", "History", p.id)}${btn("delete-policy", "Delete", p.id)}</div>`,
            ]),
            "Protection policies",
          )
        : '<section class="empty-state"><h2>No policies yet</h2><p>Create an External policy and assign it as the default for your applications.</p></section>') +
      `<section class="section"><h2>Application policy routing</h2><p class="muted">CIDR selection uses verified client identity. Unresolved proxy identity uses only the default policy. Headers, proxy trust and component exemptions remain application-specific.</p>${assignments.length ? c.table(["Application", "First-match policy order"], assignments, "Application policy assignments") : "<p>Add a proxy host before assigning a policy.</p>"}</section>`
    );
  }
  async function editor(
    id?: number,
    assignmentFocus = false,
    signaturePreset?: SignatureSet,
    exceptionDraft?: ExceptionDraft,
  ) {
    const dialog = document.getElementById(
      "editor",
    ) as HTMLDialogElement | null;
    const wasOpen = dialog?.open,
      content = dialog?.firstElementChild;
    const p = policies.find((p) => p.id === id);
    if (id !== undefined && !p)
      throw new Error(
        "This policy is no longer available. Refresh the application to review its assignments.",
      );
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
    if (
      !dialog?.isConnected ||
      (wasOpen && (!dialog.open || dialog.firstElementChild !== content))
    )
      return;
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
      if (managed.set_id !== exceptionDraft.setID)
        throw new Error(
          "The policy now uses a different signature set. Review its current rules before adding an exception.",
        );
      if ((managed.scoped_exclusions?.length || 0) >= 32)
        throw new Error(
          "This policy already has 32 scoped exceptions. Review existing exceptions before adding another.",
        );
      managed.scoped_exclusions = [
        ...(managed.scoped_exclusions || []),
        { rule_ids: [exceptionDraft.ruleID] },
      ];
    }
    const number = (key: string, label: string, value: number, max: number) =>
      `<label class="field">${label}<input type="number" name="${key}" min="${key.endsWith("body_kib") ? 4 : 1}" max="${max}" value="${value}" required></label>`;
    const check = (key: string, label: string, value: boolean) =>
      `<label class="check"><input type="checkbox" name="${key}" ${value ? "checked" : ""}><span>${label}</span></label>`;
    const applicationPresetsMarkup = (
      presets: ApplicationPresetView[],
      managed: ManagedSignatures,
    ) =>
      presets.length
        ? `<div data-application-presets><h4>Application presets</h4>${presets
            .map(
              (preset) =>
                `<label class="check"><input type="checkbox" name="application_preset" value="${esc(preset.id)}" ${(managed.application_presets || []).includes(preset.id) ? "checked" : ""}><span><strong>${esc(preset.name)}</strong> · ${esc(preset.description)}</span></label>`,
            )
            .join(
              "",
            )}<small>Opt-in exclusion presets for known applications, scoped to their editor paths and content arguments. Selections expand to scoped exclusions at compile time and compose with your own exceptions; the excluded rules still apply everywhere else. Presets ship as data with the rule catalogue, so more applications can be added without code changes.</small></div>`
        : "";
    c.openEditor(
      p ? "Edit policy" : "Create policy",
     `<form id="policy-form"><label class="field">Policy name<input name="name" required maxlength="120" value="${esc(spec.name)}" placeholder="External traffic"></label><label class="field">Description<textarea name="description" aria-label="Policy description" maxlength="2000" rows="2">${esc(spec.description)}</textarea></label><label class="field" for="policy-mode">Policy mode</label><select id="policy-mode" name="mode">${["off", "observe", "block"].map((mode) => `<option value="${mode}" ${spec.mode === mode ? "selected" : ""}>${mode === "off" ? "Off" : mode === "observe" ? "Observe · evaluate and allow" : "Block · enforce protection"}</option>`).join("")}</select>${networkAccessMarkup(spec.network_access, esc, { objects, groups: addressGroups })}${communityMarkup(catalogue, community, esc)}<small data-community-capacity>Community catalogue: ${capacity.community_rules.stored} of ${capacity.community_rules.limit} rules stored across ${capacity.community_rules.sources} source${capacity.community_rules.sources === 1 ? "" : "s"}, per-source cap ${capacity.community_rules.per_source_limit}. Growth past the budget is refused and the previous catalogue stays applied.</small><h3>Managed signatures</h3><p class="muted">Choose a loaded set for request signatures and optional response inspection. Browse the list to inspect descriptions and choose individual exclusions.</p><small data-policy-capacity>Managed-signature engines: ${capacity.distinct} distinct configuration${capacity.distinct === 1 ? "" : "s"} (~${mib(capacity.estimated_bytes)} MiB estimated of ${mib(capacity.memory_budget)} MiB budget), ${capacity.engines} resident, ${capacity.evictions} eviction${capacity.evictions === 1 ? "" : "s"}, ${capacity.recompiles} recompile${capacity.recompiles === 1 ? "" : "s"} on this replica. Policies differing only in mode, thresholds, exclusions, methods or content types share one engine, and stacked scopes compile their merged combination; compile-relevant differences compile a separate engine per replica and evict least-recently-used inside the memory budget.</small><label class="field" for="policy-signature-mode">Signature mode</label><select id="policy-signature-mode" name="signature_mode" ${sets.length ? "" : "disabled"}>${["off", "observe", "block"].map((mode) => `<option value="${mode}" ${managed.mode === mode ? "selected" : ""}>${mode === "off" ? "Off" : mode === "observe" ? "Observe · log matches and allow" : "Block · enforce signatures"}</option>`).join("")}</select><label class="field" for="policy-signature-set">Signature set</label><select id="policy-signature-set" name="signature_set"><option value="">Select a loaded set</option>${sets.map((set) => `<option value="${esc(set.id)}" ${managed.set_id === set.id ? "selected" : ""}>${esc(set.name)} ${esc(set.version)}${set.curation ? " · curated" : ""}</option>`).join("")}</select>${!sets.length ? '<button type="button" class="secondary compact" data-policy-load-signatures>Load bundled OWASP CRS</button>' : ""}<small>Policy Off disables signatures; policy Observe caps enforcement at Observe. Start with Observe and review false positives before blocking.</small><p data-curated-threshold-warning hidden class="info-panel"></p>${sensitivityMarkup()}${check("signature_detection_pack", "Enable the Aegis detection pack (NoSQL operators, LDAP filters, mail commands, template and modern XSS variants)", managed.detection_pack || false)}<small>The detection pack ships inside the community rule feed and scores through the CRS anomaly engine: matches raise the inbound anomaly score and your mode and threshold keep deciding. Excluded rule IDs and scoped exclusions accept its 600000–609999 rule IDs.</small>${policyAPIMarkup(managed, !p)}${applicationPresetsMarkup(applicationPresets, managed)}<details class="advanced"><summary>Advanced signature tuning</summary><label class="field" for="signature-paranoia">CRS paranoia level</label><select id="signature-paranoia" name="signature_paranoia">${[1, 2, 3, 4].map((level) => `<option value="${level}" ${managed.paranoia_level === level ? "selected" : ""}>${level}${level === 1 ? " · baseline" : " · stricter"}</option>`).join("")}</select>${number("signature_threshold", "CRS inbound anomaly threshold", managed.inbound_threshold, 100)}${number("signature_body_kib", "Inspected body limit (KiB)", managed.body_limit_bytes / 1024, 1024)}${number("signature_argument_limit", "Inspected argument limit (values)", managed.argument_limit || 1000, 10000)}<label class="field">Oversized request action<select name="signature_body_action" aria-label="Oversized request action"><option value="reject" ${managed.body_limit_action === "reject" ? "selected" : ""}>Reject · 413 in Block mode</option><option value="process_partial" ${managed.body_limit_action === "process_partial" ? "selected" : ""}>Inspect prefix and forward full body</option></select></label><small>Prefix inspection leaves the remaining upload uninspected. Matching signatures or invalid structured bodies can still be rejected. Observe always forwards oversized bodies with incomplete-inspection metadata.</small><h4>Response inspection</h4><label class="field">Response inspection mode<select name="signature_response_mode" aria-label="Response inspection mode">${["off", "observe", "block"].map((mode) => `<option value="${mode}" ${managed.response_mode === mode ? "selected" : ""}>${mode === "off" ? "Off · stream responses" : mode === "observe" ? "Observe · record matches and allow" : "Block · enforce response checks"}</option>`).join("")}</select></label>${number("signature_outbound_threshold", "CRS outbound anomaly threshold", managed.outbound_threshold, 100)}${number("signature_response_body_kib", "Response inspection limit (KiB)", managed.response_body_limit_bytes / 1024, 1024)}<label class="field">Oversized response action<select name="signature_response_action" aria-label="Oversized response action"><option value="reject" ${managed.response_body_limit_action === "reject" ? "selected" : ""}>Reject · 502 in response Block mode</option><option value="process_partial" ${managed.response_body_limit_action === "process_partial" ? "selected" : ""}>Inspect prefix and forward full response</option></select></label><small>Web profiles buffer eligible text up to this limit before forwarding, with a 5-second read deadline. SSE/streaming profiles inspect bounded windows after delivery and can stop future output; sent bytes cannot be recalled. WebSocket frames, binary gRPC and unsupported types are not body-inspected. Response Block is capped by policy and signature Observe. Response inspection is off by default.</small><label class="field">Excluded CRS rule IDs<input name="signature_exclusions" value="${esc(managed.excluded_rule_ids.join(", "))}" placeholder="942100, 941100"></label><small>Use IDs from observed matches for targeted policy exclusions. This does not disable your custom signature groups.</small><label class="field">Scoped signature exclusions (JSON)<textarea name="signature_scoped_exclusions" aria-label="Scoped signature exclusions (JSON)" rows="5">${esc(JSON.stringify(managed.scoped_exclusions || [], null, 2))}</textarea></label><small>Example: [{"rule_ids":[942100],"path_prefix":"/search","parameters":["q"]}]. Optional client_cidrs narrow by verified client IP. Path and client scopes combine; parameters exclude only that argument for those rules. Maximum 32 entries.</small><label class="field" for="signature-declarations">Field declarations</label><select id="signature-declarations" name="signature_declarations"><option value="on" ${managed.declarations !== "off" ? "selected" : ""}>Honour · apply the fields each application declares</option><option value="off" ${managed.declarations === "off" ? "selected" : ""}>Off · ignore application field declarations</option></select><label class="field">Declaration content types<input name="signature_declaration_content_types" value="${esc((managed.declaration_content_types || []).join(", "))}" placeholder="rich-text, shell, sql, code, markdown"></label><small>Applications declare which form, query and JSON fields carry rich text, markdown, shell commands, SQL or source code (managed on each application page). Each content type sets aside only its fixed rule families; every other rule still counts and waived hits stay logged. Content types lists the honoured types; leave empty to honour all five.</small></details><button type="button" class="secondary compact" data-policy-browse-signatures>Browse signatures and exclusions</button><div data-policy-signature-browser hidden></div><h3>Shared protection</h3>${check("flood_enabled", "Enable HTTP flood protection", spec.flood_enabled)}<div class="form-grid">${number("requests_per_second", "Requests / second per client", spec.requests_per_second, 100000)}${number("burst", "Client burst allowance", spec.burst, 1000000)}${number("site_requests_per_second", "Requests / second per application", spec.site_requests_per_second, 1000000)}${number("site_burst", "Application burst allowance", spec.site_burst, 2000000)}</div><small>Budgets are per application and selected policy; Local mode is per replica, while Redis/Dragonfly mode is shared. Internal-policy traffic does not consume External-policy budgets.</small><label class="field">Endpoint rate overrides (JSON)<textarea name="endpoint_rates" aria-label="Endpoint rate overrides (JSON)" rows="5">${esc(JSON.stringify(spec.endpoint_rates || [], null, 2))}</textarea></label><small>Example: [{"path_pattern":"/login","match":"prefix","requests_per_second":1,"burst":1,"scope":"per-client"}]. First matching pattern wins; overrides apply underneath the client and application budgets. Maximum 32 entries.</small><label class="field">Deception traps (JSON)<textarea name="deception" aria-label="Deception traps (JSON)" rows="5">${esc(JSON.stringify(spec.deception || { traps: [] }, null, 2))}</textarea></label><small>Example: {"traps":[{"path_pattern":"/.env"}]}. Decoy routes the gateway answers itself; every hit scores the trap_path client-risk signal. Maximum 32 traps, and a decoy route never forwards upstream.</small>${check("bot_enabled", "Enable anti-bot signals", spec.bot_enabled)}${botChallengeMarkup(spec.bot_challenge)}${check("block_empty_user_agent", "Flag missing User-Agent", spec.block_empty_user_agent)}${connectionLimitsMarkup(spec.connection_limits)}${clientRiskMarkup(spec.client_risk)}<h3>Rule groups</h3><div id="policy-groups"></div><button type="button" class="secondary compact" data-add-policy-group>Add rule group</button>${p ? check("refresh_rules", "Refresh selected rule snapshots from the library", false) : ""}<small>Groups contain frozen copies of selected signatures. Library edits and feed syncs do not change a published policy until you explicitly refresh and save.</small><section id="policy-assignment-section"><h3>Application assignments</h3><p class="muted">Select All other clients for a default-scope policy. An application needs a default scope before adding CIDR policies. Assignments sharing one client scope stack (up to four) and compose at compile time — a second default joins the scope instead of replacing the first; priority orders scopes and stacked members. Assigned policies replace local bot/flood and local-rule activation; client identity, headers and CIDR exceptions stay local.</p><div id="policy-assignments"></div><button type="button" class="secondary compact" data-add-policy-assignment>Add application</button></section><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Save policy">Save policy</button></div></form>`,
    );
    const form = document.getElementById("policy-form") as HTMLFormElement;
    const layout = mountPolicyLayout(form);
    mountSensitivity(form);
    const controls = mountPolicyControls(form);
    const pickers = mountPolicyPickers(form);
    mountPolicyExceptions(form, { api, esc });
    mountPolicyEndpointRates(form, { esc });
    mountPolicyDeception(form, { esc });
    const readCommunity = mountCommunity(form, catalogue);
    const readAPI = mountPolicyAPI(form, spec.connection_limits);
    const modeSelect = form.elements.namedItem(
      "signature_mode",
    ) as HTMLSelectElement;
    const setSelect = form.elements.namedItem(
      "signature_set",
    ) as HTMLSelectElement;
    const updateRequired = () => {
      setSelect.required = modeSelect.value !== "off";
    };
    modeSelect.addEventListener("change", updateRequired);
    updateRequired();
    const updateCurationWarning = () => {
      const selected = sets.find((set) => set.id === setSelect.value);
      const warning = form.querySelector<HTMLElement>(
        "[data-curated-threshold-warning]",
      )!;
      warning.hidden = !selected?.curation;
      if (selected?.curation)
        warning.textContent = `Curated set: ${selected.curation.selected_rule_ids.length} detection rules. Sparse selections may not reach thresholds calibrated for the full CRS bundle. Consider lower thresholds in Observe and validate legitimate traffic.`;
    };
    setSelect.addEventListener("change", updateCurationWarning);
    updateCurationWarning();
    form
      .querySelector<HTMLButtonElement>("[data-policy-load-signatures]")
      ?.addEventListener("click", async (e) => {
        const button = e.currentTarget as HTMLButtonElement;
        button.disabled = true;
        try {
          const available = await api<{ set: SignatureSet }[]>(
            "/signature-sets/catalogue",
          );
          if (!available.length)
            throw new Error("No bundled signature sets available");
          const loaded = await api<SignatureSet>("/signature-sets", "POST", {
            id: available[0].set.id,
          });
          sets.push(loaded);
          setSelect.add(
            new Option(loaded.name + " " + loaded.version, loaded.id),
          );
          setSelect.value = loaded.id;
          modeSelect.disabled = false;
          modeSelect.value = "observe";
          modeSelect.dispatchEvent(new Event("change", { bubbles: true }));
          setSelect.dispatchEvent(new Event("change", { bubbles: true }));
          updateRequired();
          button.textContent = "Signature set loaded";
          updateBrowse();
        } catch (error) {
          button.disabled = false;
          c.notice(
            error instanceof Error
              ? error.message
              : "Could not load signature set",
            true,
          );
        }
      });
    const browser = form.querySelector<HTMLElement>(
      "[data-policy-signature-browser]",
    )!;
    const browseButton = form.querySelector<HTMLButtonElement>(
      "[data-policy-browse-signatures]",
    )!;
    let browserSet = "";
    const updateBrowse = () => {
      browseButton.disabled = !setSelect.value;
    };
    updateBrowse();
    setSelect.addEventListener("change", () => {
      browser.hidden = true;
      clearSignatureBrowser(browser);
      browserSet = "";
      updateBrowse();
    });
    browseButton.addEventListener("click", async () => {
      if (!setSelect.value) return;
      browseButton.disabled = true;
      try {
        browser.hidden = false;
        if (browserSet !== setSelect.value) {
          const selectedSet = setSelect.value;
          await mountSignatureBrowser(browser, selectedSet, {
            api,
            esc,
            exclusions: form.elements.namedItem(
              "signature_exclusions",
            ) as HTMLInputElement,
          });
          if (selectedSet === setSelect.value) browserSet = selectedSet;
        }
        browser.scrollIntoView({ block: "nearest" });
      } catch (error) {
        c.notice(
          error instanceof Error ? error.message : "Could not load signatures",
          true,
        );
      } finally {
        updateBrowse();
      }
    });
    const addGroup = (g?: Group) => {
      const all = [...rules];
      for (const old of g?.rules || [])
        if (!all.some((r) => r.id === old.rule_id))
          all.push({ id: old.rule_id, spec: old.spec });
      const selected = new Set((g?.rules || []).map((r) => r.rule_id));
      form
        .querySelector("#policy-groups")!
        .insertAdjacentHTML(
          "beforeend",
          `<fieldset class="policy-group" data-policy-group><legend>Rule group</legend><label class="field">Group name<input data-group-name required maxlength="120" value="${esc(g?.name || "Baseline")}"></label><label class="field">Path prefix<input data-group-path maxlength="1024" value="${esc(g?.path_prefix || "")}" placeholder="/api/ (empty means all paths)"></label><label class="field">Methods<input data-group-methods value="${esc((g?.methods || []).join(", "))}" placeholder="GET, POST (empty means all methods)"></label><div class="policy-rule-picker" role="group" aria-label="Group signatures">${all.length ? all.map((rule) => `<label class="check"><input type="checkbox" data-group-rule value="${rule.id}" ${selected.has(rule.id) ? "checked" : ""}><span>${esc(rule.spec.name)} <small>#${rule.id}${rule.pack ? ` · ${esc(rule.pack)} · available r${rule.revision}${g?.rules.find((old) => old.rule_id === rule.id)?.feed ? ` · pinned r${g.rules.find((old) => old.rule_id === rule.id)!.feed!.revision}` : ""}` : ""}</small></span></label>`).join("") : '<p class="muted">Create or import signatures in Rules first.</p>'}</div><button type="button" class="subtle compact" data-remove-policy-group>Remove group</button></fieldset>`,
        );
      pickers.enhanceGroup(
        form.querySelector<HTMLElement>("[data-policy-group]:last-child")!,
      );
    };
    const addAssignment = (a?: Assignment) => {
      const sites = c.sites();
      if (!sites.length) {
        c.notice("Create an application before assigning a policy.", true);
        return;
      }
      const assigned = new Set(
        Array.from(
          form.querySelectorAll<HTMLSelectElement>("[data-assignment-site]"),
        ).map((el) => Number(el.value)),
      );
      const first = sites.find((s) => !assigned.has(s.id)) || sites[0];
      form
        .querySelector("#policy-assignments")!
        .insertAdjacentHTML(
          "beforeend",
          `<fieldset class="policy-assignment" data-policy-assignment><legend>Application assignment</legend><label class="field">Application<select data-assignment-site aria-label="Assignment application">${sites.map((site) => `<option value="${site.id}" ${site.id === (a?.site_id || first.id) ? "selected" : ""}>${esc(site.name)}</option>`).join("")}</select></label><label class="field">Client scope<select data-assignment-scope aria-label="Client scope"><option value="default" ${!a?.source_cidrs.length ? "selected" : ""}>All other clients · default</option><option value="cidr" ${a?.source_cidrs.length ? "selected" : ""}>Specific IPs / CIDRs</option></select></label><div data-assignment-specific ${a?.source_cidrs.length ? "" : "hidden"}><label class="field">Client IPs / CIDRs<textarea data-assignment-cidrs aria-label="Policy client IPs / CIDRs" rows="2" placeholder="192.168.0.0/16">${esc((a?.source_cidrs || []).join("\n"))}</textarea></label><label class="field">Priority<input data-assignment-priority type="number" min="0" max="9999" value="${a && a.priority < 10000 ? a.priority : 100}"></label><small>Lowest matching priority wins. Defaults always run last.</small></div><button type="button" class="subtle compact" data-remove-policy-assignment>Remove assignment</button></fieldset>`,
        );
      controls.enhanceAssignment(
        form.querySelector<HTMLElement>("[data-policy-assignment]:last-child")!,
      );
      layout.update();
    };
    for (const group of spec.groups) addGroup(group);
    for (const a of p?.applications || []) addAssignment(a);
    form.addEventListener("click", (e) => {
      const target = (e.target as HTMLElement).closest<HTMLElement>(
        "[data-add-policy-group],[data-remove-policy-group],[data-add-policy-assignment],[data-remove-policy-assignment]",
      );
      if (!target) return;
      if (target.hasAttribute("data-add-policy-group")) {
        if (form.querySelectorAll("[data-policy-group]").length < 10)
          addGroup();
      } else if (target.hasAttribute("data-remove-policy-group"))
        target.closest("[data-policy-group]")!.remove();
      else if (target.hasAttribute("data-add-policy-assignment"))
        addAssignment();
      else target.closest("[data-policy-assignment]")!.remove();
    });
    form.addEventListener("change", (e) => {
      const el = e.target as HTMLSelectElement;
      if (el.hasAttribute("data-assignment-scope"))
        el
          .closest("[data-policy-assignment]")!
          .querySelector<HTMLElement>("[data-assignment-specific]")!.hidden =
          el.value !== "cidr";
    });
    if (assignmentFocus)
      form
        .querySelector("#policy-assignment-section")!
        .scrollIntoView({ block: "start" });
    if (exceptionDraft) {
      const panel = form.querySelector<HTMLDetailsElement>(
        "[data-policy-exceptions]",
      )!;
      panel.open = true;
      const draftNotice = document.createElement("p");
      draftNotice.className = "notice";
      draftNotice.textContent = `Unsaved exception for rule #${exceptionDraft.ruleID} from request #${exceptionDraft.requestID}. Choose a path, parameter or client range before saving. This edits the current policy (v${p!.revision}), shared by ${new Set(p!.applications.map((a) => a.site_id)).size} applications. Review the scope and all assignments; no change has been applied.`;
      panel.prepend(draftNotice);
      form
        .querySelector<HTMLButtonElement>('[data-policy-jump="signatures"]')
        ?.click();
      panel
        .querySelector<HTMLInputElement>(
          ".policy-exception-row:last-child [data-exception-path]",
        )
        ?.focus();
    }
    c.formHandler("policy-form", async (f) => {
      const value = (name: string) => Number(f.get(name));
      const groups = Array.from(
        form.querySelectorAll<HTMLElement>("[data-policy-group]"),
      ).map((g) => ({
        name: g.querySelector<HTMLInputElement>("[data-group-name]")!.value,
        path_prefix:
          g.querySelector<HTMLInputElement>("[data-group-path]")!.value,
        methods: g
          .querySelector<HTMLInputElement>("[data-group-methods]")!
          .value.split(/[\s,]+/)
          .filter(Boolean),
        rule_ids: Array.from(
          g.querySelectorAll<HTMLInputElement>("[data-group-rule]:checked"),
        ).map((el) => Number(el.value)),
      }));
      const applications = Array.from(
        form.querySelectorAll<HTMLElement>("[data-policy-assignment]"),
      ).map((a) => {
        const specific =
          a.querySelector<HTMLSelectElement>("[data-assignment-scope]")!
            .value === "cidr";
        const cidrs = a
          .querySelector<HTMLTextAreaElement>("[data-assignment-cidrs]")!
          .value.split(/[\s,]+/)
          .filter(Boolean);
        if (specific && !cidrs.length)
          throw new Error(
            "Enter at least one IP or CIDR for a scoped assignment.",
          );
        return {
          site_id: Number(
            a.querySelector<HTMLSelectElement>("[data-assignment-site]")!.value,
          ),
          source_cidrs: specific ? cidrs : [],
          priority: specific
            ? Number(
                a.querySelector<HTMLInputElement>("[data-assignment-priority]")!
                  .value,
              )
            : 10000,
        };
      });
      const { connection_limits: connectionLimits, ...managedAPI } = readAPI();
      const policyMode = String(f.get("mode"));
      const declarationContentTypes = String(
        f.get("signature_declaration_content_types") || "",
      )
        .split(/[\s,]+/)
        .filter(Boolean);
      const managedSignatures = {
        ...managedAPI,
        set_id: String(f.get("signature_set") || ""),
        mode: String(f.get("signature_mode") || "off"),
        ...(f.has("signature_detection_pack") ? { detection_pack: true } : {}),
        paranoia_level: Number(f.get("signature_paranoia")),
        inbound_threshold: Number(f.get("signature_threshold")),
        body_limit_bytes: Number(f.get("signature_body_kib")) * 1024,
        body_limit_action: String(f.get("signature_body_action")),
        argument_limit: Number(f.get("signature_argument_limit")),
        response_mode: String(f.get("signature_response_mode")),
        response_body_limit_bytes:
          Number(f.get("signature_response_body_kib")) * 1024,
        response_body_limit_action: String(f.get("signature_response_action")),
        outbound_threshold: Number(f.get("signature_outbound_threshold")),
        application_presets: f.getAll("application_preset").length
          ? f.getAll("application_preset").map(String)
          : undefined,
        scoped_exclusions: JSON.parse(
          String(f.get("signature_scoped_exclusions") || "[]"),
        ),
        declarations:
          String(f.get("signature_declarations") || "on") === "off"
            ? "off"
            : undefined,
        declaration_content_types: declarationContentTypes.length
          ? declarationContentTypes
          : undefined,
        excluded_rule_ids: String(f.get("signature_exclusions") || "")
          .split(/[\s,]+/)
          .filter(Boolean)
          .map(Number),
      };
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
          if (check.blocked) {
            if (
              !confirm(
                `This policy starts managed-signature configuration ${check.distinct_after}; the active engine set would use roughly ${mib(check.estimated_bytes)} MiB against this replica's ${mib(check.memory_budget)} MiB engine budget. Engines evict and recompile under memory pressure, so inspection keeps working, but a persistently over-budget set costs recompiles. Raise MANAGED_ENGINE_MEMORY or consolidate configurations.${nearest} Save anyway?`,
              )
            )
              return;
          } else if (
            !confirm(
              `This policy starts managed-signature configuration ${check.distinct + 1}, roughly ${mib(check.candidate_bytes)} MiB per replica.${nearest} Save anyway?`,
            )
          )
            return;
        }
      }
      await api(`/policies${p ? `/${p.id}` : ""}`, p ? "PUT" : "POST", {
        revision: p?.revision || 0,
        refresh_rules: f.has("refresh_rules"),
        refresh_rule_ids: f.has("community_refresh")
          ? readCommunity().rule_ids
          : [],
        spec: {
          ...(connectionLimits ? { connection_limits: connectionLimits } : {}),
          community_mitigations: readCommunity(),
          name: f.get("name"),
          description: f.get("description"),
          mode: f.get("mode"),
          flood_enabled: f.has("flood_enabled"),
          bot_enabled: f.has("bot_enabled"),
          bot_challenge: readBotChallenge(f),
          block_empty_user_agent: f.has("block_empty_user_agent"),
          requests_per_second: value("requests_per_second"),
          burst: value("burst"),
          site_requests_per_second: value("site_requests_per_second"),
          site_burst: value("site_burst"),
          endpoint_rates: JSON.parse(
            String(f.get("endpoint_rates") || "[]"),
          ),
          deception: JSON.parse(String(f.get("deception") || "null")),
          network_access: readNetworkAccess(f),
          client_risk: readClientRisk(f),
          managed_signatures: managedSignatures,
          groups,
        },
        applications,
      });
      c.closeEditor();
      await c.refresh();
      c.notice("Policy saved. Assigned applications update automatically.");
    });
  }
  async function history(id: number) {
    const p = policies.find((p) => p.id === id);
    if (!p) return;
    const versions = await api<
      { revision: number; spec: Spec; at: string; actor: string }[]
    >(`/policies/${id}/history`);
    c.openEditor(
      `${p.spec.name} · history`,
      c.table(
        ["Version", "Mode", "Saved", ""],
        versions.map((v) => [
          String(v.revision),
          esc(v.spec.mode),
          esc(new Date(v.at).toLocaleString()),
          v.revision === p.revision
            ? "Current"
            : `<button class="secondary compact" data-action="rollback-policy" data-id="${id}" data-version="${v.revision}">Restore</button>`,
        ]),
        "Policy versions",
      ) +
        `<p class="muted">Restore changes the policy's protection and rule snapshots for its current assignments. It does not restore old assignments.</p>`,
    );
  }
  async function handle(
    action: string | undefined,
    id: number,
    button: HTMLElement,
  ) {
    const p = policies.find((p) => p.id === id);
    switch (action) {
      case "new-policy":
        await editor();
        return true;
      case "edit-policy":
        await openCurrentPolicy(id);
        return true;
      case "assign-policy":
        await editor(id, true);
        return true;
      case "policy-history":
        await history(id);
        return true;
      case "rollback-policy":
        if (
          p &&
          confirm("Restore this policy version for its current applications?")
        ) {
          await api(`/policies/${id}/rollback`, "POST", {
            revision: p.revision,
            target_revision: Number(button.dataset.version),
          });
          c.closeEditor();
          await c.refresh();
          c.notice(
            "Policy version restored. Current application assignments were retained.",
          );
        }
        return true;
      case "delete-policy":
        if (
          p &&
          confirm(
            "Delete this policy and its assignments? Applications without policies return to local protection settings.",
          )
        ) {
          await api(`/policies/${id}`, "DELETE", { revision: p.revision });
          await c.refresh();
          c.notice("Policy removed.");
        }
        return true;
      default:
        return false;
    }
  }
  async function applySignatureSet(set: SignatureSet) {
    policies = await api<Policy[]>("/policies");
    if (!policies.length) {
      await editor(undefined, false, set);
      return;
    }
    c.openEditor(
      "Apply signature set to a policy",
      `<p>Choose where to configure ${esc(set.name)} ${esc(set.version)}. The next form preserves existing application assignments and rule groups. Nothing changes until you save it.</p><form id="signature-policy-form"><label class="field">Policy<select name="policy" aria-label="Policy"><option value="">Create a new policy</option>${policies.map((policy) => `<option value="${policy.id}">${esc(policy.spec.name)}</option>`).join("")}</select></label><div class="form-actions"><button type="button" class="secondary" data-action="cancel">Cancel</button><button type="submit" class="primary" data-label="Configure policy">Configure policy</button></div></form>`,
    );
    c.formHandler("signature-policy-form", async (data) => {
      await editor(Number(data.get("policy")) || undefined, false, set);
    });
  }
  async function openCurrentPolicy(id: number, draft?: ExceptionDraft) {
    const dialog = document.getElementById(
      "editor",
    ) as HTMLDialogElement | null;
    const wasOpen = dialog?.open,
      content = dialog?.firstElementChild;
    policies = await api<Policy[]>("/policies");
    if (
      !dialog?.isConnected ||
      (wasOpen && (!dialog.open || dialog.firstElementChild !== content))
    )
      return;
    await editor(id, false, undefined, draft);
  }
  return { render, handle, applySignatureSet, openCurrentPolicy };
}
