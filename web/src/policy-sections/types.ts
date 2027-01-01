import type { AddressGroup, AddressObject } from "../address-objects";
import type { BotChallenge } from "../bot-challenge";
import type { NetworkAccess } from "../network-access";
import type { ClientRisk } from "../policy-client-risk";
import type { CommunityRule, CommunitySelection } from "../policy-community";
import type { ManagedSignatures, SignatureSet } from "../signature-sets";

export type ApplicationPresetView = {
  id: string;
  name: string;
  description: string;
};
export type PolicySummary = {
  id: number;
  name: string;
  mode: string;
  revision: number;
  source_cidrs: string[];
  priority: number;
};
export type CapacityReport = {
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
export type CapacityCheck = {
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
export type Rule = {
  id: number;
  spec: { name: string; [key: string]: unknown };
  revision?: number;
  pack?: string;
  cves?: string[];
};
export type Group = {
  name: string;
  path_prefix: string;
  methods: string[];
  rules: {
    rule_id: number;
    spec: Rule["spec"];
    feed?: { revision: number; digest: string; pack: string };
  }[];
};
export type ConnectionLimits = {
  enabled: boolean;
  max_concurrent: number;
  max_per_client: number;
  max_duration_seconds: number;
  idle_timeout_seconds: number;
};
export type WebsocketSettings = {
  mode: string;
  allow: boolean;
  allowed_origins: string[];
  max_message_bytes: number;
  max_messages_per_second: number;
  max_open_per_client: number;
};
export type Spec = {
  connection_limits?: ConnectionLimits;
  websocket?: WebsocketSettings;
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
export type DeceptionSettings = {
  traps?: TrapRule[];
  decoy_response?: string;
  decoy_content?: string;
};
export type TrapRule = {
  method?: string;
  path_pattern: string;
  match?: string;
};
export type EndpointRateOverride = {
  path_pattern: string;
  match?: string;
  requests_per_second: number;
  burst: number;
  scope?: string;
};
export type Assignment = {
  site_id: number;
  source_cidrs: string[];
  priority: number;
};
export type ExceptionDraft = {
  ruleID: number;
  requestID: number;
  setID: string;
};
export type RuleSetUpdate = {
  set_id: string;
  set_name: string;
  current_version: string;
  available_set_id: string;
  available_version: string;
  security_fixes: boolean;
  curated: boolean;
  needs_review: boolean;
  review_reason?: string;
  switch_available: boolean;
};
export type RuleSetRollback = {
  switch_id: number;
  from_set_id: string;
  from_version: string;
  to_set_id: string;
  to_version: string;
};
export type RuleSetWatchRun = {
  watch_id: number;
  status: string;
  from_set_id: string;
  from_version: string;
  to_set_id: string;
  to_version: string;
  window_minutes: number;
  min_compared_requests: number;
  allowed_result: string;
  started_at: string;
  window_end: string;
  decided_at?: string;
  decided_by?: string;
  compared: number;
  newly_blocked: number;
  newly_allowed: number;
  would_change: number;
  dropped: number;
  decision_reason?: string;
};
export type RuleSetWatch = {
  enabled: boolean;
  window_minutes: number;
  min_compared_requests: number;
  allowed_result: string;
  disabled_reason?: string;
  cost: { per_request_ms: number; engine_memory_mib: number };
  state: string;
  comparison?: string;
  comparison_reason?: string;
  latest?: RuleSetWatchRun;
};
export type CommunityOfferRule = {
  rule_id: number;
  entry_id: string;
  name: string;
};
export type CommunitySelectionOffer = {
  current?: string;
  recommended?: string;
  recommended_count: number;
  rules_that_would_go_count: number;
  rules_that_would_go?: CommunityOfferRule[];
  preview?: { available: boolean; query: string };
};
export type Policy = {
  built_in?: boolean;
  built_in_key?: string;
  id: number;
  revision: number;
  spec: Spec;
  applications: Assignment[];
  client_risk_zero_weights_notice?: boolean;
  community_selection_notice?: boolean;
  community_selection_offer?: CommunitySelectionOffer;
  rule_set_update?: RuleSetUpdate;
  rule_set_rollback?: RuleSetRollback;
  rule_set_watch?: RuleSetWatch;
};
export type Site = {
  id: number;
  name: string;
  policies?: PolicySummary[];
};

export type PolicyGroup = {
  id: string;
  title: string;
  description: string;
};

export type PolicyFormContext = {
  api: <T>(path: string, method?: string, body?: unknown) => Promise<T>;
  esc: (value: unknown) => string;
  sites: () => Site[];
  notice: (message: string, error?: boolean) => void;
  policy?: Policy;
  spec: Spec;
  sets: SignatureSet[];
  catalogue: CommunityRule[];
  capacity: CapacityReport;
  applicationPresets: ApplicationPresetView[];
  objects: AddressObject[];
  addressGroups: AddressGroup[];
  community: CommunitySelection;
  managed: ManagedSignatures;
  rules: Rule[];
  assignmentFocus: boolean;
  exceptionDraft?: ExceptionDraft;
};

export type PolicySectionContribution = {
  spec?: Record<string, unknown>;
  managed?: Record<string, unknown>;
  request?: Record<string, unknown>;
};

export type PolicySectionRead = (data: FormData) => PolicySectionContribution;

export type PolicySectionShared = {
  layout: { update: () => void; jump: (id: string) => void };
  controls: { enhanceAssignment: (root: HTMLElement) => void };
  pickers: { enhanceGroup: (group: HTMLElement) => void };
};

export type PolicySection = {
  id: string;
  group: PolicyGroup;
  markup: (context: PolicyFormContext) => string;
  mount: (
    form: HTMLFormElement,
    context: PolicyFormContext,
    shared: PolicySectionShared,
  ) => PolicySectionRead | void;
  finalize?: (form: HTMLFormElement, context: PolicyFormContext) => void;
};

export type PolicyFormRead = {
  spec: Record<string, unknown>;
  managed: Record<string, unknown>;
  request: Record<string, unknown>;
};
