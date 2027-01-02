// One group of addresses that behave alike, with what got through first.
export type LiveAttackerRuleCount = { rule_id: number; count: number };
export type LiveAttackerPathCount = { path_class: string; count: number };
export type LiveAttackerTried = {
  rules: LiveAttackerRuleCount[];
  paths: LiveAttackerPathCount[];
  methods: string[];
};
export type LiveAttackerApp = { site_id: number; name: string };
export type LiveAttackerGroup = {
  addresses: string[];
  addresses_omitted?: number;
  address_count: number;
  applications: LiveAttackerApp[];
  applications_omitted?: number;
  first_seen: string;
  last_seen: string;
  got_through: number;
  blocked: number;
  observed: number;
  requests: number;
  tried: LiveAttackerTried;
  signs: string[];
  confidence: string;
  confidence_text: string;
  why: string;
};
export type LiveAttackers = {
  minutes: number;
  at: string;
  from: string;
  complete: boolean;
  incomplete_reasons: string[];
  groups: LiveAttackerGroup[];
  groups_omitted: number;
  addresses_considered: number;
};

// Response types of the Live page: the shared live-traffic summary and the
// bounded last-minute event tail. Every field is documented in
// docs/management-api/08-dashboards.md; the page reads finished figures,
// labels and advice from the server.
export type LiveMapPoint = { latitude: number; longitude: number };
export type LiveCounts = {
  requests: number;
  allowed: number;
  blocked: number;
  observed: number;
};
export type LiveAdvice = {
  code: string;
  reason?: string;
  text: string;
  operation?: string;
};
// LiveRemedy is the fix a private-address refusal notice offers: adding the
// network to the allow entries of the policies that refused it.
export type LiveRemedyPolicy = { id: number; revision: number; name?: string };
export type LiveRemedy = {
  code: string;
  text: string;
  operation?: string;
  allow_scope?: string;
  policies?: LiveRemedyPolicy[];
  addable?: boolean;
};
export type LivePrivateRefusal = {
  network: string;
  name?: string;
  site_id: number;
  site_name?: string;
  count: number;
  first_seen: string;
  last_seen: string;
  reason: string;
  remedy: LiveRemedy;
};
export type LivePrivateRefusals = {
  items: LivePrivateRefusal[];
  omitted?: number;
};
export type LiveStatus = {
  state: string;
  code: string;
  headline: string;
  message: string;
  got_through: number;
  advice: LiveAdvice;
};
export type LiveNameID = {
  site_id: number;
  name: string;
};
export type LiveSourceCount = {
  country?: string;
  name?: string;
  lan?: boolean;
  count: number;
};
export type LiveAddressCount = {
  address: string;
  names?: string[];
  lan?: boolean;
  blocked: number;
  observed?: number;
};
export type LiveIncident = {
  kind: string;
  kind_name: string;
  level: string;
  lan?: boolean;
  count: number;
  per_minute: number;
  applications: LiveNameID[];
  applications_omitted: number;
  sources: LiveSourceCount[];
  sources_omitted: number;
  main_address?: LiveAddressCount;
  first_seen: string;
  last_seen: string;
  got_through: number;
  got_through_observed: number;
  advice: LiveAdvice;
};
export type LiveIncidents = {
  items: LiveIncident[];
  omitted: number;
};
export type LiveTotals = {
  requests: number;
  allowed: number;
  blocked: number;
  observed: number;
  internet: LiveCounts;
  lan: LiveCounts;
};
export type LiveApplication = {
  site_id: number;
  name: string;
  status: string;
  usual: number | null;
  requests: number;
  allowed: number;
  blocked: number;
  observed: number;
  internet: LiveCounts;
  lan: LiveCounts;
  trend_blocked: number[];
  trend_lan_blocked: number[];
  trend_requests: number[];
};
export type LiveApplications = {
  items: LiveApplication[];
  omitted: number;
  idle: LiveNameID[];
  idle_omitted: number;
};
export type LiveGateway = {
  public_ip: string;
  country: string;
  region?: string;
  map_point?: LiveMapPoint;
};
export type LiveCountry = {
  country: string;
  name: string;
  allowed: number;
  blocked: number;
  observed: number;
  map_point?: LiveMapPoint;
};
export type LiveSources = {
  gateway: LiveGateway;
  countries: LiveCountry[];
  omitted: number;
  lan: LiveCounts;
  unknown: LiveCounts;
};
export type LiveTimeline = {
  step_seconds: number;
  from: string;
  to: string;
  allowed: number[];
  blocked: number[];
  observed: number[];
};
export type LiveKindCount = {
  kind: string;
  name: string;
  blocked: number;
  observed: number;
};
export type LiveRuleCount = {
  rule_id: number;
  blocked: number;
  observed: number;
};
export type LiveTop = {
  kinds: LiveKindCount[];
  kinds_omitted: number;
  stopped_addresses: LiveAddressCount[];
  stopped_addresses_omitted: number;
  rules: LiveRuleCount[];
  rules_omitted: number;
  countries: LiveCountry[];
  countries_omitted: number;
};
export type LiveLoss = {
  queue_full: number;
  database_unavailable: number;
  crash_recovery: number;
};
export type LiveCoverage = {
  at: string;
  from: string;
  to: string;
  complete: boolean;
  lost_events: number;
  lost_by_cause: LiveLoss;
  retained_hours: number;
  retention_limited: boolean;
  truncated: boolean;
};
export type LiveFilters = {
  site_id?: number;
  country?: string;
  source?: string;
  client_ip?: string;
  kind?: string;
  rule_id?: number;
  result?: string;
  q?: string;
};
export type LiveSummary = {
  minutes: number;
  filters: LiveFilters;
  status: LiveStatus;
  incidents: LiveIncidents;
  totals: LiveTotals;
  applications: LiveApplications;
  sources: LiveSources;
  timeline: LiveTimeline;
  top: LiveTop;
  private_refusals?: LivePrivateRefusals;
  coverage: LiveCoverage;
  shared_private_client?: string;
};
export type LiveEvent = {
  id: number;
  at: string;
  site_id: number;
  site_name: string | null;
  method: string;
  status: number;
  blocked: boolean;
  peer: string;
  country: string;
  region_code: string;
  region_name: string;
  path_class: string;
  kind: string;
  kind_name: string;
  rule_ids: string[];
  result: string;
  observed: boolean;
  signals?: string[];
  rule_results?: { action?: string; result?: string }[];
  client_objects?: string[];
  response_source: string;
  bot_decision?: string;
  location_source?: string;
  location_reference_ip?: string;
  source_network?: string;
  map_point?: LiveMapPoint;
};
export type LiveFeed = {
  at: string;
  limit: number;
  window_seconds: number;
  refresh_seconds: number;
  gateway_location: LiveGateway;
  events: LiveEvent[];
  shared_private_client?: string;
};
