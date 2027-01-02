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

export const ruleStatusLabel = (value: string): string =>
  plain(value, {
    draft: "Draft",
    disabled: "Disabled",
    expired: "Expired",
  });

export const deliveryStatusLabel = (value: string): string =>
  plain(value, {
    sent: "Delivered",
    pending: "Queued",
    failed: "Failed",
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

// Agent API key scopes. The create-key form and the key list read the same
// words; the raw scope name stays in the element title.
export const agentScopeLabel = (value: string): string =>
  plain(value, {
    read: "Read-only workspace metadata",
    evidence: "Read retained evidence and replay rules",
    draft: "Create disabled rule proposals",
    propose: "Propose any change for a person to approve; cannot apply changes",
    configuration:
      "Manage routing, new identity providers, provider tests, address objects, Geo and traffic settings",
    certificates: "Manage certificates, DNS credentials and issuance jobs",
    agent_admin: "Inspect/revoke existing agent keys and change agent access",
    enforce:
      "Change live protections, application access and identity providers; revoke application sessions",
  });

// Audit actions written by the management API, in plain words. An unknown
// action is shown as it is.
const auditActions: Labels = {
  "acme.account.registered": "ACME account registered",
  "acme.certificate.issued": "ACME certificate issued",
  "acme.issuance.queued": "ACME issuance queued",
  "acme.renewal.requested": "ACME renewal requested",
  "acme.retry.queued": "ACME retry queued",
  "address.groups.post": "Address group created",
  "address.groups.put": "Address group updated",
  "address.groups.delete": "Address group deleted",
  "address.objects.post": "Address object created",
  "address.objects.put": "Address object updated",
  "address.objects.delete": "Address object deleted",
  "administrator.bootstrap": "First administrator created",
  "administrator.created": "Administrator created",
  "administrator.mfa_disabled": "Two-factor disabled",
  "administrator.mfa_enrolled": "Two-factor enabled",
  "administrator.password_changed": "Password changed",
  "administrator.password_reset": "Password reset",
  "administrator.reset_token_created": "Password reset code created",
  "administrator.role_changed": "Administrator role changed",
  "administrator.scope_changed": "Administrator scope changed",
  "administrator.sso_configured": "Single sign-on configured",
  "agent.access_changed": "Agent access changed",
  "agent.key_created": "Agent key created",
  "agent.key_revoked": "Agent key revoked",
  "agent.management_called": "Agent operation called",
  "agent.proposal_approved": "Agent proposal approved",
  "agent.proposal_created": "Agent proposal created",
  "agent.proposal_rejected": "Agent proposal rejected",
  "agent.scope_refused": "Agent scope refused",
  "agent.simulation_run": "Agent simulation run",
  "agent.tighten_refused": "Agent tighten-only refused",
  "agent.tool_called": "Agent tool called",
  "ai.provider.removed": "AI provider removed",
  "ai.provider.saved": "AI provider saved",
  "ai.provider.test_failed": "AI provider test failed",
  "ai.provider.tested": "AI provider tested",
  "alert.acknowledged": "Alert acknowledged",
  "alert_rule.default_created": "Default alert rule created",
  "alert_rule.deleted": "Alert rule deleted",
  "alert_rule.offer_dismissed": "Alert rule offer dismissed",
  "alert_rule.saved": "Alert rule saved",
  "api_contract.imported": "API contract imported",
  "application_access.saved": "Application access saved",
  "application_auth.denied": "Application sign-in denied",
  "application_auth.succeeded": "Application sign-in succeeded",
  "application_declarations.saved": "Application declarations saved",
  "application_session.revoked": "Application session revoked",
  "application_sessions.revoked": "Application sessions revoked",
  "certificate.deleted": "Certificate deleted",
  "certificate.renewal.updated": "Certificate renewal updated",
  "certificate.replaced": "Certificate replaced",
  "certificate.uploaded": "Certificate uploaded",
  "cloudflare.connection.removed": "Cloudflare connection removed",
  "cloudflare.connection.saved": "Cloudflare connection saved",
  "cloudflare.connection.test_failed": "Cloudflare connection test failed",
  "cloudflare.connection.tested": "Cloudflare connection tested",
  "cloudflare.under_attack.cancelled":
    "Cloudflare Under Attack mode turned off",
  "cloudflare.under_attack.enabled": "Cloudflare Under Attack mode turned on",
  "cloudflare.under_attack.restored": "Cloudflare security level restored",
  "config.imported": "Configuration imported",
  "dns.credential.deleted": "DNS credential deleted",
  "dns.credential.saved": "DNS credential saved",
  "emergency_rule.cancelled": "Emergency rule cancelled",
  "emergency_rule.created": "Emergency rule created",
  "emergency_rule.expired": "Emergency rule expired",
  "emergency_rule.extended": "Emergency rule extended",
  "emergency_rule.made_permanent": "Emergency rule made permanent",
  "feed.created": "Rule feed created",
  "feed.deleted": "Rule feed deleted",
  "feed.imported_drafts": "Feed rules imported as drafts",
  "feed.packaged_source_upgraded": "Feed source upgraded",
  "feed.rule_added": "Feed rule added",
  "feed.rule_updated": "Feed rule updated",
  "feed.starter_retired": "Starter feed rule retired",
  "feed.synced": "Rule feed synced",
  "field_declaration.accepted": "Field declaration accepted",
  "field_declaration.edited": "Field declaration edited",
  "field_declaration.rejected": "Field declaration rejected",
  "forwarding.refused": "Forwarding refused",
  "geolocation.local_reference_saved": "Local location saved",
  "geolocation.sync_queued": "Geo sync queued",
  "geolocation.synced": "Geo data synced",
  "geolocation.updated": "Geo data updated",
  "identity_provider.deleted": "Identity provider deleted",
  "identity_provider.saved": "Identity provider saved",
  "identity_provider.tested": "Identity provider tested",
  "logging.retention.updated": "Log retention updated",
  "login.failed": "Sign-in failed",
  "login.succeeded": "Signed in",
  logout: "Signed out",
  "notification_channel.deleted": "Notification destination deleted",
  "notification_channel.saved": "Notification destination saved",
  "notification_channel.tested": "Notification destination tested",
  "policy.application_assigned": "Policy assigned to application",
  "policy.application_unassigned": "Policy removed from application",
  "policy.baseline_community_capacity":
    "Policy community rules capacity update",
  "policy.baseline_community_enabled": "Policy community rules enabled",
  "policy.baseline_created": "Baseline policy created",
  "policy.baseline_detection_pack_enabled": "Detection pack enabled",
  "policy.canary_auto_promoted": "Canary promoted automatically",
  "policy.canary_cancelled": "Canary cancelled",
  "policy.canary_minted": "Canary credential created",
  "policy.canary_promoted": "Canary promoted",
  "policy.canary_revoked": "Canary credential revoked",
  "policy.canary_rolled_back": "Canary rolled back",
  "policy.canary_started": "Canary started",
  "policy.client_risk_zero_kept": "Zero client-risk weights kept",
  "policy.community_selection_kept": "Community rules kept on Recommended",
  "policy.created": "Policy created",
  "policy.deleted": "Policy deleted",
  "policy.feed_follow_migrated": "Policy moved to feed following",
  "policy.feed_follow_stopped": "Policy stopped following its feed",
  "policy.feed_rule_retired": "Feed rule retired from policy",
  "policy.feed_selection_migrated": "Policy feed selection updated",
  "policy.feed_updated": "Policy updated from feed",
  "policy.protection_blocked": "Policy raised to blocking",
  "policy.rolled_back": "Policy rolled back",
  "policy.rule_set_rolled_back": "Rule set update rolled back",
  "policy.rule_set_switched": "Rule set switched",
  "policy.rule_set_watch_continued": "Rule set watch continued",
  "policy.rule_set_watch_disabled": "Rule set watch disabled",
  "policy.rule_set_watch_enabled": "Rule set watch enabled",
  "policy.rule_set_watch_kept": "Rule set watch kept current set",
  "policy.rule_set_watch_started": "Rule set watch started",
  "policy.rule_set_watch_stopped": "Rule set watch stopped",
  "policy.rule_set_watch_switched": "Rule set watch switched",
  "policy.saved": "Policy saved",
  "protection.saved": "Protection settings saved",
  "proxy.headers.saved": "Header settings saved",
  "rate_state.tested": "Shared rate state tested",
  "rate_state.updated": "Shared rate state updated",
  "risk.client_forgiven": "Client risk record cleared",
  "rule.activated.block": "Rule activated · Blocked",
  "rule.activated.observe": "Rule activated · Observed",
  "rule.activated.divert": "Rule activated · Diverted",
  "rule.activated.tarpit": "Rule activated · Tarpit",
  "rule.activated.decoy": "Rule activated · Decoy response",
  "rule.created": "Rule created",
  "rule.deleted": "Rule deleted",
  "rule.disabled": "Rule disabled",
  "rule.rolled_back": "Rule rolled back",
  "rule.updated": "Rule updated",
  "saved_search.created": "Saved search created",
  "saved_search.deleted": "Saved search deleted",
  "saved_search.renamed": "Saved search renamed",
  "session.revoked": "Session revoked",
  "signature_set.curated": "Signature set curated",
  "signature_set.loaded": "Signature set loaded",
  "site.deleted": "Application deleted",
  "site.protection_started_blocking": "Application protection set to Block",
  "site.protection_started_watching": "Application protection set to Observe",
  "site.recovery_waived": "Application recovery waived",
  "site.saved": "Application saved",
  "suggestion.dismissed": "Suggestion dismissed",
  "suggestion.done": "Suggestion marked done",
  "temporary_block.cancelled": "Temporary block cancelled",
  "temporary_block.created": "Temporary block created",
  "temporary_block.expired": "Temporary block expired",
  "attacker_group_action.created": "Group action created",
  "attacker_group_action.extended": "Group action extended",
  "attacker_group_action.ended": "Group action ended",
  "attacker_group_action.member_removed": "Address taken out of group action",
  "attacker_group_action.members_added": "Addresses added to group action",
  "traffic.settings.saved": "Traffic capture settings saved",
  "upstream.tested": "Upstream tested",
};

export const auditActionLabel = (value: string): string =>
  plain(value, auditActions);
