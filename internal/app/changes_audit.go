package app

import (
	"sort"
	"strconv"
	"strings"
)

// Audit actions that record how a caller used the gateway rather than what
// changed in it: sign-in and session bookkeeping, the per-call agent trail,
// personal credential changes, private saved searches and alert
// acknowledgements. Everything else in the audit trail is a change.
var changesAuditNoise = map[string]bool{
	"login.succeeded": true, "login.failed": true, "logout": true, "session.revoked": true,
	"agent.tool_called": true, "agent.management_called": true, "agent.simulation_run": true,
	"agent.scope_refused": true, "agent.tighten_refused": true,
	"saved_search.created": true, "saved_search.renamed": true, "saved_search.deleted": true,
	"application_auth.succeeded": true, "application_session.revoked": true, "application_sessions.revoked": true,
	"administrator.password_changed": true, "administrator.password_reset": true,
	"administrator.mfa_enrolled": true, "administrator.mfa_disabled": true,
	"administrator.reset_token_created": true,
	"alert.acknowledged":                true,
}

// changesAuditNoiseActions lists the noise actions as a sorted array, the
// form the audit source query excludes.
func changesAuditNoiseActions() []string {
	out := make([]string, 0, len(changesAuditNoise))
	for action := range changesAuditNoise {
		out = append(out, action)
	}
	sort.Strings(out)
	return out
}

// changesAuditType classifies one audit action into its change entry type.
// Rule and feed updates are "rule"; certificate, ACME, DNS-credential and
// geolocation changes are "upstream"; every other change is "config".
func changesAuditType(action string) (string, bool) {
	if changesAuditNoise[action] {
		return "", false
	}
	switch {
	case strings.HasPrefix(action, "rule."), strings.HasPrefix(action, "feed."),
		strings.HasPrefix(action, "policy.feed_"), strings.HasPrefix(action, "signature_set."):
		return changesTypeRule, true
	case strings.HasPrefix(action, "acme."), strings.HasPrefix(action, "certificate."),
		strings.HasPrefix(action, "geolocation."), strings.HasPrefix(action, "dns."):
		return changesTypeUpstream, true
	}
	return changesTypeConfig, true
}

// changesSiteActions names audit actions whose resource starts with the id
// of the application the change belongs to. Everything else is attributed
// through its object id (rule, policy, feed) or not at all.
var changesSiteActions = map[string]bool{
	"site.saved": true, "site.deleted": true,
	"site.protection_started_blocking": true, "site.protection_started_watching": true,
	"site.recovery_waived":                 true,
	"protection.saved":                     true,
	"traffic.settings.saved":               true,
	"proxy.headers.saved":                  true,
	"application_access.saved":             true,
	"application_declarations.saved":       true,
	"api_contract.imported":                true,
	"temporary_block.created":              true,
	"temporary_block.cancelled":            true,
	"temporary_block.expired":              true,
	"attacker_group_action.created":        true,
	"attacker_group_action.extended":       true,
	"attacker_group_action.ended":          true,
	"attacker_group_action.member_removed": true,
	"attacker_group_action.members_added":  true,
	"field_declaration.accepted":           true,
	"field_declaration.edited":             true,
	"field_declaration.rejected":           true,

	"api_contract.enforcement_updated": true,
}

// changesResourceID reads a resource that is exactly one object id.
func changesResourceID(resource string) int64 {
	if resource == "" {
		return 0
	}
	for _, r := range resource {
		if r < '0' || r > '9' {
			return 0
		}
	}
	id, e := strconv.ParseInt(resource, 10, 64)
	if e != nil || id < 1 {
		return 0
	}
	return id
}

// changesResourceSiteID reads the application id of a resource: the leading
// id of "12 ...", the id of a "site:12 ..." prefix, or the "site:<id>" field
// of a resource such as "temporary_block:5 site:12". A resource that names no
// application yields 0.
func changesResourceSiteID(resource string) int64 {
	text := resource
	if after, ok := strings.CutPrefix(text, "site:"); ok {
		text = after
	}
	if id := changesLeadingID(text); id > 0 {
		return id
	}
	for _, field := range strings.Fields(resource) {
		if after, ok := strings.CutPrefix(field, "site:"); ok {
			return changesLeadingID(after)
		}
	}
	return 0
}

// changesLeadingID parses the digits a string starts with; 0 when it does
// not start with one or the value is not a positive id.
func changesLeadingID(text string) int64 {
	cut := len(text)
	for i, r := range text {
		if r < '0' || r > '9' {
			cut = i
			break
		}
	}
	if cut == 0 {
		return 0
	}
	id, e := strconv.ParseInt(text[:cut], 10, 64)
	if e != nil || id < 1 {
		return 0
	}
	return id
}
