package app

import "strings"

// Block-type labels shown in the Live traffic flow open row. The server keeps
// one list mapping every recorded block reason to one of these fixed types;
// reasons outside the list fall back to Other.
const (
	liveBlockTypeOther = "Other"
	liveBlockTypeSQL   = "SQL injection"
	liveBlockTypeXSS   = "Script injection"
	liveBlockTypeRCE   = "Command injection"
	liveBlockTypeFile  = "File access"
	liveBlockTypeScan  = "Scanner probes"
	liveBlockTypeHTTP  = "Unusual request format"
	liveBlockTypeRate  = "Rate limit"
	liveBlockTypeLogin = "Login guessing"
	liveBlockTypeBot   = "Bad bots"
	liveBlockTypeGeo   = "Country"
	liveBlockTypeACL   = "Access rule"
	liveBlockTypeRisk  = "Client risk"
	liveBlockTypeAPI   = "API contract"
	liveBlockTypeRule  = "Custom rule"
)

type liveBlockReasonType struct {
	Key  string
	Type string
}

// liveBlockReasonTypeList is the one server-side list of recorded reasons and
// the display type each one maps to. A test checks every reason produced by
// liveBlockReasonSQL appears here; an unknown reason is Other.
func liveBlockReasonTypeList() []liveBlockReasonType {
	return []liveBlockReasonType{
		{"other", liveBlockTypeOther},
		{"application_auth", liveBlockTypeLogin},
		{"framing:ambiguous_request_framing", liveBlockTypeHTTP},
		{"network:cidr_block", liveBlockTypeACL},
		{"network:geo_block", liveBlockTypeGeo},
		{"protection:risk", liveBlockTypeRisk},
		{"protection:rate", liveBlockTypeRate},
		{"protection:bot", liveBlockTypeBot},
		{"rule:custom", liveBlockTypeRule},
		{"policy:method", liveBlockTypeHTTP},
		{"api:contract", liveBlockTypeAPI},
		{"managed:911", liveBlockTypeHTTP},
		{"managed:913", liveBlockTypeScan},
		{"managed:920", liveBlockTypeHTTP},
		{"managed:921", liveBlockTypeHTTP},
		{"managed:922", liveBlockTypeHTTP},
		{"managed:930", liveBlockTypeFile},
		{"managed:931", liveBlockTypeFile},
		{"managed:932", liveBlockTypeRCE},
		{"managed:933", liveBlockTypeRCE},
		{"managed:941", liveBlockTypeXSS},
		{"managed:942", liveBlockTypeSQL},
		{"managed:944", liveBlockTypeRCE},
	}
}

// liveBlockTypeForReason maps one recorded reason key to its display type.
// Unknown reasons and missing values are Other.
func liveBlockTypeForReason(reason string) string {
	for _, entry := range liveBlockReasonTypeList() {
		if entry.Key == reason {
			return entry.Type
		}
	}
	return liveBlockTypeOther
}

// liveBlockReasonStep is one CASE branch of the SQL reason classifier. The
// key "managed:*" marks the managed-rule family branch, whose reason carries
// the CRS family number after the prefix.
type liveBlockReasonStep struct {
	Key  string
	When func(alias string) string
}

// liveBlockReasonSteps lists the recorded enforcement evidence in the order
// the refusal is decided. Conditions read only stored access-row metadata.
func liveBlockReasonSteps() []liveBlockReasonStep {
	return []liveBlockReasonStep{
		{"application_auth", func(a string) string {
			return a + ".response_source = 'application_auth'"
		}},
		{"framing:ambiguous_request_framing", func(a string) string {
			return a + ".signals ? 'ambiguous_request_framing'"
		}},
		{"network:geo_block", func(a string) string {
			return "coalesce(" + a + ".network_access->>'blocked','false') = 'true' AND coalesce(" + a + ".network_access->>'decision','') = 'geo_block'"
		}},
		{"network:cidr_block", func(a string) string {
			return "coalesce(" + a + ".network_access->>'blocked','false') = 'true'"
		}},
		{"managed:*", func(a string) string {
			return "coalesce(" + a + ".managed_signatures->>'mode','') = 'block' AND jsonb_array_length(coalesce(" + a + ".managed_signatures->'rule_ids','[]'::jsonb)) > 0"
		}},
		{"protection:risk", func(a string) string {
			return "(" + a + ".signals ?| ARRAY['risk_block','risk_long_block','risk_challenge'] OR coalesce(" + a + ".bot->>'decision','') IN ('risk_block','risk_challenge') OR (" + a + ".status = 503 AND " + a + ".signals ? 'risk_state_unavailable'))"
		}},
		{"protection:rate", func(a string) string {
			return "((" + a + ".status = 429 AND " + a + ".signals ?| ARRAY['client_rate','application_rate','endpoint_rate','fingerprint_rate','connection_limit_exceeded']) OR (" + a + ".status = 503 AND " + a + ".signals ? 'rate_state_unavailable'))"
		}},
		{"protection:bot", func(a string) string {
			return "(" + a + ".signals ?| ARRAY['bot_suspicion_blocked','bot_challenge_required','bot_challenge_failed','bot_verification_unavailable'] OR coalesce(" + a + ".bot->>'decision','') IN ('blocked','challenge','failed','state_unavailable','unavailable') OR (" + a + ".status = 403 AND " + a + ".signals ?| ARRAY['automation_user_agent','empty_user_agent']) OR (" + a + ".status = 503 AND " + a + ".signals ? 'bot_rate_state_unavailable'))"
		}},
		{"rule:custom", func(a string) string {
			return a + ".rule_results @> '[{\"action\":\"block\",\"result\":\"matched\"}]'::jsonb"
		}},
		{"policy:method", func(a string) string {
			return a + ".signals ? 'method_not_allowed'"
		}},
		{"api:contract", func(a string) string {
			return "(" + a + ".signals ?| ARRAY['api_contract_violation','api_contract_anomaly'] OR jsonb_array_length(coalesce(" + a + ".api_contract_violations,'[]'::jsonb)) > 0)"
		}},
	}
}

// liveManagedFamilySQL returns the CRS family of the lowest matched managed
// rule id; rule ids are stored sorted, so the lowest attack family wins over
// the trailing blocking-evaluation rule.
func liveManagedFamilySQL(alias string) string {
	return "coalesce((SELECT ((e.id::int / 1000)::text) FROM jsonb_array_elements_text(coalesce(" +
		alias + ".managed_signatures->'rule_ids','[]'::jsonb)) AS e(id) ORDER BY e.id::int LIMIT 1), '0')"
}

// liveBlockReasonSQL builds the SQL expression that names one blocked row's
// recorded reason. It is built only from the static list above and stored
// columns, never from request input.
func liveBlockReasonSQL(alias string) string {
	var b strings.Builder
	b.WriteString("CASE")
	for _, step := range liveBlockReasonSteps() {
		b.WriteString(" WHEN (")
		b.WriteString(step.When(alias))
		b.WriteString(") THEN ")
		if step.Key == "managed:*" {
			b.WriteString("('managed:' || " + liveManagedFamilySQL(alias) + ")")
		} else {
			b.WriteString("'" + step.Key + "'")
		}
	}
	b.WriteString(" ELSE 'other' END")
	return b.String()
}
