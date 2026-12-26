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
	liveBlockTypeTemp  = "Temporary block"
)

type liveBlockReasonType struct {
	Key  string
	Type string
	Code string
}

// liveBlockReasonTypeList is the one server-side list of recorded reasons and
// the display type each one maps to. A test checks every reason produced by
// liveBlockReasonSQL appears here; an unknown reason is Other. Code is the
// stable identifier reports and filters use (for example sql_injection).
func liveBlockReasonTypeList() []liveBlockReasonType {
	return []liveBlockReasonType{
		{"other", liveBlockTypeOther, "other"},
		{"temporary_block", liveBlockTypeTemp, "temporary_block"},
		{"application_auth", liveBlockTypeLogin, "login_guessing"},
		{"framing:ambiguous_request_framing", liveBlockTypeHTTP, "unusual_request_format"},
		{"network:cidr_block", liveBlockTypeACL, "access_rule"},
		{"network:geo_block", liveBlockTypeGeo, "country"},
		{"protection:risk", liveBlockTypeRisk, "client_risk"},
		{"protection:rate", liveBlockTypeRate, "rate_limit"},
		{"protection:bot", liveBlockTypeBot, "bad_bots"},
		{"rule:custom", liveBlockTypeRule, "custom_rule"},
		{"policy:method", liveBlockTypeHTTP, "unusual_request_format"},
		{"policy:query", liveBlockTypeHTTP, "unusual_request_format"},
		{"api:contract", liveBlockTypeAPI, "api_contract"},
		{"managed:911", liveBlockTypeHTTP, "unusual_request_format"},
		{"managed:913", liveBlockTypeScan, "scanner_probes"},
		{"managed:920", liveBlockTypeHTTP, "unusual_request_format"},
		{"managed:921", liveBlockTypeHTTP, "unusual_request_format"},
		{"managed:922", liveBlockTypeHTTP, "unusual_request_format"},
		{"managed:930", liveBlockTypeFile, "file_access"},
		{"managed:931", liveBlockTypeFile, "file_access"},
		{"managed:932", liveBlockTypeRCE, "command_injection"},
		{"managed:933", liveBlockTypeRCE, "command_injection"},
		{"managed:941", liveBlockTypeXSS, "script_injection"},
		{"managed:942", liveBlockTypeSQL, "sql_injection"},
		{"managed:944", liveBlockTypeRCE, "command_injection"},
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

// liveBlockKindForReason maps one recorded reason key to its stable kind code.
// Unknown reasons and missing values are the other kind.
func liveBlockKindForReason(reason string) string {
	for _, entry := range liveBlockReasonTypeList() {
		if entry.Key == reason {
			return entry.Code
		}
	}
	return "other"
}

// liveBlockKindName returns the display name of one kind code. A code outside
// the list keeps its own text so an unknown value is still recognisable.
func liveBlockKindName(code string) string {
	for _, entry := range liveBlockReasonTypeList() {
		if entry.Code == code {
			return entry.Type
		}
	}
	return code
}

// liveBlockKindReasons lists every recorded reason key of one kind code.
func liveBlockKindReasons(code string) []string {
	keys := []string{}
	for _, entry := range liveBlockReasonTypeList() {
		if entry.Code == code {
			keys = append(keys, entry.Key)
		}
	}
	return keys
}

// liveBlockKindForName returns the kind code whose display name matches one
// text value, if any, so a text search can select a kind by its display name.
func liveBlockKindForName(name string) (string, bool) {
	for _, entry := range liveBlockReasonTypeList() {
		if strings.EqualFold(entry.Type, name) {
			return entry.Code, true
		}
	}
	return "", false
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
		{"temporary_block", func(a string) string {
			return a + ".signals ? 'temporary_block'"
		}},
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
		{"policy:query", func(a string) string {
			return a + ".signals ? 'unparseable_query'"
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
