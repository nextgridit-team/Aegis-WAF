package app

import "strings"

// Observed, result, kind and rule expressions over stored access-row
// metadata. Every expression is built from static lists and column names
// only; nothing here reads request input. The same expressions classify the
// live summary, the bounded event tail and the access-log filters, so one
// filter selects the same requests everywhere.

// liveObservedSQL is true for a request the gateway let through although a
// policy in Observe would have blocked it. Today that is the network access
// decision, an observing managed signature set with matched rule ids, an
// observing custom rule, and the policy Observe signals the request path
// records (method and bot checks).
func liveObservedSQL(a string) string {
	return "(NOT " + a + ".blocked AND (" +
		"coalesce(" + a + ".network_access->>'would_block','false') = 'true'" +
		" OR (coalesce(" + a + ".managed_signatures->>'mode','') = 'observe'" +
		" AND jsonb_array_length(coalesce(" + a + ".managed_signatures->'rule_ids','[]'::jsonb)) > 0)" +
		" OR " + a + ".rule_results @> '[{\"action\":\"observe\",\"result\":\"matched\"}]'::jsonb" +
		" OR " + a + ".signals ?| ARRAY['method_would_block','bot_would_block','bot_would_challenge']" +
		"))"
}

// liveResultSQL names one recorded request's result: blocked, observed
// (would have been blocked, let in) or allowed.
func liveResultSQL(a string) string {
	return "CASE WHEN " + a + ".blocked THEN 'blocked' WHEN " + liveObservedSQL(a) + " THEN 'observed' ELSE 'allowed' END"
}

// liveObservedReasonSQL names why an observed request would have been
// blocked, using the same reason keys as liveBlockReasonSQL.
func liveObservedReasonSQL(a string) string {
	network := "coalesce(" + a + ".network_access->>'would_block','false') = 'true'"
	managed := "coalesce(" + a + ".managed_signatures->>'mode','') = 'observe' AND jsonb_array_length(coalesce(" + a + ".managed_signatures->'rule_ids','[]'::jsonb)) > 0"
	rule := a + ".rule_results @> '[{\"action\":\"observe\",\"result\":\"matched\"}]'::jsonb"
	steps := []struct{ when, then string }{
		{network + " AND coalesce(" + a + ".network_access->>'decision','') = 'geo_block'", "'network:geo_block'"},
		{network, "'network:cidr_block'"},
		{managed, "('managed:' || " + liveManagedFamilySQL(a) + ")"},
		{rule, "'rule:custom'"},
		{a + ".signals ? 'method_would_block'", "'policy:method'"},
		{a + ".signals ?| ARRAY['bot_would_block','bot_would_challenge']", "'protection:bot'"},
	}
	var b strings.Builder
	b.WriteString("CASE")
	for _, step := range steps {
		b.WriteString(" WHEN (" + step.when + ") THEN " + step.then)
	}
	b.WriteString(" ELSE 'other' END")
	return b.String()
}

// liveKindReasonSQL names the reason key of a blocked or observed request and
// the empty text for any other row. Go maps the reason key to its kind code
// through the one server-side list of live_traffic_reason.go.
func liveKindReasonSQL(a string) string {
	return "CASE WHEN " + a + ".blocked THEN (" + liveBlockReasonSQL(a) + ") WHEN " +
		liveObservedSQL(a) + " THEN (" + liveObservedReasonSQL(a) + ") ELSE '' END"
}

// liveRuleSetSQL names the set of matched rule ids of one row: the managed
// signature rule ids plus the matched custom rule ids, sorted and comma
// joined. It is empty when no rule id was recorded.
func liveRuleSetSQL(a string) string {
	managed := "(SELECT string_agg(x, ',' ORDER BY x::bigint) FROM jsonb_array_elements_text(coalesce(" +
		a + ".managed_signatures->'rule_ids','[]'::jsonb)) AS m(x))"
	custom := "(SELECT string_agg(x, ',' ORDER BY x::bigint) FROM (SELECT DISTINCT (e->>'rule_id') AS x FROM jsonb_array_elements(coalesce(" +
		a + ".rule_results,'[]'::jsonb)) AS e WHERE e->>'result' = 'matched' AND e->>'action' IN ('block','observe')) AS c)"
	return "coalesce(concat_ws(',', " + managed + ", " + custom + "), '')"
}

// liveRuleFiredSQL is true when one rule id fired on the row: it is a managed
// signature rule id or a matched custom rule id. placeholder is the caller's
// integer parameter (for example $3).
func liveRuleFiredSQL(a, placeholder string) string {
	return "(coalesce(" + a + ".managed_signatures->'rule_ids','[]'::jsonb) @> to_jsonb(" + placeholder + "::bigint)" +
		" OR EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(" + a + ".rule_results,'[]'::jsonb)) AS e" +
		" WHERE e->>'result' = 'matched' AND (e->>'rule_id')::bigint = " + placeholder + "))"
}

// liveRuleIDsOfText splits one liveRuleSetSQL value into its rule ids.
func liveRuleIDsOfText(value string) []string {
	if value == "" {
		return []string{}
	}
	ids := []string{}
	for _, id := range strings.Split(value, ",") {
		if id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}
