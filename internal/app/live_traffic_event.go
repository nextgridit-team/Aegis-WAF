package app

import "encoding/json"

// liveEventClassify adds the server-side classification of each recorded
// request in the bounded event tail: the block kind code and name, the matched
// rule ids and whether the request was observed only. The raw SQL reason and
// rule-set helpers stay inside the server, so the page reads finished labels
// like the summary. Allowed requests carry an empty kind and no rule ids.
func liveEventClassify(raw []byte) ([]byte, error) {
	var events []map[string]json.RawMessage
	if e := json.Unmarshal(raw, &events); e != nil {
		return nil, e
	}
	for _, event := range events {
		if e := classifyLiveEvent(event); e != nil {
			return nil, e
		}
	}
	return json.Marshal(events)
}

// classifyLiveEvent rewrites one raw event with its finished kind and rules.
func classifyLiveEvent(event map[string]json.RawMessage) error {
	reason, e := liveEventText(event, "kind_reason")
	if e != nil {
		return e
	}
	ruleSet, e := liveEventText(event, "rule_set")
	if e != nil {
		return e
	}
	result, e := liveEventText(event, "result")
	if e != nil {
		return e
	}
	delete(event, "kind_reason")
	delete(event, "rule_set")
	kind, kindName := "", ""
	if reason != "" {
		kind = liveBlockKindForReason(reason)
		kindName = liveBlockKindName(kind)
	}
	return setLiveEventFields(event, kind, kindName, ruleSet, result)
}

// setLiveEventFields writes the finished labels of one event.
func setLiveEventFields(event map[string]json.RawMessage, kind, kindName, ruleSet, result string) error {
	fields := map[string]any{
		"kind":      kind,
		"kind_name": kindName,
		"rule_ids":  liveRuleIDsOfText(ruleSet),
		"observed":  result == "observed",
	}
	for name, value := range fields {
		encoded, e := json.Marshal(value)
		if e != nil {
			return e
		}
		event[name] = encoded
	}
	return nil
}

// liveEventText decodes one text field of a raw JSON event object.
func liveEventText(event map[string]json.RawMessage, field string) (string, error) {
	var value string
	raw, ok := event[field]
	if !ok {
		return "", nil
	}
	if e := json.Unmarshal(raw, &value); e != nil {
		return "", e
	}
	return value, nil
}
