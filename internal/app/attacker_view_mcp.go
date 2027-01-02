package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// get_attacker_view's input schema and its translation into the query string
// of GET /api/attackers. The MCP tool and the API route reach the same
// handler, so both return the same body for the same filter.

// attackerViewInputSchema publishes the input object get_attacker_view reads.
// The keys mirror the attacker-view query allowlist and its bounds.
func attackerViewInputSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"minutes":       map[string]any{"type": "integer", "enum": []int{1, 5, 15, 30, 60}, "description": "Window in minutes; default 30"},
			"site_id":       map[string]any{"type": "integer", "minimum": 1},
			"country":       map[string]any{"type": "string", "description": "Two-letter country code"},
			"source":        map[string]any{"type": "string", "enum": []string{liveSourceLAN, liveSourceInternet}},
			"client_ip":     map[string]any{"type": "string", "description": "Exact IP address or CIDR"},
			"kind":          map[string]any{"type": "string", "description": "Block kind code, for example sql_injection or login_guessing"},
			"rule_id":       map[string]any{"type": "integer", "minimum": 1, "description": "A managed or custom rule id that fired"},
			"result":        map[string]any{"type": "string", "enum": []string{"allowed", "blocked", "observed"}},
			"q":             map[string]any{"type": "string", "maxLength": 128, "description": "Text search over application, host, method, path class, address, country, kind, rule and result"},
			"exclude_local": map[string]any{"type": "boolean", "description": "Leave out LAN traffic; same as source=internet"},
		},
	}
}

// attackerViewInputKeys is the allowlist attackerViewQueryFromInput accepts.
var attackerViewInputKeys = map[string]bool{
	"minutes": true, "site_id": true, "country": true, "source": true, "client_ip": true,
	"kind": true, "rule_id": true, "result": true, "q": true, "exclude_local": true,
}

// attackerViewQueryFromInput translates one agent tool input object into the
// query string for GET /api/attackers. Only the documented keys are accepted;
// the endpoint re-validates every value.
func attackerViewQueryFromInput(input json.RawMessage) (string, error) {
	if len(input) == 0 {
		return "", nil
	}
	var fields map[string]any
	if e := json.Unmarshal(input, &fields); e != nil {
		return "", refused("input must be a filter object", refusalProblem{Code: codeInvalidType, Field: "input", Hint: "pass the filters as one JSON object"})
	}
	allowedList := sortedSetKeys(attackerViewInputKeys)
	values := url.Values{}
	for key, value := range fields {
		if !attackerViewInputKeys[key] {
			return "", refused(fmt.Sprintf("unknown filter %q", key), refusalProblem{Code: codeUnknownField, Field: "input." + key, Allowed: allowedList, Hint: "remove the unknown filter; accepted filters: " + strings.Join(allowedList, ", ")})
		}
		text, e := attackerViewInputValue(key, value)
		if e != nil {
			return "", e
		}
		values.Set(key, text)
	}
	if len(values) == 0 {
		return "", nil
	}
	return "?" + values.Encode(), nil
}

// attackerViewInputValue checks one input value against the key's published
// type and renders it as query text.
func attackerViewInputValue(key string, value any) (string, error) {
	switch key {
	case "minutes", "site_id", "rule_id":
		number, ok := value.(float64)
		if !ok || number != float64(int64(number)) {
			return "", refused(fmt.Sprintf("filter %q must be a whole number", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide a whole number"})
		}
	case "exclude_local":
		if _, ok := value.(bool); !ok {
			return "", refused(fmt.Sprintf("filter %q must be true or false", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide true or false"})
		}
	default:
		if _, ok := value.(string); !ok {
			return "", refused(fmt.Sprintf("filter %q must be a string", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide a string"})
		}
	}
	return liveSummaryInputText(key, value)
}

// attackerToolDescription is the MCP tool description for get_attacker_view.
func attackerToolDescription() string {
	return "Read the attacker view for the last 1, 5, 15, 30 or 60 minutes (default 30): groups of addresses that behave alike. Each group lists its addresses, applications, first and last request, got_through (requests the application answered, not refused), blocked, observed, requests, what was tried (matched rules, path classes, methods), the shared signs and a plain reason sentence (the confidence is a separate field). A group always shares either the keyed connection fingerprint or the matched rules plus another independent sign; one shared sign alone never groups addresses. Input keys: minutes, site_id, country, source (lan or internet), client_ip, kind, rule_id, result (allowed, blocked or observed), q, exclude_local. Bounded by time, rows, addresses and groups; complete is false with incomplete_reasons when a read was cut. Requires evidence permission because it includes client addresses; an application-scoped key sees only its own applications."
}
