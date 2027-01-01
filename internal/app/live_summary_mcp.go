package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// get_attack_summary's input schema and its translation into the query string
// of GET /api/live-traffic/summary. The MCP tool and the API route reach the
// same handler, so both return the same body for the same filter.

// liveSummaryFilterSchema publishes the input object get_attack_summary reads.
// The keys mirror parseLiveSummaryQuery's allowlist and the bounds it
// enforces; an omitted input means the default window and no filters.
func liveSummaryFilterSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"minutes":       map[string]any{"type": "integer", "enum": []int{1, 5, 15, 30, 60}, "description": "Window in minutes; default 5"},
			"site_id":       map[string]any{"type": "integer", "minimum": 1},
			"country":       map[string]any{"type": "string", "description": "Two-letter country code"},
			"source":        map[string]any{"type": "string", "enum": []string{liveSourceLAN, liveSourceInternet}},
			"client_ip":     map[string]any{"type": "string", "description": "Exact IP address or CIDR"},
			"kind":          map[string]any{"type": "string", "description": "Block kind code, for example sql_injection or login_guessing"},
			"rule_id":       map[string]any{"type": "integer", "minimum": 1, "description": "A managed or custom rule id that fired"},
			"result":        map[string]any{"type": "string", "enum": []string{"allowed", "blocked", "observed"}},
			"q":             map[string]any{"type": "string", "maxLength": 128, "description": "Text search over application, host, method, path class, address, country, kind, rule and result"},
			"exclude_local": map[string]any{"type": "boolean", "description": "Leave out LAN traffic; same as source=internet"},
			"parts": map[string]any{
				"type":        "array",
				"maxItems":    len(liveSummaryPartsAllowed),
				"items":       map[string]any{"type": "string", "enum": []string{"incidents", "applications", "sources", "top", "groups"}},
				"description": "Parts to expand beyond the default 8 KB answer",
			},
		},
	}
}

// liveSummaryInputKeys is the allowlist liveSummaryQueryFromInput accepts.
var liveSummaryInputKeys = map[string]bool{
	"minutes": true, "site_id": true, "country": true, "source": true, "client_ip": true,
	"kind": true, "rule_id": true, "result": true, "q": true, "exclude_local": true, "parts": true,
}

// liveSummaryQueryFromInput translates one agent tool input object into the
// query string for GET /api/live-traffic/summary. Only the documented keys are
// accepted; the endpoint re-validates every value.
func liveSummaryQueryFromInput(input json.RawMessage) (string, error) {
	if len(input) == 0 {
		return "", nil
	}
	var fields map[string]any
	if e := json.Unmarshal(input, &fields); e != nil {
		return "", refused("input must be a filter object", refusalProblem{Code: codeInvalidType, Field: "input", Hint: "pass the filters as one JSON object"})
	}
	allowedList := sortedSetKeys(liveSummaryInputKeys)
	values := url.Values{}
	for key, value := range fields {
		if !liveSummaryInputKeys[key] {
			return "", refused(fmt.Sprintf("unknown filter %q", key), refusalProblem{Code: codeUnknownField, Field: "input." + key, Allowed: allowedList, Hint: "remove the unknown filter; accepted filters: " + strings.Join(allowedList, ", ")})
		}
		text, e := liveSummaryInputText(key, value)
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

// liveSummaryInputText renders one agent filter value as its query text.
func liveSummaryInputText(key string, value any) (string, error) {
	switch typed := value.(type) {
	case string:
		return typed, nil
	case bool:
		return strconv.FormatBool(typed), nil
	case float64:
		if typed != float64(int64(typed)) {
			return "", refused(fmt.Sprintf("filter %q must be a whole number", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide a whole number"})
		}
		return strconv.FormatInt(int64(typed), 10), nil
	case []any:
		return liveSummaryInputParts(key, typed)
	default:
		return "", refused(fmt.Sprintf("filter %q must be a string, number or boolean", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide a string, number or boolean"})
	}
}

// liveSummaryInputParts renders the parts array, refusing any other array.
func liveSummaryInputParts(key string, items []any) (string, error) {
	if key != "parts" {
		return "", refused(fmt.Sprintf("filter %q must be a string, number or boolean", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide a string, number or boolean"})
	}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		part, ok := item.(string)
		if !ok {
			return "", refused(fmt.Sprintf("filter %q must list part names", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide an array of part name strings"})
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ","), nil
}
