package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// get_changes' input schema and its translation into the query string of
// GET /api/changes. The MCP tool and the API route reach the same handler, so
// both return the same body for the same cursor and filters.

// changesFilterSchema publishes the input object get_changes reads. The keys
// mirror parseChangesQuery's allowlist and the bounds it enforces; an omitted
// input means the default first window and no filters.
func changesFilterSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"cursor":  map[string]any{"type": "string", "description": "Cursor from the previous call; omit for the first read"},
			"minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": changesMinutesMax, "description": "Starting window in minutes when no cursor is given; default 60"},
			"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": changesPageSizeMax, "description": "Most entries returned for one kind of change; default 20"},
			"site_id": map[string]any{"type": "integer", "minimum": 1},
		},
	}
}

// changesInputKeys is the allowlist changesQueryFromInput accepts.
var changesInputKeys = map[string]bool{"cursor": true, "minutes": true, "limit": true, "site_id": true}

// changesQueryFromInput translates one agent tool input object into the query
// string for GET /api/changes. Only the documented keys are accepted; the
// endpoint re-validates every value.
func changesQueryFromInput(input json.RawMessage) (string, error) {
	if len(input) == 0 {
		return "", nil
	}
	var fields map[string]any
	if e := json.Unmarshal(input, &fields); e != nil {
		return "", refused("input must be a filter object", refusalProblem{Code: codeInvalidType, Field: "input", Hint: "pass the filters as one JSON object"})
	}
	allowedList := sortedSetKeys(changesInputKeys)
	values := url.Values{}
	for key, value := range fields {
		if !changesInputKeys[key] {
			return "", refused(fmt.Sprintf("unknown filter %q", key), refusalProblem{Code: codeUnknownField, Field: "input." + key, Allowed: allowedList, Hint: "remove the unknown filter; accepted filters: " + strings.Join(allowedList, ", ")})
		}
		text, e := changesInputText(key, value)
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

// changesInputText renders one agent filter value as its query text.
func changesInputText(key string, value any) (string, error) {
	switch typed := value.(type) {
	case string:
		return typed, nil
	case float64:
		if typed != float64(int64(typed)) {
			return "", refused(fmt.Sprintf("filter %q must be a whole number", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide a whole number"})
		}
		return strconv.FormatInt(int64(typed), 10), nil
	default:
		return "", refused(fmt.Sprintf("filter %q must be a string or number", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide a string or number"})
	}
}
