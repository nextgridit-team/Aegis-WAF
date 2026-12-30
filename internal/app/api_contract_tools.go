package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Input schemas and route translation for the API contract agent reads (#593
// stage 3). The MCP tools and the management API routes share the same
// handlers, so both enforce the same bounds and application scope.

func contractSiteIDProperty() map[string]any {
	return map[string]any{"type": "integer", "minimum": 1, "description": "Application id"}
}

func contractReadInputSchema(properties map[string]any) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "properties": properties}
}

func contractInventoryInputSchema() map[string]any {
	return contractReadInputSchema(map[string]any{"site_id": contractSiteIDProperty()})
}

func contractViolationsInputSchema() map[string]any {
	return contractReadInputSchema(map[string]any{
		"site_id": contractSiteIDProperty(),
		"minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": contractViolationsMinutesMax, "description": "Window in minutes; default 60"},
		"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": contractViolationsLimitMax, "description": "Most endpoints returned; default 10"},
	})
}

func contractUndeclaredInputSchema() map[string]any {
	return contractReadInputSchema(map[string]any{
		"site_id": contractSiteIDProperty(),
		"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": contractUndeclaredReadMax, "description": "Most undeclared endpoints returned; default 50"},
	})
}

// contractToolQuery is the parsed input shared by the three read tools.
type contractToolQuery struct {
	site    int64
	minutes *int
	limit   *int
}

// decodeContractToolQuery decodes one tool input object, refusing unknown
// fields by name and a missing or non-positive application id.
func decodeContractToolQuery(tool string, payload json.RawMessage, allowed []string) (contractToolQuery, error) {
	if len(payload) == 0 {
		return contractToolQuery{}, contractToolSiteRefusal()
	}
	if unknown := unknownObjectFields(payload, stringSet(allowed)); len(unknown) > 0 {
		problems := make([]refusalProblem, 0, len(unknown))
		for _, field := range unknown {
			problems = append(problems, refusalProblem{Code: codeUnknownField, Field: "input." + field, Allowed: allowed, Hint: "remove the unknown field; accepted fields: " + strings.Join(allowed, ", ")})
		}
		return contractToolQuery{}, refused("invalid "+tool+" input: "+unknownFieldMessage(unknown), problems...)
	}
	var raw struct {
		SiteID  int64 `json:"site_id"`
		Minutes *int  `json:"minutes"`
		Limit   *int  `json:"limit"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&raw); e != nil {
		return contractToolQuery{}, refused("invalid "+tool+" input: provide a JSON object", refusalProblem{Code: codeInvalidType, Field: "input", Hint: "provide the input as one JSON object with the documented fields"})
	}
	if decoder.Decode(new(any)) != io.EOF {
		return contractToolQuery{}, refused("invalid "+tool+" input: provide one object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "provide one JSON object"})
	}
	if raw.SiteID < 1 {
		return contractToolQuery{}, contractToolSiteRefusal()
	}
	return contractToolQuery{site: raw.SiteID, minutes: raw.Minutes, limit: raw.Limit}, nil
}

func contractToolSiteRefusal() error {
	return refused("input must name an application", refusalProblem{Code: codeMissingField, Field: "input.site_id", Limit: rangeLimit(1, 1<<31-1), Hint: "set input.site_id to the application to read"})
}

// contractToolBounded fills an omitted optional bound with its default and
// refuses a value outside the documented range.
func contractToolBounded(value *int, fallback, minimum, maximum int, field string) (int, error) {
	if value == nil {
		return fallback, nil
	}
	if *value < minimum || *value > maximum {
		return 0, refused(fmt.Sprintf("%s must be between %d and %d", field, minimum, maximum),
			refusalProblem{Code: codeOutOfRange, Field: field, Received: *value, Limit: rangeLimit(minimum, maximum), Hint: fmt.Sprintf("set %s between %d and %d", field, minimum, maximum)})
	}
	return *value, nil
}

func contractInventoryPath(payload json.RawMessage) (int64, string, error) {
	query, e := decodeContractToolQuery("get_api_contract_inventory", payload, []string{"site_id"})
	if e != nil {
		return 0, "", e
	}
	return query.site, fmt.Sprintf("/api/sites/%d/api-contract/summary", query.site), nil
}

func contractViolationsPath(payload json.RawMessage) (int64, string, error) {
	query, e := decodeContractToolQuery("get_api_contract_violations", payload, []string{"site_id", "minutes", "limit"})
	if e != nil {
		return 0, "", e
	}
	minutes, e := contractToolBounded(query.minutes, contractViolationsMinutesDefault, 1, contractViolationsMinutesMax, "input.minutes")
	if e != nil {
		return 0, "", e
	}
	limit, e := contractToolBounded(query.limit, contractViolationsLimitDefault, 1, contractViolationsLimitMax, "input.limit")
	if e != nil {
		return 0, "", e
	}
	return query.site, fmt.Sprintf("/api/sites/%d/api-contract/violations?minutes=%d&limit=%d", query.site, minutes, limit), nil
}

func contractUndeclaredPath(payload json.RawMessage) (int64, string, error) {
	query, e := decodeContractToolQuery("list_undeclared_endpoints", payload, []string{"site_id", "limit"})
	if e != nil {
		return 0, "", e
	}
	limit, e := contractToolBounded(query.limit, contractUndeclaredReadDefault, 1, contractUndeclaredReadMax, "input.limit")
	if e != nil {
		return 0, "", e
	}
	return query.site, fmt.Sprintf("/api/sites/%d/api-contract/undeclared?limit=%d", query.site, limit), nil
}

// contractToolPath maps one API contract read tool to its application id and
// management route path.
func contractToolPath(tool string, payload json.RawMessage) (int64, string, error) {
	switch tool {
	case "get_api_contract_inventory":
		return contractInventoryPath(payload)
	case "get_api_contract_violations":
		return contractViolationsPath(payload)
	case "list_undeclared_endpoints":
		return contractUndeclaredPath(payload)
	}
	return 0, "", refused("unknown API contract tool", refusalProblem{Code: codeInvalidValue, Field: "tool", Received: tool, Hint: "use a registered API contract read tool"})
}
