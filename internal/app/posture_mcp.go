package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
)

// get_posture's input schema and its translation into the query string of
// GET /api/posture. The MCP tool and the API route reach the same handler,
// so both return the same body for the same application.

// postureInputSchema publishes the input object get_posture reads.
func postureInputSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"site_id": map[string]any{"type": "integer", "minimum": 1, "description": "Application id from list_applications or GET /api/sites"},
		},
		"required": []string{"site_id"},
	}
}

// postureQueryFromInput turns one get_posture input into the endpoint query.
func postureQueryFromInput(input json.RawMessage) (string, error) {
	site, e := decodePostureInput(input)
	if e != nil {
		return "", e
	}
	return fmt.Sprintf("?site_id=%d", site), nil
}

// decodePostureInput reads the required application id, refusing unknown
// fields by name and a missing or non-positive id.
func decodePostureInput(input json.RawMessage) (int64, error) {
	if len(input) == 0 {
		return 0, postureSiteRefusal()
	}
	if unknown := unknownObjectFields(input, stringSet([]string{"site_id"})); len(unknown) > 0 {
		problems := make([]refusalProblem, 0, len(unknown))
		for _, field := range unknown {
			problems = append(problems, refusalProblem{Code: codeUnknownField, Field: "input." + field, Allowed: []string{"site_id"}, Hint: "remove the unknown field; accepted fields: site_id"})
		}
		return 0, refused("invalid get_posture input: "+unknownFieldMessage(unknown), problems...)
	}
	var body struct {
		SiteID int64 `json:"site_id"`
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&body); e != nil {
		return 0, refused("invalid get_posture input: provide a JSON object with integer site_id", refusalProblem{Code: codeInvalidType, Field: "input.site_id", Hint: "provide {\"site_id\": <application id>}"})
	}
	if decoder.Decode(new(any)) != io.EOF {
		return 0, refused("invalid get_posture input: provide one object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "provide one JSON object"})
	}
	if body.SiteID < 1 {
		return 0, postureSiteRefusal()
	}
	return body.SiteID, nil
}

// postureSiteRefusal is the structured refusal for a missing or non-positive
// application id.
func postureSiteRefusal() error {
	return refused("input must name an application", refusalProblem{Code: codeMissingField, Field: "input.site_id", Limit: rangeLimit(1, 1<<31-1), Hint: "set input.site_id to the application to read"})
}

// agentCheckPostureSite refuses a posture read naming an application outside
// the key's application scope.
func (a *App) agentCheckPostureSite(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	site, e := decodePostureInput(payload)
	if e != nil {
		return nil, "", e
	}
	if !scopeCovers(p.ApplicationScope, []int64{site}) {
		return a.agentRefuseScope(ctx, p, tool, "input.site_id", "application is outside this key's application scope")
	}
	return payload, "", nil
}

// postureToolDescription is the MCP tool description for get_posture.
func postureToolDescription() string {
	return "Read one application's posture summary: the assigned policy (id, revision, mode), the current 15-minute request and blocked counts with upstream 5xx and mean duration, the trailing 4-hour baseline and deltas (falling back to the current window when history is thin), the top rule ids and the open alert count. Input: {site_id}. At most 4 KB, read from one bounded database snapshot. Requires read permission; an application-scoped key sees only its own applications."
}
