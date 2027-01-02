package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
)

// get_action_report's input schema and its translation into the query string
// of GET /api/action-report. The MCP tool and the API route reach the same
// handler, so both return the same body for the same action.

// actionReportInputSchema publishes the input object get_action_report reads.
func actionReportInputSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"kind": map[string]any{"type": "string", "enum": []string{actionReportKindTemporaryBlock, actionReportKindEmergencyRule, actionReportKindActivatedRule, actionReportKindGroupAction}, "description": "Action kind: temporary_block, emergency_rule, activated_rule or group_action"},
			"id":   map[string]any{"type": "integer", "minimum": 1, "description": "Action id from the matching list"},
		},
		"required": []string{"kind", "id"},
	}
}

// actionReportQueryFromInput turns one get_action_report input into the
// endpoint query.
func actionReportQueryFromInput(input json.RawMessage) (string, error) {
	query, e := decodeActionReportInput(input)
	if e != nil {
		return "", e
	}
	return fmt.Sprintf("?kind=%s&id=%d", url.QueryEscape(query.Kind), query.ID), nil
}

// decodeActionReportInput reads the required kind and positive id, refusing
// unknown fields by name and an unsupported kind.
func decodeActionReportInput(input json.RawMessage) (actionReportQuery, error) {
	if len(input) == 0 {
		return actionReportQuery{}, actionReportInputRefusal()
	}
	if unknown := unknownObjectFields(input, stringSet([]string{"kind", "id"})); len(unknown) > 0 {
		problems := make([]refusalProblem, 0, len(unknown))
		for _, field := range unknown {
			problems = append(problems, refusalProblem{Code: codeUnknownField, Field: "input." + field, Allowed: []string{"kind", "id"}, Hint: "remove the unknown field; accepted fields: kind, id"})
		}
		return actionReportQuery{}, refused("invalid get_action_report input: "+unknownFieldMessage(unknown), problems...)
	}
	var body struct {
		Kind string `json:"kind"`
		ID   int64  `json:"id"`
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&body); e != nil {
		return actionReportQuery{}, refused("invalid get_action_report input: provide a JSON object with kind and integer id", refusalProblem{Code: codeInvalidType, Field: "input.kind", Hint: "provide {\"kind\": \"temporary_block\"|\"emergency_rule\"|\"activated_rule\"|\"group_action\", \"id\": <action id>}"})
	}
	if decoder.Decode(new(any)) != io.EOF {
		return actionReportQuery{}, refused("invalid get_action_report input: provide one object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "provide one JSON object"})
	}
	if !validActionReportKind(body.Kind) {
		return actionReportQuery{}, actionReportInputRefusal()
	}
	if body.ID < 1 {
		return actionReportQuery{}, refused("input must name an action id", refusalProblem{Code: codeMissingField, Field: "input.id", Limit: rangeLimit(1, 1<<31-1), Hint: "set input.id to the action id to report on"})
	}
	return actionReportQuery{Kind: body.Kind, ID: body.ID}, nil
}

// actionReportInputRefusal is the structured refusal for a missing or
// unsupported kind.
func actionReportInputRefusal() error {
	return refused("input must name an action kind", refusalProblem{Code: codeMissingField, Field: "input.kind", Allowed: []string{actionReportKindTemporaryBlock, actionReportKindEmergencyRule, actionReportKindActivatedRule, actionReportKindGroupAction}, Hint: "set input.kind to temporary_block, emergency_rule, activated_rule or group_action and input.id to its id"})
}

// agentCheckActionReportSite refuses a report naming an action outside the
// key's application scope.
func (a *App) agentCheckActionReportSite(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	query, e := decodeActionReportInput(payload)
	if e != nil {
		return nil, "", e
	}
	sites, ok, e := actionReportSites(ctx, a.db, query.Kind, query.ID)
	if e != nil {
		return nil, "", e
	}
	if !ok {
		return payload, "", nil // the handler answers 404
	}
	if !scopeCovers(p.ApplicationScope, sites) {
		return a.agentRefuseScope(ctx, p, tool, "input.id", "action is outside this key's application scope")
	}
	return payload, "", nil
}

// actionReportToolDescription is the MCP tool description for
// get_action_report.
func actionReportToolDescription() string {
	return "Read what one blocking action stopped and whom it hit, from the retained access logs: a temporary block, an emergency rule, a standalone activated rule or an attacker-view group action. Input: {kind: temporary_block|emergency_rule|activated_rule|group_action, id}. Returns the action period, refused requests, distinct source addresses, applications and top stored path classes, sources that look like normal visitors (signed-in session, passed challenge, ordinary use before, with the reason; it says looks like, never is), whether a refused source came back another way while active or after the end as far as the stored logs show, which part of the period the logs no longer cover, and a short keep, narrow or end result with its numbers. Nothing is changed. Bounded to 200 analysed addresses, 10 paths, 10 samples and 8 KB, from one read-only snapshot. Requires evidence permission because it includes client addresses and request records; an application-scoped key sees only its own applications."
}
