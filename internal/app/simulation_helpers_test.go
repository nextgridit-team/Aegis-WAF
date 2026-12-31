package app

import "context"

// simulatePayload returns the simulation decision and matching custom rule ids.
func simulatePayload(ctx context.Context, app *App, snapshot *snapshot, payload simulationPayload) (string, []int64, error) {
	explanation, e := simulatePayloadExplanation(ctx, app, snapshot, payload)
	if e != nil {
		return "", nil, e
	}
	return explanation.Decision, customRuleResultIDs(explanation), nil
}
