package app

import (
	"context"
	"time"
)

// testSimulationTimeout is the longer simulation limit every test replica gets
// in newTestReplica (#653, #1407). The product default stays ten seconds; the
// full parallel suite under the race detector can outlast ten seconds while it
// compiles an engine for one simulation.
const testSimulationTimeout = 30 * time.Second

// simulatePayload returns the simulation decision and matching custom rule ids.
func simulatePayload(ctx context.Context, app *App, snapshot *snapshot, payload simulationPayload) (string, []int64, error) {
	explanation, e := simulatePayloadExplanation(ctx, app, snapshot, payload)
	if e != nil {
		return "", nil, e
	}
	return explanation.Decision, customRuleResultIDs(explanation), nil
}
