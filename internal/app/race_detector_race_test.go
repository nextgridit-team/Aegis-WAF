//go:build race

package app

import "time"

// raceDetectorEnabled is true when the race detector is on. The matrix tests
// run their complete matrix in "swarm gate quick" and a fixed rotation sample
// in the race job.
const raceDetectorEnabled = true

// mcpCallTimeout is the test client's own bound for one MCP call, for the
// race-detector build, which runs the suite several times slower. It is not
// the product's limit: the product keeps its simulation deadline.
func mcpCallTimeout() time.Duration {
	return 5 * time.Minute
}
