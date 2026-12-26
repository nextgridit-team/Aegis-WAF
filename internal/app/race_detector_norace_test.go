//go:build !race

package app

import "time"

// raceDetectorEnabled is false when the race detector is off. The matrix
// tests run their complete matrix in "swarm gate quick" and a fixed rotation
// sample in the race job.
const raceDetectorEnabled = false

// mcpCallTimeout is the test client's own bound for one MCP call, for the
// build without the race detector. It is not the product's limit: the
// product keeps its simulation deadline.
func mcpCallTimeout() time.Duration {
	return 2 * time.Minute
}
