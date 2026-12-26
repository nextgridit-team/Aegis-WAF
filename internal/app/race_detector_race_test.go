//go:build race

package app

import "time"

// raceDetectorEnabled is true when the race detector is on. The matrix tests
// run their complete matrix in "swarm gate quick" and a fixed rotation sample
// in the race job.
const raceDetectorEnabled = true

// mcpCallTimeout is the test client's own bound for one MCP call. It is not
// the product's limit: the product keeps its simulation deadline. Every call
// gets this budget on its own instead of the whole test sharing one deadline,
// so a slow or loaded host cannot turn a permitted call into a client-side
// deadline. The race detector runs the suite several times slower.
const mcpCallTimeout = 5 * time.Minute
