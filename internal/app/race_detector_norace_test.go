//go:build !race

package app

// raceDetectorEnabled is false when the race detector is off. The sampled
// matrix and large-input tests run their complete case set in "swarm gate
// quick" and the "Complete matrix tests without race" job, and a fixed
// rotation sample or smaller input in the race job.
const raceDetectorEnabled = false
