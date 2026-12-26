//go:build race

package app

// raceDetectorEnabled is true when the race detector is on. The matrix tests
// run their complete matrix in "swarm gate quick" and a fixed rotation sample
// in the race job.
const raceDetectorEnabled = true
