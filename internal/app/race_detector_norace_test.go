//go:build !race

package app

// raceDetectorEnabled is false when the race detector is off. The matrix
// tests run their complete matrix in "swarm gate quick" and a fixed rotation
// sample in the race job.
const raceDetectorEnabled = false
