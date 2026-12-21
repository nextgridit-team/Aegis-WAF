package app

import (
	"strconv"
	"testing"
)

// TestPlantedUncheckedError exists only to demonstrate that the PR lint job
// fails on an unchecked error (#203 acceptance criteria). It is reverted in
// the next commit once the failing CI run has been captured.
func TestPlantedUncheckedError(t *testing.T) {
	strconv.Atoi("203")
}
