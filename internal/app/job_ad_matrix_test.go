package app

import (
	"slices"
	"testing"
)

// The matrix tests below run every generated case in "swarm gate quick" (the
// race detector is off). In the race job they run a fixed rotation sample
// instead: the lists rotate against each other in a fixed order, so every
// word, name, separator, shape and placement appears at least once. Both
// modes assert that no list item was left out of the generated cases.

// jobAdMatrixSize returns the smallest rotation sample that touches every item
// of the given lists at least once: the length of the longest list.
func jobAdMatrixSize(sizes ...int) int {
	most := 0
	for _, size := range sizes {
		if size > most {
			most = size
		}
	}
	return most
}

// jobAdSortedNames returns the names in a stable order.
func jobAdSortedNames(names map[string]struct{}) []string {
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// requireJobAdCovered fails when an item of a generated list is missing from
// the cases that were built.
func requireJobAdCovered[T comparable](t *testing.T, kind string, all []T, seen map[T]bool) {
	t.Helper()
	for _, item := range all {
		if !seen[item] {
			t.Fatalf("%s left out of the generated cases: %v", kind, item)
		}
	}
}

// requireJobAdIndicesCovered fails when an index of a generated list is
// missing from the cases that were built.
func requireJobAdIndicesCovered(t *testing.T, kind string, count int, seen map[int]bool) {
	t.Helper()
	for index := 0; index < count; index++ {
		if !seen[index] {
			t.Fatalf("%s %d left out of the generated cases", kind, index)
		}
	}
}

// requireJobAdBoolsCovered fails when an item of a generated list, marked by
// its index, was not visited.
func requireJobAdBoolsCovered(t *testing.T, kind string, seen []bool) {
	t.Helper()
	for index, visited := range seen {
		if !visited {
			t.Fatalf("%s %d left out of the generated cases", kind, index)
		}
	}
}

// jobAdPlacement is one way an attack is placed relative to a valid job
// advertisement.
type jobAdPlacement struct {
	value func(attack string) string
}

// jobAdPlacements returns the placements every generated attack is checked in.
func jobAdPlacements() []jobAdPlacement {
	return []jobAdPlacement{
		{func(attack string) string { return attack }},
		{func(attack string) string { return attack + " " + jobAdText }},
		{func(attack string) string { return jobAdText + " " + attack }},
	}
}
