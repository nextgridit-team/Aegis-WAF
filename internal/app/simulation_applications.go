package app

import "sort"

// simulationApplicationTraffic is one application's share of the simulated
// ordinary traffic: sampled access-log requests evaluated for that application,
// what the candidate newly blocks or unblocks, and its test outcomes. The
// report covers every application the simulation evaluated or the candidate
// changed, so a multi-application temporary block shows each target's traffic.
type simulationApplicationTraffic struct {
	SiteID            int64  `json:"site_id"`
	Name              string `json:"name,omitempty"`
	Sampled           int    `json:"sampled_requests"`
	Judged            int    `json:"judged_requests"`
	PreviouslyAllowed int    `json:"previously_allowed"`
	NewlyBlocked      int    `json:"newly_blocked"`
	NewlyUnblocked    int    `json:"newly_unblocked"`
	Unknown           int    `json:"unknown"`
	TestsPassed       int    `json:"tests_passed"`
	TestsFailed       int    `json:"tests_failed"`
}

// simulationSiteTally accumulates one application's traffic counts during one
// simulation run.
type simulationSiteTally struct {
	sampled           int
	previouslyAllowed int
	newlyBlocked      int
	newlyUnblocked    int
	unknown           int
	testsPassed       int
	testsFailed       int
}

// simulationSiteTallies indexes per-application counts by site id.
type simulationSiteTallies map[int64]*simulationSiteTally

// at returns the tally for one site, creating it on first use.
func (t simulationSiteTallies) at(site int64) *simulationSiteTally {
	tally := t[site]
	if tally == nil {
		tally = &simulationSiteTally{}
		t[site] = tally
	}
	return tally
}

// report renders the per-application breakdown in site id order for every
// application the simulation evaluated or the candidate changed.
func (t simulationSiteTallies) report(before simulationConfigState, evaluated map[int64]bool, affected []int64) []simulationApplicationTraffic {
	sites := map[int64]bool{}
	for site := range evaluated {
		sites[site] = true
	}
	for _, site := range affected {
		sites[site] = true
	}
	ordered := make([]int64, 0, len(sites))
	for site := range sites {
		ordered = append(ordered, site)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	out := make([]simulationApplicationTraffic, 0, len(ordered))
	for _, site := range ordered {
		entry := simulationApplicationTraffic{SiteID: site, Name: before.Sites[site].Name}
		if tally := t[site]; tally != nil {
			entry.Sampled = tally.sampled
			entry.Judged = tally.sampled - tally.unknown
			entry.PreviouslyAllowed = tally.previouslyAllowed
			entry.NewlyBlocked = tally.newlyBlocked
			entry.NewlyUnblocked = tally.newlyUnblocked
			entry.Unknown = tally.unknown
			entry.TestsPassed = tally.testsPassed
			entry.TestsFailed = tally.testsFailed
		}
		out = append(out, entry)
	}
	return out
}
