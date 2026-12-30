package app

import "fmt"

// Tighten-only rate-limit floors (issue #1177). A tighten-only key may lower
// the client, application and endpoint budgets so it can answer an attack, but
// not to a value near zero that would shut ordinary visitors out. The floors
// are the smallest budgets that still let a visitor browse and an application
// serve its normal traffic; an owner can always set any valid lower value.
const (
	tightenFloorClientRate    = 5
	tightenFloorClientBurst   = 10
	tightenFloorSiteRate      = 50
	tightenFloorSiteBurst     = 100
	tightenFloorEndpointRate  = 1
	tightenFloorEndpointBurst = 1
)

// clearTightenRateFields zeroes the fields tightenRateDelta compares
// directionally, so tightenFixedPolicyDelta's byte comparison only covers the
// fields a tighten-only key must leave identical.
func clearTightenRateFields(s *policySpec) {
	s.FloodEnabled = false
	s.RequestsPerSecond, s.Burst = 0, 0
	s.SiteRequestsPerSecond, s.SiteBurst = 0, 0
	s.EndpointRates = nil
}

// tightenRateDelta classifies the flood-protection and rate-limit part of a
// policy save for a tighten-only key: flood protection may turn on but not
// off, every policy-wide budget may only fall and stay at or above its floor,
// and stored endpoint overrides may not be removed, reordered, altered or
// raised while a newly appended override must meet the floor.
func tightenRateDelta(prior, next policySpec) error {
	if prior.FloodEnabled && !next.FloodEnabled {
		return refused("tighten-only keys cannot disable flood protection", refusalProblem{Code: codeTightenOnly, Field: "spec.flood_enabled", Received: false, Hint: "keep flood_enabled true; turning protection on is allowed"})
	}
	for _, c := range []struct {
		name, field   string
		old, new, min int
	}{
		{"client rate limit", "spec.requests_per_second", prior.RequestsPerSecond, next.RequestsPerSecond, tightenFloorClientRate},
		{"client burst allowance", "spec.burst", prior.Burst, next.Burst, tightenFloorClientBurst},
		{"application rate limit", "spec.site_requests_per_second", prior.SiteRequestsPerSecond, next.SiteRequestsPerSecond, tightenFloorSiteRate},
		{"application burst allowance", "spec.site_burst", prior.SiteBurst, next.SiteBurst, tightenFloorSiteBurst},
	} {
		if e := tightenBudgetValue(c.name, c.field, c.old, c.new, c.min); e != nil {
			return e
		}
	}
	return tightenEndpointRateDelta(prior.EndpointRates, next.EndpointRates)
}

// tightenBudgetValue reports a raised budget or a lowering below the floor.
// An unchanged value is always accepted, including one stored below the floor
// before this boundary existed.
func tightenBudgetValue(name, field string, old, next, floor int) error {
	if next > old {
		return refused("tighten-only keys cannot raise the "+name, refusalProblem{Code: codeTightenOnly, Field: field, Received: next, Limit: &refusalLimit{Maximum: old}, Hint: "lower or keep the stored value"})
	}
	if next < old && next < floor {
		return tightenFloorRefusal(field, next, floor)
	}
	return nil
}

// tightenFloorRefusal names one budget value below the tighten-only floor.
func tightenFloorRefusal(field string, received, floor int) error {
	return refused(fmt.Sprintf("tighten-only keys may not lower %s below %d: a limit near zero would block ordinary traffic", field, floor), refusalProblem{Code: codeTightenOnly, Field: field, Received: received, Limit: &refusalLimit{Minimum: floor}, Hint: fmt.Sprintf("use at least %d, or keep the stored value", floor)})
}

// tightenEndpointRateDelta keeps every stored endpoint rate override in its
// position and scope, allows its budget only to fall, and lets new overrides
// be appended when their budgets meet the floor.
func tightenEndpointRateDelta(prior, next []endpointRateRule) error {
	if len(next) < len(prior) {
		return refused("tighten-only keys cannot remove endpoint rate overrides", refusalProblem{Code: codeTightenOnly, Field: "spec.endpoint_rates", Received: len(next), Limit: rangeLimit(len(prior), maxEndpointRateRules), Hint: "keep every stored override and lower its budget instead"})
	}
	for n := range prior {
		if e := tightenEndpointEntry(n, prior[n], next[n]); e != nil {
			return e
		}
	}
	for n := len(prior); n < len(next); n++ {
		if e := tightenNewEndpointEntry(n, next[n]); e != nil {
			return e
		}
	}
	return nil
}

// tightenEndpointEntry checks one stored override that stays in place. Its
// pattern, match and scope identity the override and cannot change, and its
// budgets may only fall.
func tightenEndpointEntry(n int, old, rule endpointRateRule) error {
	if old.PathPattern != rule.PathPattern || old.Match != rule.Match || old.Scope != rule.Scope {
		return refused("tighten-only keys cannot remove or reorder stored endpoint rate overrides", refusalProblem{Code: codeTightenOnly, Field: fmt.Sprintf("spec.endpoint_rates[%d]", n), Received: rule.PathPattern, Hint: "keep every stored override in its position with its pattern, match and scope unchanged"})
	}
	prefix := fmt.Sprintf("spec.endpoint_rates[%d]", n)
	rateFloor, burstFloor := endpointRateFloors(rule)
	if e := tightenBudgetValue("endpoint rate override", prefix+".requests_per_second", old.RequestsPerSecond, rule.RequestsPerSecond, rateFloor); e != nil {
		return e
	}
	return tightenBudgetValue("endpoint burst allowance", prefix+".burst", old.Burst, rule.Burst, burstFloor)
}

// tightenNewEndpointEntry checks an appended override against the floor, so a
// new near-zero budget cannot be added either.
func tightenNewEndpointEntry(n int, rule endpointRateRule) error {
	prefix := fmt.Sprintf("spec.endpoint_rates[%d]", n)
	rateFloor, burstFloor := endpointRateFloors(rule)
	if rule.RequestsPerSecond < rateFloor {
		return tightenFloorRefusal(prefix+".requests_per_second", rule.RequestsPerSecond, rateFloor)
	}
	if rule.Burst < burstFloor {
		return tightenFloorRefusal(prefix+".burst", rule.Burst, burstFloor)
	}
	return nil
}

// endpointRateFloors returns the floor for one endpoint override. A prefix
// pattern that normalizes to "/" covers every path, so it is held to the
// policy-wide floor of its scope; narrower patterns use the documented
// path-scoped floor (the login-page override may use 1/s).
func endpointRateFloors(rule endpointRateRule) (int, int) {
	if rule.Match != "exact" && matchPath(rule.PathPattern) == "/" {
		if rule.Scope == "site-wide" {
			return tightenFloorSiteRate, tightenFloorSiteBurst
		}
		return tightenFloorClientRate, tightenFloorClientBurst
	}
	return tightenFloorEndpointRate, tightenFloorEndpointBurst
}
