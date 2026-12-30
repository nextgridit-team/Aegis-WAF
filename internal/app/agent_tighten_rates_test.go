package app

import (
	"errors"
	"strings"
	"testing"
)

// A tighten-only key may lower the client, application and endpoint budgets
// and turn flood protection on, but may not raise a budget, disable flood
// protection, remove or alter a stored endpoint override, or lower any budget
// below the documented floor (issue #1177).
func TestTightenRateDeltaClassification(t *testing.T) {
	base := func() policySpec {
		return policySpec{
			FloodEnabled: true, RequestsPerSecond: 20, Burst: 60,
			SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			EndpointRates: []endpointRateRule{{PathPattern: "/login", Match: "prefix", RequestsPerSecond: 5, Burst: 10, Scope: "per-client"}},
		}
	}
	endpoint := func(pattern, match, scope string, rate, burst int) endpointRateRule {
		return endpointRateRule{PathPattern: pattern, Match: match, RequestsPerSecond: rate, Burst: burst, Scope: scope}
	}
	cases := []struct {
		name    string
		mutate  func(*policySpec)
		refused string
	}{
		{name: "unchanged", mutate: func(*policySpec) {}},
		{name: "lower client rate within floor", mutate: func(s *policySpec) { s.RequestsPerSecond = tightenFloorClientRate }},
		{name: "lower client burst within floor", mutate: func(s *policySpec) { s.Burst = tightenFloorClientBurst }},
		{name: "lower application rate within floor", mutate: func(s *policySpec) { s.SiteRequestsPerSecond = tightenFloorSiteRate }},
		{name: "lower application burst within floor", mutate: func(s *policySpec) { s.SiteBurst = tightenFloorSiteBurst }},
		{name: "turn flood protection on", mutate: func(*policySpec) {}},
		{name: "lower endpoint budget within floor", mutate: func(s *policySpec) {
			s.EndpointRates[0].RequestsPerSecond, s.EndpointRates[0].Burst = 1, 1
		}},
		{name: "append endpoint override", mutate: func(s *policySpec) {
			s.EndpointRates = append(s.EndpointRates, endpoint("/admin", "prefix", "per-client", 1, 1))
		}},
		{name: "root prefix override within client floor", mutate: func(s *policySpec) {
			s.EndpointRates = append(s.EndpointRates, endpoint("/", "prefix", "per-client", tightenFloorClientRate, tightenFloorClientBurst))
		}},
		{name: "root prefix site-wide override within site floor", mutate: func(s *policySpec) {
			s.EndpointRates = append(s.EndpointRates, endpoint("/", "prefix", "site-wide", tightenFloorSiteRate, tightenFloorSiteBurst))
		}},
		{name: "raise client rate", mutate: func(s *policySpec) { s.RequestsPerSecond = 21 }, refused: "cannot raise the client rate limit"},
		{name: "raise client burst", mutate: func(s *policySpec) { s.Burst = 61 }, refused: "cannot raise the client burst allowance"},
		{name: "raise application rate", mutate: func(s *policySpec) { s.SiteRequestsPerSecond = 1001 }, refused: "cannot raise the application rate limit"},
		{name: "raise application burst", mutate: func(s *policySpec) { s.SiteBurst = 2001 }, refused: "cannot raise the application burst allowance"},
		{name: "disable flood protection", mutate: func(s *policySpec) { s.FloodEnabled = false }, refused: "cannot disable flood protection"},
		{name: "client rate below floor", mutate: func(s *policySpec) { s.RequestsPerSecond = tightenFloorClientRate - 1 }, refused: "below 5"},
		{name: "client burst below floor", mutate: func(s *policySpec) { s.Burst = tightenFloorClientBurst - 1 }, refused: "below 10"},
		{name: "application rate below floor", mutate: func(s *policySpec) { s.SiteRequestsPerSecond = tightenFloorSiteRate - 1 }, refused: "below 50"},
		{name: "application burst below floor", mutate: func(s *policySpec) { s.SiteBurst = tightenFloorSiteBurst - 1 }, refused: "below 100"},
		{name: "endpoint rate raised", mutate: func(s *policySpec) { s.EndpointRates[0].RequestsPerSecond = 6 }, refused: "cannot raise the endpoint rate override"},
		{name: "endpoint burst raised", mutate: func(s *policySpec) { s.EndpointRates[0].Burst = 11 }, refused: "cannot raise the endpoint burst allowance"},
		{name: "endpoint removed", mutate: func(s *policySpec) { s.EndpointRates = nil }, refused: "cannot remove endpoint rate overrides"},
		{name: "endpoint pattern changed", mutate: func(s *policySpec) { s.EndpointRates[0].PathPattern = "/signin" }, refused: "cannot remove or reorder"},
		{name: "endpoint match changed", mutate: func(s *policySpec) { s.EndpointRates[0].Match = "exact" }, refused: "cannot remove or reorder"},
		{name: "endpoint scope changed", mutate: func(s *policySpec) { s.EndpointRates[0].Scope = "site-wide" }, refused: "cannot remove or reorder"},
		{name: "endpoint reordered", mutate: func(s *policySpec) {
			s.EndpointRates = []endpointRateRule{endpoint("/admin", "prefix", "per-client", 1, 1), s.EndpointRates[0]}
		}, refused: "cannot remove or reorder"},
		{name: "new root override near zero", mutate: func(s *policySpec) {
			s.EndpointRates = append(s.EndpointRates, endpoint("/", "prefix", "per-client", 1, 1))
		}, refused: "below 5"},
		{name: "new site-wide root override below site floor", mutate: func(s *policySpec) {
			s.EndpointRates = append(s.EndpointRates, endpoint("/", "prefix", "site-wide", tightenFloorSiteRate, tightenFloorSiteBurst-1))
		}, refused: "below 100"},
		{name: "stored below floor kept unchanged", mutate: func(s *policySpec) {
			s.RequestsPerSecond, s.Burst = 3, 4
		}},
	}
	for _, c := range cases {
		prior := base()
		next := base()
		c.mutate(&next)
		if c.name == "turn flood protection on" || c.name == "stored below floor kept unchanged" {
			// Both sides start from the same stricter/older state.
			if c.name == "turn flood protection on" {
				prior.FloodEnabled = false
			} else {
				prior.RequestsPerSecond, prior.Burst = 3, 4
			}
		}
		e := tightenRateDelta(prior, next)
		if c.refused == "" {
			if e != nil {
				t.Errorf("%s: refused: %v", c.name, e)
			}
			continue
		}
		if e == nil || !strings.Contains(e.Error(), c.refused) {
			t.Errorf("%s: want refusal containing %q, got %v", c.name, c.refused, e)
		}
	}
}

// The rate refusals carry the stable tighten-only code, the offending field
// path, the received value and the bound the key must respect.
func TestTightenRateRefusalStructure(t *testing.T) {
	prior := policySpec{FloodEnabled: true, RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000}
	raised := prior
	raised.RequestsPerSecond = 21
	var re *refusalError
	if !errors.As(tightenRateDelta(prior, raised), &re) {
		t.Fatal("raised client rate was accepted")
	}
	body := re.payload()
	if body.Code != codeTightenOnly || body.Field != "spec.requests_per_second" || body.Received != 21 || body.Limit == nil || body.Limit.Maximum != 20 {
		t.Fatalf("raised rate refusal = %+v", body)
	}
	lowered := prior
	lowered.Burst = 9
	if !errors.As(tightenRateDelta(prior, lowered), &re) {
		t.Fatal("burst below the floor was accepted")
	}
	body = re.payload()
	if body.Code != codeTightenOnly || body.Field != "spec.burst" || body.Limit == nil || body.Limit.Minimum != tightenFloorClientBurst {
		t.Fatalf("floor refusal = %+v", body)
	}
	disabled := prior
	disabled.FloodEnabled = false
	if !errors.As(tightenRateDelta(prior, disabled), &re) {
		t.Fatal("disabled flood protection was accepted")
	}
	if body = re.payload(); body.Code != codeTightenOnly || body.Field != "spec.flood_enabled" {
		t.Fatalf("disabled flood refusal = %+v", body)
	}
}
