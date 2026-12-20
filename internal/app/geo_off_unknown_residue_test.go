package app

import (
	"context"
	"net/netip"
	"testing"
)

// Reviewer repro for the PR #89 review (waf-review2), documenting the
// unknown_country residue left open by the deny-side settle: the composed
// UnknownCountry loop still runs across every member, so a Geo-off member
// saved with unknown_country=block (inert alone, because evaluate() returns
// before the country lookup when GeoMode is off) still tightens a stacked
// scope once another member raises the composed GeoMode to block. This is the
// same class as the block_selected residue #82 settled on the deny side; it is
// tightening-direction only. These tests characterize the current behavior so
// a fix can flip the assertions.

func TestGeoOffUnknownCountryResidueComposes(t *testing.T) {
	blocking := scopeMember{Spec: policySpec{NetworkAccess: networkAccessSettings{GeoMode: "block", GeoStrategy: "block_selected", Countries: []string{"CN"}, UnknownCountry: "allow"}}}
	inert := scopeMember{Spec: policySpec{NetworkAccess: networkAccessSettings{GeoMode: "off", GeoStrategy: "block_selected", Countries: []string{}, UnknownCountry: "block"}}}
	out := composeNetworkAccess([]scopeMember{blocking, inert})
	if len(out.Countries) != 1 || out.Countries[0] != "CN" {
		t.Fatalf("deny-side settle failed: composed countries %v", out.Countries)
	}
	if out.GeoMode != "block" {
		t.Fatalf("composed geo mode %q, want block (raised by the enforcing member)", out.GeoMode)
	}
	if out.UnknownCountry != "block" {
		t.Fatalf("geo-off member's unknown_country did not carry into the composition: %q", out.UnknownCountry)
	}
}

func TestGeoOffUnknownCountryResidueE2E(t *testing.T) {
	a, api, site := compositionFixture(t)
	seedGeoFixture(t, a)
	mustID(t, api.call("POST", "/api/policies", compositionGeoPolicy("Geo deny CN", site, 10, "block", "block_selected", []string{"CN"}), 200))
	inert := compositionGeoPolicy("Geo off unknown block", site, 20, "off", "block_selected", []string{})
	inert.Spec.NetworkAccess.UnknownCountry = "block"
	mustID(t, api.call("POST", "/api/policies", inert, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	binding := selectPolicy(a.active.Load().policyBindings[site], netip.MustParseAddr("192.0.2.1"), true)
	if binding == nil || binding.Protection == nil || binding.Protection.network == nil {
		t.Fatal("missing composed geo binding")
	}
	composed := binding.Protection.network.Settings
	t.Logf("composed: geo_mode=%q countries=%v unknown_country=%q", composed.GeoMode, composed.Countries, composed.UnknownCountry)
	if composed.UnknownCountry != "block" {
		t.Fatalf("geo-off member's unknown_country did not carry into the composition: %q", composed.UnknownCountry)
	}
	if code := compositionRequest(a, "/", "192.0.2.1:4000"); code != 403 {
		t.Fatalf("unresolvable-country client must be blocked by the geo-off member's residue, got %d", code)
	}
	if code := compositionRequest(a, "/", geoFixtureUSIP+":4000"); code != 202 {
		t.Fatalf("a US client must stay admitted (only CN is selected by the enforcing member), got %d", code)
	}
}
