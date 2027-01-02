package app

import (
	"net/netip"
	"testing"
)

// TestPrivateAddressesHaveNoCountry first pins the behavior of today for
// private client addresses, IPv4 and IPv6, before anything else in issue
// #1396 changes: a private, loopback or link-local address has no country
// record (countryFor returns empty), so it counts as an unknown location, and
// a country rule that blocks unknown locations refuses it with geo_block
// unless an allow entry covers the address.
func TestPrivateAddressesHaveNoCountry(t *testing.T) {
	policy, e := compileNetworkAccess(networkAccessSettings{
		GeoMode: "block", GeoStrategy: "allow_selected", Countries: []string{"DE"}, UnknownCountry: "block",
	}, "block")
	if e != nil {
		t.Fatal(e)
	}
	// The country lookup the forwarding path uses answers empty for every
	// address here: countryFor refuses private, loopback and non-global
	// addresses before reading the database.
	noCountry := func() string { return "" }
	local := []string{"10.0.0.5", "172.16.4.9", "192.168.10.25", "127.0.0.1", "169.254.1.2", "fd00::1", "fe80::1"}
	for _, raw := range append(append([]string{}, local...), "2001:db8::10") {
		ip := netip.MustParseAddr(raw)
		got := policy.evaluate(ip, true, noCountry)
		wantLocal := raw != "2001:db8::10" // documentation IPv6 is not a local address
		if isLocalIP(ip) != wantLocal || got.Decision != "geo_block" || !got.WouldBlock || !got.Blocked || got.Country != "" {
			t.Errorf("%s (local %v): decision=%q would_block=%v blocked=%v country=%q", raw, isLocalIP(ip), got.Decision, got.WouldBlock, got.Blocked, got.Country)
		}
	}
	// An allow entry covering the local network lets the device through and
	// keeps the other protections active with the Geo-only scope.
	allowed, e := compileNetworkAccess(networkAccessSettings{
		AllowCIDRs: []string{"192.168.10.0/24", "fd00::/8"}, AllowScope: "geo",
		GeoMode: "block", GeoStrategy: "allow_selected", Countries: []string{"DE"}, UnknownCountry: "block",
	}, "block")
	if e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{"192.168.10.25", "fd00::1", "fd12:3456::9"} {
		got := allowed.evaluate(netip.MustParseAddr(raw), true, noCountry)
		if got.Decision != "cidr_allow" || got.Blocked || got.BypassWAF {
			t.Errorf("allowed %s: %+v", raw, got)
		}
	}
	if got := allowed.evaluate(netip.MustParseAddr("192.168.11.25"), true, noCountry); got.Decision != "geo_block" || !got.Blocked {
		t.Errorf("address outside the allow entry: %+v", got)
	}
}
