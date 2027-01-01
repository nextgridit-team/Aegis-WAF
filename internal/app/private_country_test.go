package app

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestLocalRefusalNetwork(t *testing.T) {
	objects := addressNames{
		{prefix: netip.MustParsePrefix("10.0.0.0/8"), name: "Corp"},
		{prefix: netip.MustParsePrefix("192.168.10.0/24"), name: "Office LAN"},
		{prefix: netip.MustParsePrefix("192.168.10.25/32"), name: "Printer"},
		{prefix: netip.MustParsePrefix("172.16.0.0/12"), name: "Branch"},
	}
	for _, test := range []struct {
		address         string
		network, object string
	}{
		{"192.168.10.25", "192.168.10.25/32", "Printer"},
		{"192.168.10.26", "192.168.10.0/24", "Office LAN"},
		{"10.9.8.7", "10.0.0.0/8", "Corp"},
		{"172.20.1.1", "172.16.0.0/12", "Branch"},
		{"172.16.4.9", "172.16.0.0/12", "Branch"},
		{"fd00::1", "fd00::1/128", ""},
		{"192.0.2.7", "192.0.2.7/32", ""},
	} {
		network, name, ok := localRefusalNetwork(netip.MustParseAddr(test.address), objects)
		if !ok || network != test.network || name != test.object {
			t.Errorf("%s = %q %q %v, want %q %q", test.address, network, name, ok, test.network, test.object)
		}
	}
	if _, _, ok := localRefusalNetwork(netip.Addr{}, objects); ok {
		t.Error("invalid address resolved to a network")
	}
}

func TestPrivateNetworkPrefix(t *testing.T) {
	for _, test := range []struct{ raw, want string }{
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"192.168.10.25", "192.168.10.25/32"},
		{"192.168.10.77/24", "192.168.10.0/24"},
		{"fd00::/8", "fd00::/8"},
		{"fd12:3456::9", "fd12:3456::9/128"},
		{"fe80::1", "fe80::1/128"},
		{"127.0.0.1", "127.0.0.1/32"},
		{"169.254.1.2", "169.254.1.2/32"},
		{"::ffff:10.1.2.3", "10.1.2.3/32"},
	} {
		got, e := privateNetworkPrefix(test.raw)
		if e != nil || got != test.want {
			t.Errorf("privateNetworkPrefix(%q) = %q, %v; want %q", test.raw, got, e, test.want)
		}
	}
	for _, raw := range []string{"", "0.0.0.0/0", "::/0", "8.8.8.0/24", "8.8.8.8", "2001:db8::/32", "2001:db8::1", "10.0.0.0/33", "not-an-address", "10.0.0.1%eth0"} {
		if got, e := privateNetworkPrefix(raw); e == nil {
			t.Errorf("privateNetworkPrefix(%q) accepted as %q", raw, got)
		}
	}
}

func TestAppendPrivateNetworkAllow(t *testing.T) {
	spec := policySpecInput{NetworkAccess: networkAccessSettings{AllowCIDRs: []string{"192.168.1.0/24"}}}
	added, e := appendPrivateNetworkAllow(&spec, "192.168.10.0/24")
	if e != nil || !added {
		t.Fatalf("added = %v, %v", added, e)
	}
	if strings.Join(spec.NetworkAccess.AllowCIDRs, ",") != "192.168.1.0/24,192.168.10.0/24" {
		t.Fatalf("allow list = %v", spec.NetworkAccess.AllowCIDRs)
	}
	for _, covered := range []string{"192.168.10.0/24", "192.168.10.5/32", "192.168.1.9/32"} {
		before := strings.Join(spec.NetworkAccess.AllowCIDRs, ",")
		added, e := appendPrivateNetworkAllow(&spec, covered)
		if e != nil || added || strings.Join(spec.NetworkAccess.AllowCIDRs, ",") != before {
			t.Errorf("%s: added=%v e=%v list=%v", covered, added, e, spec.NetworkAccess.AllowCIDRs)
		}
	}
	// A wider network is not yet allowed by a narrower entry.
	added, e = appendPrivateNetworkAllow(&spec, "192.168.0.0/16")
	if e != nil || !added {
		t.Errorf("wider network: added=%v e=%v", added, e)
	}
	full := policySpecInput{NetworkAccess: networkAccessSettings{AllowCIDRs: make([]string, 0, 128)}}
	for n := range 128 {
		full.NetworkAccess.AllowCIDRs = append(full.NetworkAccess.AllowCIDRs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(n), 0, 0}), 16).String())
	}
	if added, e := appendPrivateNetworkAllow(&full, "192.168.10.0/24"); e == nil || added {
		t.Errorf("full allow list accepted another entry: added=%v e=%v", added, e)
	}
	if len(full.NetworkAccess.AllowCIDRs) != 128 {
		t.Errorf("refused append changed the list to %d entries", len(full.NetworkAccess.AllowCIDRs))
	}
}

// privateCountryPolicy builds the snapshot of one application whose country
// rule allows only DE and refuses unknown locations, with extra allow entries.
func privateCountryPolicy(t *testing.T, allow ...string) *snapshot {
	t.Helper()
	settings := defaultProtection()
	settings.Mode = "block"
	policy, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	policy.network, e = compileNetworkAccess(networkAccessSettings{
		AllowCIDRs: allow, AllowScope: "geo", GeoMode: "block", GeoStrategy: "allow_selected",
		Countries: []string{"DE"}, UnknownCountry: "block",
	}, "block")
	if e != nil {
		t.Fatal(e)
	}
	binding := compiledPolicyBinding{ID: 2, Name: "Geo policy", Revision: 3, Priority: 1, Protection: policy}
	return &snapshot{
		policyBindings: map[int64][]compiledPolicyBinding{1: {binding}},
		protection:     map[int64]*protectionPolicy{1: policy},
	}
}

func TestPrivateCountryRefusalExplanationNamesReasonAndRemedy(t *testing.T) {
	snap := privateCountryPolicy(t)
	ev := requestEvaluation{
		snapshot: snap, route: &route{site: Site{ID: 1, Name: "Docs"}}, host: "docs.example.com",
		method: "GET", path: "/", pathKnown: true, clientIP: netip.MustParseAddr("192.168.10.25"),
	}
	explanation, e := evaluateRequestDecision(context.Background(), ev)
	if e != nil {
		t.Fatal(e)
	}
	if explanation.Decision != "block" || explanation.Layer != "network_access" {
		t.Fatalf("decision = %q layer = %q", explanation.Decision, explanation.Layer)
	}
	if len(explanation.Reasons) != 2 || explanation.Reasons[0] != privateCountryRefusalReason || explanation.Reasons[1] != "geo_block" {
		t.Fatalf("reasons = %v", explanation.Reasons)
	}
	if explanation.Remedy == nil || explanation.Remedy.Code != privateCountryRemedyCode || explanation.Remedy.Text != privateCountryRemedyText {
		t.Fatalf("remedy = %+v", explanation.Remedy)
	}
	// An allow entry covering the address makes the same request pass and
	// drops the remedy.
	ev.snapshot = privateCountryPolicy(t, "192.168.10.0/24")
	allowed, e := evaluateRequestDecision(context.Background(), ev)
	if e != nil {
		t.Fatal(e)
	}
	if allowed.Decision != "allow" || allowed.Remedy != nil {
		t.Fatalf("allowed decision = %q remedy = %+v", allowed.Decision, allowed.Remedy)
	}
	// A public address refused as an unknown location is not a private-address
	// refusal and carries no such remedy.
	ev.snapshot = privateCountryPolicy(t)
	ev.clientIP = netip.MustParseAddr("198.51.100.20")
	public, e := evaluateRequestDecision(context.Background(), ev)
	if e != nil {
		t.Fatal(e)
	}
	if public.Decision != "block" || public.Remedy != nil {
		t.Fatalf("public decision = %q remedy = %+v", public.Decision, public.Remedy)
	}
	for _, reason := range public.Reasons {
		if reason == privateCountryRefusalReason {
			t.Fatalf("public refusal named the private-address reason: %v", public.Reasons)
		}
	}
}

func TestLiveIncidentAdviceSharesPrivateCountryRemedy(t *testing.T) {
	lan := liveIncidentAdvice(liveIncidentAdviceInput{kind: liveBlockKindCountry, lan: true})
	if lan.Code != privateCountryRemedyCode || lan.Reason != privateCountryRefusalReason || lan.Text != privateCountryRemedyText || lan.Operation != privateCountryAllowRoute {
		t.Fatalf("LAN country advice = %+v", lan)
	}
	if got := liveIncidentAdvice(liveIncidentAdviceInput{kind: liveBlockKindCountry}); got.Code != "review_country_policy" || got.Reason != "" {
		t.Fatalf("internet country advice = %+v", got)
	}
	if got := liveIncidentAdvice(liveIncidentAdviceInput{kind: "sql_injection", lan: true}); got.Code != "identify_device" {
		t.Fatalf("other LAN advice = %+v", got)
	}
	if got := liveIncidentAdvice(liveIncidentAdviceInput{kind: "sql_injection"}); got.Code != liveAdviceForKind("sql_injection").Code {
		t.Fatalf("other internet advice = %+v", got)
	}
}

// TestUntrustedHeaderNeverOffersLocalNetwork proves the offer is decided on
// the resolved client address, never on an address that arrived through an
// untrusted forwarding header: without a trusted proxy the public transport
// peer is the client, so a private address in X-Forwarded-For cannot raise the
// private-address remedy; behind a trusted proxy the same header value is the
// resolved client and does.
func TestUntrustedHeaderNeverOffersLocalNetwork(t *testing.T) {
	untrusted, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	request := identityRequest("198.51.100.5:1234", map[string][]string{"X-Forwarded-For": {"10.0.0.9"}})
	resolved, reliable := untrusted.resolveClientIP(request)
	if resolved.String() != "198.51.100.5" || !reliable {
		t.Fatalf("untrusted header resolved to %s (%v)", resolved, reliable)
	}
	if privateCountryRefusal(resolved, "geo_block", "") {
		t.Fatalf("the untrusted header value %s raised the offer", resolved)
	}
	trusted := identityPolicy(t, "x-forwarded-for", "198.51.100.0/24")
	trustedResolved, trustedReliable := trusted.resolveClientIP(request)
	if trustedResolved.String() != "10.0.0.9" || !trustedReliable || !privateCountryRefusal(trustedResolved, "geo_block", "") {
		t.Fatalf("trusted proxy header resolved to %s (%v)", trustedResolved, trustedReliable)
	}
}

func TestLocalAddressSQLPredicateCoversEveryLocalNetwork(t *testing.T) {
	predicate := localAddressSQLPredicate("l.peer")
	if !strings.Contains(predicate, "pg_input_is_valid") || strings.Contains(predicate, "location_source") {
		t.Fatalf("predicate must test the address itself: %s", predicate)
	}
	for _, network := range localPeerNetworks {
		if !strings.Contains(predicate, "'"+network+"'") {
			t.Errorf("predicate misses local network %s", network)
		}
	}
}

// TestPrivateCountryUnreliableIdentityNamesForwardingChain proves a country
// refusal decided on an unreliable client identity carries the shared reason
// but names the unusable forwarding chain instead of offering an allow entry
// that cannot take effect.
func TestPrivateCountryUnreliableIdentityNamesForwardingChain(t *testing.T) {
	snap := privateCountryPolicy(t, "192.168.10.0/24")
	ip := netip.MustParseAddr("192.168.10.25")
	// A reliable identity is covered by the allow entry and is not refused.
	if plan := privateRefusalPlanFor(snap, 1, ip, true); plan.refused {
		t.Fatalf("reliable address covered by the allow entry is still refused: %+v", plan)
	}
	// The same address on an unreliable identity skips allow entries and stays
	// refused, without an offer.
	plan := privateRefusalPlanFor(snap, 1, ip, false)
	if !plan.refused || plan.reliable {
		t.Fatalf("unreliable plan = %+v", plan)
	}
	remedy := privateRefusalNoticeRemedy(&privateRefusalEntry{samePolicies: true}, plan)
	if remedy.Code != privateCountryRemedyCode || remedy.Text != privateCountryUnreliableRemedyText {
		t.Fatalf("unreliable notice remedy = %+v", remedy)
	}
	if remedy.Addable || remedy.Operation != "" || len(remedy.Policies) != 0 || remedy.AllowScope != "" {
		t.Fatalf("unreliable notice offered an action: %+v", remedy)
	}
	decision := snap.policyBindings[1][0].Protection.network.evaluate(ip, false, func() string { return "" })
	if decision.Decision != "geo_block" || !decision.IdentityUnreliable {
		t.Fatalf("unreliable decision = %+v", decision)
	}
	ev := requestEvaluation{
		snapshot: snap, route: &route{site: Site{ID: 1, Name: "Docs"}}, host: "docs.example.com",
		method: "GET", path: "/", pathKnown: true, clientIP: ip, identityUnreliable: true,
	}
	explanation, e := evaluateRequestDecision(context.Background(), ev)
	if e != nil {
		t.Fatal(e)
	}
	if explanation.Decision != "block" || explanation.Layer != "network_access" {
		t.Fatalf("unreliable explanation = %q %q", explanation.Decision, explanation.Layer)
	}
	if explanation.Remedy == nil || explanation.Remedy.Code != privateCountryRemedyCode || explanation.Remedy.Text != privateCountryUnreliableRemedyText {
		t.Fatalf("unreliable explanation remedy = %+v", explanation.Remedy)
	}
	advice := liveIncidentAdvice(liveIncidentAdviceInput{kind: liveBlockKindCountry, lan: true, unreliable: true})
	if advice.Code != privateCountryRemedyCode || advice.Reason != privateCountryRefusalReason || advice.Text != privateCountryUnreliableRemedyText || advice.Operation != "" {
		t.Fatalf("unreliable LAN advice = %+v", advice)
	}
}
