package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// privateCountryPolicyInput is the policy the private-address notice tests
// use: block mode, a country rule that allows only DE and refuses unknown
// locations, so private addresses are refused unless an allow entry covers
// them.
func privateCountryPolicyInput(name string, site int64, priority int, allowScope string) policyInput {
	input := compositionPolicy(name, "block", nil, site, nil, priority)
	if allowScope == "" {
		allowScope = "geo"
	}
	input.Spec.NetworkAccess = networkAccessSettings{
		AllowScope: allowScope, GeoMode: "block",
		GeoStrategy: "allow_selected", Countries: []string{"DE"}, UnknownCountry: "block",
	}
	return input
}

// privateCountryRequest sends one request through the gateway and returns its
// status and the recorded access event.
func privateCountryRequest(t *testing.T, a *App, remote string, headers map[string]string) (int, accessEvent) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://stack.test/", nil)
	r.RemoteAddr = remote
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return w.Code, event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
		return 0, accessEvent{}
	}
}

// storePrivateCountryEvent records one access event through the normal store.
func storePrivateCountryEvent(t *testing.T, a *App, event accessEvent) {
	t.Helper()
	if e := a.storeAccessBatch(context.Background(), []accessEvent{event}); e != nil {
		t.Fatal(e)
	}
}

func privateCountrySummary(t *testing.T, api testAPI) liveSummary {
	t.Helper()
	return liveSummaryOf(t, api.call("GET", "/api/live-traffic/summary?minutes=5", nil, 200))
}

func privateCountryPolicyRevision(t *testing.T, api testAPI, id int64) int64 {
	t.Helper()
	var policy struct {
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/policies/"+itoa(id), nil, 200), &policy); e != nil {
		t.Fatal(e)
	}
	return policy.Revision
}

// TestPrivateCountryRefusalNoticeAndAllowIntegration proves the whole path for
// a device on the owner's network refused by a country rule: the live summary
// notice names the network, the application, how often and the shared reason
// and remedy, the request explanation names the same reason and remedy, and
// one confirmed allow-network action adds the network to the policy's allow
// entries and clears the notice.
func TestPrivateCountryRefusalNoticeAndAllowIntegration(t *testing.T) {
	t.Parallel()
	a, api, site := compositionFixture(t)
	seedGeoFixture(t, a)
	policyID := mustID(t, api.call("POST", "/api/policies", privateCountryPolicyInput("Country only", site, 10, "geo"), 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	for _, remote := range []string{"192.168.10.25:4000", "192.168.10.26:4000", "[fd00::25]:4000"} {
		code, event := privateCountryRequest(t, a, remote, nil)
		if code != http.StatusForbidden {
			t.Fatalf("%s: status %d, want the country rule to refuse it", remote, code)
		}
		storePrivateCountryEvent(t, a, event)
	}
	summary := privateCountrySummary(t, api)
	if summary.PrivateRefusals == nil || len(summary.PrivateRefusals.Items) != 3 {
		t.Fatalf("private refusals = %+v", summary.PrivateRefusals)
	}
	byNetwork := map[string]liveSummaryPrivateRefusal{}
	for _, notice := range summary.PrivateRefusals.Items {
		byNetwork[notice.Network] = notice
	}
	ipv4, ok := byNetwork["192.168.10.25/32"]
	if !ok {
		t.Fatalf("no notice for the refused IPv4 device: %+v", summary.PrivateRefusals.Items)
	}
	if ipv4.SiteID != site || ipv4.SiteName != "Composition app" || ipv4.Count != 1 {
		t.Fatalf("notice = %+v", ipv4)
	}
	if ipv4.Reason != privateCountryRefusalReason || ipv4.Remedy.Code != privateCountryRemedyCode || ipv4.Remedy.Text != privateCountryRemedyText {
		t.Fatalf("notice reason/remedy = %+v", ipv4)
	}
	if !ipv4.Remedy.Addable || ipv4.Remedy.AllowScope != "geo" || len(ipv4.Remedy.Policies) != 1 || ipv4.Remedy.Policies[0].ID != policyID || ipv4.Remedy.Operation != privateCountryAllowRoute {
		t.Fatalf("notice offer = %+v", ipv4.Remedy)
	}
	if _, ok := byNetwork["fd00::25/128"]; !ok {
		t.Fatalf("no notice for the refused IPv6 device: %+v", summary.PrivateRefusals.Items)
	}
	// The LAN country incident advice names the same reason and remedy.
	foundIncident := false
	for _, incident := range summary.Incidents.Items {
		if incident.Kind != liveBlockKindCountry || !incident.LAN {
			continue
		}
		foundIncident = true
		if incident.Advice.Code != privateCountryRemedyCode || incident.Advice.Reason != privateCountryRefusalReason || incident.Advice.Text != privateCountryRemedyText || incident.Advice.Operation != privateCountryAllowRoute {
			t.Fatalf("incident advice = %+v", incident.Advice)
		}
	}
	if !foundIncident {
		t.Fatalf("no LAN country incident: %+v", summary.Incidents.Items)
	}
	// The request explanation names the same reason and remedy.
	explanation := explainRequestFor(t, a, map[string]any{"request": map[string]any{"site_id": site, "client_ip": "192.168.10.25"}})
	if explanation.Decision != "block" || explanation.Layer != "network_access" {
		t.Fatalf("explanation = %q %q", explanation.Decision, explanation.Layer)
	}
	namedReason := false
	for _, reason := range explanation.Reasons {
		namedReason = namedReason || reason == privateCountryRefusalReason
	}
	if !namedReason || explanation.Remedy == nil || explanation.Remedy.Code != privateCountryRemedyCode || explanation.Remedy.Text != privateCountryRemedyText {
		t.Fatalf("explanation reasons = %v remedy = %+v", explanation.Reasons, explanation.Remedy)
	}
	// Only a local network is accepted by the allow action.
	api.call("POST", "/api/policies/allow-private-network", map[string]any{
		"site_id": site, "network": "8.8.8.0/24",
		"policies": []map[string]any{{"id": policyID, "revision": 1}},
	}, 400)
	revision := privateCountryPolicyRevision(t, api, policyID)
	answer := api.call("POST", "/api/policies/allow-private-network", map[string]any{
		"site_id": site, "network": "192.168.10.25/32",
		"policies": []map[string]any{{"id": policyID, "revision": revision}},
	}, 200)
	var saved struct {
		Network  string `json:"network"`
		Policies []struct {
			ID       int64 `json:"id"`
			Revision int64 `json:"revision"`
			Changed  bool  `json:"changed"`
		} `json:"policies"`
	}
	if e := json.Unmarshal(answer, &saved); e != nil {
		t.Fatal(e)
	}
	if saved.Network != "192.168.10.25/32" || len(saved.Policies) != 1 || !saved.Policies[0].Changed || saved.Policies[0].Revision != revision+1 {
		t.Fatalf("allow answer = %+v", saved)
	}
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if code, event := privateCountryRequest(t, a, "192.168.10.25:4000", nil); code == http.StatusForbidden {
		t.Fatalf("the allowed device is still refused")
	} else {
		storePrivateCountryEvent(t, a, event)
	}
	// The stale revision is refused and the notice for the allowed device is
	// dropped from the summary once the shared one-second cache expires.
	api.call("POST", "/api/policies/allow-private-network", map[string]any{
		"site_id": site, "network": "192.168.10.25/32",
		"policies": []map[string]any{{"id": policyID, "revision": revision}},
	}, 409)
	deadline := time.Now().Add(4 * time.Second)
	var after liveSummary
	for {
		after = privateCountrySummary(t, api)
		if !privateNetworkOffered(after, "192.168.10.25/32") || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if privateNetworkOffered(after, "192.168.10.25/32") {
		t.Fatalf("the allowed network is still offered: %+v", after.PrivateRefusals)
	}
}

// privateNetworkOffered reports whether a summary still offers the network.
func privateNetworkOffered(summary liveSummary, network string) bool {
	if summary.PrivateRefusals == nil {
		return false
	}
	for _, notice := range summary.PrivateRefusals.Items {
		if notice.Network == network {
			return true
		}
	}
	return false
}

// TestPrivateCountryStackedPoliciesAllowAllIntegration proves the offer names
// every policy of a stacked scope and one call adds the network to all of
// them: allow lists intersect across stacked policies, so changing only one
// would leave the device refused.
func TestPrivateCountryStackedPoliciesAllowAllIntegration(t *testing.T) {
	t.Parallel()
	a, api, site := compositionFixture(t)
	seedGeoFixture(t, a)
	first := mustID(t, api.call("POST", "/api/policies", privateCountryPolicyInput("Geo first", site, 10, "geo"), 200))
	second := mustID(t, api.call("POST", "/api/policies", privateCountryPolicyInput("Geo second", site, 20, "geo"), 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	code, event := privateCountryRequest(t, a, "10.20.30.40:4000", nil)
	if code != http.StatusForbidden {
		t.Fatalf("stacked scope answered %d", code)
	}
	storePrivateCountryEvent(t, a, event)
	summary := privateCountrySummary(t, api)
	if summary.PrivateRefusals == nil || len(summary.PrivateRefusals.Items) != 1 {
		t.Fatalf("private refusals = %+v", summary.PrivateRefusals)
	}
	notice := summary.PrivateRefusals.Items[0]
	if len(notice.Remedy.Policies) != 2 {
		t.Fatalf("offer does not name both stacked policies: %+v", notice.Remedy)
	}
	refs := []map[string]any{}
	for _, policy := range notice.Remedy.Policies {
		refs = append(refs, map[string]any{"id": policy.ID, "revision": policy.Revision})
	}
	api.call("POST", "/api/policies/allow-private-network", map[string]any{
		"site_id": site, "network": notice.Network, "policies": refs,
	}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if code, event := privateCountryRequest(t, a, "10.20.30.40:4000", nil); code == http.StatusForbidden {
		t.Fatal("the stacked scope still refuses the allowed network")
	} else {
		storePrivateCountryEvent(t, a, event)
	}
	for _, id := range []int64{first, second} {
		var raw []byte
		if e := a.db.QueryRow(context.Background(), "SELECT spec->'network_access'->'allow_cidrs' FROM policies WHERE id=$1", id).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(string(raw), "10.20.30.40") {
			t.Fatalf("policy %d allow list = %s", id, raw)
		}
	}
}

// TestPrivateCountryNoticeAllowScopeAllIntegration proves the offer reports
// what allow entries do in the policy: a policy whose allow scope bypasses
// every WAF protection reports allow_scope all, so the dashboard can show it
// before anything is added.
func TestPrivateCountryNoticeAllowScopeAllIntegration(t *testing.T) {
	t.Parallel()
	a, api, site := compositionFixture(t)
	seedGeoFixture(t, a)
	mustID(t, api.call("POST", "/api/policies", privateCountryPolicyInput("Trusted LAN", site, 10, "all"), 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	code, event := privateCountryRequest(t, a, "192.168.50.7:4000", nil)
	if code != http.StatusForbidden {
		t.Fatalf("status %d", code)
	}
	storePrivateCountryEvent(t, a, event)
	summary := privateCountrySummary(t, api)
	if summary.PrivateRefusals == nil || len(summary.PrivateRefusals.Items) != 1 || summary.PrivateRefusals.Items[0].Remedy.AllowScope != "all" {
		t.Fatalf("private refusals = %+v", summary.PrivateRefusals)
	}
}

// TestPrivateCountryUntrustedHeaderNeverOffersIntegration proves the notice is
// raised only from the recorded client address: a request whose forwarding
// header names a private address, arriving from an untrusted public peer, is
// decided and recorded on the public peer and never produces the offer.
func TestPrivateCountryUntrustedHeaderNeverOffersIntegration(t *testing.T) {
	t.Parallel()
	a, api, site := compositionFixture(t)
	seedGeoFixture(t, a)
	mustID(t, api.call("POST", "/api/policies", privateCountryPolicyInput("Country only", site, 10, "geo"), 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	// The header names a private device, but the peer is a public address
	// that is not a trusted proxy, so the resolved client is the peer.
	_, event := privateCountryRequest(t, a, "198.51.100.5:4000", map[string]string{"X-Forwarded-For": "192.168.10.25"})
	if event.peer != "198.51.100.5" {
		t.Fatalf("recorded peer = %q; an untrusted header must not become the client", event.peer)
	}
	storePrivateCountryEvent(t, a, event)
	summary := privateCountrySummary(t, api)
	if summary.PrivateRefusals != nil {
		t.Fatalf("an untrusted header raised the private-address offer: %+v", summary.PrivateRefusals)
	}
}

// privateCountryNoticeFor returns the summary notice for one network.
func privateCountryNoticeFor(summary liveSummary, network string) (liveSummaryPrivateRefusal, bool) {
	if summary.PrivateRefusals == nil {
		return liveSummaryPrivateRefusal{}, false
	}
	for _, notice := range summary.PrivateRefusals.Items {
		if notice.Network == network {
			return notice, true
		}
	}
	return liveSummaryPrivateRefusal{}, false
}

// TestPrivateCountryUnreliableIdentityNoticeStaysIntegration proves the
// unreliable-identity case end to end: a trusted private proxy without a
// usable forwarding header resolves to its own private address with an
// unreliable identity, the request is refused, the notice names the forwarding
// chain cause and offers no allow-network action, applying the allow entry
// changes nothing and does not hide the ongoing refusal, and the recorded
// request explanation names the same cause.
func TestPrivateCountryUnreliableIdentityNoticeStaysIntegration(t *testing.T) {
	t.Parallel()
	a, api, site := compositionFixture(t)
	seedGeoFixture(t, a)
	policyID := mustID(t, api.call("POST", "/api/policies", privateCountryPolicyInput("Country only", site, 10, "geo"), 200))
	settings := defaultProtection()
	settings.TrustedProxies = []string{"10.0.0.0/24"}
	api.call("PUT", "/api/protection-settings/"+itoa(site), settings, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	for _, remote := range []string{"10.0.0.1:4000", "10.0.0.2:4000"} {
		code, event := privateCountryRequest(t, a, remote, nil)
		if code != http.StatusForbidden {
			t.Fatalf("%s: status %d, want the country rule to refuse it", remote, code)
		}
		if !event.network.IdentityUnreliable {
			t.Fatalf("%s: recorded decision does not mark an unreliable identity: %+v", remote, event.network)
		}
		storePrivateCountryEvent(t, a, event)
	}
	summary := privateCountrySummary(t, api)
	notice, ok := privateCountryNoticeFor(summary, "10.0.0.1/32")
	if !ok {
		t.Fatalf("no notice for the unreliable network: %+v", summary.PrivateRefusals)
	}
	if notice.Reason != privateCountryRefusalReason || notice.Remedy.Code != privateCountryRemedyCode || notice.Remedy.Text != privateCountryUnreliableRemedyText {
		t.Fatalf("unreliable notice = %+v", notice)
	}
	if notice.Remedy.Addable || notice.Remedy.Operation != "" || len(notice.Remedy.Policies) != 0 {
		t.Fatalf("unreliable notice offered the allow action: %+v", notice.Remedy)
	}
	foundIncident := false
	for _, incident := range summary.Incidents.Items {
		if incident.Kind != liveBlockKindCountry || !incident.LAN {
			continue
		}
		foundIncident = true
		if incident.Advice.Code != privateCountryRemedyCode || incident.Advice.Reason != privateCountryRefusalReason || incident.Advice.Text != privateCountryUnreliableRemedyText || incident.Advice.Operation != "" {
			t.Fatalf("unreliable incident advice = %+v", incident.Advice)
		}
	}
	if !foundIncident {
		t.Fatalf("no LAN country incident: %+v", summary.Incidents.Items)
	}
	var logID int64
	if e := a.db.QueryRow(context.Background(), "SELECT max(id) FROM access_logs WHERE site_id=$1", site).Scan(&logID); e != nil {
		t.Fatal(e)
	}
	explanation := explainRequestFor(t, a, map[string]any{"id": logID})
	if explanation.Decision != "block" || explanation.Layer != "network_access" {
		t.Fatalf("unreliable explanation = %q %q", explanation.Decision, explanation.Layer)
	}
	namedReason := false
	for _, reason := range explanation.Reasons {
		namedReason = namedReason || reason == privateCountryRefusalReason
	}
	if !namedReason || explanation.Remedy == nil || explanation.Remedy.Code != privateCountryRemedyCode || explanation.Remedy.Text != privateCountryUnreliableRemedyText {
		t.Fatalf("unreliable explanation reasons = %v remedy = %+v", explanation.Reasons, explanation.Remedy)
	}
	// Applying the allow entry changes nothing and does not hide the notice.
	revision := privateCountryPolicyRevision(t, api, policyID)
	api.call("POST", "/api/policies/allow-private-network", map[string]any{
		"site_id": site, "network": "10.0.0.1/32",
		"policies": []map[string]any{{"id": policyID, "revision": revision}},
	}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if code, event := privateCountryRequest(t, a, "10.0.0.1:4000", nil); code != http.StatusForbidden {
		t.Fatalf("an unreliable identity became allowed by the allow entry: %d", code)
	} else if !event.network.IdentityUnreliable {
		t.Fatalf("allowed attempt lost the unreliable identity: %+v", event.network)
	} else {
		storePrivateCountryEvent(t, a, event)
	}
	time.Sleep(1100 * time.Millisecond)
	after := privateCountrySummary(t, api)
	still, ok := privateCountryNoticeFor(after, "10.0.0.1/32")
	if !ok || still.Remedy.Addable || still.Remedy.Operation != "" || still.Remedy.Text != privateCountryUnreliableRemedyText {
		t.Fatalf("the notice for the ongoing unreliable refusal was dropped or offered again: %+v", after.PrivateRefusals)
	}
}
