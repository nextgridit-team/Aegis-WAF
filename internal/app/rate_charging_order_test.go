package app

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// The charging order of the request limits: a narrower budget that refuses
// a request stops every broader budget from being charged for it, so the
// budgets the request never reached give no signal, while clients that each
// stay within their own budget still fill the application-wide budget
// together. Observe counts exactly like Block, and the single budget the
// bot risk rate uses keeps its own counting.

// chargeOrderPolicy builds a flood policy whose client budget is 5/s burst
// 15 and whose application-wide budget is 10/s burst 30, optionally with
// endpoint overrides.
func chargeOrderPolicy(t *testing.T, mode string, endpoints ...endpointRateRule) *protectionPolicy {
	t.Helper()
	spec := policySpec{Mode: mode, FloodEnabled: true, RequestsPerSecond: 5, Burst: 15, SiteRequestsPerSecond: 10, SiteBurst: 30, EndpointRates: endpoints}
	policy, e := policyProtection(nil, spec, 5)
	if e != nil {
		t.Fatal(e)
	}
	return policy
}

func chargeOrderRequest(path, fingerprint string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://example.test"+path, nil)
	if fingerprint != "" {
		r = r.WithContext(context.WithValue(r.Context(), clientFingerprintKey{}, fingerprint))
	}
	return r
}

// One sender at three times the application-wide budget, beside a visitor
// well within every budget: the sender is refused by its own budget and its
// further requests take nothing from the application-wide budget.
func TestChargeOrderApplicationBudgetAfterClient(t *testing.T) {
	policy := chargeOrderPolicy(t, "block")
	a := &App{}
	now := time.Now()
	loud := netip.MustParseAddr("203.0.113.4")
	visitor := netip.MustParseAddr("198.51.100.9")
	loudAllowed := 0
	for n := 0; n < 90; n++ {
		_, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/", ""), loud, now, true)
		if !blocked {
			loudAllowed++
		}
	}
	if loudAllowed != 15 {
		t.Fatalf("sender admitted %d requests, want its own burst of 15", loudAllowed)
	}
	visitorRefused := 0
	var visitorSignals []string
	for n := 0; n < 10; n++ {
		signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/", ""), visitor, now, true)
		if blocked {
			visitorRefused++
		}
		if n == 0 {
			visitorSignals = signals
		}
	}
	if visitorRefused != 0 {
		t.Fatal("visitor refused beside a sender its own budget already refuses")
	}
	if hasSignal(visitorSignals, "application_rate") {
		t.Fatal("visitor's request was counted against the application-wide budget:", visitorSignals)
	}
	signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/", ""), loud, now, true)
	if !blocked || !hasSignal(signals, "client_rate") {
		t.Fatal("sender no longer refused by its own budget:", signals, blocked)
	}
}

// The same shape with a site-wide endpoint budget as the broader budget the
// sender's own budget guards.
func TestChargeOrderSiteEndpointAfterClient(t *testing.T) {
	policy := chargeOrderPolicy(t, "block", endpointRateRule{PathPattern: "/login", Match: "prefix", RequestsPerSecond: 10, Burst: 30, Scope: "site-wide"})
	a := &App{}
	now := time.Now()
	loud := netip.MustParseAddr("203.0.113.4")
	visitor := netip.MustParseAddr("198.51.100.9")
	loudAllowed := 0
	for n := 0; n < 90; n++ {
		_, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/login", ""), loud, now, true)
		if !blocked {
			loudAllowed++
		}
	}
	if loudAllowed != 15 {
		t.Fatalf("sender admitted %d requests, want its own burst of 15", loudAllowed)
	}
	visitorRefused := 0
	var visitorSignals []string
	for n := 0; n < 10; n++ {
		signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/login", ""), visitor, now, true)
		if blocked {
			visitorRefused++
		}
		if n == 0 {
			visitorSignals = signals
		}
	}
	if visitorRefused != 0 {
		t.Fatal("visitor refused beside a sender its own budget already refuses")
	}
	if hasSignal(visitorSignals, "endpoint_rate") || hasSignal(visitorSignals, "application_rate") {
		t.Fatal("visitor's request was counted against a budget beyond the sender's own:", visitorSignals)
	}
	signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/login", ""), loud, now, true)
	if !blocked || !hasSignal(signals, "client_rate") {
		t.Fatal("sender no longer refused by its own budget:", signals, blocked)
	}
}

// Many addresses that share one fingerprint: each stays within its own
// budget, the shared fingerprint budget refuses the rest, and the
// application-wide budget is charged only for what the fingerprint budget
// admitted.
func TestChargeOrderFingerprintBeforeApplication(t *testing.T) {
	policy := chargeOrderPolicy(t, "block")
	a := &App{}
	now := time.Now()
	refused := 0
	for n := 0; n < 20; n++ {
		ip := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", n+4))
		for i := 0; i < 15; i++ {
			signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/", "charge-order-shared"), ip, now, true)
			if blocked {
				refused++
				if !hasSignal(signals, "fingerprint_rate") {
					t.Fatal("request refused by a budget other than the shared fingerprint:", signals)
				}
			}
		}
	}
	if refused == 0 {
		t.Fatal("shared fingerprint budget never refused")
	}
	visitor := netip.MustParseAddr("198.51.100.9")
	visitorRefused := 0
	var visitorSignals []string
	for n := 0; n < 10; n++ {
		signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/", ""), visitor, now, true)
		if blocked {
			visitorRefused++
		}
		if n == 0 {
			visitorSignals = signals
		}
	}
	if visitorRefused != 0 {
		t.Fatal("visitor refused beside senders the fingerprint budget already refuses")
	}
	if hasSignal(visitorSignals, "application_rate") {
		t.Fatal("visitor's request was counted against the application-wide budget:", visitorSignals)
	}
}

// The guard runs one way only: many clients that each stay within their own
// budget still fill the application-wide budget together.
func TestChargeOrderManyClientsReachApplicationBudget(t *testing.T) {
	policy := chargeOrderPolicy(t, "block")
	a := &App{}
	now := time.Now()
	allowed, refused := 0, 0
	for n := 0; n < 40; n++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.18.%d.%d", n>>8, n&0xff))
		signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/", ""), ip, now, true)
		if blocked {
			refused++
			if !hasSignal(signals, "application_rate") {
				t.Fatal("client refused by a budget other than the application-wide one:", signals)
			}
			continue
		}
		allowed++
	}
	if allowed != 30 || refused != 10 {
		t.Fatalf("application-wide budget not shared by many clients: %d allowed, %d refused", allowed, refused)
	}
}

// Observe counts exactly like Block: the requests Block would refuse record
// the same budgets and nothing beyond them.
func TestChargeOrderObserveCountsLikeBlock(t *testing.T) {
	policy := chargeOrderPolicy(t, "observe")
	a := &App{}
	now := time.Now()
	loud := netip.MustParseAddr("203.0.113.4")
	for n := 0; n < 90; n++ {
		signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/", ""), loud, now, true)
		if blocked || hasSignal(signals, "application_rate") {
			t.Fatal("observe refused a request or counted it against a budget beyond its own:", signals, blocked)
		}
	}
	visitor := netip.MustParseAddr("198.51.100.9")
	signals, blocked, _ := a.protectResolved(policy, 1, chargeOrderRequest("/", ""), visitor, now, true)
	if blocked || hasSignal(signals, "application_rate") {
		t.Fatal("observe did not count like Block:", signals, blocked)
	}
}

// bot.go charges one limit through the same function: the single budget
// keeps its own counting.
func TestChargeOrderBotSingleLimitUnchanged(t *testing.T) {
	p := defaultProtection()
	p.BotMode = "observe"
	p.BotChallenge = botChallengeSettings{Enabled: true, Threshold: 90, ClearanceMinutes: 30, RequestsPerSecond: 1, Burst: 1}
	policy, e := compileProtection(p)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{}
	now := time.Now()
	ip := netip.MustParseAddr("203.0.113.4")
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://example.test/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Language", "en")
	first := a.botScore(policy, 1, r, ip, now)
	second := a.botScore(policy, 1, r, ip, now)
	if first.StateUnavailable || first.Score != 0 {
		t.Fatal("first request scored or lost state:", first)
	}
	if second.StateUnavailable || second.Score != 40 || !hasSignal(second.Reasons, "request_frequency") {
		t.Fatal("single budget no longer counts its own requests:", second)
	}
}

// The same charging order against the shared Redis/Dragonfly backend, which
// decides and charges in one atomic script. Counts allow for the refill the
// backend's own clock adds while the requests travel.
func TestChargeOrderSharedBackend(t *testing.T) {
	settings := sharedTestSettings(t)
	policy := chargeOrderPolicy(t, "block", endpointRateRule{PathPattern: "/login", Match: "prefix", RequestsPerSecond: 10, Burst: 30, Scope: "site-wide"})
	a := &App{cfg: Config{Key: bytes.Repeat([]byte{1}, 32), KeyID: "test"}}
	shared, e := a.compileRateState(sharedTestStored(t, a.cfg, settings, "charge-order-"+token()))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(shared.retire)
	// Each scenario runs on its own application id, so its budgets start
	// empty.
	send := func(site int64, path, fingerprint string, ip netip.Addr) ([]string, bool) {
		r := chargeOrderRequest(path, fingerprint)
		r = r.WithContext(context.WithValue(r.Context(), rateStateKey{}, shared))
		signals, blocked, _ := a.protectResolved(policy, site, r, ip, time.Now(), true)
		return signals, blocked
	}
	loud := netip.MustParseAddr("203.0.113.4")
	visitor := netip.MustParseAddr("198.51.100.9")
	// Application-wide budget: one sender at three times its burst.
	loudAllowed := 0
	for n := 0; n < 90; n++ {
		if _, blocked := send(1, "/", "", loud); !blocked {
			loudAllowed++
		}
	}
	if loudAllowed < 15 || loudAllowed > 20 {
		t.Fatalf("sender admitted %d requests, want its own burst of 15", loudAllowed)
	}
	signals, blocked := send(1, "/", "", loud)
	if !blocked || !hasSignal(signals, "client_rate") {
		t.Fatal("sender no longer refused by its own budget:", signals, blocked)
	}
	visitorRefused := 0
	for n := 0; n < 10; n++ {
		if _, blocked := send(1, "/", "", visitor); blocked {
			visitorRefused++
		}
	}
	if visitorRefused != 0 {
		t.Fatal("visitor refused beside a sender its own budget already refuses")
	}
	// Site-wide endpoint budget on its own path, with fresh addresses.
	endpointLoud := netip.MustParseAddr("203.0.113.5")
	endpointVisitor := netip.MustParseAddr("198.51.100.10")
	sharedEndpointAllowed := 0
	for n := 0; n < 90; n++ {
		if _, blocked := send(2, "/login", "", endpointLoud); !blocked {
			sharedEndpointAllowed++
		}
	}
	if sharedEndpointAllowed < 15 || sharedEndpointAllowed > 20 {
		t.Fatalf("sender admitted %d endpoint requests, want its own burst of 15", sharedEndpointAllowed)
	}
	visitorEndpointRefused := 0
	for n := 0; n < 10; n++ {
		signals, blocked := send(2, "/login", "", endpointVisitor)
		if blocked {
			visitorEndpointRefused++
		}
		if hasSignal(signals, "endpoint_rate") || hasSignal(signals, "application_rate") {
			t.Fatal("visitor's endpoint request was counted against a budget beyond the sender's own:", signals)
		}
	}
	if visitorEndpointRefused != 0 {
		t.Fatal("visitor refused beside a sender its own budget already refuses")
	}
	// Many addresses sharing one fingerprint.
	fingerprintRefused := 0
	for n := 0; n < 20; n++ {
		ip := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", n+32))
		for i := 0; i < 15; i++ {
			signals, blocked := send(3, "/", "charge-order-shared", ip)
			if blocked {
				fingerprintRefused++
				if !hasSignal(signals, "fingerprint_rate") {
					t.Fatal("request refused by a budget other than the shared fingerprint:", signals)
				}
			}
		}
	}
	if fingerprintRefused == 0 {
		t.Fatal("shared fingerprint budget never refused")
	}
	visitorFingerprintRefused := 0
	fingerprintVisitor := netip.MustParseAddr("198.51.100.11")
	for n := 0; n < 10; n++ {
		if _, blocked := send(3, "/", "", fingerprintVisitor); blocked {
			visitorFingerprintRefused++
		}
	}
	if visitorFingerprintRefused != 0 {
		t.Fatal("visitor refused beside senders the fingerprint budget already refuses")
	}
	// Many clients that each stay within their own budget still reach the
	// application-wide budget.
	manyAllowed, manyRefused := 0, 0
	for n := 0; n < 40; n++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.18.%d.%d", n>>8, n&0xff))
		signals, blocked := send(4, "/", "", ip)
		if blocked {
			manyRefused++
			if !hasSignal(signals, "application_rate") {
				t.Fatal("client refused by a budget other than the application-wide one:", signals)
			}
			continue
		}
		manyAllowed++
	}
	if manyAllowed < 30 || manyRefused < 5 || manyAllowed+manyRefused != 40 {
		t.Fatalf("application-wide budget not shared by many clients: %d allowed, %d refused", manyAllowed, manyRefused)
	}
}
