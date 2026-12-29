package app

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// The per-client limit identity: an IPv6 client counts per its /64, every
// other address form stays itself (issue #1010).

func limitTestPolicy(t *testing.T) *protectionPolicy {
	t.Helper()
	p := &protectionPolicy{}
	p.Mode = "block"
	p.RequestsPerSecond = 20
	p.Burst = 60
	p.SiteRequestsPerSecond = 100000
	p.SiteBurst = 200000
	return p
}

// TestClientLimitIdentityForms pins the key forms: IPv4 and IPv4 written in
// IPv6 form stay exact, an IPv6 address counts per its /64, and anything
// unparseable passes through unchanged.
func TestClientLimitIdentityForms(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"2001:db8:1:1::1", "2001:db8:1:1::"},
		{"2001:db8:1:1:ffff:ffff:ffff:ffff", "2001:db8:1:1::"},
		{"2001:db8:1:2::1", "2001:db8:1:2::"},
	}
	for _, c := range cases {
		if got := clientLimitText(c.in); got != c.want {
			t.Fatalf("clientLimitText(%s) = %s, want %s", c.in, got, c.want)
		}
	}
	// IPv4 written as IPv6 unmaps to the IPv4 form and stays exact.
	if got := clientLimitKey(netip.MustParseAddr("::ffff:192.0.2.1")); got != "192.0.2.1" {
		t.Fatalf("mapped IPv4 form: %s", got)
	}
	// Two addresses in one /64 share the identity; a different /64 does not.
	one := clientLimitKey(netip.MustParseAddr("2001:db8:1:1::1"))
	if two := clientLimitKey(netip.MustParseAddr("2001:db8:1:1::9999")); two != one {
		t.Fatalf("addresses in one /64 keyed apart: %s vs %s", one, two)
	}
	if other := clientLimitKey(netip.MustParseAddr("2001:db8:1:2::1")); other == one {
		t.Fatal("addresses in different /64s share a key")
	}
}

// TestFloodLimitsCountIPv6PerPrefix sends a rotating stream of addresses
// from one /64 through the client budget and checks it is charged as one
// client, while a visitor in another /64 keeps its own budget.
func TestFloodLimitsCountIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	a := &App{}
	p := limitTestPolicy(t)
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://limit.test/", nil)
	now := time.Now()
	allowed := 0
	for i := 0; i < 4500; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%x", i+1))
		_, blocked, _ := a.protectResolved(p, 1, r, ip, now.Add(time.Duration(i)*time.Second/900), true)
		if !blocked {
			allowed++
		}
	}
	// One client may pass its burst (60) plus the refill earned across the
	// five seconds of synthetic time (20/s * 5 = 100); the rotating stream
	// must stay inside that budget, not pass 4500 of 4500.
	if allowed > 60+20*5+20 {
		t.Fatalf("rotating /64 stream passed %d of 4500 requests", allowed)
	}
	// A visitor in another /64 is not charged by the loud sender's budget.
	_, blocked, _ := a.protectResolved(p, 1, r, netip.MustParseAddr("2001:db8:2:2::7"), now.Add(5*time.Second), true)
	if blocked {
		t.Fatal("visitor in another /64 was refused")
	}
	// IPv4 addresses keep separate budgets.
	first := 0
	for i := 0; i < 4500; i++ {
		_, blocked, _ := a.protectResolved(p, 2, r, netip.MustParseAddr("192.0.2.10"), now.Add(time.Duration(i)*time.Second/900), true)
		if !blocked {
			first++
		}
	}
	// A second IPv4 client keeps its own budget: 50 requests fit its burst.
	for i := 0; i < 50; i++ {
		_, blocked, _ := a.protectResolved(p, 2, r, netip.MustParseAddr("198.51.100.20"), now.Add(time.Duration(i)*time.Second/900), true)
		if blocked {
			t.Fatal("a second IPv4 client was charged by the first client's budget")
		}
	}
	if first > 60+20*5+20 {
		t.Fatalf("single IPv4 client passed %d of 4500 requests", first)
	}
}

// TestConnectionLimitsCountIPv6PerPrefix holds the per-client connection cap
// across rotating addresses from one /64.
func TestConnectionLimitsCountIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	var l connectionLimiter
	settings := connectionLimitSettings{MaxConcurrent: 100, MaxPerClient: 2}
	releases := []func(){}
	for i := 0; i < settings.MaxPerClient; i++ {
		release, over := l.acquire(connectionBucketKey{1, 0}, netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%d", i+1)), settings, true)
		if over || release == nil {
			t.Fatalf("request %d inside the per-client cap was refused", i+1)
		}
		releases = append(releases, release)
	}
	if _, over := l.acquire(connectionBucketKey{1, 0}, netip.MustParseAddr("2001:db8:1:1::ffff"), settings, true); !over {
		t.Fatal("a fourth address from the same /64 passed the per-client cap")
	}
	// A client in another /64 is bounded by its own budget only.
	release, over := l.acquire(connectionBucketKey{1, 0}, netip.MustParseAddr("2001:db8:9:9::1"), settings, true)
	if over || release == nil {
		t.Fatal("a visitor in another /64 was refused by the loud sender's cap")
	}
	release()
	for _, release := range releases {
		release()
	}
}

// TestBotStateCountsIPv6PerPrefix checks the request-frequency signal fires
// when a sender rotates addresses within its /64.
func TestBotStateCountsIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	a := &App{}
	p := limitTestPolicy(t)
	p.BotChallenge.Enabled = true
	p.BotChallenge.RequestsPerSecond = 1
	p.BotChallenge.Burst = 1
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://limit.test/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Language", "en")
	now := time.Now()
	first := a.botScore(p, 1, r, netip.MustParseAddr("2001:db8:1:1::1"), now)
	if first.Score != 0 {
		t.Fatalf("first request scored %d", first.Score)
	}
	rotated := a.botScore(p, 1, r, netip.MustParseAddr("2001:db8:1:1::2"), now)
	if rotated.Score == 0 || !strings.Contains(strings.Join(rotated.Reasons, ","), "request_frequency") {
		t.Fatalf("rotating within one /64 was not scored as one client: %+v", rotated)
	}
}

// TestClientRiskCountsIPv6PerPrefix checks the coarse IP risk record counts
// a /64 as one client while the record keeps the exact address.
func TestClientRiskCountsIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	a := &App{cfg: Config{Key: []byte("risk-limit-identity-test-key"), KeyID: "test"}}
	cfg, e := normalizeClientRisk(&clientRiskSettings{Mode: "observe"})
	if e != nil {
		t.Fatal(e)
	}
	local := &riskLimiter{}
	counts := func() [riskSignalCount]int {
		var c [riskSignalCount]int
		c[riskSignalManagedRuleHits] = 1
		return c
	}
	for _, raw := range []string{"2001:db8:1:1::10", "2001:db8:1:1::20"} {
		q := clientRiskRequest{cfg: cfg, site: 1, clientIP: netip.MustParseAddr(raw), reliable: true, counts: counts()}
		op := a.riskEnforceOperation(q)
		if op.writes[0].key != a.riskMAC(1, "ip", clientLimitKey(q.clientIP)) {
			t.Fatalf("record key for %s is not the per-/64 identity", raw)
		}
		if op.ip != raw {
			t.Fatalf("record display address %s lost the exact form %s", op.ip, raw)
		}
		if _, e = riskUpdate(context.Background(), local, op); e != nil {
			t.Fatal(e)
		}
	}
	if len(local.records) != 1 {
		t.Fatalf("two addresses in one /64 hold %d records, want 1", len(local.records))
	}
	for _, rec := range local.records {
		if rec.counts[riskSignalManagedRuleHits] != 2 {
			t.Fatalf("shared record counted %d hits, want 2", rec.counts[riskSignalManagedRuleHits])
		}
		if rec.ip != "2001:db8:1:1::20" {
			t.Fatalf("record display address %s is not the exact address", rec.ip)
		}
	}
}

// TestAdmissionLimitsCountIPv6PerPrefix holds the accept-time per-address
// connection cap across rotating addresses from one /64.
func TestAdmissionLimitsCountIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	l := &connectionAdmission{app: &App{}, maxTotal: 100000, maxPerAddress: 2, perAddress: map[netip.Addr]int{}}
	single := 0
	for i := 0; i < 10; i++ {
		if l.admit(netip.MustParseAddr("2001:db8:1:1::1")) {
			single++
		}
	}
	if single != 2 {
		t.Fatalf("one address admitted %d of 10 connections, want 2", single)
	}
	rotating := 0
	for i := 0; i < 10; i++ {
		if l.admit(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%x", 0x100+i))) {
			rotating++
		}
	}
	if rotating != 0 {
		t.Fatalf("rotating addresses from one /64 admitted %d more connections, want 0", rotating)
	}
	if !l.admit(netip.MustParseAddr("2001:db8:9:9::1")) {
		t.Fatal("a visitor in another /64 was refused by the loud sender's cap")
	}
	// Releasing a connection frees the shared budget for the next address.
	l.release(netip.MustParseAddr("2001:db8:1:1::1"))
	if !l.admit(netip.MustParseAddr("2001:db8:1:1::ffff")) {
		t.Fatal("release did not free the budget for the next address in the /64")
	}
}

// TestWebsocketLimitsCountIPv6PerPrefix holds the per-client WebSocket socket
// cap across rotating addresses from one /64.
func TestWebsocketLimitsCountIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	var l websocketSocketLimiter
	key := connectionBucketKey{1, 0}
	holds := []func(){}
	for i := 0; i < 2; i++ {
		release, over := l.acquire(key, netip.MustParseAddr("2001:db8:1:1::1"), 2, "block")
		if over || release == nil {
			t.Fatalf("socket %d inside the per-client cap was refused", i+1)
		}
		holds = append(holds, release)
	}
	for i := 0; i < 4; i++ {
		release, over := l.acquire(key, netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%x", 0x200+i)), 2, "block")
		if !over || release != nil {
			t.Fatal("a rotated address from the same /64 passed the per-client socket cap")
		}
	}
	release, over := l.acquire(key, netip.MustParseAddr("2001:db8:9:9::1"), 2, "block")
	if over || release == nil {
		t.Fatal("a visitor in another /64 was refused by the loud sender's cap")
	}
	release()
	for _, hold := range holds {
		hold()
	}
}

// TestTarpitLimitsCountIPv6PerPrefix holds the tarpit per-client cap across
// rotating addresses from one /64.
func TestTarpitLimitsCountIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	var runtime deceptionRuntime
	held := []func(){}
	for i := 0; i < 2; i++ {
		release := runtime.tarpitBegin(netip.MustParseAddr("2001:db8:1:1::1"), 100, 2)
		if release == nil {
			t.Fatalf("tarpit %d inside the per-client cap was refused", i+1)
		}
		held = append(held, release)
	}
	for i := 0; i < 4; i++ {
		if release := runtime.tarpitBegin(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%x", 0x300+i)), 100, 2); release != nil {
			t.Fatal("a rotated address from the same /64 entered a tarpit past the per-client cap")
		}
	}
	other := runtime.tarpitBegin(netip.MustParseAddr("2001:db8:9:9::1"), 100, 2)
	if other == nil {
		t.Fatal("a visitor in another /64 was refused the loud sender's tarpit cap")
	}
	other()
	for _, hold := range held {
		hold()
	}
}

// TestDivertWindowCountsIPv6PerPrefix checks the sticky divert window follows
// the client's next address in the same /64, and only that client.
func TestDivertWindowCountsIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	var runtime deceptionRuntime
	now := time.Now()
	runtime.markDiverted(divertKey{site: 1, policy: 1, client: netip.MustParseAddr("2001:db8:1:1::1")}, time.Minute, now)
	for _, raw := range []string{"2001:db8:1:1::1", "2001:db8:1:1::2"} {
		if !runtime.diverted(divertKey{site: 1, policy: 1, client: netip.MustParseAddr(raw)}, now.Add(time.Second)) {
			t.Fatalf("the divert window did not follow the client's address %s in the same /64", raw)
		}
	}
	if runtime.diverted(divertKey{site: 1, policy: 2, client: netip.MustParseAddr("2001:db8:1:1::2")}, now.Add(time.Second)) {
		t.Fatal("the divert window leaked into another policy")
	}
	if runtime.diverted(divertKey{site: 2, policy: 1, client: netip.MustParseAddr("2001:db8:1:1::2")}, now.Add(time.Second)) {
		t.Fatal("the divert window leaked into another site")
	}
	if runtime.diverted(divertKey{site: 1, policy: 1, client: netip.MustParseAddr("2001:db8:9:9::1")}, now.Add(time.Second)) {
		t.Fatal("the divert window followed a visitor in another /64")
	}
}

// TestLearningClientCountsIPv6PerPrefix checks the distinct-client hash used
// by field learning counts a /64 as one client.
func TestLearningClientCountsIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	a := &App{cfg: Config{Key: []byte("learning-limit-identity-test-key"), KeyID: "test"}}
	one := a.learningClientKey(1, netip.MustParseAddr("2001:db8:1:1::1"))
	if two := a.learningClientKey(1, netip.MustParseAddr("2001:db8:1:1::2")); two != one {
		t.Fatal("addresses in one /64 counted as distinct learning clients")
	}
	if other := a.learningClientKey(1, netip.MustParseAddr("2001:db8:9:9::1")); other == one {
		t.Fatal("a visitor in another /64 shares a learning client key")
	}
	if site := a.learningClientKey(2, netip.MustParseAddr("2001:db8:1:1::1")); site == one {
		t.Fatal("learning client keys leaked across sites")
	}
}

// TestSharedFloodCountsIPv6PerPrefix drives the shared backend the same way:
// two replicas, a rotating /64 stream and a visitor in another /64.
func TestSharedFloodCountsIPv6PerPrefix(t *testing.T) {
	settings := sharedTestSettings(t)
	cfg := testDB(t)
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	// Seal the backend password when the harness supplies one, so the test
	// works against an authenticated local Redis and CI's open one alike.
	cipher, e := seal(cfg.Key, cfg.KeyID+":rate-state-password", []byte(os.Getenv("TEST_REDIS_PASSWORD")))
	if e != nil {
		t.Fatal(e)
	}
	stored := storedRateState{Settings: settings, Namespace: "ipv6-limit-" + token(), Cipher: cipher, KeyID: cfg.KeyID, Revision: 1}
	first, e := a.compileRateState(stored)
	if e != nil {
		t.Fatal(e)
	}
	second, e := b.compileRateState(stored)
	if e != nil {
		t.Fatal(e)
	}
	defer first.retire()
	defer second.retire()
	p := limitTestPolicy(t)
	p.RequestsPerSecond = 1
	p.Burst = 3
	now := time.Now()
	send := func(state *sharedRateState, raw string, offset time.Duration) bool {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://limit.test/", nil)
		r = r.WithContext(context.WithValue(r.Context(), rateStateKey{}, state))
		_, blocked, _ := a.protectResolved(p, 1, r, netip.MustParseAddr(raw), now.Add(offset), true)
		return !blocked
	}
	// Three addresses from one /64 across both replicas consume the shared
	// budget; the fourth is refused even though its address is new.
	for i := 0; i < 3; i++ {
		state, replica := first, a
		if i%2 != 0 {
			state, replica = second, b
		}
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://limit.test/", nil)
		r = r.WithContext(context.WithValue(r.Context(), rateStateKey{}, state))
		_, blocked, _ := replica.protectResolved(p, 1, r, netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%d", i+1)), now.Add(time.Duration(i)*time.Second), true)
		if blocked {
			t.Fatalf("request %d inside the shared burst was refused", i+1)
		}
	}
	if send(second, "2001:db8:1:1::ffff", 3*time.Second) {
		t.Fatal("a new address from the same /64 passed the shared budget")
	}
	if !send(second, "2001:db8:4:4::1", 4*time.Second) {
		t.Fatal("a visitor in another /64 was refused by the shared budget")
	}
}

// TestConnectionAdmissionCountsIPv6PerPrefix holds the accept-time
// per-address connection cap across rotating addresses from one /64.
func TestConnectionAdmissionCountsIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	l := &connectionAdmission{app: &App{}, maxTotal: 100000, maxPerAddress: 2, perAddress: map[netip.Addr]int{}}
	admitted := 0
	for i := 0; i < 10; i++ {
		if l.admit(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%d", i+1))) {
			admitted++
		}
	}
	if admitted != l.maxPerAddress {
		t.Fatalf("rotating addresses from one /64 admitted %d of 10 connections, want the per-address cap %d", admitted, l.maxPerAddress)
	}
	l.release(netip.MustParseAddr("2001:db8:1:1::1"))
	if !l.admit(netip.MustParseAddr("2001:db8:1:1::99")) {
		t.Fatal("releasing one connection did not return the shared allowance")
	}
	if !l.admit(netip.MustParseAddr("2001:db8:2:2::1")) {
		t.Fatal("a visitor in another /64 was refused by the loud sender's cap")
	}
}

// TestWebsocketSocketsCountIPv6PerPrefix holds the per-client open-socket
// cap across rotating addresses from one /64.
func TestWebsocketSocketsCountIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	var l websocketSocketLimiter
	key := connectionBucketKey{1, 7}
	releases := []func(){}
	for i := 0; i < 2; i++ {
		release, over := l.acquire(key, netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%d", i+1)), 2, "block")
		if over || release == nil {
			t.Fatalf("socket %d inside the per-client cap was refused", i+1)
		}
		releases = append(releases, release)
	}
	if _, over := l.acquire(key, netip.MustParseAddr("2001:db8:1:1::ffff"), 2, "block"); !over {
		t.Fatal("a third address from the same /64 passed the per-client socket cap")
	}
	release, over := l.acquire(key, netip.MustParseAddr("2001:db8:9:9::1"), 2, "block")
	if over || release == nil {
		t.Fatal("a visitor in another /64 was refused by the loud sender's socket cap")
	}
	release()
	for _, release := range releases {
		release()
	}
}

// TestTarpitCountsIPv6PerPrefix holds the tarpit per-client concurrency cap
// across rotating addresses from one /64.
func TestTarpitCountsIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	var d deceptionRuntime
	held := []func(){}
	for i := 0; i < 2; i++ {
		release := d.tarpitBegin(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:1::%d", i+1)), 100, 2)
		if release == nil {
			t.Fatalf("tarpit %d inside the per-client cap was refused", i+1)
		}
		held = append(held, release)
	}
	if d.tarpitBegin(netip.MustParseAddr("2001:db8:1:1::ffff"), 100, 2) != nil {
		t.Fatal("a third address from the same /64 entered the tarpit past the per-client cap")
	}
	other := d.tarpitBegin(netip.MustParseAddr("2001:db8:9:9::1"), 100, 2)
	if other == nil {
		t.Fatal("a visitor in another /64 was refused the tarpit")
	}
	other()
	for _, release := range held {
		release()
	}
}

// TestFieldLearningCountsIPv6PerPrefix keeps the distinct-client evidence
// count honest: two addresses from one /64 are one client, a client in
// another /64 is a second one.
func TestFieldLearningCountsIPv6PerPrefix(t *testing.T) {
	t.Parallel()
	a := &App{cfg: Config{Key: []byte("learning-limit-identity-test-key")}}
	store := a.learning()
	observe := func(raw string) {
		store.observe(learningObservation{site: 1, method: "GET", path: "/search", client: a.learningClientKey(1, netip.MustParseAddr(raw)), fields: []learningField{{source: "query", name: "q", value: "status:ok"}}, window: time.Hour})
	}
	observe("2001:db8:1:1::1")
	observe("2001:db8:1:1::2")
	if summary := store.snapshot(1).Endpoints[0].Fields["query:q"]; summary.Clients != 1 {
		t.Fatalf("addresses in one /64 counted as %d clients, want 1", summary.Clients)
	}
	observe("2001:db8:2:2::1")
	if summary := store.snapshot(1).Endpoints[0].Fields["query:q"]; summary.Clients != 2 {
		t.Fatalf("a client in another /64 left the count at %d, want 2", summary.Clients)
	}
}
