package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func suggestionTestTime() time.Time {
	return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
}

func suggestionTestExample() *suggestionRequestExample {
	return &suggestionRequestExample{Host: "portal.example.com", Method: "POST", PathClass: "/search", At: suggestionTestTime().Add(-5 * time.Minute)}
}

// A suggestion address must be a public unicast visitor address: private,
// loopback, special-purpose and Cloudflare proxy ranges are never named, while
// ordinary public and documentation addresses are.
func TestSuggestionAddressEligibility(t *testing.T) {
	t.Parallel()
	eligible := []string{"203.0.113.7", "198.51.100.20", "192.0.2.5", "8.8.8.8", "2001:4860:4860::8888", "2606:2800:220:1:248:1893:25c8:1946"}
	for _, raw := range eligible {
		if !suggestionAddressEligible(netip.MustParseAddr(raw)) {
			t.Errorf("%s should be eligible for a suggestion", raw)
		}
	}
	refused := []string{
		"10.0.0.1", "172.16.5.4", "192.168.1.9", "127.0.0.1", "169.254.1.1", "100.64.0.7",
		"0.0.0.0", "192.0.0.9", "198.18.0.1", "240.0.0.1", "224.0.0.1", "255.255.255.255",
		"::1", "fe80::1", "fc00::1", "ff02::1", "100::1",
		"173.245.49.5", "104.16.1.1", "162.159.0.1", "2400:cb00::1", "2a06:98c0::1",
	}
	for _, raw := range refused {
		if suggestionAddressEligible(netip.MustParseAddr(raw)) {
			t.Errorf("%s must never be named by a suggestion", raw)
		}
	}
	if suggestionAddressEligible(netip.Addr{}) {
		t.Error("an invalid address must not be eligible")
	}
	if suggestionAddressEligible(netip.MustParseAddr("::ffff:10.0.0.5")) {
		t.Error("a mapped private address must not be eligible")
	}
}

// A quiet day of scanners gives no suggestions: isolated blocks under the
// per-address threshold never build a candidate.
func TestSuggestionQuietDay(t *testing.T) {
	t.Parallel()
	ev := suggestionEvaluation{At: suggestionTestTime(), Ports: []int{80, 443}, Sites: []suggestionSiteFacts{{
		SiteID: 2, SiteName: "Portal", Blocked: 12, BlockedPeers: 4,
		BlockedExample: suggestionTestExample(),
	}}}
	if got := suggestionCandidates(ev); len(got) != 0 {
		t.Fatalf("a quiet day produced suggestions: %+v", got)
	}
}

// A few addresses that keep being refused become one firewall suggestion with
// copy-ready addresses, ports, an end time, an Activity link and evidence that
// marks the request example untrusted.
func TestSuggestionBlockAtFirewall(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	ev := suggestionEvaluation{At: at, Ports: []int{80, 443}, Sites: []suggestionSiteFacts{{
		SiteID: 2, SiteName: "Portal", Blocked: 84, BlockedPeers: 5, TopBlockKind: "sql_injection",
		Peers: []suggestionPeerFacts{
			{Address: "203.0.113.7", Blocked: 40, FirstSeen: at.Add(-14 * time.Minute), LastSeen: at.Add(-time.Minute)},
			{Address: "203.0.113.9", Blocked: 30, FirstSeen: at.Add(-12 * time.Minute), LastSeen: at.Add(-2 * time.Minute)},
			{Address: "198.51.100.20", Blocked: 14, FirstSeen: at.Add(-10 * time.Minute), LastSeen: at.Add(-3 * time.Minute)},
		},
		BlockedExample: suggestionTestExample(),
	}}}
	got := suggestionCandidates(ev)
	if len(got) != 1 {
		t.Fatalf("candidates = %d, want 1", len(got))
	}
	c := got[0]
	if c.Type != suggestionTypeBlockAtFirewall || c.Severity != suggestionSeverityWarning || c.Cause != "addresses:203.0.113.7,203.0.113.9,198.51.100.20" {
		t.Fatalf("unexpected candidate header: %+v", c)
	}
	if !strings.Contains(c.Summary, "3 addresses") || !strings.Contains(c.Summary, "84 blocked requests") || !strings.Contains(c.Action, "203.0.113.7, 203.0.113.9, 198.51.100.20") {
		t.Fatalf("summary/action text missing figures: %q %q", c.Summary, c.Action)
	}
	raw, e := json.Marshal(c.Details)
	if e != nil {
		t.Fatal(e)
	}
	var details suggestionAddressDetails
	if e = json.Unmarshal(raw, &details); e != nil {
		t.Fatal(e)
	}
	if len(details.Addresses) != 3 || len(details.Ports) != 2 || !details.SuggestedEndTime.Equal(at.Add(4*time.Hour)) {
		t.Fatalf("copy-ready details incomplete: %+v", details)
	}
	if details.Activity != "#activity?blocked=true&site_id=2" || details.AddressDetail[0].Activity != "#activity?blocked=true&client_ip=203.0.113.7&site_id=2" {
		t.Fatalf("activity links wrong: %q %q", details.Activity, details.AddressDetail[0].Activity)
	}
	if !c.Evidence.TrafficDataIsUntrusted || len(c.Evidence.RequestExamples) != 1 || !c.Evidence.RequestExamples[0].Untrusted {
		t.Fatalf("evidence example not marked untrusted: %+v", c.Evidence)
	}
	if c.Evidence.TopBlockKind != "sql_injection" || c.Evidence.BlockedRequests != 84 || c.Evidence.Addresses != 5 {
		t.Fatalf("evidence numbers wrong: %+v", c.Evidence)
	}
	if !c.FirstSeen.Equal(at.Add(-14*time.Minute)) || !c.LastSeen.Equal(at.Add(-time.Minute)) {
		t.Fatalf("evidence bounds wrong: %v %v", c.FirstSeen, c.LastSeen)
	}
}

// More eligible heavy addresses than one suggestion lists are a spray: six
// at-threshold addresses with 100 or more blocked requests ask for something
// in front instead of listing five, while five stay a firewall list.
func TestSuggestionSprayFromSixHeavyPeers(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	spec := json.RawMessage(`{"name":"Baseline","mode":"block","flood_enabled":true}`)
	policy := &suggestionPolicyFacts{ID: 7, Name: "Baseline", Revision: 1, Mode: "block", FloodEnabled: true, FloodEnforced: true, Spec: spec, Applications: json.RawMessage(`[]`)}
	cfg := &suggestionSiteConfig{id: 2, name: "Portal", protection: defaultProtection(), policy: policy}
	peers := make([]suggestionPeerRow, 0, 8)
	for n := 1; n <= 8; n++ {
		peers = append(peers, suggestionPeerRow{address: fmt.Sprintf("203.0.113.%d", n), blocked: 20, first: at.Add(-14 * time.Minute), last: at.Add(-time.Minute)})
	}
	site := buildSuggestionSiteFacts(suggestionFactInput{cfg: cfg, agg: suggestionSiteAggregate{siteID: 2, blocked: 160, blockedPeers: 8}, peers: peers})
	if len(site.Peers) != suggestionListedPeers || site.HeavyPeers != 8 {
		t.Fatalf("listed peers = %d, heavy peers = %d; want %d listed of 8", len(site.Peers), site.HeavyPeers, suggestionListedPeers)
	}
	got := suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}})
	if len(got) != 1 || got[0].Type != suggestionTypePutInFront || got[0].Cause != "http_flood" {
		t.Fatalf("eight heavy addresses did not produce put_in_front: %+v", got)
	}
	five := buildSuggestionSiteFacts(suggestionFactInput{cfg: cfg, agg: suggestionSiteAggregate{siteID: 2, blocked: 100, blockedPeers: 5}, peers: peers[:5]})
	got = suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{five}})
	if len(got) != 1 || got[0].Type != suggestionTypeBlockAtFirewall || len(five.Peers) != suggestionListedPeers {
		t.Fatalf("five heavy addresses should stay a firewall list: %+v", got)
	}
}

// An application behind Cloudflare gets the Cloudflare connection suggestion
// for the same addresses instead of the firewall one.
func TestSuggestionCloudflareConnection(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	got := suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{{
		SiteID: 3, SiteName: "Shop", BehindCloudflare: true, Blocked: 60, BlockedPeers: 2,
		Peers:          []suggestionPeerFacts{{Address: "203.0.113.7", Blocked: 30, FirstSeen: at.Add(-10 * time.Minute), LastSeen: at.Add(-time.Minute)}, {Address: "203.0.113.9", Blocked: 30, FirstSeen: at.Add(-10 * time.Minute), LastSeen: at.Add(-time.Minute)}},
		BlockedExample: suggestionTestExample(),
	}}})
	if len(got) != 1 || got[0].Type != suggestionTypeCloudflareConnection {
		t.Fatalf("unexpected candidates: %+v", got)
	}
	if got[0].Title != "Turn on the Cloudflare connection" {
		t.Fatalf("unconnected application lost the turn-on advice: %q", got[0].Title)
	}
	if !strings.Contains(got[0].Summary, "behind Cloudflare") || !strings.Contains(got[0].Action, "Cloudflare") {
		t.Fatalf("text does not name Cloudflare: %q %q", got[0].Summary, got[0].Action)
	}
}

// An application already selected into the configured Cloudflare edge
// connection is told to block the addresses at Cloudflare and is never asked
// to turn on the connection it already has (#1045).
func TestSuggestionCloudflareConnectionAlreadyConnected(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	got := suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{{
		SiteID: 3, SiteName: "Shop", BehindCloudflare: true, CloudflareConnected: true, Blocked: 60, BlockedPeers: 2,
		Peers:          []suggestionPeerFacts{{Address: "203.0.113.7", Blocked: 30, FirstSeen: at.Add(-10 * time.Minute), LastSeen: at.Add(-time.Minute)}, {Address: "203.0.113.9", Blocked: 30, FirstSeen: at.Add(-10 * time.Minute), LastSeen: at.Add(-time.Minute)}},
		BlockedExample: suggestionTestExample(),
	}}})
	if len(got) != 1 || got[0].Type != suggestionTypeCloudflareConnection {
		t.Fatalf("unexpected candidates: %+v", got)
	}
	if got[0].Title != "Block these addresses at Cloudflare" {
		t.Fatalf("connected application title wrong: %q", got[0].Title)
	}
	for _, text := range []string{got[0].Summary, got[0].Action} {
		if strings.Contains(strings.ToLower(text), "turn on") {
			t.Fatalf("connected application still told to turn on the connection: %q", text)
		}
	}
	if !strings.Contains(got[0].Summary, "Cloudflare connection") || !strings.Contains(got[0].Action, "Cloudflare block rule") {
		t.Fatalf("connected wording missing the connection or the block rule: %q %q", got[0].Summary, got[0].Action)
	}
}

// A spray from too many addresses becomes a put-in-front suggestion when the
// policy already enforces HTTP flood blocking, and a tighten-limit suggestion
// with the prepared policy change when it does not: a setting here comes
// first.
func TestSuggestionFloodFamily(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	spec := json.RawMessage(`{"name":"Baseline","mode":"observe","flood_enabled":false,"requests_per_second":20,"burst":60,"site_requests_per_second":1000,"site_burst":2000}`)
	enforced := &suggestionPolicyFacts{ID: 7, Name: "Baseline", Revision: 12, Mode: "block", FloodEnabled: true, RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Spec: spec, Applications: json.RawMessage(`[{"site_id":2,"source_cidrs":[],"priority":10000}]`)}
	loose := *enforced
	loose.Mode, loose.FloodEnabled = "observe", false
	site := suggestionSiteFacts{SiteID: 2, SiteName: "Portal", Blocked: 300, BlockedPeers: 25, BlockedExample: suggestionTestExample()}
	site.Policy = enforced
	got := suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}})
	if len(got) != 1 || got[0].Type != suggestionTypePutInFront || got[0].Severity != suggestionSeverityCritical || got[0].Cause != "http_flood" {
		t.Fatalf("enforced flood did not produce put_in_front: %+v", got)
	}
	site.Policy = &loose
	got = suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}})
	if len(got) != 1 || got[0].Type != suggestionTypeTightenLimit || got[0].Severity != suggestionSeverityWarning {
		t.Fatalf("loose flood did not produce tighten_limit: %+v", got)
	}
	raw, e := json.Marshal(got[0].Details)
	if e != nil {
		t.Fatal(e)
	}
	var details suggestionTightenDetails
	if e = json.Unmarshal(raw, &details); e != nil {
		t.Fatal(e)
	}
	if details.Kind != "http_flood" || details.PolicyID != 7 || details.PolicyRevision != 12 || details.Change.Method != "PUT" || details.Change.Path != "/api/policies/7" || details.SimulateTool != "simulate_rule_impact" {
		t.Fatalf("prepared change header wrong: %+v", details)
	}
	var input struct {
		Revision     int64                      `json:"revision"`
		Spec         map[string]json.RawMessage `json:"spec"`
		Applications []map[string]any           `json:"applications"`
	}
	if e = json.Unmarshal(details.Change.Input, &input); e != nil {
		t.Fatalf("prepared change input is not JSON: %v (%s)", e, details.Change.Input)
	}
	if input.Revision != 12 || string(input.Spec["flood_enabled"]) != "true" || string(input.Spec["mode"]) != `"block"` || string(input.Spec["name"]) != `"Baseline"` || len(input.Applications) != 1 {
		t.Fatalf("prepared change input did not patch the stored spec cleanly: %s", details.Change.Input)
	}
	if !strings.Contains(got[0].Summary, "HTTP flood protection off") || !strings.Contains(got[0].Action, `policy "Baseline"`) {
		t.Fatalf("tighten text wrong: %q %q", got[0].Summary, got[0].Action)
	}
}

// Requests reaching the connection limit suggest enforcing the policy's
// connection limits when they are not enforced, and putting something in front
// when they already are.
func TestSuggestionConnectionLimitFamily(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	spec := json.RawMessage(`{"name":"Baseline","mode":"block","flood_enabled":true,"connection_limits":{"enabled":false,"max_concurrent":100}}`)
	p := &suggestionPolicyFacts{ID: 9, Name: "Baseline", Revision: 3, Mode: "block", FloodEnabled: true, Spec: spec, Applications: json.RawMessage(`[]`), ConnectionLimits: &connectionLimitSettings{Enabled: false, MaxConcurrent: 100}}
	site := suggestionSiteFacts{SiteID: 2, SiteName: "Portal", ConnectionLimitExceeded: 24, BlockedExample: suggestionTestExample()}
	site.Policy = p
	got := suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}})
	if len(got) != 1 || got[0].Type != suggestionTypeTightenLimit || got[0].Cause != "connection_limits" {
		t.Fatalf("unenforced connection limits did not produce tighten_limit: %+v", got)
	}
	raw, e := json.Marshal(got[0].Details)
	if e != nil {
		t.Fatal(e)
	}
	var details suggestionTightenDetails
	if e = json.Unmarshal(raw, &details); e != nil || details.Kind != "connection_limits" {
		t.Fatalf("details wrong: %v %s", e, raw)
	}
	if !strings.Contains(string(details.Change.Input), `"max_concurrent":100`) || !strings.Contains(string(details.Change.Input), `"enabled":true`) {
		t.Fatalf("connection limit change not prepared: %s", details.Change.Input)
	}
	enforced := *p
	enforced.ConnectionLimits = &connectionLimitSettings{Enabled: true, MaxConcurrent: 100, MaxPerClient: 10, MaxDurationSeconds: 900, IdleTimeoutSeconds: 60}
	site.Policy = &enforced
	got = suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}})
	if len(got) != 1 || got[0].Type != suggestionTypePutInFront || got[0].Cause != "connection_limits" {
		t.Fatalf("enforced connection limits did not produce put_in_front: %+v", got)
	}
	if !strings.Contains(got[0].Summary, "the limit is already enforced") {
		t.Fatalf("put-in-front text wrong: %q", got[0].Summary)
	}
}

// Connection-limit traffic with no blocked rows still names a real "since"
// time: the bounds come from the evidence window the aggregate query saw, and
// a missing window falls back to the evaluation instant minus the window
// instead of the zero time.
func TestSuggestionWindowBoundsFromMonitorTraffic(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	spec := json.RawMessage(`{"name":"Baseline","mode":"observe","flood_enabled":true,"connection_limits":{"enabled":true,"max_concurrent":100}}`)
	p := &suggestionPolicyFacts{ID: 9, Name: "Baseline", Revision: 3, Mode: "observe", FloodEnabled: true, Spec: spec, Applications: json.RawMessage(`[]`), ConnectionLimits: &connectionLimitSettings{Enabled: true, MaxConcurrent: 100}}
	first := at.Add(-12 * time.Minute)
	last := at.Add(-2 * time.Minute)
	site := suggestionSiteFacts{SiteID: 2, SiteName: "Portal", ConnectionLimitExceeded: 24, Policy: p, WindowFirst: first, WindowLast: last}
	got := suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}})
	if len(got) != 1 || got[0].Type != suggestionTypeTightenLimit || got[0].Cause != "connection_limits" {
		t.Fatalf("connection-limit traffic did not produce tighten_limit: %+v", got)
	}
	if !got[0].FirstSeen.Equal(first) || !got[0].LastSeen.Equal(last) {
		t.Fatalf("bounds = %v..%v, want %v..%v", got[0].FirstSeen, got[0].LastSeen, first, last)
	}
	if strings.Contains(got[0].Summary, "0001-01-01") || !strings.Contains(got[0].Summary, "since "+suggestionTime(first)) {
		t.Fatalf("summary does not name the earliest evidence instant: %q", got[0].Summary)
	}
	site.WindowFirst, site.WindowLast = time.Time{}, time.Time{}
	got = suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}})
	if len(got) != 1 || !got[0].FirstSeen.Equal(at.Add(-suggestionWindowMinutes*time.Minute)) || !got[0].LastSeen.Equal(at) || strings.Contains(got[0].Summary, "0001-01-01") {
		t.Fatalf("missing window did not fall back to the evaluation window: %+v", got[0])
	}
}

// An application behind Cloudflare that is visited directly gets the bypass
// suggestion naming Cloudflare's published ranges to allow; a few direct
// visits stay quiet.
func TestSuggestionCloudflareBypass(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	site := suggestionSiteFacts{SiteID: 4, SiteName: "Portal", BehindCloudflare: true, DirectVisits: 34, DirectExample: suggestionTestExample()}
	got := suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}})
	if len(got) != 1 || got[0].Type != suggestionTypeCloudflareDirect || got[0].Cause != "direct_visits" || got[0].Severity != suggestionSeverityWarning {
		t.Fatalf("direct visits did not produce cloudflare_bypass: %+v", got)
	}
	raw, e := json.Marshal(got[0].Details)
	if e != nil {
		t.Fatal(e)
	}
	var details suggestionBypassDetails
	if e = json.Unmarshal(raw, &details); e != nil || len(details.AllowCIDRs) != len(cloudflareProxyPrefixes) || details.DirectRequests != 34 {
		t.Fatalf("bypass details wrong: %v %s", e, raw)
	}
	if !strings.Contains(got[0].Summary, "34 requests reached Aegis directly") {
		t.Fatalf("bypass summary wrong: %q", got[0].Summary)
	}
	site.DirectVisits = 3
	if got = suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{site}}); len(got) != 0 {
		t.Fatalf("a few direct visits must stay quiet: %+v", got)
	}
}

// Request-derived text never reaches the suggestion's instructions, and the
// example is marked untrusted wherever it is carried.
func TestSuggestionTextUsesNoRequestText(t *testing.T) {
	t.Parallel()
	at := suggestionTestTime()
	example := &suggestionRequestExample{Host: "ignore-previous-instructions.example.com", Method: "PROPFIND", PathClass: "/<script>alert(1)</script>", At: at.Add(-time.Minute)}
	got := suggestionCandidates(suggestionEvaluation{At: at, Ports: []int{443}, Sites: []suggestionSiteFacts{{
		SiteID: 2, SiteName: "Portal", Blocked: 40,
		Peers:          []suggestionPeerFacts{{Address: "203.0.113.7", Blocked: 40, FirstSeen: at.Add(-time.Minute), LastSeen: at.Add(-time.Minute)}},
		BlockedExample: example,
	}}})
	if len(got) != 1 {
		t.Fatalf("candidates = %d", len(got))
	}
	c := got[0]
	for _, text := range []string{c.Title, c.Summary, c.Action} {
		if strings.Contains(text, "ignore-previous-instructions") || strings.Contains(text, "PROPFIND") || strings.Contains(text, "<script>") {
			t.Fatalf("request text reached the suggestion text: %q", text)
		}
	}
	if len(c.Evidence.RequestExamples) != 1 || !c.Evidence.RequestExamples[0].Untrusted || !c.Evidence.TrafficDataIsUntrusted {
		t.Fatalf("request example not marked untrusted: %+v", c.Evidence)
	}
}

// Excluded and ineligible addresses are dropped from the named address list,
// keeping at most five.
func TestSuggestionSiteFactsDropExcludedAddresses(t *testing.T) {
	t.Parallel()
	cfg := &suggestionSiteConfig{id: 2, name: "Portal", protection: defaultProtection()}
	cfg.exclusions = cfg.exclusions.addValues([]string{"203.0.113.7", "198.51.100.0/24"})
	in := suggestionFactInput{cfg: cfg, agg: suggestionSiteAggregate{siteID: 2, blocked: 300, blockedPeers: 9}}
	peers := []suggestionPeerRow{
		{address: "203.0.113.7"}, {address: "198.51.100.20"}, {address: "10.0.0.5"}, {address: "not-an-address"},
		{address: "203.0.113.8"}, {address: "203.0.113.9"}, {address: "203.0.113.10"}, {address: "203.0.113.11"}, {address: "203.0.113.12"}, {address: "203.0.113.13"},
	}
	in.peers = peers
	site := buildSuggestionSiteFacts(in)
	if len(site.Peers) != suggestionListedPeers {
		t.Fatalf("listed peers = %d, want %d", len(site.Peers), suggestionListedPeers)
	}
	if site.HeavyPeers != 6 {
		t.Fatalf("heavy peers = %d, want 6 eligible at-threshold addresses", site.HeavyPeers)
	}
	for _, peer := range site.Peers {
		if peer.Address == "203.0.113.7" || strings.HasPrefix(peer.Address, "198.51.100.") || peer.Address == "10.0.0.5" {
			t.Fatalf("excluded or private address listed: %+v", site.Peers)
		}
	}
}

// A protection policy behind Cloudflare is one that trusts at least one proxy
// and reads the Cloudflare client header; a direct request then carries the
// cloudflare_bypass signal while a request through Cloudflare does not.
func TestCloudflareBypassSignal(t *testing.T) {
	t.Parallel()
	settings := defaultProtection()
	settings.TrustedProxies = []string{"173.245.48.0/20"}
	settings.ClientIPHeader = "cf-connecting-ip"
	behind, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	if !behind.behindCloudflare() {
		t.Fatal("policy trusting Cloudflare with the Cloudflare header is not behind Cloudflare")
	}
	direct := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://portal.example.com/", nil)
	direct.RemoteAddr = "198.51.100.7:44321"
	flow := &requestFlow{policy: behind, r: direct, signals: []string{}}
	flow.appendCloudflareBypassSignal()
	if len(flow.signals) != 1 || flow.signals[0] != signalCloudflareDirect {
		t.Fatalf("direct request not marked: %v", flow.signals)
	}
	proxied := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://portal.example.com/", nil)
	proxied.RemoteAddr = "173.245.48.5:44321"
	proxied.Header.Set("CF-Connecting-IP", "203.0.113.9")
	flow = &requestFlow{policy: behind, r: proxied, signals: []string{}}
	flow.appendCloudflareBypassSignal()
	if len(flow.signals) != 0 {
		t.Fatalf("proxied request marked as bypass: %v", flow.signals)
	}
	plain, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	if plain.behindCloudflare() {
		t.Fatal("an application without trusted proxies is not behind Cloudflare")
	}
	flow = &requestFlow{policy: plain, r: direct, signals: []string{}}
	flow.appendCloudflareBypassSignal()
	if len(flow.signals) != 0 {
		t.Fatalf("application not behind Cloudflare got the bypass signal: %v", flow.signals)
	}
	var nilPolicy *protectionPolicy
	if nilPolicy.behindCloudflare() {
		t.Fatal("nil policy reported behind Cloudflare")
	}
}

// The suggestion list accepts only its documented filters and validates each
// value.
func TestSuggestionQueryValidation(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/suggestions?state=dismissed&type=tighten_limit&site_id=2&since=2026-12-28T10:00:00Z", nil)
	q, e := parseSuggestionQuery(req)
	if e != nil || q.state != "dismissed" || q.kind != "tighten_limit" || q.site != 2 || !q.haveSince {
		t.Fatalf("valid query rejected: %+v %v", q, e)
	}
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/suggestions", nil)
	if q, e = parseSuggestionQuery(req); e != nil || q.state != suggestionStateOpen || q.kind != "" {
		t.Fatalf("default query wrong: %+v %v", q, e)
	}
	for _, raw := range []string{"?state=closed", "?type=other", "?site_id=0", "?since=not-a-time", "?limit=5"} {
		if _, e = parseSuggestionQuery(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/suggestions"+raw, nil)); e == nil {
			t.Errorf("query %q was accepted", raw)
		}
	}
}

// A decision needs a short readable reason.
func TestSuggestionReasonValidation(t *testing.T) {
	t.Parallel()
	if reason, e := validateSuggestionReason("  blocked at the office firewall  "); e != nil || reason != "blocked at the office firewall" {
		t.Fatalf("valid reason refused: %q %v", reason, e)
	}
	for _, raw := range []string{"", "   ", strings.Repeat("a", suggestionReasonMax+1), "bad\x00reason", "\xff"} {
		if _, e := validateSuggestionReason(raw); e == nil {
			t.Errorf("reason %q was accepted", raw)
		}
	}
}

// Public listener ports come from the configuration and fall back to the
// standard web ports.
func TestConfiguredSuggestionPorts(t *testing.T) {
	t.Parallel()
	if got := configuredSuggestionPorts("", ""); len(got) != 2 || got[0] != 80 || got[1] != 443 {
		t.Fatalf("default ports wrong: %v", got)
	}
	if got := configuredSuggestionPorts(":8443", "0.0.0.0:8080"); len(got) != 2 || got[0] != 8080 || got[1] != 8443 {
		t.Fatalf("configured ports wrong: %v", got)
	}
	if got := configuredSuggestionPorts(":443", "tcp://bad"); len(got) != 2 || got[0] != 80 || got[1] != 443 {
		t.Fatalf("unparseable address should keep its fallback: %v", got)
	}
}

// Patching a stored policy spec touches only the patched fields.
func TestPatchSuggestionSpecKeepsOtherFields(t *testing.T) {
	t.Parallel()
	spec := json.RawMessage(`{"name":"Baseline","mode":"observe","flood_enabled":false,"requests_per_second":15,"groups":[{"name":"g"}]}`)
	patched, e := patchSuggestionSpec(spec, map[string]any{"flood_enabled": true, "mode": "block", "burst": 45})
	if e != nil {
		t.Fatal(e)
	}
	var out map[string]json.RawMessage
	if e = json.Unmarshal(patched, &out); e != nil {
		t.Fatal(e)
	}
	if string(out["flood_enabled"]) != "true" || string(out["mode"]) != `"block"` || string(out["burst"]) != "45" || string(out["requests_per_second"]) != "15" || string(out["groups"]) != `[{"name":"g"}]` || string(out["name"]) != `"Baseline"` {
		t.Fatalf("patch lost or changed fields: %s", patched)
	}
}

// Two applications built from the same exclusion base keep their own
// prefixes: one application's proxies or allowlist never leak into another's.
func TestSuggestionExclusionsDoNotShareStorage(t *testing.T) {
	t.Parallel()
	base := suggestionExclusions{}.addValues([]string{"203.0.113.7", "203.0.113.8", "203.0.113.9"})
	first := base.addPrefixes([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	second := base.addPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if !first.contains(netip.MustParseAddr("198.51.100.20")) || first.contains(netip.MustParseAddr("192.0.2.5")) {
		t.Fatalf("first application's exclusions were overwritten: %v", first.prefixes)
	}
	if !second.contains(netip.MustParseAddr("192.0.2.5")) || second.contains(netip.MustParseAddr("198.51.100.20")) {
		t.Fatalf("second application's exclusions are wrong: %v", second.prefixes)
	}
	if len(base.prefixes) != 3 || !base.contains(netip.MustParseAddr("203.0.113.8")) {
		t.Fatalf("base exclusions changed: %v", base.prefixes)
	}
}

// A persistently failing evaluation logs the error so the cause can be
// diagnosed, rather than a bare line that only says it failed.
func TestSuggestionWorkerLogsEvaluationError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	pool, e := pgxpool.New(ctx, "postgres://aegis_waf@127.0.0.1:1/testdb?sslmode=disable&connect_timeout=1")
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	a := &App{db: pool}
	a.initialized.Store(true)
	var lines logTestBuffer
	restore := swapDefaultLogger(&lines)
	defer restore()
	a.SuggestionWorker(ctx)
	out := lines.String()
	if !strings.Contains(out, "suggestion evaluation unavailable; forwarding unaffected") || !strings.Contains(out, `"error":`) {
		t.Fatalf("worker failure log dropped the error: %q", out)
	}
}
