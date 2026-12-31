package app

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/nextgridit-team/Aegis-WAF/internal/loadtest"
)

// compileHeaderRuleIndex compiles a small probe rule set and returns the index
// the rule observer built for it.
func compileHeaderRuleIndex(t *testing.T, directives string) *headerRuleIndex {
	t.Helper()
	collector := newHeaderRuleCollector()
	config := coraza.NewWAFConfig().WithDirectives("SecRuleEngine DetectionOnly\n" + directives + "\n")
	if _, err := coraza.NewWAF(experimental.WAFConfigWithRuleObserver(config, collector.observe)); err != nil {
		t.Fatalf("compile probe rules: %v", err)
	}
	return collector.index()
}

func TestHeaderRuleIndexClassifiesRules(t *testing.T) {
	index := compileHeaderRuleIndex(t, `
SecRule REQUEST_HEADERS:User-Agent "@rx scanner" "id:1001,phase:1,pass"
SecRule REQUEST_HEADERS:User-Agent|ARGS "@rx z" "id:1002,phase:2,pass"
SecRule REQUEST_HEADERS:User-Agent "@rx x" "id:1003,phase:1,pass,chain"
SecRule ARGS "@rx y" "t:none"
SecRule &REQUEST_HEADERS:User-Agent "@rx ^1$" "id:1004,phase:1,pass"
SecRule REQUEST_HEADERS|!REQUEST_HEADERS:User-Agent "@rx w" "id:1005,phase:1,pass"
SecRule REQUEST_HEADERS:User-Agent "@rx foo%{tx.bar}" "id:1006,phase:1,pass"
SecRule REQUEST_HEADERS:User-Agent "@contains foo" "id:1007,phase:1,pass"
SecRule REQUEST_HEADERS:Referer|ARGS "@rx ref" "id:1008,phase:2,pass"
SecRule REQUEST_HEADERS:User-Agent "@rx k" "id:1009,phase:1,pass,skipAfter:END"
SecRule REQUEST_HEADERS_NAMES "@rx bad" "id:1010,phase:1,pass"
SecRule REQUEST_HEADERS:Content-Type "@rx ^$" "id:1011,phase:3,pass"
SecRule REQUEST_HEADERS:Host "@rx ^example.com$" "id:1012,phase:1,pass"
SecAction "id:1013,phase:1,pass,nolog,ctl:ruleEngine=Off"
SecRule REQUEST_HEADERS:User-Agent "@rx u" "id:1014,phase:1,pass"
SecRule REQUEST_HEADERS:User-Agent "!@contains foo" "id:1015,phase:1,pass"
SecRule REQUEST_HEADERS:User-Agent "!@rx foo" "id:1016,phase:1,pass"
`)
	wantUserAgent := []int{1001, 1002, 1014, 1016}
	if got := index.byHeader["user-agent"]; !slices.Equal(got, wantUserAgent) {
		t.Errorf("user-agent candidates = %v, want %v", got, wantUserAgent)
	}
	if got := index.byHeader["referer"]; !slices.Equal(got, []int{1008}) {
		t.Errorf("referer candidates = %v, want [1008]", got)
	}
	if got := index.byHeader["host"]; !slices.Equal(got, []int{1012}) {
		t.Errorf("host candidates = %v, want [1012]", got)
	}
	for _, excluded := range []int{1003, 1004, 1005, 1006, 1007, 1009, 1010, 1011, 1015} {
		for name, ids := range index.byHeader {
			if slices.Contains(ids, excluded) {
				t.Errorf("rule %d must not be a candidate (%s)", excluded, name)
			}
		}
	}
	for _, flow := range []int{1003, 1009, 1013} {
		if _, ok := index.flow[flow]; !ok {
			t.Errorf("rule %d must be a flow rule", flow)
		}
	}
	if len(index.flow) != 3 {
		t.Errorf("flow rules = %v, want only 1003, 1009 and 1013", index.flow)
	}
	if got := index.flow[1009]; !slices.Equal(got, []int{1012, 1014, 1016}) {
		t.Errorf("rule 1009 affects %v, want [1012 1014 1016]", got)
	}
	if got := index.flow[1013]; !slices.Equal(got, index.candidates) {
		t.Errorf("rule 1013 affects %v, want every candidate %v", got, index.candidates)
	}
}

func TestHeaderRuleIndexSkipOverNonCandidates(t *testing.T) {
	index := compileHeaderRuleIndex(t, `
SecRule ARGS "@rx a" "id:1020,phase:1,pass,skipAfter:END-SKIP"
SecAction "id:1021,phase:1,pass,nolog"
SecMarker END-SKIP
SecRule REQUEST_HEADERS:User-Agent "@rx u" "id:1022,phase:1,pass"
SecRule ARGS "@rx b" "id:1023,phase:1,pass,skipAfter:END-EMPTY"
SecRule REQUEST_HEADERS:Host "@rx h" "id:1025,phase:1,pass"
SecMarker END-EMPTY
SecRule REQUEST_HEADERS:User-Agent "@rx v" "id:1024,phase:1,pass"
`)
	if _, ok := index.flow[1020]; ok {
		t.Error("a skipAfter whose span holds no candidate must not block learning")
	}
	if got := index.flow[1023]; !slices.Equal(got, []int{1025}) {
		t.Errorf("rule 1023 affects %v, want [1025]", got)
	}
}

// newHeaderCacheRuntime compiles a fresh engine so a test starts with an empty
// repeated-header cache.
func newHeaderCacheRuntime(t *testing.T, mutate func(*managedSignatureOptions)) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, err := bundledSignatureSet()
	if err != nil {
		t.Fatal(err)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe", BodyLimit: 1 << 20}
	if mutate != nil {
		mutate(&options)
	}
	runtime, validated, err := compileManagedSignatures(set, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeManagedRuntime(runtime) })
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, validated
}

// runPageRequest runs the page GET shape the normal-request benchmark uses.
func runPageRequest(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions) managedSignatureResult {
	t.Helper()
	spec, ok := loadtest.ByName("page_get")
	if !ok {
		t.Fatal("page_get shape missing")
	}
	request, err := loadtest.NewRequest(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	result, blocked, status := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
	if blocked || result.Inspection != "complete" {
		t.Fatalf("page request did not complete: blocked=%v status=%d inspection=%q", blocked, status, result.Inspection)
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestRepeatedHeaderValueKeepsDetection(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	if runtime.HeaderResults == nil {
		t.Fatal("compiled engine carries no repeated-header cache")
	}
	first := runPageRequest(t, a, runtime, options)
	if runtime.HeaderResults.size() == 0 {
		t.Fatal("the first page request must teach the cache")
	}
	second := runPageRequest(t, a, runtime, options)
	if runtime.HeaderResults.hits.Load() == 0 {
		t.Fatal("the second page request must reuse a cached header value")
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("repeated request differs:\nfirst  %+v\nsecond %+v", first, second)
	}
}

func TestRepeatedHeaderValueKeepsScannerDetection(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	agent := "sqlmap/1.7.2"
	inspect := func() managedSignatureResult {
		spec := loadtest.Request{Name: "scanner", Method: "GET", Target: "/products?q=chair", Headers: map[string]string{"User-Agent": agent, "Accept": "text/html"}}
		request, err := loadtest.NewRequest(context.Background(), spec)
		if err != nil {
			t.Fatal(err)
		}
		result, blocked, status := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
		if blocked || result.Inspection != "complete" {
			t.Fatalf("scanner request did not complete: blocked=%v status=%d inspection=%q", blocked, status, result.Inspection)
		}
		if err := request.Body.Close(); err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := inspect()
	if !slices.Contains(first.RuleIDs, 913100) {
		t.Fatalf("scanner User-Agent must match 913100: %v", first.RuleIDs)
	}
	second := inspect()
	if !slices.Contains(second.RuleIDs, 913100) {
		t.Fatalf("repeated scanner User-Agent lost 913100: %v", second.RuleIDs)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("repeated scanner request differs:\nfirst  %+v\nsecond %+v", first, second)
	}
}

// TestHeaderResultCacheSkipRemovesHeaderTarget proves the reuse is what skips
// the rule: an entry that claims rule 913100 missed the value removes the
// User-Agent target, so the scanner pattern does not report.
func TestHeaderResultCacheSkipRemovesHeaderTarget(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	agent := "sqlmap/1.7.2"
	inspect := func() managedSignatureResult {
		spec := loadtest.Request{Name: "scanner", Method: "GET", Target: "/products?q=chair", Headers: map[string]string{"User-Agent": agent, "Accept": "text/html"}}
		request, err := loadtest.NewRequest(context.Background(), spec)
		if err != nil {
			t.Fatal(err)
		}
		result, blocked, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
		if blocked || result.Inspection != "complete" {
			t.Fatalf("scanner request did not complete: blocked=%v inspection=%q", blocked, result.Inspection)
		}
		if err := request.Body.Close(); err != nil {
			t.Fatal(err)
		}
		return result
	}
	if first := inspect(); !slices.Contains(first.RuleIDs, 913100) {
		t.Fatalf("scanner User-Agent must match 913100: %v", first.RuleIDs)
	}
	runtime.HeaderResults.store("user-agent", agent, headerVerdict{observed: runtime.HeaderRules.byHeader["user-agent"]})
	if cached := inspect(); slices.Contains(cached.RuleIDs, 913100) {
		t.Fatalf("a cached miss must remove the User-Agent target of 913100: %v", cached.RuleIDs)
	}
}

func TestHeaderResultCacheIsBounded(t *testing.T) {
	cache := newHeaderResultCache()
	for i := 0; i < headerResultMaxEntries+40; i++ {
		cache.store("user-agent", fmt.Sprintf("agent-%d", i), headerVerdict{observed: []int{913100}, matched: []int{913100}})
	}
	if got := cache.size(); got != headerResultMaxEntries {
		t.Fatalf("cache holds %d entries, want %d", got, headerResultMaxEntries)
	}
	if _, ok := cache.lookup("user-agent", "agent-0"); ok {
		t.Fatal("the least recently used entry must be evicted")
	}
	kept := fmt.Sprintf("agent-%d", headerResultMaxEntries+39)
	verdict, ok := cache.lookup("user-agent", kept)
	if !ok || !slices.Equal(verdict.matched, []int{913100}) {
		t.Fatalf("the newest entry must be cached: %v %v", verdict, ok)
	}
}

func TestHeaderResultCacheSkipsSecretHeaders(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	spec := loadtest.Request{
		Name: "secrets", Method: "GET", Target: "/products?q=chair",
		Headers: map[string]string{
			"User-Agent": "aegis-cache-probe", "Accept": "text/html",
			"Referer": "https://example.com/?token=example", "Authorization": "Bearer example",
			"Cookie": "session=example", "X-Api-Key": "example-key",
		},
	}
	request, err := loadtest.NewRequest(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	result, blocked, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
	if blocked || result.Inspection != "complete" {
		t.Fatalf("request did not complete: blocked=%v inspection=%q", blocked, result.Inspection)
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if !runtime.HeaderResults.has("user-agent", "aegis-cache-probe") {
		t.Fatal("the ordinary User-Agent value must be cached")
	}
	for _, secret := range []struct{ name, value string }{
		{"referer", "https://example.com/?token=example"},
		{"authorization", "Bearer example"},
		{"cookie", "session=example"},
		{"x-api-key", "example-key"},
	} {
		if runtime.HeaderResults.has(secret.name, secret.value) {
			t.Errorf("%s must never be cached", secret.name)
		}
	}
}

func TestHeaderResultCacheSkipsMultiValuedHeader(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	first, second := "probe-agent-one", "probe-agent-two"
	spec := loadtest.Request{
		Name: "multi-value", Method: "GET", Target: "/products?q=chair",
		Headers: map[string]string{"User-Agent": first, "Accept": "text/html"},
	}
	request, err := loadtest.NewRequest(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Add("User-Agent", second)
	result, blocked, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
	if blocked || result.Inspection != "complete" {
		t.Fatalf("request did not complete: blocked=%v inspection=%q", blocked, result.Inspection)
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{first, second, first + ", " + second, first + "," + second} {
		if runtime.HeaderResults.has("user-agent", value) {
			t.Errorf("a multi-valued header must never be cached: %q", value)
		}
	}
}

func TestHeaderResultCacheSkipsOversizedHeaderValue(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	agent := strings.Repeat("a", headerResultMaxValueBytes+1)
	spec := loadtest.Request{
		Name: "oversized", Method: "GET", Target: "/products?q=chair",
		Headers: map[string]string{"User-Agent": agent, "Accept": "text/html"},
	}
	request, err := loadtest.NewRequest(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	result, blocked, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
	if blocked || result.Inspection != "complete" {
		t.Fatalf("request did not complete: blocked=%v inspection=%q", blocked, result.Inspection)
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.HeaderResults.has("user-agent", agent) {
		t.Fatal("a value one byte over the bound must never be cached")
	}
}

func TestHeaderResultCacheNotLearnedWithExclusions(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, func(o *managedSignatureOptions) {
		o.Exclusions = []int{920330}
	})
	runPageRequest(t, a, runtime, options)
	if runtime.HeaderResults.size() != 0 {
		t.Fatalf("a policy with rule exclusions must not teach the cache, got %d entries", runtime.HeaderResults.size())
	}
}

func TestHeaderResultCacheNotLearnedWhenFlowRuleMatches(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	spec := loadtest.Request{
		Name: "dummy-connection", Method: "GET", Target: "/",
		Headers: map[string]string{"User-Agent": "probe (internal dummy connection)"},
	}
	request, err := loadtest.NewRequest(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	result, _, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("127.0.0.1"))
	if result.Inspection != "complete" {
		t.Fatalf("request did not complete: %q", result.Inspection)
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.HeaderResults.has("user-agent", "probe (internal dummy connection)") {
		t.Fatal("a transaction where a flow rule matched must not teach the cache")
	}
}

func TestHeaderResultCacheBoundedThroughRequests(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	spec := loadtest.Request{Name: "sweep", Method: "GET", Target: "/products?q=chair"}
	for i := 0; i < headerResultMaxEntries+80; i++ {
		request, err := loadtest.NewRequest(context.Background(), spec)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("User-Agent", fmt.Sprintf("agent-%d", i))
		request.Header.Set("Accept", "text/html")
		if _, blocked, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4")); blocked {
			t.Fatal("benign request blocked")
		}
		if err := request.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if size := runtime.HeaderResults.size(); size > headerResultMaxEntries {
			t.Fatalf("cache grew to %d entries, past %d", size, headerResultMaxEntries)
		}
	}
	if !runtime.HeaderResults.has("user-agent", fmt.Sprintf("agent-%d", headerResultMaxEntries+79)) {
		t.Fatal("the newest User-Agent must be cached")
	}
}

func TestHeaderResultCacheConcurrentRequests(t *testing.T) {
	a, runtime, options := newHeaderCacheRuntime(t, nil)
	spec, ok := loadtest.ByName("page_get")
	if !ok {
		t.Fatal("page_get shape missing")
	}
	done := make(chan managedSignatureResult, 16)
	for worker := 0; worker < 16; worker++ {
		go func() {
			request, err := loadtest.NewRequest(context.Background(), spec)
			if err != nil {
				done <- managedSignatureResult{}
				return
			}
			result, _, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
			if err := request.Body.Close(); err != nil {
				result.Inspection = "close failed"
			}
			done <- result
		}()
	}
	first := <-done
	for worker := 1; worker < 16; worker++ {
		got := <-done
		if !reflect.DeepEqual(first, got) {
			t.Fatalf("concurrent request differs:\nfirst %+v\nother %+v", first, got)
		}
	}
}
