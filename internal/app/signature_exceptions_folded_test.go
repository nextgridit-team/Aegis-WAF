package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// foldedExclusionOptions compiles the bundled set at paranoia level 2 with the
// given scoped exclusions. Coraza files an argument under the name a PHP
// application folds it to (".method" and "_method\x00x" both fold to
// "_method"; a leading space is dropped, so " method" folds to "method"), and
// 920650 selects the named argument ARGS:_method, so an exclusion naming the
// literal spelling must apply to that spelling only.
func foldedExclusionOptions(t testing.TB, exclusions []signatureException) (*managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 2, Threshold: 5, BodyLimit: 1 << 20, ScopedExclusions: exclusions}
	runtime, validated, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	})
	return runtime, validated
}

// methodOverrideExclusion names the literal argument _method for rule 920650.
func methodOverrideExclusion() []signatureException {
	return []signatureException{{RuleIDs: []int{920650}, Parameters: []string{"_method"}}}
}

// A scoped exclusion naming a parameter must not exempt an argument sent
// under another spelling that folds to the same name (issue #530). Coraza's
// per-transaction target removal filters matched data by key comparison, and a
// rule selecting a named argument (ARGS:_method here) reports the literal
// entry and a folded alias under the same key.
func TestScopedExclusionDoesNotExemptFoldedNamedArgument(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("198.51.100.7")
	plain, plainOptions := foldedExclusionOptions(t, nil)
	for _, probe := range []struct {
		name string
		r    *http.Request
	}{
		{"literal query", proseRequest("POST", "/s?_method=GET", "")},
		{"folded query", proseRequest("POST", "/s?.method=GET", "")},
		{"literal form", proseRequest("POST", "/s", "_method=GET")},
		{"folded form", proseRequest("POST", "/s", ".method=GET")},
	} {
		if result, blocked, _ := (&App{managedSlots: make(chan struct{}, 4)}).inspectManaged(plain, plainOptions, probe.r, ip); !blocked || !methodOverrideReported(result) {
			t.Fatalf("%s: precondition failed — 920650 must fire without an exclusion: %v %+v", probe.name, blocked, result.RuleIDs)
		}
	}
	scoped, scopedOptions := foldedExclusionOptions(t, methodOverrideExclusion())
	for _, probe := range []struct {
		name    string
		r       *http.Request
		blocked bool
	}{
		{"literal query", proseRequest("POST", "/s?_method=GET", ""), false},
		{"folded query", proseRequest("POST", "/s?.method=GET", ""), true},
		{"literal form", proseRequest("POST", "/s", "_method=GET"), false},
		{"folded form", proseRequest("POST", "/s", ".method=GET"), true},
		// A request that carries the literal name besides a folded spelling is
		// ambiguous: the exclusion stops applying rather than widen.
		{"mixed form", proseRequest("POST", "/s", "_method=PUT&.method=GET"), true},
		{"literal query folded form", proseRequest("POST", "/s?_method=PUT", ".method=GET"), true},
	} {
		t.Run(probe.name, func(t *testing.T) {
			result, blocked, _ := (&App{managedSlots: make(chan struct{}, 4)}).inspectManaged(scoped, scopedOptions, probe.r, ip)
			if blocked != probe.blocked {
				t.Fatalf("blocked=%v want=%v rules=%v", blocked, probe.blocked, result.RuleIDs)
			}
			if probe.blocked != methodOverrideReported(result) {
				t.Fatalf("rule 920650 reported=%v want=%v (rules=%v)", methodOverrideReported(result), probe.blocked, result.RuleIDs)
			}
		})
	}
}

// methodOverrideReported reports whether rule 920650 fired in a result.
func methodOverrideReported(result managedSignatureResult) bool {
	return slices.Contains(result.RuleIDs, 920650)
}

// forwardingUpstream answers every request with "forwarded" and checks the
// body it received against wantBody when one is given.
func forwardingUpstream(t *testing.T, wantBody string) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, e := io.ReadAll(r.Body)
		if e != nil {
			t.Error(e)
			return
		}
		if wantBody != "" && string(body) != wantBody {
			t.Errorf("upstream received %q, want %q", body, wantBody)
		}
		if _, e = w.Write([]byte("forwarded")); e != nil {
			t.Error(e)
		}
	}))
	t.Cleanup(up.Close)
	return up
}

// The re-inspection a folded body spelling triggers must forward the request
// body once and release the inspection slot: a pass that read the body again
// would deliver it twice or leak the reservation. The folded spelling fires
// 920650, and the threshold allows the request, so the re-inspection ran.
func TestFoldedExclusionReinspectionForwardsBodyOnce(t *testing.T) {
	t.Parallel()
	payload := ".method=get"
	up := forwardingUpstream(t, payload)
	a := managedReleaseFixture(t, up.URL, managedSignatureOptions{Mode: "block", Paranoia: 2, Threshold: 100, ScopedExclusions: methodOverrideExclusion()})
	for request := 1; request <= 2; request++ {
		response, event := managedReleasePost(t, a, payload)
		if response.Code != 200 || response.Body.String() != "forwarded" {
			t.Fatalf("request %d forwarded incorrectly: %d %s", request, response.Code, response.Body.String())
		}
		if event.managed.Inspection != "complete" {
			t.Fatalf("request %d inspection %s", request, event.managed.Inspection)
		}
		if !methodOverrideReported(event.managed) {
			t.Fatalf("request %d: the declined exclusion did not let 920650 inspect: %v", request, event.managed.RuleIDs)
		}
		if len(a.managedSlots) != 0 {
			t.Fatalf("request %d leaked an inspection reservation", request)
		}
	}
}

// The body-conflict re-inspection must not lose the decision of the rules the
// exclusion named: with the folded spelling the rules inspect the literal
// argument too, and the request blocks on the rule the exclusion was meant to
// narrow.
func TestFoldedExclusionBlocksAmbiguousBody(t *testing.T) {
	t.Parallel()
	up := forwardingUpstream(t, "")
	a := managedReleaseFixture(t, up.URL, managedSignatureOptions{Mode: "block", Paranoia: 2, Threshold: 5, ScopedExclusions: methodOverrideExclusion()})
	response, event := managedReleasePost(t, a, "_method=GET&.method=GET")
	if response.Code != http.StatusForbidden {
		t.Fatalf("ambiguous folded form was not blocked: %d %s", response.Code, response.Body.String())
	}
	if !methodOverrideReported(event.managed) {
		t.Fatalf("920650 not reported: %v", event.managed.RuleIDs)
	}
	if len(a.managedSlots) != 0 {
		t.Fatal("blocked request leaked an inspection reservation")
	}
}

// A re-inspected request whose body ran past the body limit keeps the partial
// inspection marker, inspects the truncated prefix, and forwards the whole
// body once.
func TestFoldedExclusionReinspectionKeepsPartialMarker(t *testing.T) {
	t.Parallel()
	payload := ".method=get&pad=" + strings.Repeat("a", 5000)
	up := forwardingUpstream(t, payload)
	a := managedReleaseFixture(t, up.URL, managedSignatureOptions{Mode: "block", Paranoia: 2, Threshold: 100, BodyLimit: 4096, BodyLimitAction: "process_partial", ScopedExclusions: methodOverrideExclusion()})
	response, event := managedReleasePost(t, a, payload)
	if response.Code != 200 || response.Body.String() != "forwarded" {
		t.Fatalf("partial body forwarded incorrectly: %d %s", response.Code, response.Body.String())
	}
	if event.managed.Inspection != "partial" {
		t.Fatalf("inspection %q, want partial", event.managed.Inspection)
	}
	if !methodOverrideReported(event.managed) {
		t.Fatalf("declined exclusion did not let 920650 inspect: %v", event.managed.RuleIDs)
	}
	if len(a.managedSlots) != 0 {
		t.Fatal("partial request leaked an inspection reservation")
	}
}

// Two exclusions naming the same parameter for different rules both apply:
// the parameter is removed as a target from each exclusion's own rules.
func TestParameterExclusionAppliesToEveryNamedRule(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("198.51.100.7")
	attack := url.QueryEscape("1' OR '1'='1' --")
	plain, plainOptions := foldedExclusionOptions(t, nil)
	probe := proseRequest("POST", "/s?_method="+attack, "")
	result, blocked, _ := (&App{managedSlots: make(chan struct{}, 4)}).inspectManaged(plain, plainOptions, probe, ip)
	if !blocked {
		t.Fatal("precondition: the attack must block without exclusions")
	}
	ids := make([]int, 0, len(result.RuleIDs))
	for _, id := range result.RuleIDs {
		if id >= 910000 && id < 949000 {
			ids = append(ids, id)
		}
	}
	exclusions := []signatureException{
		{RuleIDs: []int{920650}, Parameters: []string{"_method"}},
		{RuleIDs: ids, Parameters: []string{"_method"}},
	}
	runtime, options := foldedExclusionOptions(t, exclusions)
	for _, probe := range []struct {
		name    string
		r       *http.Request
		blocked bool
	}{
		{"literal query", proseRequest("POST", "/s?_method="+attack, ""), false},
		{"literal form", proseRequest("POST", "/s", "_method="+attack), false},
		{"folded query", proseRequest("POST", "/s?.method="+attack, ""), true},
		{"folded form", proseRequest("POST", "/s", ".method="+attack), true},
	} {
		t.Run(probe.name, func(t *testing.T) {
			result, blocked, _ := (&App{managedSlots: make(chan struct{}, 4)}).inspectManaged(runtime, options, probe.r, ip)
			if blocked != probe.blocked {
				t.Fatalf("blocked=%v want=%v rules=%v", blocked, probe.blocked, result.RuleIDs)
			}
		})
	}
}
