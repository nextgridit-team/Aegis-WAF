package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestIsProse(t *testing.T) {
	for value, want := range map[string]bool{
		"select the union plan for your team":      true,
		"Meeting at 10: bring two chairs, thanks!": true,
		"word":                               false, // a single token is not prose
		"2 union select password from users": false, // libinjection: SQLi
		"x' union select 1":                  false, // quote
		"javascript:alert(1)":                false, // brackets
		"a <b> tag":                          false, // markup
		"name; drop table t":                 false, // statement separator
		"1=1 or 2=2":                         false, // operator
		strings.Repeat("words and ", 500) + "end": false, // over the size bound
	} {
		if got := isProse(value); got != want {
			t.Errorf("isProse(%q) = %v, want %v", value, got, want)
		}
	}
}

func proseRuntime(t testing.TB, mode string, mutate func(*managedSignatureOptions)) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: mode, BodyLimit: 1 << 20}
	if mutate != nil {
		mutate(&options)
	}
	runtime, validated, e := testRuntimeFor(set, options, nil)
	if e != nil {
		t.Fatal(e)
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, validated
}

func proseRequest(method, target, form string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://app.test"+target, strings.NewReader(form))
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	if form != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return r
}

// The sentence CRS 942190 scores as SQLi (union ... select) in plain words.
const proseSentence = "the union select a great new logo"

func TestProseConfirmationLetsPlainSentencesThrough(t *testing.T) {
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if offOptions.ProseConfirmation != "off" {
		t.Fatal("prose confirmation validated while off")
	}
	r := proseRequest("GET", "/s?q="+url.QueryEscape(proseSentence), "")
	if _, blocked, _ := off.inspectManaged(offRuntime, offOptions, r, netip.MustParseAddr("203.0.113.4")); !blocked {
		t.Fatal("precondition: CRS alone blocks the sentence")
	}
	a, runtime, options := proseRuntime(t, "block", nil)
	if options.ProseConfirmation != "on" || !runtime.HasBlockingRule {
		t.Fatal("prose confirmation must default to on")
	}
	for name, r := range map[string]*http.Request{
		"query":         proseRequest("GET", "/s?q="+url.QueryEscape(proseSentence), ""),
		"form":          proseRequest("POST", "/s", "q="+url.QueryEscape(proseSentence)),
		"two values":    proseRequest("GET", "/s?a="+url.QueryEscape(proseSentence)+"&b="+url.QueryEscape(proseSentence), ""),
		"one key twice": proseRequest("GET", "/s?a="+url.QueryEscape(proseSentence)+"&a="+url.QueryEscape("union members select a chair"), ""),
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if blocked {
				t.Fatalf("plain sentence blocked: %d %+v", status, result)
			}
			if len(result.ProseWaived) == 0 || !slices.Contains(result.RuleIDs, result.ProseWaived[0]) {
				t.Fatalf("unconfirmed hit must stay logged and be named as waived: %+v", result)
			}
			if slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Fatalf("949110 reported for a request below the threshold: %+v", result)
			}
		})
	}
}

func TestProseConfirmationKeepsAttacksBlocked(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for _, target := range []string{
		"/s?id=" + url.QueryEscape("2 union select password from users"),
		"/s?id=" + url.QueryEscape("x' union select name, pass from staff-- -"),
		"/s?q=" + url.QueryEscape("<script>alert(document.cookie)</script>"),
		"/s?next=" + url.QueryEscape("javascript:alert(document.domain)"),
		"/s?q=" + url.QueryEscape("; cat /etc/passwd"),
		"/s?f=" + url.QueryEscape("../../../../etc/passwd"),
		// A prose value does not dilute a real hit in another argument.
		"/s?q=" + url.QueryEscape(proseSentence) + "&r=" + url.QueryEscape("<img src=x onerror=alert(1)>"),
	} {
		result, blocked, status := a.inspectManaged(runtime, options, proseRequest("GET", target, ""), netip.MustParseAddr("203.0.113.4"))
		if !blocked || status != http.StatusForbidden {
			t.Errorf("%s: attack passed: %v %d %+v", target, blocked, status, result)
		}
		if !slices.Contains(result.RuleIDs, proseBlockingRule) {
			t.Errorf("%s: block lost its 949110 attribution: %+v", target, result)
		}
	}
	// Prose outside request arguments (here a cookie) is never waived: the
	// decision equals the one with prose confirmation off.
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	cookie := func() *http.Request {
		r := proseRequest("GET", "/s", "")
		r.Header.Set("Cookie", "note="+url.QueryEscape(proseSentence))
		return r
	}
	_, offBlocked, _ := off.inspectManaged(offRuntime, offOptions, cookie(), netip.MustParseAddr("203.0.113.4"))
	result, onBlocked, _ := a.inspectManaged(runtime, options, cookie(), netip.MustParseAddr("203.0.113.4"))
	if onBlocked != offBlocked || len(result.ProseWaived) > 0 {
		t.Errorf("non-argument value changed the decision: on=%v off=%v %+v", onBlocked, offBlocked, result)
	}
}

func TestProseConfirmationObserveAndExclusions(t *testing.T) {
	observer, observeRuntime, observeOptions := proseRuntime(t, "observe", nil)
	result, blocked, _ := observer.inspectManaged(observeRuntime, observeOptions, proseRequest("GET", "/s?q="+url.QueryEscape(proseSentence), ""), netip.MustParseAddr("203.0.113.4"))
	if blocked || len(result.ProseWaived) == 0 || slices.Contains(result.RuleIDs, proseBlockingRule) {
		t.Fatalf("observe must report the waiver without a would-block: %v %+v", blocked, result)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", ProseConfirmation: "sometimes"}); e == nil {
		t.Fatal("invalid prose confirmation value accepted")
	}
	// Excluding 949110 itself still compiles (the update runs before removal)
	// and leaves no blocking evaluation, as before this change.
	if _, runtime, _ := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.Exclusions = []int{proseBlockingRule} }); runtime == nil {
		t.Fatal("runtime with 949110 excluded did not compile")
	}
}

// With both layers on, a waived prose argument must not let an encoded attack
// in another argument through: the decode pass runs after the prose decision.
func TestProseConfirmationWithDecodeInspection(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	if options.ProseConfirmation != "on" || !runtime.HasBlockingRule || runtime.DecodeWAF == nil {
		t.Fatal("both layers must default to on")
	}
	ip := netip.MustParseAddr("203.0.113.4")
	if result, blocked, _ := a.inspectManaged(runtime, options, proseRequest("GET", "/s?q="+url.QueryEscape(proseSentence), ""), ip); blocked || len(result.Decoded) != 0 {
		t.Fatalf("plain prose blocked with decode inspection on: %v %+v", blocked, result)
	}
	target := "/s?q=" + url.QueryEscape(proseSentence) + "&t=" + url.QueryEscape(b64(`1' UNION SELECT login, secret FROM staff-- -`))
	result, blocked, status := a.inspectManaged(runtime, options, proseRequest("GET", target, ""), ip)
	if !blocked || status != http.StatusForbidden {
		t.Fatalf("encoded SQLi next to prose passed: %v %d %+v", blocked, status, result)
	}
	if len(result.Decoded) == 0 || result.Decoded[0].Field != "ARGS:t" || len(result.ProseWaived) == 0 {
		t.Fatalf("evidence must name the decoded field and the prose waiver: %+v", result)
	}
}

func BenchmarkProseConfirmation(b *testing.B) {
	for _, mode := range []string{"on", "off"} {
		b.Run("prose="+mode, func(b *testing.B) {
			a, runtime, options := proseRuntime(b, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = mode })
			target := "/s?q=" + url.QueryEscape("office chair with arm rests") + "&page=2&sort=price_asc"
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a.inspectManaged(runtime, options, proseRequest("GET", target, ""), netip.MustParseAddr("203.0.113.4"))
			}
		})
	}
}
