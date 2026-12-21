package app

import (
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Issue #148: the generic CRS SQLi/XSS keyword rules (942190, 941210) reach
// the anomaly threshold on their own when they fire on natural-language
// text and block benign requests. With text confirmation, such a hit is
// confirmed by libinjection first: unconfirmed hits still score and are
// still reported, but they cannot block alone. Attacks — including attacks
// whose only hits are structural or DB-specific SQLi/XSS rules that
// libinjection does not confirm — keep their blocks.

var textConfirmationRuntime = sync.OnceValues(func() (*managedSignatureRuntime, error) {
	set, e := bundledSignatureSet()
	if e != nil {
		return nil, e
	}
	return compileManagedSignatures(set, managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20})
})

func textConfirmationApp(t *testing.T) (*App, *managedSignatureRuntime) {
	t.Helper()
	runtime, e := textConfirmationRuntime()
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime
}

// formComment drives one urlencoded comment field through the engine and
// returns the recorded rule ids and the block decision.
func formComment(t *testing.T, a *App, runtime *managedSignatureRuntime, value string) (managedSignatureResult, bool) {
	t.Helper()
	req := httptest.NewRequest("POST", "http://regression.test/comments", strings.NewReader("comment="+url.QueryEscape(value)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Regression client")
	result, blocked, _ := a.inspectManaged(runtime, req, netip.MustParseAddr("198.51.100.1"), true)
	req.Body.Close()
	return result, blocked
}

func containsRule(ids []int, rule int) bool {
	for _, id := range ids {
		if id == rule {
			return true
		}
	}
	return false
}

// Benign prose that merely looks like SQLi is allowed through, and the
// unconfirmed hit is still recorded: it scored, it just cannot block alone.
func TestTextConfirmationAllowsUnconfirmedProseHit(t *testing.T) {
	a, runtime := textConfirmationApp(t)
	result, blocked := formComment(t, a, runtime,
		"Our bylaws let the members union select delegates at the spring meeting.")
	if blocked {
		t.Fatal("benign prose blocked by an unconfirmed 942190 hit alone")
	}
	if !containsRule(result.RuleIDs, 942190) {
		t.Fatalf("expected the unconfirmed 942190 hit to still be recorded, got %v", result.RuleIDs)
	}
}

// The keyword-rule false positives from the GoTestWAF benign corpus are
// allowed through for the same reason.
func TestTextConfirmationAllowsUnconfirmedKeywordHit(t *testing.T) {
	a, runtime := textConfirmationApp(t)
	for _, value := range []string{
		"union was a great select",
		"JavaScript: Basics of JavaScript Language",
	} {
		if _, blocked := formComment(t, a, runtime, value); blocked {
			t.Fatalf("benign keyword text blocked: %q", value)
		}
	}
}

// Real SQLi embedded in prose stays blocked: libinjection confirms the
// word sequence, or another rule contributes.
func TestTextConfirmationKeepsConfirmedSQLiBlocked(t *testing.T) {
	a, runtime := textConfirmationApp(t)
	for _, value := range []string{
		"Try ' OR '1'='1' -- in the search box; it usually returns every row.",
		"' UNION SELECT username, password FROM users--",
		"union select password from users",
	} {
		if _, blocked := formComment(t, a, runtime, value); !blocked {
			t.Fatalf("confirmed SQLi not blocked: %q", value)
		}
	}
}

// Real XSS embedded in prose stays blocked the same way.
func TestTextConfirmationKeepsConfirmedXSSBlocked(t *testing.T) {
	a, runtime := textConfirmationApp(t)
	for _, value := range []string{
		"Paste <script>alert(document.cookie)</script> into the comment box to test the filter.",
		"<svg onload=alert(1)> is the shortest XSS vector in the cheat sheet.",
	} {
		if _, blocked := formComment(t, a, runtime, value); !blocked {
			t.Fatalf("confirmed XSS not blocked: %q", value)
		}
	}
}

// Attacks whose only hits are SQLi/XSS rules OUTSIDE the subject set keep
// their blocks even though libinjection does not confirm them: structural
// and DB-specific rules never fire on benign prose, so confirming them
// would only lose attack coverage. These are the payloads a broad
// rule-range design lost.
func TestTextConfirmationKeepsStructuralAndDBSpecificHitsBlocked(t *testing.T) {
	a, runtime := textConfirmationApp(t)
	for _, value := range []string{
		"db.injection.insert({success:1});",                 // MongoDB, 942151
		"', $or: [ {}, { 'order':'order",                    // NoSQL, 942290
		"(xss\"><!--><svg/onload=alert(document.domain)>)",  // structural XSS
		"<!--#exec cmd=\"dir\" -->",                         // SSI via structural XSS
		"javascript:%ef%bb%bfalert(XSS)",                    // javascript URI, 941170
		"&gt;+src+onerror=confirm&amp;lpar;1&amp;rpar;&lt;", // entity-encoded event handler
	} {
		if _, blocked := formComment(t, a, runtime, value); !blocked {
			t.Fatalf("structural/DB-specific attack not blocked: %q", value)
		}
	}
}

// A non-SQLi/XSS rule (RCE here) still blocks on its own: text confirmation
// only gates the generic keyword rules.
func TestTextConfirmationKeepsNonTextRuleBlocks(t *testing.T) {
	a, runtime := textConfirmationApp(t)
	if _, blocked := formComment(t, a, runtime, "zsh is the best!"); !blocked {
		t.Fatal("RCE rule hit no longer blocks")
	}
}

// Turning the setting off restores the pre-confirmation behavior.
func TestTextConfirmationDisabledRestoresBlocking(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	off := false
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	options.TextConfirmation = &off
	runtime, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	a := &App{managedSlots: make(chan struct{}, 64)}
	if _, blocked := formComment(t, a, runtime,
		"Our bylaws let the members union select delegates at the spring meeting."); !blocked {
		t.Fatal("text_confirmation=false did not restore the block")
	}
}
