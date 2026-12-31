package app

import (
	"net/http"
	"net/netip"
	"slices"
	"testing"
)

// Element texts a kept join carries keep the confirmations the main pass
// applied to them: an ordinary sentence an anchored rule scores at its start
// stays waived behind a tight join, exactly as it was when it was a value of
// the main pass, while the same sentence beside an attack does not weaken the
// attack.

var xmlCarriedTextProse = map[string]string{
	"plain sentence": `<r><a>x2</a><b>javascript: dr. smith arrived today</b></r>`,
	"property note":  `<r><a>x2</a><b>javascript: the name of a property</b></r>`,
}

func TestXMLCarriedTextsKeepProseWaiver(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"block", "observe"} {
		a, runtime, options := proseRuntime(t, mode, nil)
		for name, body := range xmlCarriedTextProse {
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/xml", body)
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if blocked {
				t.Fatalf("%s/%s: ordinary sentence refused (ids %v waived %v)", mode, name, result.RuleIDs, result.ProseWaived)
			}
			for _, id := range []int{941170, 941210} {
				if !slices.Contains(result.RuleIDs, id) {
					t.Fatalf("%s/%s: expected %d in matched rules, got %v", mode, name, id, result.RuleIDs)
				}
				if !slices.Contains(result.ProseWaived, id) {
					t.Fatalf("%s/%s: expected %d in prose waivers, got %v (ids %v)", mode, name, id, result.ProseWaived, result.RuleIDs)
				}
			}
		}
	}
}

func TestXMLCarriedTextWaiverKeepsAttackRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	body := `<r><a>x2</a><b>javascript: dr. smith arrived today</b><c>powershell x</c></r>`
	r := advisoryRequest(http.MethodPost, "/api/feed", "application/xml", body)
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked {
		t.Fatalf("sentence beside an attack was allowed (ids %v waived %v)", result.RuleIDs, result.ProseWaived)
	}
	if !slices.Contains(result.RuleIDs, 932120) {
		t.Fatalf("attack rule 932120 missing from matched rules: %v", result.RuleIDs)
	}
}
