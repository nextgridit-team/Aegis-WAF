package app

import (
	"encoding/json"
	"os"
	"testing"
)

// The recorded held-out set of the semicolon statement check (#602): complete
// SQL statements behind a semicolon beside ordinary sentences with one. The
// pack walker skips this set — it is recorded for a detection mechanism the
// pack does not own — so this file replays it through the engine in Go, the
// way statement_waiver_test.go replays the number-statements set.

// TestSemicolonStatementHeldOutSet replays the recorded set through the
// engine: every attack is refused and no benign sentence is, including the
// case whose field an operator declaration claims as SQL, with the
// declaration attached to the request the way the request pipeline attaches
// it from the application's stored declarations.
func TestSemicolonStatementHeldOutSet(t *testing.T) {
	raw, e := os.ReadFile("../../tests/efficacy/heldout/semicolon-statements/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	cases, e := decodeHeldOutCases(raw)
	if e != nil {
		t.Fatal(e)
	}
	var document struct {
		Declarations []fieldDeclaration `json:"declarations"`
	}
	if e := json.Unmarshal(raw, &document); e != nil {
		t.Fatal(e)
	}
	declarations, e := normalizeFieldDeclarations(document.Declarations)
	if e != nil {
		t.Fatal(e)
	}
	a, runtime, options := packRuntime(t)
	attacks, benign := 0, 0
	for _, testCase := range cases {
		r := heldOutRequest(t, testCase)
		waivers := effectiveDeclarationWaivers(options, declarations, r.URL.Path)
		if !waivers.empty() {
			r = r.WithContext(withDeclarationWaivers(r.Context(), waivers))
		}
		verdict := inspectHeldOutRequest(t, a, runtime, options, r)
		id := testCaseString(testCase, "id")
		if testCaseString(testCase, "expect") == "block" {
			attacks++
			if !verdict.blocked {
				t.Errorf("%s: the engine did not block the recorded attack (rules %v)", id, verdict.ruleIDs)
			}
			continue
		}
		benign++
		if verdict.blocked {
			t.Errorf("%s: a benign sentence was blocked (rules %v)", id, verdict.ruleIDs)
		}
	}
	if attacks != 107 || benign < 44 {
		t.Errorf("held-out set changed: %d attacks, %d benign", attacks, benign)
	}
}
