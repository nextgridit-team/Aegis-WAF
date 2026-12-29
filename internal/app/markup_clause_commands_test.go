package app

import (
	"os"
	"testing"
)

// TestMarkupClauseCommandHeldOutCases replays the recorded held-out set of
// the markup clause command class: every attack is blocked, and every
// ordinary sentence is allowed or listed with a reason in the set's
// refused-legit list, which then must still hold.
func TestMarkupClauseCommandHeldOutCases(t *testing.T) {
	t.Parallel()
	raw, e := os.ReadFile("../../tests/efficacy/heldout/markup-clause-commands/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	cases, e := decodeHeldOutCases(raw)
	if e != nil {
		t.Fatal(e)
	}
	refusals, e := heldOutRefusals("markup-clause-commands")
	if e != nil {
		t.Fatal(e)
	}
	a, runtime, options := packRuntime(t)
	attacks, benign := 0, 0
	for _, testCase := range cases {
		id := testCaseString(testCase, "id")
		verdict := inspectHeldOutCase(t, a, runtime, options, testCase)
		switch testCaseString(testCase, "expect") {
		case "block":
			attacks++
			if !verdict.blocked {
				t.Errorf("%s: the engine did not block the recorded attack (rules %v)", id, verdict.ruleIDs)
			}
		case "allow":
			benign++
			_, known := refusals[id]
			switch {
			case verdict.blocked && !known:
				t.Errorf("%s: ordinary sentence refused (rules %v) and not listed in refused-legit.json", id, verdict.ruleIDs)
			case !verdict.blocked && known:
				t.Errorf("%s: listed in refused-legit.json but allowed now; remove the entry", id)
			}
		}
	}
	if attacks != 5 || benign != 5 {
		t.Fatalf("markup clause command set changed shape: %d attacks, %d benigns", attacks, benign)
	}
	if len(refusals) > benign {
		t.Errorf("refused-legit.json lists %d cases but the set records %d ordinary sentences", len(refusals), benign)
	}
}
