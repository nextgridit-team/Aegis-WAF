package app

import "testing"

// TestCommandWordContinuationInlineMarkup replays the recorded xml-joined-text
// ben-json-markup-feed request (issue #1110): the restored Unix command-word
// continuation must not read "time" inside "uptime" as a starter word that
// crosses inline markup to reach the later tag name "post" as a command.
func TestCommandWordContinuationInlineMarkup(t *testing.T) {
	a, runtime, options := packRuntime(t)
	testCase := heldOutCase(t, "xml-joined-text", "ben-json-markup-feed")
	verdict := inspectHeldOutCase(t, a, runtime, options, testCase)
	if verdict.blocked {
		t.Fatalf("ben-json-markup-feed refused by rules %v", verdict.ruleIDs)
	}
}
