package app

import (
	"net/url"
	"testing"
)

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

// TestCommandWordContinuationInlineMarkupCommands checks that the restored
// continuation still reaches a command word in the text between inline
// markup tags, for the four placements across the starter-word rules.
func TestCommandWordContinuationInlineMarkupCommands(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"<b>time</b> whoami",
		"time <b>whoami</b>",
		"time<b>whoami</b>",
		"<i>time</i><b>whoami</b>",
		"<b>command</b> whoami",
	} {
		body := "note=x&text=" + url.QueryEscape(value)
		requireStarterWordCommandsBlocked(t, a, runtime, options, formURLEncodedRequest(body))
	}
}

// TestCommandWordContinuationBracketRunCommands checks that the restored
// continuation still reaches a command word after an inline bracket run that
// ends at white space or a shell separator.
func TestCommandWordContinuationBracketRunCommands(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"time <x whoami",
		"time <<x whoami",
		"time <x.y whoami",
		"command <x cat passwd",
		"watch <x cat passwd",
		"time <x; whoami",
		"time <x;whoami",
	} {
		body := "note=x&text=" + url.QueryEscape(value)
		requireStarterWordCommandsBlocked(t, a, runtime, options, formURLEncodedRequest(body))
	}
}
