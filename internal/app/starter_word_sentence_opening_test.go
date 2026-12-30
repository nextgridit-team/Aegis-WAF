package app

// A command-starting word that opens a line keeps the weight of the command
// rules when the first word of the rest is a shell command name of the rule
// set at a boundary the rule's own class reads: at white space or the end
// of the rest, or at a shell boundary character glued to it. Ordinary
// sentences with the same words keep passing.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
)

// starterWordJSONRequest builds a JSON request whose text field holds text.
func starterWordJSONRequest(t *testing.T, text string) *http.Request {
	t.Helper()
	body, e := json.Marshal(map[string]string{"text": text})
	if e != nil {
		t.Fatal(e)
	}
	request, e := http.NewRequestWithContext(context.Background(), "POST", "http://app.test/api/notes", bytes.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Content-Type", "application/json")
	return request
}

func TestEngineStarterWordSentenceOpening(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for name, text := range map[string]string{
		"shell and separator":      "Time sh&id",
		"shell and spaced word":    "Time sh& whoami",
		"watch starter":            "Watch sh&id",
		"command starter":          "Command sh&id",
		"on a new line":            "x\nTime sh&id",
		"upper-case name":          "Time SH&id",
		"starter behind a newline": "hello\nWatch sh&id",
	} {
		t.Run(name, func(t *testing.T) {
			requireStarterWordCommandsBlocked(t, a, runtime, options, starterWordFormRequest(text))
		})
	}
	t.Run("json value", func(t *testing.T) {
		requireStarterWordCommandsBlocked(t, a, runtime, options, starterWordJSONRequest(t, "Time sh&id"))
	})
	for name, text := range map[string]string{
		"time flies":        "Time flies when you work here",
		"watch prose":       "Watch the team grow with us",
		"separator later":   "Time will come; visit us soon",
		"ampersand later":   "Command your day & own it",
		"ampersand in word": "Time R&D reviews are weekly",
		"time off":          "Time off in lieu, tools provided",
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked, _ := a.inspectManaged(runtime, options, starterWordFormRequest(text), netip.MustParseAddr("203.0.113.4"))
			if blocked {
				t.Fatalf("ordinary sentence refused: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
			}
		})
	}
}

// TestStarterWordNameAheadReading covers how the first word of the rest is
// read behind a command-starting word that opens a line: the word is set
// aside only where the rest positively reads as the rest of a sentence,
// so a rest without a word, or a next word that ends at a character of
// the rule's own boundary class before its end, keeps the weight, whatever
// case the line is written in.
func TestStarterWordNameAheadReading(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		word string
		rest string
		want bool
	}{
		{"Time", " sh;id", true},
		{"Time", " sh; id", true},
		{"Time", " sh:", true},
		{"Time", " sh=x", true},
		{"Time", " sh?x", true},
		{"Time", " sh/x", true},
		{"Time", " sh@x", true},
		{"Time", " sh&x", true},
		{"Time", " sh<x", true},
		{"Time", " SH;id", true},
		{"Time", ` "sh;x`, true},
		{"Time", " sh", true},
		{"Time", " sh more", true},
		{"Time", " at the depot", true},
		{"Time", " will come; visit us", false},
		// The weight is kept when a shell boundary character is glued to the
		// first word, also when the word before it is not a command name: the
		// rest does not read as sentence continuation then. Prose of this
		// shape is pinned at the engine level, where no rule reads it.
		{"Time", " R&D reviews", true},
		{"Time", " sh'x", true},
		{"Time", " sh.x", false},
		{"Watch", " the team grow", false},
		{"Command", " your day & own it", false},
		{"Find", " sh;id", false},
		// A rest without a word keeps the weight: the next word then
		// stands behind a line break.
		{"Time", "", true},
	} {
		if got := sentenceStarterNameAhead(set.Files, c.word, c.rest); got != c.want {
			t.Errorf("sentenceStarterNameAhead(%q, %q) = %v, want %v", c.word, c.rest, got, c.want)
		}
	}
}
