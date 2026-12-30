package app

// The sentence confirmation behind a command-starting word that opens a
// line (time, watch, command, spelled with a capital first letter) keeps
// the weight of the command rules unless the text after the word
// positively reads as the rest of a sentence: the next word must stand on
// the word's own line, must be one whole word of the rule's own name
// class, and must not be a shell command name of the rule set's weighted
// lists. Ordinary sentences with the same words, on one line and over two
// lines, keep passing.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// starterWordLineJSONRequest builds a JSON request whose text field holds
// text.
func starterWordLineJSONRequest(t *testing.T, text string) *http.Request {
	t.Helper()
	body, e := json.Marshal(map[string]string{"text": text})
	if e != nil {
		t.Fatal(e)
	}
	request, e := http.NewRequestWithContext(context.Background(), "POST", "http://app.test/api/notes", strings.NewReader(string(body)))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Content-Type", "application/json")
	return request
}

// TestEngineStarterWordSentenceRest covers the command rules' weight
// behind a line-opening command-starting word for every starter word, in
// the three case spellings, with every gap between the word and the
// command name and every boundary character behind the name, against a
// two-letter and a longer command name.
func TestEngineStarterWordSentenceRest(t *testing.T) {
	a, runtime, options := packRuntime(t)
	starters := []string{"command", "env", "eval", "time", "watch"}
	spellings := func(starter string) []string {
		return []string{strings.ToUpper(starter[:1]) + starter[1:], starter, strings.ToUpper(starter)}
	}
	gaps := []string{" ", "\t", "\n", "\r\n", " \t\n", "\n\n"}
	var boundaries []string
	for c := '!'; c <= '~'; c++ {
		if !starterWordCommandNameByte(byte(c)) {
			boundaries = append(boundaries, string(c))
		}
	}
	boundaries = append(boundaries, "²")
	for _, starter := range starters {
		for _, spelling := range spellings(starter) {
			for _, gap := range gaps {
				for _, name := range []string{"sh", "whoami"} {
					for _, boundary := range boundaries {
						text := spelling + gap + name + boundary + "id"
						requireStarterWordCommandsBlocked(t, a, runtime, options, starterWordFormRequest(text))
					}
				}
			}
		}
	}
	// The name standing on its own behind the word, at the end of the
	// value, keeps the weight too.
	for _, text := range []string{"Time\nsh", "Watch\nwhoami", "Command cat"} {
		requireStarterWordCommandsBlocked(t, a, runtime, options, starterWordFormRequest(text))
	}
	// A gap spelled through a JSON escape or a form escape is the same
	// gap once the body is read.
	for _, text := range []string{"Time\nsh;id", "Time\tsh;id", "Time\r\nsh;id", "Time sh;id"} {
		requireStarterWordCommandsBlocked(t, a, runtime, options, starterWordLineJSONRequest(t, text))
	}
	requireStarterWordCommandsBlocked(t, a, runtime, options, formURLEncodedRequest("note=x&text=Time%0Ash%3Bid"))

	// Ordinary sentences with the same words keep passing, on one line and
	// over two lines.
	for name, text := range map[string]string{
		"time flies":           "Time flies when you work here",
		"time off":             "Time off in lieu, tools provided",
		"read-only name":       "Time look at the plan, free tools provided.",
		"watch prose":          "Watch the team grow with us",
		"ampersand in word":    "Time R&D reviews are weekly",
		"separator later":      "Time will come; visit us soon",
		"ampersand later":      "Command your day & own it",
		"two lines to go":      "Time\nto go",
		"two lines flies":      "Time\nfly away home",
		"two lines watch":      "Watch\nthe team grow",
		"two lines command":    "Command\nyour day now",
		"two lines quote word": "Time\n\"we\" reviewed the rota",
		"quoted ordinary word": "It was time \"we\" reviewed the rota",
		"quoted phrase":        "Every time \"later\" was the answer, we adapted",
		"time behind a clause": "We had lunch; time off would help",
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked, _ := a.inspectManaged(runtime, options, starterWordFormRequest(text), netip.MustParseAddr("203.0.113.4"))
			if blocked {
				t.Fatalf("ordinary sentence refused: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
			}
		})
	}
	t.Run("two lines json", func(t *testing.T) {
		result, blocked, _ := a.inspectManaged(runtime, options, starterWordLineJSONRequest(t, "Time\nto go"), netip.MustParseAddr("203.0.113.4"))
		if blocked {
			t.Fatalf("ordinary sentence refused: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
		}
	})
}

// TestStarterWordRestReading covers how the first word of the rest is read
// behind a command-starting word that opens a line: the word is set aside
// only where the rest of the line positively reads as the rest of a
// sentence, whatever case the line is written in.
func TestStarterWordRestReading(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		word string
		rest string
		want bool
	}{
		{"Time", "", true},
		{"Time", " ", true},
		{"Time", "\t", true},
		{"Time", "  \t  ", true},
		{"Time", " sh", true},
		{"Time", " sh more", true},
		{"Time", " SH;id", true},
		{"Time", " sh;id", true},
		{"Time", " sh; id", true},
		{"Time", " sh:", true},
		{"Time", " sh=x", true},
		{"Time", " sh?x", true},
		{"Time", " sh/x", true},
		{"Time", " sh@x", true},
		{"Time", " sh&x", true},
		{"Time", " sh<x", true},
		{"Time", " sh'x", true},
		{"Time", ` "sh"x`, true},
		{"Time", ` "sh`, true},
		{"Time", ` 'sh'`, true},
		{"Time", " 'sh'x", true},
		{"Time", " sh,id", true},
		{"Time", " sh(id", true},
		{"Time", " sh{id", true},
		{"Time", " sh%x", true},
		{"Time", " sh²id", true},
		{"Time", " at the depot", true},
		{"Time", " as a healer", true},
		{"Time", " fly away home", false},
		{"Time", " to go", false},
		{"Time", " will come; visit us", false},
		{"Time", " R&D reviews", true},
		{"Time", " sh.x", false},
		{"Time", " shx", false},
		{"Watch", " the team grow", false},
		{"Watch", "", true},
		{"Command", " your day & own it", false},
		{"Command", "", true},
		{"Env", " sh;id", true},
		{"Eval", "", true},
		{"Find", " sh;id", false},
		{"Find", "", false},
	} {
		if got := sentenceStarterNameAhead(set.Files, c.word, c.rest); got != c.want {
			t.Errorf("sentenceStarterNameAhead(%q, %q) = %v, want %v", c.word, c.rest, got, c.want)
		}
	}
}

// TestStarterWordNameClassShared pins that the name-class bytes and the
// rule's own boundary class are one shared definition: the predicate reads
// exactly the characters starterWordCommandNameClass holds, from which
// starterWordCommandSuffix is built.
func TestStarterWordNameClassShared(t *testing.T) {
	class := regexp.MustCompile("[^" + starterWordCommandNameClass + "]")
	for c := 0; c < 256; c++ {
		boundary := class.MatchString(string(rune(c)))
		if boundary == starterWordCommandNameByte(byte(c)) {
			t.Fatalf("byte %d: class reads a boundary %v but the name-class predicate reads a name byte %v", c, boundary, starterWordCommandNameByte(byte(c)))
		}
	}
	for _, c := range "-a-zA-Z0-9_." {
		if !starterWordCommandNameByte(byte(c)) {
			t.Fatalf("name class member %q is not read as a name byte", c)
		}
	}
}
