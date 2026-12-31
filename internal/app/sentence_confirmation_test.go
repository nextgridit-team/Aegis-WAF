package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func bundledUnixCommands(tb testing.TB) (signatureSet, func(string) bool, func(...string) bool) {
	tb.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		tb.Fatal(e)
	}
	pattern := unixCommandPatterns(set)[unixCommandRule]
	if pattern == nil {
		tb.Fatal("the pattern of 932235 was not found in the rule set")
	}
	return set, pattern.MatchString, func(values ...string) bool { return onlySentencesFor(unixCommandRule, pattern, set.Files, values) }
}

func TestSentences(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range []string{
		"Hi\nLook at this", "Look at this\nFind it", "Hi\r\nInstall the app", "Hi\n \tMake tea", "Hi\nFile\nBye", "Hi\nDone, thanks", "Hi\nPost (by air)",
		"Hi\nRoute 66 is closed", "Hi\nMail \"Sam\" today", "Hi\nJoin über uns", "<p>Hi</p>\nMake tea</p>", "Hi\nLook at example.com/shop and/or call",
		"Hi\nLook - there", "This time find a way", "Time look at it\nBye", "What time mail it?", "Overtime find a day", "(The time find a way)",
	} {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if !sentences(value) {
			t.Errorf("not a sentence: %q", value)
		}
	}
	if sentences() || !sentences("a", "Hi\nLook at this") || sentences("Hi\nLook at this", "a\nlook at this") {
		t.Error("every value must be checked")
	}
}

func TestCommandsAreNotSentences(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range []string{
		"Hi\nlook at this", "Hi\nLook at this\nfind / -name a", "Hi\nLook at this; find a", "Hi; Find the file", "Hi && Find the file", "Hi\nSudo find a", "Hi\nBash the door",
		// Parts of a command in the line.
		"Hi\nFind / a", "Hi\nFind a /etc", "Hi\nFind a ~/x", "Hi\nFind a ../x", "Hi\nFind a -name", "Hi\nFind a --name", "Hi\nFind a *", "Hi\nFind a $b", "Hi\nFind a `b`",
		"Hi\nFind a \\b", "Hi\nSort a | b", "Hi\nMail a <b", "Hi\nMail a < b", "Hi\nMail a >b", "Hi\nFind ~ a", "Hi\nFind a ^b", "Hi\nSleep 20", "Hi\nSleep 20\nBye", "Hi\nFind & a",
		// "time" where a command can stand.
		"time find a", "x; time find a", "x\ntime find a", "x; if time find a", "x; exec time find a", "x -a time find a", "x; for time find a", "This time; time find a",
		"This time; find a", "Hi\nLook at this\xff", "Hi\nLook at " + strings.Repeat("a", sentenceMaxBytes),
	} {
		if !matches(value) {
			t.Errorf("the rule does not match %.80q", value)
		}
		if sentences(value) {
			t.Errorf("confirmed %.80q", value)
		}
	}
	long := "Hi\nLook at " + strings.Repeat("a", sentenceMaxBytes/2)
	if !sentences(long) || sentences(long, long) {
		t.Error("the limit must hold for all values of an argument together")
	}
}

func TestUnixCommandPatternFailsClosed(t *testing.T) {
	t.Parallel()
	set, _, _ := bundledUnixCommands(t)
	rule := string(set.Files[unixCommandFile])
	for name, text := range map[string]string{
		"no rule": strings.ReplaceAll(rule, "id:932235,", "id:1,"),
		"invalid": "SecRule ARGS \"@rx (a\" \\\n \"id:932235,\\",
	} {
		if unixCommandPatterns(signatureSet{Files: signatureFS{unixCommandFile: []byte(text)}})[unixCommandRule] != nil {
			t.Errorf("%s: found a pattern", name)
		}
	}
	other := unixCommandPatterns(signatureSet{Files: signatureFS{unixCommandFile: []byte("SecRule ARGS \"@rx a\\\"b.c$" + "\" \\\n \"id:932235,\"")}})[unixCommandRule]
	if other == nil || !other.MatchString("a\"b\nc") || other.MatchString("a\"b\nc\nd") {
		t.Error("the pattern must be read and compiled as the engine does")
	}
	if (&waiverContext{}).waiveSentence(nil, unixCommandRule, nil, 5) {
		t.Error("confirmed without a pattern")
	}
	if again := unixCommandPatterns(set)[unixCommandRule]; again == nil || !again.MatchString("x;find a") {
		t.Error("the pattern of another rule set was returned")
	}
}

func TestSentencesPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	inspect := func(runtime *managedSignatureRuntime, options managedSignatureOptions, body string) (managedSignatureResult, bool) {
		return markupInspect(a, runtime, options, proseRequest("POST", "/messages", body))
	}
	message := "text=" + url.QueryEscape("Hi team,\nLook at the plan.\nThis time we find a day.")
	result, blocked := inspect(runtime, options, message)
	if blocked || !slices.Equal(result.ProseWaived, []int{unixCommandRule}) || !slices.Contains(result.RuleIDs, unixCommandRule) {
		t.Errorf("message: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	command := url.QueryEscape("x\nfind a")
	for name, body := range map[string]string{
		"second value":   message + "&text=" + command,
		"first value":    "text=" + command + "&" + message,
		"other argument": message + "&b=" + command,
		"name of field":  message + "&" + command + "=1",
		"SQL injection":  message + url.QueryEscape("' union select a, b from c-- "),
	} {
		if result, blocked := inspect(runtime, options, body); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	// The engine is shared across the policies that select it (issue
	// #236), so the runtime still carries the set-derived command pattern;
	// the prose gate now applies per transaction — asserted by the empty
	// waiver and the block below — rather than by the runtime field.
	if result, blocked := inspect(off, offOptions, message); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzSentences(f *testing.F) {
	_, _, sentences := bundledUnixCommands(f)
	for _, seed := range []string{"Hi\nLook at this", "This time find a way", "Hi\nFind a -b", "a\r\nMail <b>x</b>"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{"\nfind / -name a", ";sudo a", "|sort a"} {
			if sentences(value + attack) {
				t.Errorf("confirmed %q", value+attack)
			}
		}
	})
}

func BenchmarkSentences(b *testing.B) {
	_, _, sentences := bundledUnixCommands(b)
	fill := func(part string) string { return strings.Repeat(part, sentenceMaxBytes/len(part)) }
	for name, value := range map[string]string{
		"message": "Hi team,\nLook at the numbers below. Sales are up again.", "lines": fill("Look at this\n"), "words": fill("Find "),
		"time": fill("this time "), "tags": "Look " + fill("<b>")[:sentenceMaxBytes-20], "breaks": fill("\n"),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				sentences(value)
			}
		})
	}
}
