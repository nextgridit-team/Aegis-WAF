package app

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	windowsAliasRule   = 932125
	windowsCommandRule = 932370
	windowsSystemRule  = 932380
)

func bundledWindowsCommands(tb testing.TB) (signatureSet, map[int]*regexp.Regexp) {
	tb.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		tb.Fatal(e)
	}
	patterns := windowsCommandPatterns(set)
	for _, id := range []int{windowsAliasRule, windowsCommandRule, windowsSystemRule} {
		if patterns[id] == nil {
			tb.Fatalf("the pattern of %d was not found in the rule set", id)
		}
	}
	return set, patterns
}

func TestWindowsSentences(t *testing.T) {
	t.Parallel()
	_, patterns := bundledWindowsCommands(t)
	for id, lines := range map[int][]string{
		windowsAliasRule:   {"II. Heating", " 	Ft. Worth", "Fl. 3", "Sp. 12, back", "GM everyone", "GM, all"},
		windowsCommandRule: {"Microsoft Teams works", "Microsoft 365", "Microsoft: a guide", "Microsoft-Konto", "Microsoft’s offer", "Microsoft", "Desk 12", "Remote work, partly", "Te llamo mañana", "Tracker is back", "Update", "Update: we meet at 10:30", "UPDATE: it works", "Update 2 is out", "Update to 2.1 today", "Update <b>now</b>", "Update the list; call me"},
		windowsSystemRule:  {"San Francisco, CA 94105", "San José", "Offline today", "GPT-5 answers", "GPT (the model)"},
	} {
		for _, line := range lines {
			value := "Hi Sam,\r\n" + line + "\r\nBye"
			if !patterns[id].MatchString(value) {
				t.Errorf("%d does not match %q", id, value)
			}
			if !onlyWindowsSentences(patterns[id], []string{value}) {
				t.Errorf("%d: not a sentence: %q", id, value)
			}
		}
	}
	pattern, sentence, command := patterns[windowsCommandRule], "Hi\nUpdate the list", "a\nupdate the list"
	if onlyWindowsSentences(pattern, nil) || !onlyWindowsSentences(pattern, []string{"a", sentence}) || onlyWindowsSentences(pattern, []string{sentence, command}) {
		t.Error("every value must be checked")
	}
}

func TestWindowsCommandsAreNotSentences(t *testing.T) {
	t.Parallel()
	_, patterns := bundledWindowsCommands(t)
	for id, lines := range map[int][]string{
		windowsAliasRule: {"mount the sign", "Mount the sign", "II Garden", "II.Garden", "Ii. x", "Ft Worth", "Del the list", "MD Sam", "CD in a box", "Ni idea", "GM x.y", "Mount -o anon a", "Mount a:/b z:", "Mount a b:c", "Mount \\\\a\\b z:", "Mount (a)", "Hi\nGm, all"},
		windowsCommandRule: {
			"update the list", "UpdatE the list", "MICROSOFT Teams", "Microsoft.Workflow.Compiler.exe a b", "Microsoft/a", "Microsoft\\a", "Control panel", "Sc stop a", "Cmd a", "Bash the door", "Reg a", "Pester me",
			// What a program could act on.
			"Print C:\\a", "Print a\\b", "Print /D:a b", "Print a/b", "Update --a b", "Update -a b", "Update x -a", "Print a.txt", "Print .txt", "Print a .txt", "Print 1.txt", "Print a_.txt", "Excel a:b", "Excel https://example.com", "Excel (a)", "Print {a}", "Print a[b]", "Print a}", "Print a)", "Print a]",
			"Print %A%", "Print a !b!", "Print a @b", "Print a 1.txt", "Print a%1", "Print $a", "Print a `b`", "Print a^b", "Print *", "Print a*", "Print a ~b", "Print a > b", "Print a < b", "Print a | b", "Print @a", "Update users set a=b", "Replace a b/c", "Tracker /d a", "Te a.dll", "Update 20", "Update  ;a", "Print\x0bthe list", "Update\x00 a",
			// Another command beside a sentence.
			"Update the list\r\ncmd /c a", "Update the list; cmd /c a", "Update the list & print a", "Update the list && Print a", "Update the list | cmd", "Microsoft Teams\nprint a", "Update `print a`", "Microsoft {print a", "Microsoft a;print b",
			// A word of a command that can act on a file with plain-word
			// arguments is never set aside (#856).
			"Excel is open", "Excel – a course", "Explorer crashes", "Expand the list", "Print two copies", "Print \"Plan\" twice", "Replace the battery",
		},
		windowsSystemRule: {"san francisco", "FC a.b", "FC /b a b", "Dir. Sam", "San Francisco; whoami", "San Francisco & tasklist", "San Francisco | findstr a", "San Francisco\nipconfig", "Rescan the page", "Goto page 2", "FC Example won 3 to 1"},
	} {
		for _, line := range lines {
			value := "Hi Sam,\r\n" + line
			if !patterns[id].MatchString(value) {
				t.Errorf("%d does not match %q", id, value)
			}
			if onlyWindowsSentences(patterns[id], []string{value}) {
				t.Errorf("%d: confirmed %q", id, value)
			}
		}
	}
}

func TestWindowsSentenceLimits(t *testing.T) {
	t.Parallel()
	_, patterns := bundledWindowsCommands(t)
	pattern := patterns[windowsCommandRule]
	half := "Hi\nUpdate the list " + strings.Repeat("a", sentenceMaxBytes/2)
	for name, values := range map[string][]string{
		"invalid text":       {"Hi\nUpdate the list\xff"},
		"too long":           {half + half},
		"too long, together": {half, half},
	} {
		if onlyWindowsSentences(pattern, values) {
			t.Errorf("%s: confirmed", name)
		}
	}
	if !onlyWindowsSentences(pattern, []string{half}) {
		t.Error("a value below the limit was not confirmed")
	}
}

func TestWindowsCommandPatternsFailClosed(t *testing.T) {
	t.Parallel()
	set, patterns := bundledWindowsCommands(t)
	read := func(text string) map[int]*regexp.Regexp {
		return windowsCommandPatterns(signatureSet{Files: signatureFS{unixCommandFile: []byte(text)}})
	}
	rules := "SecRule ARGS \"@rx (a\" \\\n \"id:932125,\\\nSecRule ARGS \"@rx a\\\"b.c$\" \\\n \"id:932370,\\\nSecRule ARGS \"@rx a\" \\\n \"id:932371,\\"
	got := read(rules)
	if len(got) != 1 || got[windowsCommandRule] == nil || !got[windowsCommandRule].MatchString("a\"b\nc") || got[windowsCommandRule].MatchString("a\"b\nc\nd") {
		t.Errorf("the patterns must be read and compiled as the engine does: %v", got)
	}
	if len(read("")) != 0 {
		t.Error("found a pattern in an empty rule set")
	}
	if again := windowsCommandPatterns(set); len(again) != len(patterns) || !again[windowsCommandRule].MatchString("x;print a") {
		t.Error("the patterns of another rule set were returned")
	}
	for _, id := range []int{windowsAliasRule, windowsCommandRule, windowsSystemRule, unixCommandRule} {
		if (&waiverContext{}).waiveSentence(nil, id, nil, 5) {
			t.Errorf("%d: confirmed without a pattern", id)
		}
	}
}

func TestWindowsSentencesPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	inspect := func(runtime *managedSignatureRuntime, options managedSignatureOptions, body string) (managedSignatureResult, bool) {
		return markupInspect(a, runtime, options, proseRequest("POST", "/messages", body))
	}
	message := "text=" + url.QueryEscape("Hi team,\nMicrosoft Teams works again.\nOffline on Sunday.\nGM, the build is green.")
	ids := []int{windowsAliasRule, windowsCommandRule, windowsSystemRule}
	result, blocked := inspect(runtime, options, message)
	if blocked || !slices.Equal(result.ProseWaived, ids) || !slices.Contains(result.RuleIDs, windowsCommandRule) {
		t.Errorf("message: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for name, body := range map[string]string{
		"second value": message + "&text=" + url.QueryEscape("x\nprint a"),
		"first value":  "text=" + url.QueryEscape("x\nprint a") + "&" + message,
		"other field":  message + "&b=" + url.QueryEscape("x\nprint a"),
		"field name":   message + "&" + url.QueryEscape("x\nprint a") + "=1",
		"one rule":     "text=" + url.QueryEscape("Hi\nMicrosoft Teams works.\nRescan the page"),
		"other rule":   "text=" + url.QueryEscape("Hi\nSan Francisco\nprint a"),
		"unix command": message + url.QueryEscape("\nfind a"),
		"SQL":          message + url.QueryEscape("\n' union select a, b from c-- "),
		"file word":    "text=" + url.QueryEscape("Hi team,\nMount the sign."),
	} {
		if result, blocked := inspect(runtime, options, body); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	// Shared engine (issue #236): the runtime carries the set-derived
	// windows patterns for every policy with this key; the per-transaction
	// prose gate is asserted by the empty waiver and the block below.
	if result, blocked := inspect(off, offOptions, message); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzWindowsSentences(f *testing.F) {
	for _, value := range []string{"Hi\nUpdate the list", "Hi\r\nSan José", "Hi\nPrint a.txt", "x\nII. a; cmd", "Hi\nMicrosoft-a\\b"} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		got, lines := strings.Split(neutralWindowsWords(value), "\n"), strings.Split(value, "\n")
		if len(got) != len(lines) {
			t.Fatalf("lines were added or lost: %q", value)
		}
		for i := range lines {
			if got[i] != lines[i] && len(got[i]) > len(lines[i])+2*strings.Count(got[i], sentenceWord) {
				t.Errorf("more than the words changed: %q", value)
			}
		}
		if again := neutralWindowsWords(neutralWindowsWords(value)); again != neutralWindowsWords(value) {
			t.Errorf("not stable: %q", value)
		}
	})
}

func BenchmarkWindowsSentences(b *testing.B) {
	_, patterns := bundledWindowsCommands(b)
	for name, value := range map[string]string{
		"message": "Dear Ms Example,\nMicrosoft Teams works again.\nUpdate: the meeting is at 10:30.\nBye",
		"16 KiB":  strings.Repeat("Update the list\n", sentenceMaxBytes/16),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				for _, pattern := range patterns {
					onlyWindowsSentences(pattern, []string{value})
				}
			}
		})
	}
}
