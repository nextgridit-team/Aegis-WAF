package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const countedRegex = `^[a-z]{3,16}$`

func TestRegexCounts(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		countedRegex, `^\d{1,2}/\d{1,2}$`, `.{2,}`, `^.{8,64}$`, `(.{1,5}).{1,2}.{3,4}.{5,6}`, `(a|b){1,2}`, `\.{1,3}`, `\p{L}{1,3} \P{^Greek}{2,5}`, `\W{0,3}`, `[+-]{0,1}[0-9]{1,}`, "Use [A-Z]{2}\\d{4,6} here,\nplease", `{"a":"[0-9]{1,2}"}`, `[a]{12345,12345}`, `a{3}[b]{1,2}`,
	} {
		if !onlyRegexCounts([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyRegexCounts([]string{"text", countedRegex}) || onlyRegexCounts(nil) || onlyRegexCounts([]string{"text"}) {
		t.Error("wrong verdict on several values, on none, or without a count")
	}
	if half := countedRegex + strings.Repeat(" a", countMaxBytes/5); !onlyRegexCounts([]string{half}) || onlyRegexCounts([]string{half, half, half}) {
		t.Error("the size is not bounded over all values")
	}
}

func TestBraceExpansionCounts(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"words": `{cat,file}`, "option": `{ls,-l}`, "empty piece": `[a]{,2}`, "word and number": `[a]{1,b}`, "option and number": `[a]{-1,2}`, "three pieces": `[a]{1,2,3}`, "path": `{/bin/ls,/}`, "variable": `{$x,1}`, "sequence": `{1..3}`, "letters": `{a..z}`,
		"nothing in front": `{1,2}`, "space": `x {1,2}`, "letter": `a{1,2}`, "capital": `A{1,2}`, "digit": `1{1,2}`, "address": `192.0.2.{1,2}`, "file name": `f.{1,2}`, "two dots": `..{1,2}`, "escaped brace": `\{1,2}`, "two backslashes": `\\{1,2}`, "octal": `\0{1,2}`, "escaped other letter": `\n{1,2}`, "escaped space": `x\ {1,2}`, "underscore": `_{1,2}`,
		"letter behind": `\d{1,2}sum`, "digit behind": `[a]{1,2}3`, "underscore behind": `[a]{1,2}_`, "foreign letter behind": `[a]{1,2}ü`, "long number": `[a]{1,123456}`,
		"inside a list": `{ls,[a]{1,2}}`, "list inside": `{[a]{1,2},ls}`, "list attached": `[a]{1,2}{ls,x}`, "escaped brace with a count": `\{{1,2}`, "NUL": "[a]\x00{1,2}", "NUL in front": "a\x00 [a]{1,2}", "invalid UTF-8": "[a]{1,2}\xff", "large": countedRegex + strings.Repeat("a", countMaxBytes),
	} {
		if onlyRegexCounts([]string{value}) {
			t.Errorf("%s: confirmed %.80q", name, value)
		}
		if onlyRegexCounts([]string{countedRegex, value}) || onlyRegexCounts([]string{value, countedRegex}) || onlyRegexCounts([]string{countedRegex + ";" + value}) {
			t.Errorf("%s: confirmed beside a regular expression", name)
		}
	}
}

func TestRegexCountPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	field := "pattern=" + url.QueryEscape(countedRegex)
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/fields", field))
	if blocked || !slices.Equal(result.ProseWaived, []int{braceRule}) || !slices.Contains(result.RuleIDs, braceRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for attack, more := range map[string]string{
		"second value": "&pattern=" + url.QueryEscape("{x,y}"), "other field": "&b=" + url.QueryEscape("{x,y}"), "name of a field": "&" + url.QueryEscape("[a]{1,2}") + "=1", "same value": url.QueryEscape(";{x,y}"),
		"command": url.QueryEscape("\ncat /etc/passwd"), "SQL injection": url.QueryEscape("' union select a, b from c-- "),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/fields", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/fields", field)); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzRegexCounts(f *testing.F) {
	for _, seed := range []string{countedRegex, "{", "[a]{1,", "\\", ".{1,2}.", "\\p{L"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{value + ";{ls,-l}", "{ls,-l};" + value, value + " base{64,}", value + " 192.0.2.{1,2}", value + " {ls,[a]{1,2}}"} {
			if onlyRegexCounts([]string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkRegexCounts(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, countMaxBytes/len(part)) }
	for name, value := range map[string]string{"regex": countedRegex, "counts": fill("[a]{1,2}"), "dots": fill(".{1,2}"), "open": fill("{"), "lists": "{" + fill("a")[2:] + ",", "text": fill("Some words. ")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyRegexCounts([]string{value})
			}
		})
	}
}
