package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// timePhraseBenign are ordinary messages with a recognised time phrase behind
// a semicolon and a command word later on another line. Rule 932235 matched
// them on main; the sentence check now sets the time phrase aside.
var timePhraseBenign = []string{
	"I returned the two lamps three weeks ago (return number R-20931) and still have no refund.\r\nLast time it took five days; this time nobody answers.\r\nPlease look into it.",
	"We booked a table for a birthday dinner and never got a confirmation.\r\nThe last time we visited the service was quick; this time nobody has replied for days.\r\nCould someone look at the booking?",
	"Our library card renewal form keeps failing when I submit it.\r\nI have used the card for a long time; this time the page stops at step two.\r\nPlease look into it when you can.",
	"Thank you for sorting out the refund so quickly.\r\nWe have been customers for a long time; this time the driver left no note.\r\nPlease look into it for us.",
}

// timePhraseAttacks are texts that keep the weight of rule 932235: the
// command stands at a command position, is the first word after the time
// phrase, or runs on a following line. The last three pin the scope of #804:
// only a recognised time phrase may stand behind a semicolon, so a time behind
// an ordinary word outside the phrase list, a word ending in "time", and a
// command name in front of "time" all stay refused.
var timePhraseAttacks = []string{
	"Report note; time look /etc/shadow",
	"Report note; time find / -name id_rsa",
	"Last time it took five days; this time nobody answers.\r\nfind / -name id_rsa",
	"Last time it took five days; this time nobody answers; curl http://example.com/a",
	"Last time it took five days; this time su whoami",
	"x; this time look at it",
	"x; this time split x",
	"Hello; a time split x",
	"Hello\ntime look /etc/passwd",
	"x; this time look /etc/hosts",
	"Hello; wrong time nobody answers.\r\nPlease look into it.",
	"x; hello anytime nobody answers.\r\nPlease look into it.",
	"Hello; look time nobody answers.\r\nPlease look into it.",
}

func TestTimePhraseAfterSemicolon(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range timePhraseBenign {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
			continue
		}
		if !sentences(value) {
			t.Errorf("not a sentence: %q", value)
		}
	}
	for _, value := range timePhraseAttacks {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
			continue
		}
		if sentences(value) {
			t.Errorf("confirmed %q", value)
		}
	}
	if sentences(strings.Repeat("this time nobody answers. ", sentenceMaxBytes/26+2)) {
		t.Error("a value over the size bound must not be confirmed")
	}
}

func TestTimePhraseAfterSemicolonPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) {
		o.ProseConfirmation = "off"
	})
	for _, value := range []string{timePhraseBenign[0], timePhraseBenign[1], timePhraseBenign[2]} {
		form := "name=Dana+Moss&message=" + url.QueryEscape(value)
		if _, blocked := markupInspect(off, offRuntime, offOptions, proseRequest("POST", "/contact", form)); !blocked {
			t.Fatalf("precondition: must block with prose confirmation off: %q", value)
		}
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/contact", form))
		if blocked {
			t.Errorf("ordinary message refused: %q ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
		if !slices.Equal(result.ProseWaived, []int{unixCommandRule}) {
			t.Errorf("waived=%v, want [%d] (ids=%v) for %q", result.ProseWaived, unixCommandRule, result.RuleIDs, value)
		}
		if !slices.Contains(result.RuleIDs, unixCommandRule) {
			t.Errorf("rule %d missing from ids=%v for %q", unixCommandRule, result.RuleIDs, value)
		}
	}
	benign := timePhraseBenign[0]
	for _, attack := range timePhraseAttacks {
		for name, form := range map[string]string{
			"alone":       "name=Dana+Moss&message=" + url.QueryEscape(attack),
			"beside text": "name=Dana+Moss&message=" + url.QueryEscape(benign+"\n"+attack),
			"other field": "name=Dana+Moss&message=" + url.QueryEscape(benign) + "&note=" + url.QueryEscape(attack),
		} {
			result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/contact", form))
			if !blocked {
				t.Errorf("%s: attack passed %q ids=%v waived=%v", name, attack, result.RuleIDs, result.ProseWaived)
			}
		}
	}
	if _, blocked := markupInspect(off, offRuntime, offOptions, proseRequest("POST", "/contact", "name=Dana+Moss&message="+url.QueryEscape(benign))); !blocked {
		t.Errorf("message must stay blocked with the setting off: %q", benign)
	}
}

// TestTimePhraseStrictWordChecksKeepWeight pins the declared limit of #804:
// rules 932230 and 932250 are the strict word checks, and they do not set a
// time phrase aside while its word in front stands after a semicolon. The
// recorded held-out case ben-address matches them, so it keeps their weight
// and only rule 932235 is waived for it; the same message with a comma in
// place of the semicolon passes.
func TestTimePhraseStrictWordChecksKeepWeight(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	refused := "My invoice shows the wrong delivery address.\r\nI have ordered from you for a long time; this time the label is wrong.\r\nPlease look at the details below."
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/contact", "name=Dana+Moss&message="+url.QueryEscape(refused)))
	if !blocked {
		t.Fatalf("ben-address must keep the strict word checks: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
	}
	for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule} {
		if !slices.Contains(result.RuleIDs, id) {
			t.Errorf("rule %d missing from ids=%v", id, result.RuleIDs)
		}
	}
	if !slices.Contains(result.ProseWaived, unixCommandRule) {
		t.Errorf("rule %d must be waived with evidence: waived=%v", unixCommandRule, result.ProseWaived)
	}
	for _, id := range []int{unixShortCommandRule, unixDirectCommandRule} {
		if slices.Contains(result.ProseWaived, id) {
			t.Errorf("strict rule %d must keep its weight: waived=%v", id, result.ProseWaived)
		}
	}
	comma := strings.Replace(refused, "long time; this time", "long time, this time", 1)
	commaResult, commaBlocked := markupInspect(a, runtime, options, proseRequest("POST", "/contact", "name=Dana+Moss&message="+url.QueryEscape(comma)))
	if commaBlocked {
		t.Errorf("the comma form must pass: ids=%v waived=%v", commaResult.RuleIDs, commaResult.ProseWaived)
	}
}

func FuzzTimePhraseAfterSemicolon(f *testing.F) {
	for _, seed := range append(append([]string{}, timePhraseBenign...), timePhraseAttacks...) {
		f.Add(seed)
	}
	_, matches, sentences := bundledUnixCommands(f)
	f.Fuzz(func(t *testing.T, value string) {
		if !sentences(value) {
			return
		}
		for _, tail := range []string{"\nfind / -name id_rsa", "; time look /etc/shadow", "\nwget http://example.com/a", "; curl http://example.com/a"} {
			combined := value + tail
			if matches(combined) && sentences(combined) {
				t.Errorf("attack confirmed: %q", combined)
			}
		}
	})
}

func BenchmarkTimePhraseAfterSemicolon(b *testing.B) {
	_, _, sentences := bundledUnixCommands(b)
	phrases := []string{"this time", "last time", "the time", "next time", "long time"}
	var dense strings.Builder
	for i := 0; dense.Len()+len(phrases[i%len(phrases)])+40 < sentenceMaxBytes; i++ {
		dense.WriteString("x; ")
		dense.WriteString(phrases[i%len(phrases)])
		dense.WriteString(" nobody answers.\r\n")
	}
	cases := map[string]string{
		"typical":       timePhraseBenign[0],
		"long":          strings.Repeat("The quick brown fox jumps over the lazy dog. ", 80) + "\nPlease look into it.",
		"trigger-dense": dense.String(),
		"time-dense":    strings.Repeat("time ", sentenceMaxBytes/5),
		"refused":       timePhraseAttacks[0],
	}
	for name, value := range cases {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				sentences(value)
			}
		})
	}
}
