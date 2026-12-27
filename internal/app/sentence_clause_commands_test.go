package app

import (
	"net/netip"
	"slices"
	"testing"
)

// sentenceClauseCommandRules are the command rules the clause check can waive.
var sentenceClauseCommandRules = []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule, unixNoArgumentRule}

// TestSentenceClauseCommandWeight checks the weight of a command word behind
// a clause sign (issue #767): only a word of sentenceClauseAllow, a command
// that with plain-word arguments just reads or prints, is set aside there.
// Every other command word keeps its weight, and the request is refused.
func TestSentenceClauseCommandWeight(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	for _, text := range []string{
		"the meeting ended; node pwn now",
		"the meeting ended; expect pwn now",
		"the meeting ended; fish pwn now",
		"the meeting ended; java pwn now",
		"the meeting ended; shred pwn now",
		"the meeting ended; make pwn now",
		"the meeting ended; install pwn own now",
		"the meeting ended; touch proof now",
		"we wrap up soon; echo pwned today",
		"we met at noon & touch proof now",
	} {
		for _, encoding := range []string{"form", "query", "json"} {
			r := jobAdRequestIn(t, encoding, text)
			result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
			_ = r.Body.Close()
			if !blocked {
				t.Errorf("%s: clause command without weight %q: ids=%v waived=%v", encoding, text, result.RuleIDs, result.ProseWaived)
				continue
			}
			for _, id := range sentenceClauseCommandRules {
				if slices.Contains(result.RuleIDs, id) && slices.Contains(result.ProseWaived, id) {
					t.Errorf("%s: clause command %q waived rule %d", encoding, text, id)
				}
			}
		}
	}
}

// TestSentenceClauseReadingWords checks that the words of the clause
// allowlist are still set aside behind a clause sign whose clause reads as a
// sentence.
func TestSentenceClauseReadingWords(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	for _, text := range []string{
		"join us; tail coats provided",
		"the meeting ended; head snacks given",
		"the meeting ended; sort files given",
		"the meeting ended; look reports given",
	} {
		for _, encoding := range []string{"form", "query", "json"} {
			r := jobAdRequestIn(t, encoding, text)
			result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
			_ = r.Body.Close()
			if blocked {
				t.Errorf("%s: reading command refused %q: ids=%v waived=%v", encoding, text, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestSentenceClauseWordSweep checks every word the sentence check can set
// aside behind a clause sign: the word keeps the weight of every command rule
// it trips unless it is on the clause allowlist.
func TestSentenceClauseWordSweep(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	allowed := 0
	for _, word := range jobAdWordList() {
		text := "the meeting ended; " + word + " pwn now"
		r := jobAdRequestIn(t, "json", text)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		_ = r.Body.Close()
		if sentenceClauseAllowSet[word] {
			allowed++
			if blocked {
				t.Errorf("allowed clause word %q refused: ids=%v waived=%v", word, result.RuleIDs, result.ProseWaived)
			}
			continue
		}
		for _, id := range sentenceClauseCommandRules {
			if slices.Contains(result.ProseWaived, id) {
				t.Errorf("clause word %q waived rule %d: ids=%v", word, id, result.RuleIDs)
			}
		}
	}
	if allowed < 10 {
		t.Fatalf("only %d clause words on the allowlist among the sentence words", allowed)
	}
}
