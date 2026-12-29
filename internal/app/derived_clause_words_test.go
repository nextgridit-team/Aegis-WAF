package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"testing"
)

// derivedClauseWordSeparators are the signs tried in front of the word.
var derivedClauseWordSeparators = []string{"&", ";", ":"}

// derivedClauseWordSplit wraps the word's last letter in an inline tag, so
// the joined element text reassembles the word the markup splits.
func derivedClauseWordSplit(word string) string {
	return word[:len(word)-1] + "<b>" + word[len(word)-1:] + "</b>"
}

// derivedClauseWordMarkup builds the markup form of one clause text: the
// prefix, the separator (an entity behind an ampersand), the word form and
// a plain rest.
func derivedClauseWordMarkup(prefix, separator, wordForm, rest string) string {
	sign := separator
	if separator == "&" {
		sign = "&amp;"
	}
	return "<p>" + prefix + " " + sign + " " + wordForm + " " + rest + "</p>"
}

// derivedClauseWordPlain builds the plain argument form of the same text,
// with the spacing the joined element text carries.
func derivedClauseWordPlain(prefix, separator, word, rest string) string {
	// An ampersand carries a space in front; a semicolon or colon binds to
	// the word before it.
	before := ""
	if separator == "&" {
		before = " "
	}
	return prefix + before + separator + " " + word + " " + rest
}

// derivedClauseWordRequests builds the markup form's requests in the three
// body carriers. The caller closes each request body.
func derivedClauseWordRequests(t *testing.T, markup string) map[string]*http.Request {
	t.Helper()
	return map[string]*http.Request{
		"form": decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded",
			"content="+url.QueryEscape(markup), nil),
		"json": decodeRequest(http.MethodPost, "/api/posts", "application/json",
			`{"text": "`+markup+`"}`, nil),
		"multipart": multipartFormRequest(t, "/cms", [][2]string{{"html", markup}}),
	}
}

// TestDerivedClauseWordWeightParity checks every word the sentence check
// can set aside, in every clause shape: when the plain argument form of a
// text is refused, the joined element text of its markup form is refused
// too, in every carrier. Only a word of derivedClauseAllow is set aside in
// joined element text, and only behind a clause separator whose clause
// prefix holds at least two words; the sweep covers those words in the
// split spelling, where the joined text alone carries the word.
func TestDerivedClauseWordWeightParity(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	const rest = "data notes"
	for _, word := range jobAdWordList() {
		allowed := derivedClauseAllowSet[word]
		for _, prefix := range []struct {
			text  string
			words int
		}{{"report", 1}, {"we read", 2}, {"we read the", 3}} {
			for _, separator := range derivedClauseWordSeparators {
				plain := decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded",
					"content="+url.QueryEscape(derivedClauseWordPlain(prefix.text, separator, word, rest)), nil)
				plainResult, plainBlocked, _ := a.inspectManaged(runtime, options, plain, ip)
				_ = plain.Body.Close()
				// A plain form that a rule outside the command family
				// refuses on its own carries no command weight to compare:
				// only the command rules decide this sweep.
				commandRefused := false
				for _, id := range plainResult.RuleIDs {
					if slices.Contains(sentenceClauseCommandRules, id) {
						commandRefused = true
					}
				}
				commandRefused = plainBlocked && commandRefused
				for _, split := range []bool{false, true} {
					wordForm := word
					if split {
						wordForm = derivedClauseWordSplit(word)
					}
					markup := derivedClauseWordMarkup(prefix.text, separator, wordForm, rest)
					for carrier, r := range derivedClauseWordRequests(t, markup) {
						result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
						_ = r.Body.Close()
						if !allowed && commandRefused && !blocked {
							t.Errorf("word %q, prefix %q, separator %q, split %t, %s: the argument form is refused but the markup form passes: ids=%v waived=%v",
								word, prefix.text, separator, split, carrier, result.RuleIDs, result.ProseWaived)
						}
						if separator == ":" || !split {
							// A word behind sentence punctuation follows the
							// strict sentence check, and the unsplit form's
							// verdict also weighs the source value's own
							// confirmations; neither is this sweep's object.
							continue
						}
						// Behind a command separator, a word of the derived
						// clause allowlist is set aside in joined element
						// text once the clause prefix holds two words; every
						// other word keeps the weight of every command rule
						// it trips.
						switch {
						case allowed && prefix.words >= 2:
							if blocked {
								t.Errorf("word %q, prefix %q, separator %q, %s: ordinary save refused: ids=%v waived=%v",
									word, prefix.text, separator, carrier, result.RuleIDs, result.ProseWaived)
							}
						case allowed:
							if !blocked {
								t.Errorf("word %q, prefix %q, separator %q, %s: one-word clause prefix passed: ids=%v waived=%v",
									word, prefix.text, separator, carrier, result.RuleIDs, result.ProseWaived)
							}
						}
					}
				}
			}
		}
	}
}

// TestDerivedClauseWordSweepCount pins that the sweep above covers the
// whole ordinary word list, so a word added to the list is covered
// automatically.
func TestDerivedClauseWordSweepCount(t *testing.T) {
	t.Parallel()
	words := jobAdWordList()
	if len(words) < 80 {
		t.Fatalf("only %d ordinary words in the sweep", len(words))
	}
	covered := 0
	for _, word := range words {
		if derivedClauseAllowSet[word] {
			covered++
		}
	}
	if covered != len(derivedClauseAllowSet) {
		t.Errorf("%d derived clause words are not on the ordinary word list", len(derivedClauseAllowSet)-covered)
	}
}

// TestMarkupClauseCommandHeldOutCases replays the recorded held-out set of
// the markup clause command class: every attack is blocked and every
// ordinary sentence passes, in the carriers the cases record.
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
			if verdict.blocked {
				t.Errorf("%s: ordinary sentence refused (rules %v)", id, verdict.ruleIDs)
			}
		}
	}
	if attacks != 5 || benign != 5 {
		t.Fatalf("markup clause command set changed shape: %d attacks, %d benigns", attacks, benign)
	}
}
