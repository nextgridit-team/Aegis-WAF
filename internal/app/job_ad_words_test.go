package app

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// jobAdWordReported are the job advertisements named in issue #600.
var jobAdWordReported = []string{
	"Full-time cook wanted, time off in lieu, make great food",
	"Work any time, set your own pace, split tips",
	"Night time guard, watch the gate; free meals",
	"Flexible time, who fits in? Nice team, free drinks",
	"Overtime paid, holiday time paid, join us; tail coats provided",
	"Full time nurse, screen patients, time to care, touch lives",
}

// jobAdWordSimilar are further job advertisements with everyday words that
// are also command names behind commas, semicolons and time phrases.
var jobAdWordSimilar = []string{
	"Part-time barista wanted, time off in lieu, make great coffee",
	"Part time helper, time to rest, split tasks",
	"Night time team, watch the lobby, make dinner",
	"Flexible time, watch the door, make plans",
	"Weekend overtime paid, join us; tail coats provided",
	"Full time carer, screen calls, time to care, touch hearts",
	"Part time cook, time off in lieu, make fresh bread",
	"Night time porter, watch the door, make beds",
	"Evening work, watch the kitchen, free meals provided",
	"Night time host, who knows? Nice team, make drinks",
	"Extra hours paid, join us; tail coats available",
	"Full time nurse, screen patients, time for care, touch lives",
	"Flexible time, make your own hours, split tips fairly",
	"Holiday time off, make plans, split tasks",
	"Break time paid, make friends, free coffee",
	"Flexible time role, split shifts, make friends",
	"Overtime paid, join the team; tail coats provided",
	"Full time staff, screen applicants, time to settle, touch base",
	"Part-time role, time to rest, make a difference",
	"Work any time, split your week, free meals",
	"Night time team, watch the gate, make friends",
	"Flexible time, who fits best? Nice team, free drinks",
	"Holiday time paid, join us; tail coats for staff",
	"Full time helper, screen guests, time to help, touch lives",
	"Local cafe, time off paid, make great sandwiches",
	"Part time packer, time to pack, split boxes",
	"Security post, watch the gate; free meals on duty",
	"Part time assistant, time to learn, make friends",
	"Night rates paid, join our crew; tail coats provided",
	"Full time porter, screen visitors, time to clean, touch base",
	"Early shift, time to shine, make new friends",
	"Holiday time paid, split tasks, free snacks",
	"Night time clerk, split tasks, make friends",
	"Part time helper, time to help, make friends",
	"Overtime rate, join us; tail coats supplied",
	"Full time nurse, screen everyone, time to care, touch lives",
	"Part time work, time for family, make good money",
	"Full time staff, time to rest, make friends",
	"Full time team, time to train, make friends",
	"Flexible shifts, time to plan, Nice people, free drinks",
	"Full time supervisor, time off paid, make a plan",
	"Busy kitchen, screen orders, time to cook, touch plates",
}

// jobAdWordRenewed are further job advertisements whose everyday command word
// still stands where the bundled command rules read it after CRS v4.32 narrowed
// their patterns: behind a semicolon whose clause reads as a sentence, with a
// plain-word rest. They keep the sentence check exercised where the recorded
// sentences above no longer match a bundled rule.
var jobAdWordRenewed = []string{
	"Call now; make lunch included",
	"Ring us; split shifts available",
	"See advert; find support given",
	"Come along; look training provided",
	"Sign up; sort rotas available",
	"Book now; head office support",
	"Drop by; mail perks included",
	"Say hello; file training given",
	"Stay local; screen training provided",
	"Work locally; patch duties listed",
	"Start soon; paste labels supplied",
	"Contact us; fold aprons provided",
	"Email today; nice team welcome",
	"Phone today; post training given",
	"Enquire now; service training given",
	"Register today; script support given",
	"Message us; join coaching provided",
	"Join the crew; repeat training provided",
	"Speak today; route travel paid",
	"Call our office; shred paperwork handled",
	"Ask in store; sleep training offered",
	"Tell us; genie training provided",
	"Write to us; wall badges supplied",
	"Book early; task training provided",
	"Come in; view houses listed",
	"Stay connected; yarn supplies included",
	"Ask the team; knife training provided",
	"Apply early; batch training given",
	"Phone us; column support given",
	"Reach us; command training given",
	"Speak up; compress training given",
	"Ask us; crash course included",
	"Write soon; dash cam fitted",
	"Call again; dialog coaching given",
	"Speak soon; install training provided",
	"Say when; done badges issued",
	"Chat today; echo training given",
	"Ask today; java training given",
	"Ask around; expect training given",
	"Write today; export lessons included",
	"Call back; fetch training given",
	"Sign soon; fish market training",
}

// jobAdWordClauseRefused are the job advertisements whose everyday word behind
// the clause sign names a command that does more than read or print, so the
// clause check no longer sets it aside (issue #767). They are refused as
// known false alarms: every case stays recorded, and the sentence keeps its
// requests only when its word is on the clause allowlist.
var jobAdWordClauseRefused = map[string]bool{
	"Apply early; batch training given":        true,
	"Ask around; expect training given":        true,
	"Ask in store; sleep training offered":     true,
	"Ask the team; knife training provided":    true,
	"Ask today; java training given":           true,
	"Ask us; crash course included":            true,
	"Book early; task training provided":       true,
	"Call again; dialog coaching given":        true,
	"Call back; fetch training given":          true,
	"Call now; make lunch included":            true,
	"Call our office; shred paperwork handled": true,
	"Chat today; echo training given":          true,
	"Come in; view houses listed":              true,
	"Drop by; mail perks included":             true,
	"Email today; nice team welcome":           true,
	"Enquire now; service training given":      true,
	"Join the crew; repeat training provided":  true,
	"Phone today; post training given":         true,
	"Reach us; command training given":         true,
	"Register today; script support given":     true,
	"Ring us; split shifts available":          true,
	"Say when; done badges issued":             true,
	"Sign soon; fish market training":          true,
	"Speak soon; install training provided":    true,
	"Speak today; route travel paid":           true,
	"Speak up; compress training given":        true,
	"Stay connected; yarn supplies included":   true,
	"Stay local; screen training provided":     true,
	"Tell us; genie training provided":         true,
	"Work locally; patch duties listed":        true,
	"Write soon; dash cam fitted":              true,
	"Write today; export lessons included":     true,
	"Write to us; wall badges supplied":        true,
}

// jobAdWordSentences returns the reported sentences and the similar ones.
func jobAdWordSentences() []string {
	sentences := append(append([]string{}, jobAdWordReported...), jobAdWordSimilar...)
	return append(sentences, jobAdWordRenewed...)
}

// jobAdWordExercised returns the sentences that must match a bundled command
// rule in every form, because the rules still read their everyday word.
func jobAdWordExercised() map[string]bool {
	exercised := make(map[string]bool, len(jobAdWordRenewed))
	for _, text := range jobAdWordRenewed {
		exercised[text] = true
	}
	return exercised
}

// jobAdWordList returns every ordinary word the sentence check may set aside
// behind sentence punctuation, in lower case.
func jobAdWordList() []string {
	words := strings.Split(sentenceNames, "|")
	words = append(words, "Set", "Who")
	for i := range words {
		words[i] = strings.ToLower(words[i])
	}
	return words
}

func branchRefuses(patterns map[int]*regexp.Regexp, files signatureFS, value string) bool {
	for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule, unixNoArgumentRule} {
		pattern := patterns[id]
		if pattern == nil || !pattern.MatchString(value) {
			continue
		}
		if !onlySentencesFor(id, pattern, files, []string{value}) {
			return true
		}
	}
	return false
}

// TestJobAdWordSentencesPassInEveryForm checks every reported sentence and
// the similar ones pass in a form field, a query and a JSON body, with the
// command rule hits listed as waived. The sentences of
// jobAdWordClauseRefused are the known false alarms of issue #767: their word
// behind the clause sign is not one of the reading and printing commands, so
// they are refused, and the matched rule keeps its weight.
func TestJobAdWordSentencesPassInEveryForm(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	sentences := jobAdWordSentences()
	if len(sentences) < 46 {
		t.Fatalf("only %d job advertisements recorded", len(sentences))
	}
	if len(jobAdWordRenewed) < 40 {
		t.Fatalf("only %d renewed job advertisements recorded", len(jobAdWordRenewed))
	}
	refused := 0
	exercised := jobAdWordExercised()
	for _, text := range sentences {
		known := jobAdWordClauseRefused[text]
		if known {
			refused++
		}
		for _, encoding := range []string{"form", "query", "json"} {
			r := jobAdRequestIn(t, encoding, text)
			result, blocked, status := a.inspectManaged(runtime, options, r, ip)
			_ = r.Body.Close()
			if known {
				if !blocked || status != 403 {
					t.Errorf("%s: known false alarm passed %q: status=%d ids=%v waived=%v", encoding, text, status, result.RuleIDs, result.ProseWaived)
				}
				for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule, unixNoArgumentRule} {
					if slices.Contains(result.RuleIDs, id) && slices.Contains(result.ProseWaived, id) {
						t.Errorf("%s: clause false alarm %q waived rule %d", encoding, text, id)
					}
				}
				continue
			}
			if blocked || status == 403 {
				t.Errorf("%s blocked %q: status=%d ids=%v waived=%v", encoding, text, status, result.RuleIDs, result.ProseWaived)
				continue
			}
			hits := 0
			for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule, unixNoArgumentRule} {
				if !slices.Contains(result.RuleIDs, id) {
					continue
				}
				hits++
				if !slices.Contains(result.ProseWaived, id) {
					t.Errorf("%s: rule %d matched %q and was not waived: waived=%v", encoding, id, text, result.ProseWaived)
				}
			}
			if hits == 0 && exercised[text] {
				t.Errorf("%s: no command rule matched %q, so the sentence proves nothing", encoding, text)
			}
		}
	}
	if refused != len(jobAdWordClauseRefused) {
		t.Fatalf("only %d of %d recorded clause false alarms among the sentences", refused, len(jobAdWordClauseRefused))
	}
}

// jobAdWordForms are the ways an attack command is placed beside an ordinary
// word that the sentence check now sets aside.
func jobAdWordForms() []func(word, name string) string {
	return []func(word, name string) string{
		func(word, name string) string { return "A, " + word + " " + name + " x" },
		func(word, name string) string { return "A, " + word + " " + name + " /etc/passwd" },
		func(word, name string) string { return "A, " + word + " " + name + " -x" },
		func(word, name string) string { return "join us; " + word + " " + name + " x" },
		func(word, name string) string { return "join us; " + word + " " + name + " id" },
		func(word, name string) string { return "Night time, " + word + " " + name + " x" },
		func(word, name string) string { return "A " + word + "-time " + name + " x" },
		func(word, name string) string { return "A, " + word + ", " + name + " x" },
	}
}

// jobAdWordHalves returns the word list in two halves, one for each of the two
// tests below, so the complete matrix can run in two parts.
func jobAdWordHalves() (first, second []string) {
	words := jobAdWordList()
	return words[:len(words)/2], words[len(words)/2:]
}

// TestJobAdWordSentencesMatchMain checks the first half of the ordinary words
// with every shell and command name of the rule set and every generated form,
// alone and beside a valid job advertisement: the branch keeps refused
// everything the default branch refused. The complete matrix runs in "swarm
// gate quick"; the race job runs a fixed rotation sample that still holds every
// word, name, form and placement at least once. Both modes assert that nothing
// is left out.
func TestJobAdWordSentencesMatchMain(t *testing.T) {
	t.Parallel()
	words, _ := jobAdWordHalves()
	if raceDetectorEnabled {
		requireJobAdWordSample(t, words)
		return
	}
	requireJobAdWordMatrix(t, words)
}

// TestJobAdWordSentencesMatchMainSecondHalf checks the second half of the words
// the same way.
func TestJobAdWordSentencesMatchMainSecondHalf(t *testing.T) {
	t.Parallel()
	_, words := jobAdWordHalves()
	if raceDetectorEnabled {
		requireJobAdWordSample(t, words)
		return
	}
	requireJobAdWordMatrix(t, words)
}

// requireJobAdWordSample checks the fixed rotation sample of the words.
func requireJobAdWordSample(t *testing.T, words []string) {
	t.Helper()
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	names := jobAdSortedNames(bundledUnixShellNames(t))
	forms := jobAdWordForms()
	placements := jobAdPlacements()
	count := jobAdMatrixSize(len(words), len(names), len(forms), len(placements))
	seenWords, seenNames := map[string]bool{}, map[string]bool{}
	seenForms, seenPlacements := map[int]bool{}, map[int]bool{}
	refused := 0
	for i := 0; i < count; i++ {
		word := words[i%len(words)]
		name := names[i%len(names)]
		form := i % len(forms)
		placement := i % len(placements)
		seenWords[word], seenNames[name] = true, true
		seenForms[form], seenPlacements[placement] = true, true
		value := placements[placement].value(forms[form](word, name))
		if !mainRefuses(patterns, files, value) {
			continue
		}
		refused++
		if !branchRefuses(patterns, files, value) {
			t.Fatalf("main refused but the branch confirmed %q", value)
		}
	}
	requireJobAdCovered(t, "word", words, seenWords)
	requireJobAdCovered(t, "name", names, seenNames)
	requireJobAdIndicesCovered(t, "form", len(forms), seenForms)
	requireJobAdIndicesCovered(t, "placement", len(placements), seenPlacements)
	if refused == 0 {
		t.Fatal("no generated value was refused on main")
	}
}

// requireJobAdWordMatrix checks the words in every combination.
func requireJobAdWordMatrix(t *testing.T, words []string) {
	t.Helper()
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	names := jobAdSortedNames(bundledUnixShellNames(t))
	forms := jobAdWordForms()
	placements := jobAdPlacements()
	seenWords := make([]bool, len(words))
	for wi, word := range words {
		seenWords[wi] = true
		t.Run(word, func(t *testing.T) {
			t.Parallel()
			refused := 0
			seenNames := make([]bool, len(names))
			seenForms := make([]bool, len(forms))
			seenPlacements := make([]bool, len(placements))
			for ni, name := range names {
				seenNames[ni] = true
				for fi := range forms {
					seenForms[fi] = true
					for pi := range placements {
						seenPlacements[pi] = true
						value := placements[pi].value(forms[fi](word, name))
						if !mainRefuses(patterns, files, value) {
							continue
						}
						refused++
						if !branchRefuses(patterns, files, value) {
							t.Fatalf("main refused but the branch confirmed %q", value)
						}
					}
				}
			}
			requireJobAdBoolsCovered(t, "name", seenNames)
			requireJobAdBoolsCovered(t, "form", seenForms)
			requireJobAdBoolsCovered(t, "placement", seenPlacements)
			if refused == 0 {
				t.Fatal("no generated value was refused on main")
			}
		})
	}
	requireJobAdBoolsCovered(t, "word", seenWords)
}

// TestJobAdWordCommandsStayBlocked checks the generated commands the default
// branch refused in form, query, JSON and multipart requests, alone and after
// a valid job advertisement, through the engine.
func TestJobAdWordCommandsStayBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	ip := netip.MustParseAddr("203.0.113.4")
	encodings := []string{"form", "query", "json", "multipart"}
	forms := jobAdWordForms()
	formIndexes := []int{0, 3, 5, 6}
	names := []string{"sh", "bash", "id", "ls", "cat", "find", "make", "tail", "watch", "time", "split", "touch"}
	placements := []func(attack string) string{
		func(attack string) string { return attack },
		func(attack string) string { return attack + " " + jobAdText },
	}
	seenForms, seenEncodings, seenNames := map[int]bool{}, map[string]bool{}, map[string]bool{}
	checked := 0
	for _, fi := range formIndexes {
		seenForms[fi] = true
		for _, name := range names {
			seenNames[name] = true
			for ei, encoding := range encodings {
				seenEncodings[encoding] = true
				placement := placements[(fi+ei)%len(placements)]
				value := placement(forms[fi]("time", name))
				if !mainRefuses(patterns, files, value) {
					continue
				}
				r := jobAdRequestIn(t, encoding, value)
				result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
				_ = r.Body.Close()
				checked++
				if !blocked {
					t.Errorf("%s: command passed %q ids=%v waived=%v", encoding, value, result.RuleIDs, result.ProseWaived)
				}
			}
		}
	}
	for _, fi := range formIndexes {
		if !seenForms[fi] {
			t.Fatalf("form %d left out of the generated cases", fi)
		}
	}
	requireJobAdCovered(t, "encoding", encodings, seenEncodings)
	requireJobAdCovered(t, "name", names, seenNames)
	if checked == 0 {
		t.Fatal("no value was checked")
	}
}
