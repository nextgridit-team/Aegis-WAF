package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

const jobAdText = "Full time or part time, 5-day week, no split shifts. We offer: fair pay, free meals, a team that laughs. Apply: jobs@example.com"

func jobAdRequest(text string) *http.Request {
	body, e := json.Marshal(map[string]string{
		"title": "Cook wanted (m/f/d)",
		"text":  text,
		"type":  "job",
	})
	if e != nil {
		panic(e)
	}
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://app.test/api/ads", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	return r
}

func bundledUnixCommandPatterns(tb testing.TB) map[int]*regexp.Regexp {
	tb.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		tb.Fatal(e)
	}
	patterns := unixCommandPatterns(set)
	for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule} {
		if patterns[id] == nil {
			tb.Fatalf("the pattern of %d was not found in the rule set", id)
		}
	}
	return patterns
}

// bundledUnixFiles returns the files of the shipped rule set.
func bundledUnixFiles(tb testing.TB) signatureFS {
	tb.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		tb.Fatal(e)
	}
	return set.Files
}

// bundledUnixShellNames returns the command names of the shipped rule set's
// shell lists.
func bundledUnixShellNames(tb testing.TB) map[string]struct{} {
	tb.Helper()
	names := sentenceTimeShellNames(bundledUnixFiles(tb))
	if len(names) < 100 {
		tb.Fatalf("the command name lists are incomplete: %d names", len(names))
	}
	return names
}

// TestJobAdvertisementsUseTimeAndFreeAsOrdinaryWords keeps exercising the
// prose waiver on the command words the command rules read after "time" and
// "free" in ordinary job advertisements.
func TestJobAdvertisementsUseTimeAndFreeAsOrdinaryWords(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, c := range map[string]struct {
		text   string
		waived []int
	}{
		"advertisement in a JSON field": {"Full time find a way to grow, free meals provided.", []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule}},
		"time off":                      {"Time look at the plan, free tools provided.", []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule}},
		"part or full time":             {"Part time sort the list, free meals on shift.", []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule}},
		"tips shared":                   {"Part time sort the shelves, free meals on shift.", []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule}},
		"staff meals":                   {"Full time find a way to apply, fair pay and free meals.", []int{unixCommandRule}},
		"free tools":                    {"Full time look after the team, free tools provided.", []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule}},
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked, status := a.inspectManaged(runtime, options, jobAdRequest(c.text), netip.MustParseAddr("203.0.113.4"))
			if blocked || status == 403 {
				t.Fatalf("job advertisement refused: status=%d %+v", status, result)
			}
			if !slices.Equal(result.ProseWaived, c.waived) {
				t.Fatalf("waived=%v, want %v (rule ids %v)", result.ProseWaived, c.waived, result.RuleIDs)
			}
			for _, id := range c.waived {
				if !slices.Contains(result.RuleIDs, id) {
					t.Errorf("waived rule %d is missing from the rule ids: %v", id, result.RuleIDs)
				}
			}
		})
	}
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked, _ := off.inspectManaged(offRuntime, offOptions, jobAdRequest("Full time find a way to grow, free meals provided."), netip.MustParseAddr("203.0.113.4")); !blocked || len(result.ProseWaived) != 0 {
		t.Errorf("prose confirmation off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func TestJobAdvertisementsKeepShellCommandsBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, text := range map[string]string{
		"option":                      "time sh -c id",
		"pipe":                        "time sh | id",
		"separator":                   "time sh && id",
		"line break":                  "time sh\nid",
		"path argument":               "time sh ./run",
		"assignment":                  "time A=1 sh /etc/passwd",
		"short command option":        "time ls -la",
		"perk command":                "free && echo hi",
		"time in a sentence":          "the time sh x",
		"option in a sentence":        "the time sh -c x",
		"marked name":                 "the time s)h x",
		"mark after the name":         "the time sed) x",
		"mark inside the name":        "the time s)ed x",
		"path argument in a sentence": "the time sh ./config.fish x",
		"path command in a sentence":  "the time ./sh x",
		"option beside a job ad":      "Full time or part time, 5-day week, no split shifts. We offer: fair pay, free meals, a team that laughs. time sh -c id",
		"pipe beside a job ad":        "Part time, free tools, work outdoors. time sh | id",
		"command beside a job ad":     "The ad says full time, free meals, training provided. time sh && id",
		"perk beside a job ad":        "Time off, free meals, training provided. free && echo hi",
		"command beside an ad":        "Full time or part time, free meals, tips shared. the time sh x",
		"path command beside an ad":   "Time off, free meals, training provided. the time ./sh x",
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked, _ := a.inspectManaged(runtime, options, jobAdRequest(text), netip.MustParseAddr("203.0.113.4"))
			if !blocked {
				t.Fatalf("shell command passed: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
			}
		})
	}
}

func TestJobAdSentencePatterns(t *testing.T) {
	t.Parallel()
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	for _, text := range []string{
		jobAdText, "Time off, free meals, training provided.", "Part time or full time, free meals on shift.",
		"Full time or part time, free meals, tips shared.", "Full time, free staff meals, no split shifts.", "Part time, free tools, work outdoors.",
	} {
		for id, pattern := range patterns {
			if !pattern.MatchString(text) {
				continue
			}
			if !onlySentencesFor(id, pattern, files, []string{text}) {
				t.Errorf("%d confirmed a sentence it should waive: %q", id, text)
			}
		}
	}
	for id, values := range map[int][]string{
		unixShortCommandRule:  {"time sh -c id", "time sh | id", "time sh && id", "time sh\nid", "time ls -la", "time A=1 sh /etc/passwd", "time sh ./run"},
		unixDirectCommandRule: {"time sh -c id", "time sh | id", "time sh && id", "time sh\nid", "time ls -la", "time A=1 sh /etc/passwd", "time sh ./run"},
		unixCommandRule:       {"free && echo hi", "Hi\nfind / -name a", "Hi; Find the file", "Hi\nLook at this; find a"},
	} {
		pattern := patterns[id]
		for _, value := range values {
			if !pattern.MatchString(value) {
				continue
			}
			if onlySentencesFor(id, pattern, files, []string{value}) {
				t.Errorf("%d confirmed a command: %q", id, value)
			}
		}
	}
}

func TestJobAdSentenceLimits(t *testing.T) {
	t.Parallel()
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	long := "Time off, free meals, training provided." + strings.Repeat("a", sentenceMaxBytes)
	half := "Time off, free meals, training provided." + strings.Repeat("a", sentenceMaxBytes/2)
	for id, pattern := range patterns {
		sentence := "Time off, free meals, training provided."
		if !onlySentencesFor(id, pattern, files, []string{sentence}) {
			t.Errorf("%d: the sentence was not confirmed", id)
		}
		for name, values := range map[string][]string{
			"too long":          {long},
			"too long together": {half, half},
			"invalid UTF-8":     {"Time off, free meals, training provided.\xff"},
			"no values":         nil,
		} {
			if onlySentencesFor(id, pattern, files, values) {
				t.Errorf("%d %s: confirmed %d values", id, name, len(values))
			}
		}
	}
}

func TestUnixCommandPatternsFailClosed(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	patterns := unixCommandPatterns(set)
	for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule} {
		if patterns[id] == nil {
			t.Fatalf("the pattern of %d was not found in the rule set", id)
		}
	}
	read := func(text string) map[int]*regexp.Regexp {
		return unixCommandPatterns(signatureSet{Files: signatureFS{unixCommandFile: []byte(text)}})
	}
	rules := "SecRule ARGS \"@rx (a\" \\\n \"id:932230,\\\nSecRule ARGS \"@rx a\\\"b.c$\" \\\n \"id:932235,\\\nSecRule ARGS \"@rx b\" \\\n \"id:932250,\\\nSecRule ARGS \"@rx c\" \\\n \"id:932236,\\\""
	got := read(rules)
	if len(got) != 2 || got[unixCommandRule] == nil || got[unixDirectCommandRule] == nil || got[unixShortCommandRule] != nil {
		t.Errorf("the patterns must be read and compiled as the engine does: %v", got)
	}
	if !got[unixCommandRule].MatchString("a\"b\nc") || got[unixCommandRule].MatchString("a\"b\nc\nd") || !got[unixDirectCommandRule].MatchString("b") {
		t.Error("a compiled pattern does not match its text")
	}
	if len(read("")) != 0 {
		t.Error("found a pattern in an empty rule set")
	}
	if again := unixCommandPatterns(set); len(again) != len(patterns) || !again[unixCommandRule].MatchString("x;find a") {
		t.Error("the patterns of another rule set were returned")
	}
	for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule} {
		if (&waiverContext{}).waiveSentence(nil, id, nil, 5) {
			t.Errorf("%d: confirmed without a pattern", id)
		}
	}
}

// previousNeutralSentences is the neutralisation of the default branch, which
// left no text after "time" unchecked.
func previousNeutralSentences(value string) string {
	value = sentenceOpening.ReplaceAllStringFunc(value, func(line string) string {
		part := sentenceOpening.FindStringSubmatch(line)
		rest := sentenceTag.ReplaceAllString(part[4], " ")
		if !sentenceRest.MatchString(rest) || sentenceCommand.MatchString(rest) {
			return line
		}
		return part[1] + part[2] + sentenceWord + part[4]
	})
	return sentenceTime.ReplaceAllString(value, "${1}"+sentenceWord)
}

// previousOnlySentences is the sentence check of the default branch.
func previousOnlySentences(pattern *regexp.Regexp, value string) bool {
	return !pattern.MatchString(previousNeutralSentences(neutralClauses(neutralEntities(neutralLinks(value)))))
}

// patternRefuses reports whether a value is refused by one of the three
// command rules. With previous set, it answers as the default branch did:
// 932230 and 932250 waived nothing and 932235 used the previous check.
func patternRefuses(files signatureFS, patterns map[int]*regexp.Regexp, value string, previous bool) bool {
	for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule} {
		pattern := patterns[id]
		if !pattern.MatchString(value) {
			continue
		}
		switch {
		case previous && id == unixCommandRule:
			if previousOnlySentences(pattern, value) {
				continue
			}
		case !previous:
			if onlySentencesFor(id, pattern, files, []string{value}) {
				continue
			}
		}
		return true
	}
	return false
}

// jobAdMatchVariants returns the two ways the separator joins the word before
// "time" and the command name after it.
func jobAdMatchVariants() []func(word, name, sep string) string {
	return []func(word, name, sep string) string{
		func(word, name, sep string) string { return word + " time " + name + sep + "id" },
		func(word, name, sep string) string { return word + " time" + sep + name + " id" },
	}
}

// jobAdMatchCases returns the fixed rotation sample of the comparison. Without
// the race detector the test builds the complete matrix itself.
func jobAdMatchCases(words, names, seps []string) []jobAdMatchEntry {
	variants := len(jobAdMatchVariants())
	placements := len(jobAdPlacements())
	count := jobAdMatrixSize(len(words), len(names), len(seps), variants, placements)
	entries := make([]jobAdMatchEntry, 0, count)
	for i := 0; i < count; i++ {
		entries = append(entries, jobAdMatchEntry{
			word:      words[i%len(words)],
			name:      names[i%len(names)],
			sep:       seps[i%len(seps)],
			variant:   i % variants,
			placement: i % placements,
		})
	}
	return entries
}

// jobAdMatchEntry is one generated value of the systematic comparison.
type jobAdMatchEntry struct {
	word      string
	name      string
	sep       string
	variant   int
	placement int
}

// TestJobAdSentencesMatchMain checks every listed word before "time", every
// shell and command name of the rule set and every separator, alone and
// beside a valid job advertisement: the branch keeps blocked everything the
// default branch blocked. The complete matrix runs in "swarm gate quick"; the
// race job runs a fixed rotation sample that still holds every word, name,
// separator and placement at least once. Both modes assert that nothing is
// left out of the generated lists.
func TestJobAdSentencesMatchMain(t *testing.T) {
	t.Parallel()
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	names := jobAdSortedNames(bundledUnixShellNames(t))
	separators := []string{" ", ";", "&", "&&", "|", "||", "\n", "\r\n"}
	variants := jobAdMatchVariants()
	placements := jobAdPlacements()
	if raceDetectorEnabled {
		entries := jobAdMatchCases(sentenceTimeWords, names, separators)
		seenWords, seenNames, seenSeps := map[string]bool{}, map[string]bool{}, map[string]bool{}
		seenVariants, seenPlacements := map[int]bool{}, map[int]bool{}
		refused := 0
		for _, entry := range entries {
			seenWords[entry.word] = true
			seenNames[entry.name] = true
			seenSeps[entry.sep] = true
			seenVariants[entry.variant] = true
			seenPlacements[entry.placement] = true
			attack := variants[entry.variant](entry.word, entry.name, entry.sep)
			if !patternRefuses(files, patterns, attack, true) {
				continue
			}
			refused++
			value := placements[entry.placement].value(attack)
			if !patternRefuses(files, patterns, value, false) {
				t.Fatalf("main refused but the branch confirmed %q", value)
			}
		}
		requireJobAdCovered(t, "word", sentenceTimeWords, seenWords)
		requireJobAdCovered(t, "name", names, seenNames)
		requireJobAdCovered(t, "separator", separators, seenSeps)
		requireJobAdIndicesCovered(t, "variant", len(variants), seenVariants)
		requireJobAdIndicesCovered(t, "placement", len(placements), seenPlacements)
		if refused == 0 {
			t.Fatalf("no generated value was refused on main")
		}
		return
	}
	seenWords := make([]bool, len(sentenceTimeWords))
	for wi, word := range sentenceTimeWords {
		seenWords[wi] = true
		t.Run(word, func(t *testing.T) {
			t.Parallel()
			refused := 0
			seenNames := make([]bool, len(names))
			seenSeps := make([]bool, len(separators))
			seenVariants := make([]bool, len(variants))
			seenPlacements := make([]bool, len(placements))
			for ni, name := range names {
				for si, sep := range separators {
					for vi := range variants {
						// The answer on main belongs to the attack, not to its
						// placement, so it is asked once for all placements.
						attack := variants[vi](word, name, sep)
						refusedOnMain := patternRefuses(files, patterns, attack, true)
						for pi := range placements {
							seenNames[ni] = true
							seenSeps[si] = true
							seenVariants[vi] = true
							seenPlacements[pi] = true
							if !refusedOnMain {
								continue
							}
							refused++
							value := placements[pi].value(attack)
							if !patternRefuses(files, patterns, value, false) {
								t.Fatalf("main refused but the branch confirmed %q", value)
							}
						}
					}
				}
			}
			requireJobAdBoolsCovered(t, "name", seenNames)
			requireJobAdBoolsCovered(t, "separator", seenSeps)
			requireJobAdBoolsCovered(t, "variant", seenVariants)
			requireJobAdBoolsCovered(t, "placement", seenPlacements)
			if refused == 0 {
				t.Fatalf("no generated value was refused on main")
			}
		})
	}
	requireJobAdBoolsCovered(t, "word", seenWords)
}

// jobAdShape is one way a command name can stand after "time" in a value.
type jobAdShape struct {
	name string
	form func(word, name, sep string) string
}

// jobAdShapes returns the ways a command name can follow "time" on the line:
// right behind it, behind a separator, line break or pipe, with a character
// the rules skip between the letters of the name or after it.
func jobAdShapes() []jobAdShape {
	shapes := []jobAdShape{
		{"next word", func(word, name, sep string) string { return word + " time " + name + sep + "id" }},
		{"separator before name", func(word, name, sep string) string { return word + " time" + sep + name + " id" }},
		{"line break before name", func(word, name, sep string) string { return word + " time\n" + name + sep + "id" }},
		{"later line", func(word, name, sep string) string { return word + " time text\n" + name + sep + "id" }},
		{"pipe before name", func(word, name, sep string) string { return word + " time|" + name + sep + "id" }},
		{"and before name", func(word, name, sep string) string { return word + " time&&" + name + sep + "id" }},
	}
	for _, mark := range []string{`"`, `'`, `)`, `[`, `\`} {
		mark := mark
		shapes = append(shapes, jobAdShape{
			name: "name with mark " + mark,
			form: func(word, name, sep string) string {
				return word + " time " + jobAdMarked(name, mark) + sep + "id"
			},
		}, jobAdShape{
			name: "mark after name " + mark,
			form: func(word, name, _ string) string {
				return word + " time " + name + mark + " x"
			},
		})
	}
	return shapes
}

// jobAdMarked puts a character the rules skip into the middle of a name.
func jobAdMarked(name, mark string) string {
	if len(name) < 2 {
		return name + mark
	}
	at := len(name) / 2
	return name[:at] + mark + name[at:]
}

// jobAdShapeEntry is one generated value of the shape comparison.
type jobAdShapeEntry struct {
	shape     int
	name      string
	sep       string
	word      string
	placement int
}

// jobAdShapeCases returns the fixed rotation sample of the shape comparison.
// Without the race detector the test builds the complete matrix itself.
func jobAdShapeCases(shapes []jobAdShape, words, names, seps []string) []jobAdShapeEntry {
	placements := len(jobAdPlacements())
	count := jobAdMatrixSize(len(shapes), len(words), len(names), len(seps), placements)
	entries := make([]jobAdShapeEntry, 0, count)
	for i := 0; i < count; i++ {
		entries = append(entries, jobAdShapeEntry{
			shape:     i % len(shapes),
			name:      names[i%len(names)],
			sep:       seps[i%len(seps)],
			word:      words[i%len(words)],
			placement: i % placements,
		})
	}
	return entries
}

// TestJobAdTimeShapesMatchMain extends the generated shapes of the systematic
// comparison: the command stands behind a separator, line break or pipe, or in
// a name with a character the rules skip inside or after it. Everything the
// default branch refuses stays refused, alone and beside
// a valid job advertisement. The complete matrix runs in "swarm gate quick";
// the race job runs a fixed rotation sample that still holds every shape,
// word, name, separator and placement at least once. Both modes assert that
// nothing is left out of the generated lists.
func TestJobAdTimeShapesMatchMain(t *testing.T) {
	t.Parallel()
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	names := jobAdSortedNames(bundledUnixShellNames(t))
	separators := []string{" ", ";", "&", "&&", "|", "||", "\n", "\r\n"}
	shapes := jobAdShapes()
	placements := jobAdPlacements()
	if raceDetectorEnabled {
		entries := jobAdShapeCases(shapes, sentenceTimeWords, names, separators)
		seenNames, seenSeps, seenWords := map[string]bool{}, map[string]bool{}, map[string]bool{}
		seenShapes, seenPlacements := map[int]bool{}, map[int]bool{}
		refused := 0
		for _, entry := range entries {
			seenNames[entry.name] = true
			seenSeps[entry.sep] = true
			seenWords[entry.word] = true
			seenShapes[entry.shape] = true
			seenPlacements[entry.placement] = true
			attack := shapes[entry.shape].form(entry.word, entry.name, entry.sep)
			if !patternRefuses(files, patterns, attack, true) {
				continue
			}
			refused++
			value := placements[entry.placement].value(attack)
			if !patternRefuses(files, patterns, value, false) {
				t.Fatalf("main refused but the branch confirmed %q", value)
			}
		}
		requireJobAdCovered(t, "name", names, seenNames)
		requireJobAdCovered(t, "separator", separators, seenSeps)
		requireJobAdCovered(t, "word", sentenceTimeWords, seenWords)
		requireJobAdIndicesCovered(t, "shape", len(shapes), seenShapes)
		requireJobAdIndicesCovered(t, "placement", len(placements), seenPlacements)
		if refused == 0 {
			t.Fatalf("no generated value was refused on main")
		}
		return
	}
	seenShapes := make([]bool, len(shapes))
	for si, shape := range shapes {
		seenShapes[si] = true
		t.Run(shape.name, func(t *testing.T) {
			t.Parallel()
			refused, index := 0, 0
			seenNames := make([]bool, len(names))
			seenSeps := make([]bool, len(separators))
			seenWords := make([]bool, len(sentenceTimeWords))
			seenPlacements := make([]bool, len(placements))
			for ni, name := range names {
				for sepI, sep := range separators {
					wordIndex := index % len(sentenceTimeWords)
					word := sentenceTimeWords[wordIndex]
					index++
					seenNames[ni] = true
					seenSeps[sepI] = true
					seenWords[wordIndex] = true
					for pi := range placements {
						seenPlacements[pi] = true
						attack := shape.form(word, name, sep)
						if !patternRefuses(files, patterns, attack, true) {
							continue
						}
						refused++
						value := placements[pi].value(attack)
						if !patternRefuses(files, patterns, value, false) {
							t.Fatalf("main refused but the branch confirmed %q", value)
						}
					}
				}
			}
			requireJobAdBoolsCovered(t, "name", seenNames)
			requireJobAdBoolsCovered(t, "separator", seenSeps)
			requireJobAdBoolsCovered(t, "word", seenWords)
			requireJobAdBoolsCovered(t, "placement", seenPlacements)
			if refused == 0 {
				t.Fatalf("no generated value was refused on main")
			}
		})
	}
	requireJobAdBoolsCovered(t, "shape", seenShapes)
}

func jobAdRequestIn(t *testing.T, encoding, value string) *http.Request {
	t.Helper()
	switch encoding {
	case "form":
		return proseRequest("POST", "/jobs/new", "text="+url.QueryEscape(value))
	case "query":
		return proseRequest("GET", "/jobs/new?text="+url.QueryEscape(value), "")
	case "multipart":
		return multipartFormRequest(t, "/jobs/new", [][2]string{{"text", value}})
	case "json":
		body, e := json.Marshal(map[string]string{"title": "Cook wanted", "text": value, "type": "job"})
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequestWithContext(context.Background(), "POST", "http://app.test/api/ads", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "browser")
		r.Header.Set("Accept", "text/html")
		return r
	default:
		t.Fatalf("unknown encoding %q", encoding)
		return nil
	}
}

// jobAdBlockSpec is one request the placement comparison sends through the
// engine: an attack the default branch refuses, in one encoding and placement.
type jobAdBlockSpec struct {
	encoding  string
	attack    string
	placement int
}

// TestJobAdSentencesBlockCommandsInEveryPlacement checks the generated
// commands in form, query, JSON and multipart bodies, with and without a
// valid job advertisement, and that the advertisement alone still passes. The
// complete matrix runs in "swarm gate quick"; the race job runs a fixed
// rotation sample that still holds every word, name, separator, shape and
// placement at least once. Both modes assert that nothing is left out of the
// generated lists.
func TestJobAdSentencesBlockCommandsInEveryPlacement(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	ip := netip.MustParseAddr("203.0.113.4")
	encodings := []string{"form", "query", "json", "multipart"}
	separators := []string{" ", ";", "&", "&&", "|", "||", "\n", "\r\n", "	"}
	shells := []string{"sh", "bash", "dash", "zsh", "ksh", "fish", "ash", "busybox"}
	commands := []string{"id", "ls", "cat", "echo", "find", "free", "curl", "wget", "python", "tar", "whoami", "rm", "cp", "kill", "env"}
	names := append(append([]string{}, shells...), commands...)
	names = append(names, "time")
	rests := []string{
		" time now sh x",
		" time is sh x",
		" time please sh x",
		" time a sh x",
		" time s)h x",
		" time sed) x",
		" time s)ed x",
		" time config.fish x",
		" time .dockerenv x",
	}
	words := sentenceTimeWords
	all := jobAdSortedNames(bundledUnixShellNames(t))
	shapes := jobAdShapes()
	placements := jobAdPlacements()
	seenEncodings, seenNames, seenSeps := map[string]bool{}, map[string]bool{}, map[string]bool{}
	seenWords, seenAll, seenRests := map[string]bool{}, map[string]bool{}, map[string]bool{}
	seenShapes, seenPlacements, seenRestForms := map[int]bool{}, map[int]bool{}, map[int]bool{}
	var specs []jobAdBlockSpec
	add := func(encoding, attack string, placement int) {
		if !patternRefuses(files, patterns, attack, true) {
			return
		}
		specs = append(specs, jobAdBlockSpec{encoding: encoding, attack: attack, placement: placement})
	}
	for _, encoding := range encodings {
		result, blocked, status := a.inspectManaged(runtime, options, jobAdRequestIn(t, encoding, jobAdText), ip)
		if blocked || status == 403 {
			t.Fatalf("%s: job advertisement refused: status=%d %+v", encoding, status, result)
		}
	}
	if raceDetectorEnabled {
		count := jobAdMatrixSize(len(encodings), len(names), len(separators), len(words), len(placements))
		for i := 0; i < count; i++ {
			encoding := encodings[i%len(encodings)]
			name := names[i%len(names)]
			sep := separators[i%len(separators)]
			word := words[i%len(words)]
			placement := i % len(placements)
			seenEncodings[encoding], seenNames[name], seenSeps[sep], seenWords[word], seenPlacements[placement] = true, true, true, true, true
			add(encoding, word+" time "+name+sep+"id", placement)
		}
		count = jobAdMatrixSize(len(encodings), len(rests), 2, len(placements))
		for i := 0; i < count; i++ {
			encoding := encodings[i%len(encodings)]
			rest := rests[i%len(rests)]
			form := i % 2
			placement := i % len(placements)
			seenEncodings[encoding], seenRests[rest], seenRestForms[form], seenPlacements[placement] = true, true, true, true
			if form == 0 {
				add(encoding, words[i%len(words)]+rest, placement)
			} else {
				add(encoding, "the"+rest, placement)
			}
		}
		count = jobAdMatrixSize(len(encodings), len(all), len(shapes), len(words), len(separators), len(placements))
		for i := 0; i < count; i++ {
			encoding := encodings[i%len(encodings)]
			name := all[i%len(all)]
			shapeIndex := i % len(shapes)
			word := words[i%len(words)]
			sep := separators[i%len(separators)]
			placement := i % len(placements)
			seenEncodings[encoding], seenAll[name], seenShapes[shapeIndex], seenWords[word], seenSeps[sep], seenPlacements[placement] = true, true, true, true, true, true
			add(encoding, shapes[shapeIndex].form(word, name, sep), placement)
		}
	} else {
		for ei, encoding := range encodings {
			for ni, name := range names {
				for si, sep := range separators {
					word := words[(ei*len(names)+ni+si)%len(words)]
					seenEncodings[encoding], seenNames[name], seenSeps[sep], seenWords[word] = true, true, true, true
					for pi := range placements {
						seenPlacements[pi] = true
						add(encoding, word+" time "+name+sep+"id", pi)
					}
				}
			}
		}
		for ei, encoding := range encodings {
			for index, rest := range rests {
				for form := 0; form < 2; form++ {
					seenEncodings[encoding], seenRests[rest], seenRestForms[form] = true, true, true
					for pi := range placements {
						seenPlacements[pi] = true
						if form == 0 {
							seenWords[words[(ei+index)%len(words)]] = true
							add(encoding, words[(ei+index)%len(words)]+rest, pi)
						} else {
							add(encoding, "the"+rest, pi)
						}
					}
				}
			}
		}
		index := 0
		for _, encoding := range encodings {
			for _, name := range all {
				shapeIndex := index % len(shapes)
				word := words[index%len(words)]
				sep := separators[index%len(separators)]
				index++
				seenEncodings[encoding], seenAll[name], seenShapes[shapeIndex], seenWords[word], seenSeps[sep] = true, true, true, true, true
				for pi := range placements {
					seenPlacements[pi] = true
					add(encoding, shapes[shapeIndex].form(word, name, sep), pi)
				}
			}
		}
	}
	requireJobAdCovered(t, "encoding", encodings, seenEncodings)
	requireJobAdCovered(t, "name", names, seenNames)
	requireJobAdCovered(t, "shell name", all, seenAll)
	requireJobAdCovered(t, "separator", separators, seenSeps)
	requireJobAdCovered(t, "word", words, seenWords)
	requireJobAdCovered(t, "rest", rests, seenRests)
	requireJobAdIndicesCovered(t, "shape", len(shapes), seenShapes)
	requireJobAdIndicesCovered(t, "placement", len(placements), seenPlacements)
	requireJobAdIndicesCovered(t, "rest form", 2, seenRestForms)
	checked := 0
	for _, spec := range specs {
		checked++
		value := placements[spec.placement].value(spec.attack)
		r := jobAdRequestIn(t, spec.encoding, value)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		_ = r.Body.Close()
		if !blocked {
			t.Errorf("%s: shell command passed: %q ids=%v waived=%v", spec.encoding, value, result.RuleIDs, result.ProseWaived)
		}
	}
	if checked == 0 {
		t.Fatal("no value was checked")
	}
}

// jobAdLetterVariants returns the spellings of a name in which one letter is
// replaced by another member of its unicode.SimpleFold orbit, apart from its
// upper and lower case: the spellings the rules read as the same name.
func jobAdLetterVariants(name string) []string {
	runes := []rune(name)
	var out []string
	for at, r := range runes {
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next == unicode.ToLower(r) || next == unicode.ToUpper(r) {
				continue
			}
			out = append(out, string(runes[:at])+string(next)+string(runes[at+1:]))
		}
	}
	return out
}

// jobAdLetterForm is one position of the variant after "time".
type jobAdLetterForm struct {
	value func(variant string) string
}

// jobAdLetterForms returns the positions after "time" and after a separator.
func jobAdLetterForms() []jobAdLetterForm {
	return []jobAdLetterForm{
		{func(variant string) string { return "the time " + variant + " x" }},
		{func(variant string) string { return "the time; " + variant + " x" }},
	}
}

// jobAdLetterCase is one spelling of a name that the short or direct command
// pattern reads in one position after "time".
type jobAdLetterCase struct {
	name    string
	variant string
	form    int
}

// jobAdLetterCases returns every variant spelling the short and direct command
// patterns read, as the first word after "time" and after a separator.
func jobAdLetterCases(t *testing.T, names []string, patterns map[int]*regexp.Regexp) []jobAdLetterCase {
	t.Helper()
	forms := jobAdLetterForms()
	var cases []jobAdLetterCase
	for _, raw := range names {
		for _, variant := range jobAdLetterVariants(raw) {
			for formIndex, form := range forms {
				text := form.value(variant)
				if !patterns[unixShortCommandRule].MatchString(text) && !patterns[unixDirectCommandRule].MatchString(text) {
					continue
				}
				cases = append(cases, jobAdLetterCase{name: raw, variant: variant, form: formIndex})
			}
		}
	}
	return cases
}

// jobAdLetterSpec is one request of the variant comparison: one matched case,
// in one placement and request encoding.
type jobAdLetterSpec struct {
	text     string
	encoding string
}

// TestJobAdTimeLetterVariantsMatchMain checks, through the engine, that every
// command name the short and direct command patterns read, with one letter in
// another spelling the rules read alike, stays refused in form, query, JSON and
// multipart requests, alone, beside a valid job advertisement, as the first
// word after "time" and behind a separator: every value the default branch
// refuses stays refused. The complete matrix runs in "swarm gate quick"; the
// race job runs every matched spelling once with the encoding and placement
// rotated over the list, so every spelling, name, position, encoding and
// placement appears at least once. Both modes assert that nothing is left out
// of the generated lists.
func TestJobAdTimeLetterVariantsMatchMain(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	patterns := bundledUnixCommandPatterns(t)
	ip := netip.MustParseAddr("203.0.113.4")
	encodings := []string{"form", "query", "json", "multipart"}
	names := jobAdSortedNames(bundledUnixShellNames(t))
	forms := jobAdLetterForms()
	placements := jobAdPlacements()
	cases := jobAdLetterCases(t, names, patterns)
	var specs []jobAdLetterSpec
	seenEncodings := map[string]bool{}
	seenForms, seenPlacements, seenCases := map[int]bool{}, map[int]bool{}, map[int]bool{}
	seenNames := map[string]bool{}
	if raceDetectorEnabled {
		count := jobAdMatrixSize(len(cases), len(encodings), len(forms), len(placements))
		for i := 0; i < count; i++ {
			caseIndex := i % len(cases)
			item := cases[caseIndex]
			encoding := encodings[i%len(encodings)]
			placement := i % len(placements)
			seenEncodings[encoding], seenForms[item.form], seenPlacements[placement], seenCases[caseIndex], seenNames[item.name] = true, true, true, true, true
			specs = append(specs, jobAdLetterSpec{
				text:     placements[placement].value(forms[item.form].value(item.variant)),
				encoding: encoding,
			})
		}
	} else {
		for caseIndex, item := range cases {
			text := forms[item.form].value(item.variant)
			seenForms[item.form], seenCases[caseIndex], seenNames[item.name] = true, true, true
			for placementIndex, placement := range placements {
				for _, encoding := range encodings {
					seenEncodings[encoding], seenPlacements[placementIndex] = true, true
					specs = append(specs, jobAdLetterSpec{
						text:     placement.value(text),
						encoding: encoding,
					})
				}
			}
		}
	}
	requireJobAdCovered(t, "encoding", encodings, seenEncodings)
	requireJobAdIndicesCovered(t, "position", len(forms), seenForms)
	requireJobAdIndicesCovered(t, "placement", len(placements), seenPlacements)
	requireJobAdIndicesCovered(t, "variant case", len(cases), seenCases)
	expectedNames := map[string]bool{}
	for _, item := range cases {
		expectedNames[item.name] = true
	}
	for raw := range expectedNames {
		if !seenNames[raw] {
			t.Fatalf("name left out of the generated cases: %q", raw)
		}
	}
	commandIDs := []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule}
	checked := 0
	for _, spec := range specs {
		checked++
		r := jobAdRequestIn(t, spec.encoding, spec.text)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		_ = r.Body.Close()
		if blocked {
			continue
		}
		for _, id := range result.RuleIDs {
			if slices.Contains(commandIDs, id) {
				t.Errorf("%s: command rule %d matched and passed: %q waived=%v", spec.encoding, id, spec.text, result.ProseWaived)
			}
		}
	}
	if len(cases) == 0 || checked == 0 {
		t.Fatalf("no value was checked: cases=%d checked=%d", len(cases), checked)
	}
}

func FuzzJobAdSentences(f *testing.F) {
	patterns := bundledUnixCommandPatterns(f)
	files := bundledUnixFiles(f)
	for _, seed := range []string{
		jobAdText,
		"Time off, free meals, training provided.",
		"Part time, free tools, work outdoors.",
		"Time off, free meals, training provided. the time now \u017fh x",
		"Part time, free tools, work outdoors. the time is \u212Ash x",
		"At the same time split the order. the time \u017fed x",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{
			"\ntime sh -c id", " time sh | id", " time sh && id", "; time ls -la",
			"\nfind / -name a", " free && echo hi",
			" time now sh x", " time text\nsh x", " time s)h x", " time sed) x", " time config.fish x", " time .dockerenv x",
			" the time now \u017fh x", " the time \u212Ash x",
		} {
			combined := value + attack
			matched, refused := false, false
			for id, pattern := range patterns {
				if !pattern.MatchString(combined) {
					continue
				}
				matched = true
				if !onlySentencesFor(id, pattern, files, []string{combined}) {
					refused = true
				}
			}
			if matched && !refused {
				t.Errorf("confirmed an attack: %q", combined)
			}
		}
	})
}

func BenchmarkJobAdSentences(b *testing.B) {
	patterns := bundledUnixCommandPatterns(b)
	files := bundledUnixFiles(b)
	fill := func(part string) string { return strings.Repeat(part, sentenceMaxBytes/len(part)) }
	for name, value := range map[string]string{
		"advertisement": jobAdText,
		"time":          fill("Full time, "),
		"free":          fill("free meals, "),
		"refused":       fill("time sh -c id; "),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				for id, pattern := range patterns {
					onlySentencesFor(id, pattern, files, []string{value})
				}
			}
		})
	}
}
