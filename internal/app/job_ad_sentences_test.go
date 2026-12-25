package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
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

func TestJobAdvertisementsUseTimeAndFreeAsOrdinaryWords(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, c := range map[string]struct {
		text   string
		waived []int
	}{
		"advertisement in a JSON field": {jobAdText, []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule}},
		"time off":                      {"Time off, free meals, training provided.", []int{unixShortCommandRule, unixDirectCommandRule}},
		"part or full time":             {"Part time or full time, free meals on shift.", []int{unixShortCommandRule, unixDirectCommandRule}},
		"tips shared":                   {"Full time or part time, free meals, tips shared.", []int{unixShortCommandRule, unixDirectCommandRule}},
		"staff meals":                   {"Full time, free staff meals, no split shifts.", []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule}},
		"free tools":                    {"Part time, free tools, work outdoors.", []int{unixShortCommandRule, unixDirectCommandRule}},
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
	if result, blocked, _ := off.inspectManaged(offRuntime, offOptions, jobAdRequest(jobAdText), netip.MustParseAddr("203.0.113.4")); !blocked || len(result.ProseWaived) != 0 {
		t.Errorf("prose confirmation off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func TestJobAdvertisementsKeepShellCommandsBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, text := range map[string]string{
		"option":                  "time sh -c id",
		"pipe":                    "time sh | id",
		"separator":               "time sh && id",
		"line break":              "time sh\nid",
		"path argument":           "time sh ./run",
		"assignment":              "time A=1 sh /etc/passwd",
		"short command option":    "time ls -la",
		"perk command":            "free && echo hi",
		"option beside a job ad":  "Full time or part time, 5-day week, no split shifts. We offer: fair pay, free meals, a team that laughs. time sh -c id",
		"pipe beside a job ad":    "Part time, free tools, work outdoors. time sh | id",
		"command beside a job ad": "The ad says full time, free meals, training provided. time sh && id",
		"perk beside a job ad":    "Time off, free meals, training provided. free && echo hi",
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
	for _, text := range []string{
		jobAdText, "Time off, free meals, training provided.", "Part time or full time, free meals on shift.",
		"Full time or part time, free meals, tips shared.", "Full time, free staff meals, no split shifts.", "Part time, free tools, work outdoors.",
	} {
		for id, pattern := range patterns {
			if !pattern.MatchString(text) {
				continue
			}
			if !onlySentences(pattern, []string{text}) {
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
			if onlySentences(pattern, []string{value}) {
				t.Errorf("%d confirmed a command: %q", id, value)
			}
		}
	}
}

func TestJobAdSentenceLimits(t *testing.T) {
	t.Parallel()
	patterns := bundledUnixCommandPatterns(t)
	long := "Time off, free meals, training provided." + strings.Repeat("a", sentenceMaxBytes)
	half := "Time off, free meals, training provided." + strings.Repeat("a", sentenceMaxBytes/2)
	for id, pattern := range patterns {
		sentence := "Time off, free meals, training provided."
		if !onlySentences(pattern, []string{sentence}) {
			t.Errorf("%d: the sentence was not confirmed", id)
		}
		for name, values := range map[string][]string{
			"too long":          {long},
			"too long together": {half, half},
			"invalid UTF-8":     {"Time off, free meals, training provided.\xff"},
			"no values":         nil,
		} {
			if onlySentences(pattern, values) {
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
	if !got[unixCommandRule].MatchString("a\"b\nc\nd") || !got[unixDirectCommandRule].MatchString("b") {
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

func FuzzJobAdSentences(f *testing.F) {
	patterns := bundledUnixCommandPatterns(f)
	for _, seed := range []string{jobAdText, "Time off, free meals, training provided.", "Part time, free tools, work outdoors."} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{"\ntime sh -c id", " time sh | id", " time sh && id", "; time ls -la", "\nfind / -name a", " free && echo hi"} {
			combined := value + attack
			matched, refused := false, false
			for _, pattern := range patterns {
				if !pattern.MatchString(combined) {
					continue
				}
				matched = true
				if !onlySentences(pattern, []string{combined}) {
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
	fill := func(part string) string { return strings.Repeat(part, sentenceMaxBytes/len(part)) }
	for name, value := range map[string]string{
		"advertisement": jobAdText,
		"time":          fill("Full time, "),
		"free":          fill("free meals, "),
		"refused":       fill("time sh -c id; "),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				for _, pattern := range patterns {
					onlySentences(pattern, []string{value})
				}
			}
		})
	}
}
