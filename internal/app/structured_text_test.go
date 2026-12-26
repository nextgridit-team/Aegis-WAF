package app

import (
	"math/rand"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	libinjection "github.com/corazawaf/libinjection-go"
)

const (
	taskList     = "- [ ] change copy\n- [ ] select new hero image\n- [x] delete old banner from the header\n\nDue: Friday"
	exclusionFor = `(cat OR dog) AND food NOT "grain free"`
)

func TestIsListText(t *testing.T) {
	for value, want := range map[string]bool{
		taskList: true,
		"Hello,\r\n\r\nplease delete my address from the list.\r\nThanks, Mira": true,
		"Agenda\n  - select a chair\n  - close":                                 true,
		"select a chair from the list":                                          false, // one line: isProse's job
		"- one\n- it's two":                                                     false, // quote
		"- one\n- two (three)":                                                  false, // bracket
		"- one\n-- two":                                                         false, // SQL comment
		"- one\n- - two":                                                        false, // two markers
		"- one\n- [y] two":                                                      false, // not a checkbox
		"- one\n* two":                                                          false, // star is an operator
		"- one\n- two; three":                                                   false,
		"- one\n- two = three":                                                  false,
		"- one\r- two\n- three":                                                 false, // bare carriage return
		"3\nunion\nselect\npassword\nfrom\nstaff":                               false, // libinjection on the whole value
		"note\n- 1 union select password from staff\n- 2":                       false, // libinjection on one line
		strings.Repeat("- one\n", listMaxLines+1):                               false,
		strings.Repeat("some words here\n", proseMaxBytes/16) + "a":             false,
	} {
		if got := isListText(value); got != want {
			t.Errorf("isListText(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestIsBooleanSearch(t *testing.T) {
	for value, want := range map[string]bool{
		exclusionFor:                          true,
		"(piano OR organ) AND sheet NOT jazz": true,
		`"solar panel" NOT (roof OR garage)`:  true,
		"cat NOT dog":                         true,
		"(id OR id) AND id":                   false, // valid SQL: a tautology
		`(red OR blue) AND "running shoes"`:   false, // valid SQL
		"id AND NOT id":                       false, // valid SQL
		"id NOT NULL":                         false, // valid SQL
		"id NOT deferrable":                   false,
		"id NOT indexed":                      false,
		"id NOT LIKE id":                      false,
		"DISTINCT NOT id":                     false, // valid SQL after SELECT
		"case NOT id":                         false, // reserved word
		"cat or dog NOT fish":                 false, // operators are upper case
		`cat NOT "like"`:                      false, // one-word phrase
		`cat NOT "or fish"`:                   false, // operator between two strings
		`cat NOT " grain free"`:               false,
		`cat NOT "grain  free"`:               false,
		`cat NOT "grain free`:                 false, // unbalanced quote
		`cat"grain free" NOT dog`:             false, // no blank before the quote
		`"grain free"cat NOT dog`:             false, // no blank after the quote
		"sleep(five) NOT dog":                 false, // function call
		"(cat)dog NOT fish":                   false,
		"(cat NOT dog":                        false,
		"cat) NOT (dog":                       false,
		"cat NOT NOT dog":                     false,
		"cat NOT":                             false,
		"cat dog NOT fish":                    false,
		"cat NOT dog -- x":                    false,
		"cat NOT dog; fish":                   false,
		"cat NOT dog /* x":                    false,
		"cat NOT dog'":                        false,
		"cat NOT dog\n":                       false,
		"1 NOT 2":                             false,
		"cat NOT x":                           false, // one letter could prefix a string literal
		"cat NOT ſelect":                      false, // only ASCII letters
		"":                                    false,
		"()":                                  false,
		"cat NOT dog" + strings.Repeat(" OR ox", 32):     false, // token bound
		"cat NOT " + strings.Repeat("d", searchMaxBytes): false,
	} {
		if got := isBooleanSearch(value); got != want {
			t.Errorf("isBooleanSearch(%q) = %v, want %v", value, got, want)
		}
	}
}

// structuredRuntime compiles the bundled set with the detection pack and the
// default options, changed by mutate.
func structuredRuntime(t testing.TB, mutate func(*managedSignatureOptions)) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	if mutate != nil {
		mutate(&options)
	}
	runtime, options, e := testRuntimeFor(set, options, &pack)
	if e != nil {
		t.Fatal(e)
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, options
}

// structuredInspect inspects one form value with the default options, including
// the detection pack as the baseline policy ships it, changed by mutate.
func structuredInspect(t testing.TB, value string, mutate func(*managedSignatureOptions)) (managedSignatureResult, bool) {
	t.Helper()
	a, runtime, options := structuredRuntime(t, mutate)
	return structuredInspectWith(a, runtime, options, value)
}

// structuredInspectWith inspects one form value with a runtime the caller compiled.
func structuredInspectWith(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, value string) (managedSignatureResult, bool) {
	r := proseRequest("POST", "/notes", "note="+url.QueryEscape(value))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

func TestStructuredTextIsWaivedWithEvidence(t *testing.T) {
	result, blocked := structuredInspect(t, taskList, nil)
	if blocked || !slices.Contains(result.ProseWaived, statementLineRule) || !slices.Contains(result.RuleIDs, statementLineRule) {
		t.Errorf("task list: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	result, blocked = structuredInspect(t, exclusionFor, nil)
	if blocked || !slices.Equal(result.SearchWaived, []int{942100}) || !slices.Contains(result.RuleIDs, 942100) {
		t.Errorf("Boolean search: blocked=%v waived=%v ids=%v", blocked, result.SearchWaived, result.RuleIDs)
	}
}

func TestStructuredTextKeepsAttacksBlocked(t *testing.T) {
	for _, value := range []string{
		"3\nunion\nselect\npassword\nfrom\nstaff",
		"- one\n- 1 union select password from staff\n- two",
		"- one\n- javascript:alert(1)",
		"(id OR id) AND id",
		`(cat OR dog) AND food NOT "grain free" UNION SELECT "a"`,
		`(select password from staff) AND food NOT "grain free"`,
	} {
		if result, blocked := structuredInspect(t, value, nil); !blocked || len(result.SearchWaived) != 0 {
			t.Errorf("%q: blocked=%v search=%v prose=%v ids=%v", value, blocked, result.SearchWaived, result.ProseWaived, result.RuleIDs)
		}
	}
}

// TestStructuredTextNeedsEveryValue sends a search and an attack under one
// name: neither may lend its verdict to the other.
func TestStructuredTextNeedsEveryValue(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	body := "note=" + url.QueryEscape(exclusionFor) + "&note=" + url.QueryEscape("1' or 1=1-- -")
	result, blocked, _ := a.inspectManaged(runtime, options, proseRequest("POST", "/notes", body), netip.MustParseAddr("203.0.113.4"))
	if !blocked || len(result.SearchWaived) != 0 {
		t.Errorf("blocked=%v waived=%v", blocked, result.SearchWaived)
	}
}

// TestStructuredTextWithMarkup sends a list, a search and inert markup in one
// request: each family waives its own hits, and an attack beside them blocks.
func TestStructuredTextWithMarkup(t *testing.T) {
	a, runtime, options := packRuntime(t)
	body := "list=" + url.QueryEscape(taskList) + "&search=" + url.QueryEscape(exclusionFor) +
		"&html=" + url.QueryEscape(`<p style="color:red">Hello</p>`)
	for suffix, want := range map[string]bool{"": false, "&id=" + url.QueryEscape("1' or 1=1-- -"): true} {
		r := proseRequest("POST", "/notes", body+suffix)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		_ = r.Body.Close()
		if blocked != want {
			t.Errorf("with %q: blocked=%v, want %v; ids=%v", suffix, blocked, want, result.RuleIDs)
		}
		if len(result.ProseWaived) == 0 || !slices.Equal(result.SearchWaived, []int{942100}) || !slices.Contains(result.MarkupWaived, 941100) {
			t.Errorf("with %q: prose=%v search=%v markup=%v", suffix, result.ProseWaived, result.SearchWaived, result.MarkupWaived)
		}
	}
}

func TestStructuredTextSetting(t *testing.T) {
	for name, mutate := range map[string]func(*managedSignatureOptions){
		"own option off":  func(o *managedSignatureOptions) { o.ProseStructured = "off" },
		"prose check off": func(o *managedSignatureOptions) { o.ProseConfirmation = "off" },
	} {
		for _, value := range []string{taskList, exclusionFor} {
			if _, blocked := structuredInspect(t, value, mutate); !blocked {
				t.Errorf("%s: %q must block", name, value)
			}
		}
	}
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block"})
	if e != nil || options.ProseStructured != "on" {
		t.Errorf("default = %q, %v", options.ProseStructured, e)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", ProseStructured: "maybe"}); e == nil {
		t.Error("an unknown value must be rejected")
	}
}

func TestStructuredTextStackedPolicies(t *testing.T) {
	member := func(value string) scopeMember {
		return scopeMember{managed: managedSignatureOptions{SetID: "x", Mode: "block", ProseStructured: value}}
	}
	out, e := composeManagedOptions([]scopeMember{member("on"), member("off"), member("on")})
	if e != nil || out.ProseStructured != "off" {
		t.Errorf("stacked = %q, %v; want off", out.ProseStructured, e)
	}
}

// TestListMarkersHideNothing joins random SQL words over lines and markers:
// whatever a list may hold has to be prose on a single line as well.
func TestListMarkersHideNothing(t *testing.T) {
	words := strings.Fields("1 2 id name password staff select union all from where or and not having group order by limit like null delete drop insert into update set exec case when true false")
	random := rand.New(rand.NewSource(232))
	accepted := 0
	for range 60000 {
		list, line := "note", "note"
		for range 3 + random.Intn(6) {
			word := words[random.Intn(len(words))]
			list += []string{"\n", "\n- ", "\n- [ ] ", " "}[random.Intn(4)] + word
			line += " " + word
		}
		if !isListText(list) {
			continue
		}
		accepted++
		if !isProse(line) {
			t.Fatalf("%q is accepted as a list but is not prose as %q", list, line)
		}
	}
	if accepted == 0 {
		t.Fatal("no list was accepted, so nothing was checked")
	}
}

// FuzzStructuredText checks what the waivers rely on: neither form holds a
// character that quotes, comments, separates or computes in SQL or opens
// markup, and a list is never something that libinjection reports.
func FuzzStructuredText(f *testing.F) {
	for _, seed := range []string{taskList, exclusionFor, "a\nb", "cat NOT dog", "- x\r\n- [ ] y", `ab NOT "cd ef"`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if isListText(value) {
			if strings.ContainsAny(value, "'\"`;#/*\\()<>=%&|+$@{}") || strings.Contains(value, "--") {
				t.Fatalf("list accepts %q", value)
			}
			if sqli, _ := libinjection.IsSQLi(value); sqli || libinjection.IsXSS(value) {
				t.Fatalf("list accepts a confirmed injection %q", value)
			}
		}
		if isBooleanSearch(value) {
			if strings.ContainsAny(value, "'`;#/*\\<>=%&|+$@{}-,.:\r\n\t") || strings.Count(value, `"`)%2 != 0 || !strings.Contains(value, " NOT ") {
				t.Fatalf("search accepts %q", value)
			}
		}
	})
}

func BenchmarkStructuredText(b *testing.B) {
	list := strings.Repeat("- [ ] select a new image\n", proseMaxBytes/25)
	search := "cat NOT dog" + strings.Repeat(" OR elephants", 30)
	if !isListText(list) || !isBooleanSearch(search) {
		b.Fatal("the benchmark inputs must be accepted")
	}
	b.Run("list 4 KiB", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			isListText(list)
		}
	})
	b.Run("search 63 tokens", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			isBooleanSearch(search)
		}
	})
	for _, mode := range []string{"on", "off"} {
		a, runtime, options := proseRuntime(b, "block", func(o *managedSignatureOptions) { o.ProseStructured = mode })
		b.Run("request "+mode, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				r := proseRequest("POST", "/notes", "note="+url.QueryEscape(taskList))
				if _, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked != (mode == "off") {
					b.Fatalf("structured text %s: blocked=%v", mode, blocked)
				}
				_ = r.Body.Close()
			}
		})
	}
}
