package app

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// scriptRemark is an ordinary sentence that 941390 reads as a call.
const scriptRemark = "Please confirm (by phone or mail) until Friday."

// scriptWordFiles returns the bundled rule files.
func scriptWordFiles(t testing.TB) signatureFS {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	return set.Files
}

func TestOnlyScriptWords(t *testing.T) {
	check := onlyScriptWords(scriptWordFiles(t))
	for _, value := range []string{
		scriptRemark,
		"confirm (by phone)", "Confirm(by phone)", "import (2 files)", "alert (level 3)", "please confirm\n(by phone)",
		"an alert (red)", "an alert\t(red)", "the import(s)", "The new import (CSV)", "The NEW import (CSV)", "Room 2 alert (red)", "the  new\timport (CSV)", "Der Import (Liste)", "für import (x)",
		"(the import (CSV)", "<p>An alert (red)</p>", "\"An alert (red)\"", "What does this alert (E17) mean?",
		"Import (beta) is new", "import (articles, prices) stopped", "Alert (E17: 30 %) today", "import (beta) 2",
		"The import (CSV) works, but the alert (red) stays.", "description = an alert (red)",
		"Import (" + strings.Repeat("a", 280) + ") works", "The import (" + strings.Repeat("a ", 400) + ")",
	} {
		if !check(value) {
			t.Errorf("%.80q must be set aside", value)
		}
	}
	for name, value := range map[string]string{
		"no hit":                  "Please call by phone",
		"only a call":             "alert (name)",
		"last word":               "import (beta)",
		"empty":                   "prompt ()",
		"line break in front":     "an\nalert (red)",
		"line break behind":       "import (beta)\nis new",
		"line break inside":       "confirm (by\nphone)",
		"sign in front":           "an, alert (red)",
		"sign behind":             "import (beta), is new",
		"sign inside":             "confirm (phone, mail)",
		"keyword in front":        "return alert (red)",
		"keyword in capitals":     "RETURN alert (red)",
		"keyword before new":      "x in new alert (red)",
		"only new":                "new alert (red)",
		"infix behind":            "import (beta) instanceof x",
		"infix inside":            "alert (name in window)",
		"keyword inside":          "alert (typeof name)",
		"keyword as second word":  "alert (x instanceof y)",
		"string behind":           "import ('beta') is new",
		"comment behind":          "import (a /* b) is */ )",
		"nested call":             "import (beta (x) is new)",
		"glued with word behind":  "alert(name) is new",
		"attribute":               "x onfocus=alert(name) autofocus y",
		"other letters in front":  "ｒｅｔｕｒｎ alert (red)",
		"other letters inside":    "alert (ｔｙｐｅｏｆ name)",
		"identifier sign":         "a$ alert (red)",
		"long number":             "alert (1234567890 x)",
		"name of no plain word":   "the eval (red)",
		"timer":                   "the setTimeout (by phone)",
		"console":                 "the console.log (by phone)",
		"constructor":             "the new Function (by phone)",
		"brace":                   "the import {red}",
		"entity":                  "an &#97;lert (red) an alert (red)",
		"entity elsewhere":        "an alert (red) &amp; more",
		"escape":                  `an alert (red) \u0061`,
		"script element":          "<SCRIPT type=text/x>an alert (red)",
		"other language":          `<b _ = "on load call alert (red)">`,
		"other language, long":    `<b data-script="on load call alert (red)">`,
		"second hit":              scriptRemark + " alert (name)",
		"first hit":               "alert (name). " + scriptRemark,
		"invalid UTF-8":           scriptRemark + "\xff",
		"too long":                scriptRemark + strings.Repeat(" ", scriptWordsBytes),
		"too many hits":           strings.Repeat("an alert (red) ", scriptWordsHits),
		"keyword cut at the end":  "alert (" + strings.Repeat("a", scriptRemarkBytes-6) + ") instanceof x",
		"pair cut at the end":     "alert (x" + strings.Repeat(" ", scriptRemarkBytes-5) + "instanceof x)",
		"pair too far away":       "alert (x" + strings.Repeat(" ", scriptRemarkBytes) + "y or z)",
		"line break before new":   "the\nnew alert (red)",
		"line break in remark":    "import (a,\nb) is new",
		"longer name":             "éalert (red)",
		"front too far away":      "an" + strings.Repeat(" ", scriptFrontBytes) + "alert (red)",
		"new without word before": "= new alert (red)",
	} {
		if check(value) {
			t.Errorf("%s: %.80q must count", name, value)
		}
	}
}

// TestScriptReserved puts every reserved word in the places where a plain word
// would show that nothing is called.
func TestScriptReserved(t *testing.T) {
	check := onlyScriptWords(scriptWordFiles(t))
	for _, word := range strings.Fields(`as async await case class const default delete do else extends for function get
		if in instanceof let new of return satisfies set static throw typeof unless until using var void while yield`) {
		for _, value := range []string{word + " alert (red)", word + " new alert (red)", "alert (" + word + " x)", "alert (x " + word + ")", "alert (red) " + word} {
			if check(value) {
				t.Errorf("%q must count", value)
			}
		}
	}
}

func TestScriptWordsNeedTheRule(t *testing.T) {
	files := scriptWordFiles(t)
	source := string(files[scriptCallFile])
	for name, text := range map[string]string{
		"no file":         "",
		"another id":      strings.Replace(source, `"id:941390,`, `"id:941399,`, 1),
		"another layout":  strings.Replace(source, " \"@rx (?i)\\b(?:eval|", " \"@pm eval|", 1),
		"invalid pattern": strings.Replace(source, `\b(?:eval|`, `\b(?:(eval|`, 1),
	} {
		if name != "no file" && text == source {
			t.Fatalf("%s: the rule was not changed", name)
		}
		if onlyScriptWords(signatureFS{scriptCallFile: []byte(text)})(scriptRemark) {
			t.Errorf("%s: a rule that cannot be read must count", name)
		}
	}
	// A rule with a further name still finds it beside a remark.
	wider := signatureFS{scriptCallFile: []byte(strings.Replace(source, `\b(?:eval|`, `\b(?:eval|report|`, 1))}
	if value := scriptRemark + " report (x)"; onlyScriptWords(wider)(value) || !onlyScriptWords(files)(value) {
		t.Error("the check must use the pattern of the rule set")
	}
}

func TestScriptWordsAreWaivedWithEvidence(t *testing.T) {
	result, blocked := structuredInspect(t, scriptRemark, nil)
	if blocked || !slices.Contains(result.ProseWaived, scriptCallRule) || !slices.Contains(result.RuleIDs, scriptCallRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for name, mutate := range map[string]func(*managedSignatureOptions){
		"own option off":  func(o *managedSignatureOptions) { o.ProseStructured = "off" },
		"prose check off": func(o *managedSignatureOptions) { o.ProseConfirmation = "off" },
	} {
		if result, blocked := structuredInspect(t, scriptRemark, mutate); !blocked || len(result.ProseWaived) != 0 {
			t.Errorf("%s: blocked=%v waived=%v", name, blocked, result.ProseWaived)
		}
	}
}

// TestScriptWordsLendNoVerdict sends a sentence beside an attack: in the same
// value, under the same name, in another field and as the name of a field.
func TestScriptWordsLendNoVerdict(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	remark := url.QueryEscape(scriptRemark)
	for name, body := range map[string]string{
		"same value":  "note=" + remark + url.QueryEscape(" '; alert (name); '"),
		"same name":   "note=" + remark + "&note=" + url.QueryEscape("alert (name)"),
		"other field": "note=" + remark + "&title=" + url.QueryEscape("alert (name)"),
		"other rule":  "note=" + remark + url.QueryEscape(" <img src=x onerror=x>"),
		"field name":  remark + "=1",
	} {
		r := proseRequest("POST", "/notes", body)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if e := r.Body.Close(); e != nil {
			t.Error(e)
		}
		if !blocked {
			t.Errorf("%s: must block; waived=%v ids=%v", name, result.ProseWaived, result.RuleIDs)
		}
	}
}

// FuzzScriptWords checks that a call beside any text always counts, and what
// the check relies on.
func FuzzScriptWords(f *testing.F) {
	for _, seed := range []string{scriptRemark, "an alert (red)", "Import (beta) is new", "a\nalert (b c)", "x 'alert (", "return alert (", "&#97;lert (a b)"} {
		f.Add(seed)
	}
	check := onlyScriptWords(scriptWordFiles(f))
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{"\n;alert (name)", "\n;alert(name)//", "\n;eval (name)"} {
			if check(value + attack) {
				t.Fatalf("%q hides %q", value, attack)
			}
		}
		if check("alert (name);\n" + value) {
			t.Fatalf("%q hides a call in front of it", value)
		}
		if check(value) && (strings.Contains(value, `\`) || !utf8.ValidString(value)) {
			t.Fatalf("%q has an escape or is not text", value)
		}
	})
}

func BenchmarkScriptWords(b *testing.B) {
	check := onlyScriptWords(scriptWordFiles(b))
	for name, value := range map[string]string{
		"sentence":  scriptRemark,
		"many hits": strings.Repeat("the import (a b) ", scriptWordsHits-1),
		"long":      strings.Repeat("a", scriptWordsBytes-40) + " " + "an alert (red)",
		"blanks":    "alert" + strings.Repeat(" ", scriptWordsBytes-40) + "(by phone)",
		"names":     strings.Repeat("alert ", scriptWordsBytes/6-20) + "(by phone)",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				check(value)
			}
		})
	}
}
