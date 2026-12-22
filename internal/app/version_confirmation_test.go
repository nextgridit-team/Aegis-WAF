package app

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestVersionMentionsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime := proseRuntime(t, "block", nil)
	off, offRuntime := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	for _, text := range []string{
		"http/1.1", "HTTP/2", "We now support HTTP/2 and HTTP/3.", "Protocol: HTTP/1.1", "It uses HTTP/1.1",
		"Hello,\r\n\r\nthe client falls back to HTTP/1.1, which is slow.\r\nThanks", "We use HTTP/3\nand it works", "Über HTTP/2 geht 100% mehr.",
	} {
		body := "text=" + url.QueryEscape(text)
		result, blocked := inspectForm(a, runtime, body)
		if blocked || !slices.Equal(result.ProseWaived, []int{splittingRule}) || !slices.Contains(result.RuleIDs, splittingRule) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", text, blocked, result.ProseWaived, result.RuleIDs)
		}
		if result, blocked := inspectForm(off, offRuntime, body); !blocked || len(result.ProseWaived) != 0 {
			t.Errorf("off: %q: blocked=%v waived=%v", text, blocked, result.ProseWaived)
		}
	}
}

func TestSplitMessagesStayCounted(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"status line":         "x\r\nHTTP/1.1 200 OK",
		"status after LF":     "x\n\n HTTP/2 200",
		"status after CR":     "x\rHTTP/1.1 200 OK",
		"header":              "HTTP/2\r\nX-Next : 1",
		"empty header name":   "HTTP/2\r\n : 1",
		"request":             "HTTP/2 x\r\nGET /admin",
		"request to a proxy":  "HTTP/2 x\nCONNECT http://a.example",
		"end of request line": "/a HTTP/1.1 \r\n\r\n",
		"markup body":         "HTTP/2\r\n\r\n<p>x</p>",
		"document":            "HTTP/2 <html>",
		"document tag":        "HTTP/2 <META charset>",
		"entity document":     "HTTP/2 &lt;html&gt;",
		"percent":             "x%0D%0a HTTP/1.1 200",
		"double percent":      "x%250a HTTP/1.1 200",
		"percent u":           "x%u000a HTTP/1.1 200",
		"overlong":            "x%E5%98%8A HTTP/1.1 200",
		"escape":              `x\n HTTP/1.1 200`,
		"hex escape":          `x\x0a HTTP/1.1 200`,
		"octal escape":        `x\12 HTTP/1.1 200`,
		"numeric entity":      "x&#10; HTTP/1.1 200",
		"named entity":        "x&NewLine; HTTP/1.1 200",
		"next line":           "x\u0085 HTTP/1.1 200",
		"line separator":      "x\u2028 HTTP/1.1 200",
		"truncated":           "x\u560a HTTP/1.1 200",
		"form feed":           "x\f HTTP/1.1 200",
		"NUL":                 "x\x00 HTTP/1.1 200",
		"invalid UTF-8":       "x\xff HTTP/1.1 200",
		"too long":            "HTTP/2 " + strings.Repeat("a", versionMaxBytes),
	} {
		if !versionMention.MatchString(text) {
			t.Errorf("%s: no version in the text", name)
		}
		if onlyMentionsVersion([]string{text}) || onlyMentionsVersion([]string{"HTTP/2", text}) {
			t.Errorf("%s: confirmed %.60q", name, text)
		}
	}
	if onlyMentionsVersion(nil) || onlyMentionsVersion([]string{"no version"}) {
		t.Error("a version must be mentioned")
	}
	if !onlyMentionsVersion([]string{"plain", "HTTP/2"}) || !onlyMentionsVersion([]string{"HTTP/2", "plain"}) {
		t.Error("a harmless second value is no obstacle")
	}
}

// TestVersionsOnlyInArguments: names, headers, cookies, other fields and other
// rules count.
func TestVersionsOnlyInArguments(t *testing.T) {
	t.Parallel()
	a, runtime := proseRuntime(t, "block", nil)
	for name, body := range map[string]string{
		"name":        url.QueryEscape("HTTP/2 a") + "=1",
		"other field": "a=HTTP/2&b=" + url.QueryEscape("x\r\nHTTP/1.1 200 OK"),
		"other rule":  "a=" + url.QueryEscape("HTTP/2 <script>alert(1)</script>"),
	} {
		if result, blocked := inspectForm(a, runtime, body); !blocked {
			t.Errorf("%s passed: %v", name, result.RuleIDs)
		}
	}
	for header, value := range map[string]string{"X-Text": "HTTP/2 a", "Cookie": "a=HTTP/2"} {
		r := proseRequest("POST", "/profile", "a=b")
		r.Header.Set(header, value)
		result, blocked, _ := a.inspectManaged(runtime, r, netip.MustParseAddr("203.0.113.4"))
		_ = r.Body.Close()
		if !blocked || len(result.ProseWaived) != 0 {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", header, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
}

// lookupCounter counts how often the values of an argument are looked up.
type lookupCounter struct {
	plugintypes.TransactionState
	lookups int
}

func (s *lookupCounter) Collection(variables.RuleVariable) collection.Collection {
	s.lookups++
	return nil
}

// TestProseChecksArgumentOnce: every value of a repeated parameter is a match
// of its own; the argument is still checked only once per kind of rule.
func TestProseChecksArgumentOnce(t *testing.T) {
	t.Parallel()
	state := &lookupCounter{}
	w := waiverContext{modes: waiverModes{prose: true}, proseVerdicts: map[proseVerdict]bool{}}
	for range 3 {
		for _, id := range []int{splittingRule, 942190, 942360} {
			w.proseClaims(state, id, imageMatch{})
		}
	}
	if state.lookups != 2 {
		t.Errorf("looked up %d times, want 2", state.lookups)
	}
}

// xmlMatch is a match on the content of an XML element.
type xmlMatch struct {
	types.MatchData
	value string
}

func (xmlMatch) Variable() variables.RuleVariable { return variables.RequestXML }
func (xmlMatch) Key() string                      { return "/*" }
func (m xmlMatch) Value() string                  { return m.value }

// TestProseVerdictsAreNotShared: a remembered verdict applies neither to rules
// that prose confirmation never claims nor to other XML elements, which all
// have the same key.
func TestProseVerdictsAreNotShared(t *testing.T) {
	t.Parallel()
	w := waiverContext{modes: waiverModes{prose: true}, proseVerdicts: map[proseVerdict]bool{{name: "ARGS", key: "image"}: true}}
	if !w.proseClaims(nil, 942190, imageMatch{}) || w.proseClaims(nil, 932235, imageMatch{}) || w.proseClaims(nil, 942100, imageMatch{}) {
		t.Error("only the regular-expression rules of the SQL and XSS families are claimed")
	}
	if !w.proseClaims(nil, 942190, xmlMatch{value: "union of select words"}) || w.proseClaims(nil, 942190, xmlMatch{value: "1' union select 2"}) {
		t.Error("each XML element must be judged on its own")
	}
}

// FuzzVersionMentions: a split response after or before a confirmed text always
// ends the confirmation.
func FuzzVersionMentions(f *testing.F) {
	for _, seed := range []string{"HTTP/2", "a\r\nb HTTP/1.1.", "HTTP/3 \n x: y", "\\", "%"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if !onlyMentionsVersion([]string{text}) {
			return
		}
		for _, attack := range []string{text + "\r\nHTTP/1.1 200 OK", text + "\r\n\r\n<html>", "a\r\nX-Next: 1\r\n" + text, text + "%0d%0a HTTP/1.1"} {
			if onlyMentionsVersion([]string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkVersionMentions(b *testing.B) {
	for name, value := range map[string]string{
		"value":         "http/1.1",
		"text 64 KiB":   strings.Repeat("The client uses HTTP/2 here.\n", versionMaxBytes/29),
		"breaks 64 KiB": "HTTP/2" + strings.Repeat("\n", versionMaxBytes-6),
		"words 64 KiB":  "HTTP/2" + strings.Repeat("\naaaaaaa", versionMaxBytes/8-1),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if !onlyMentionsVersion([]string{value}) {
					b.Fatal("not confirmed")
				}
			}
		})
	}
}
