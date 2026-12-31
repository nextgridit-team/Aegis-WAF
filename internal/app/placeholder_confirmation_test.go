package app

import (
	"io/fs"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// TestJSONSQLPatternIsCurrent: the copy of rule 942550's expression must be
// updated together with the rule set.
func TestJSONSQLPatternIsCurrent(t *testing.T) {
	t.Parallel()
	raw, e := fs.ReadFile(crs.FS, "rules/@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf")
	if e != nil {
		t.Fatal(e)
	}
	before, _, found := strings.Cut(string(raw), `"id:942550,`)
	start := strings.LastIndex(before, `"@rx `)
	if !found || start < 0 {
		t.Fatal("rule 942550 not found")
	}
	pattern := before[start+len(`"@rx `) : strings.LastIndex(before, `"`)]
	if got := strings.ReplaceAll(pattern, `\"`, `"`); got != jsonSQLPattern {
		t.Errorf("rule 942550 changed:\n%s", got)
	}
}

func TestQuotedPlaceholdersPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	for _, text := range []string{
		`<a href="{{url}}">Order</a>`, `<p>Hi</p><br/><a class='b' href='{{ page.url | escape }}'>x</a>`,
		`Could not open "{0}".`, `File '{name}' was not found.`, "Write `{name}` here.", `"{a}" and "{b}" (beta)`, `(new) "{a}"`,
		`{"title":"{{$name}}","href":"{{{user.home-page}}}"}`, `Hi {{ name | upper }}, "{{x}}"`, `100% of "{x}" at %20`,
	} {
		body := "text=" + url.QueryEscape(text)
		result, blocked := inspectForm(a, runtime, options, body)
		if blocked || !slices.Equal(result.PlaceholderWaived, []int{jsonSQLRule}) || !slices.Contains(result.RuleIDs, jsonSQLRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", text, blocked, result.PlaceholderWaived, result.RuleIDs)
		}
		if result, blocked := inspectForm(off, offRuntime, offOptions, body); !blocked || len(result.PlaceholderWaived) != 0 {
			t.Errorf("off: %s: blocked=%v waived=%v", text, blocked, result.PlaceholderWaived)
		}
	}
}

// TestArrayConstantsStayBlocked: every value is refused with rule 942550
// counted, because each could be SQL or holds more than placeholders.
func TestArrayConstantsStayBlocked(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"operator":            `7 or tags @> '{a}'`,
		"plain equals":        `tags = '{a}'`,
		"overlap":             `tags && '{a}'`,
		"exists":              `doc ? '{a}'`,
		"path removal":        `doc #- '{a}'`,
		"cast":                `'{a}'::text[]`,
		"comment":             `tags /* */ '{a}'`,
		"function":            `f(tags,'{a}')`,
		"open parenthesis":    `f(tags,'{a}'`,
		"parenthesis between": `"{b}" f(tags,'{a}')`,
		"word condition":      `7 or '{a}' is not null`,
		"quote and condition": `x' and '{a}' is not null`,
		"second statement":    `7; select '{a}'`,
		"encoded operator":    `tags %40%3E '{a}'`,
		"encoded quotes":      `tags @> %27{a}%27`,
		"unsupported escape":  `"{a}" %u0040`,
		"operator beside tag": `<a href="{{u}}">x</a> tags @> '{a}`,
		"JSON constant":       `"{a}" '{"r":"admin"}'`,
		"list":                `'{a,b}'`,
		"square brackets":     `"[name]"`,
		"mixed quotes":        `"{a}'`,
		"in an attribute":     `<a title="or tags='{a}' --">x</a>`,
		"bare attribute":      `<a and tags='{a}'>`,
		"comment attribute":   "<a and--b='1' tags='{a}'>",
		"JSON attribute":      `<a data-x='{"r":1}' href="{{u}}">x</a>`,
		"five filters":        `"{{a|b|c|d|e|f}}"`,
		"too long":            `"{a}" ` + strings.Repeat("word ", placeholderMaxBytes/5),
	} {
		if !matchesJSONSQLWith(text, jsonSQL) && !strings.Contains(text, "%27") {
			t.Errorf("%s: rule 942550 does not match", name)
		}
		if allPlaceholdersWith([]string{text}, jsonSQL) {
			t.Errorf("%s: confirmed %.80s", name, text)
		}
	}
	if allPlaceholdersWith([]string{`"{a}"`, `tags @> '{a}'`}, jsonSQL) || allPlaceholdersWith([]string{"no placeholder"}, jsonSQL) || allPlaceholdersWith(nil, jsonSQL) {
		t.Error("every matching value must be a placeholder, and one must match")
	}
	if !allPlaceholdersWith([]string{`"{a}"`, "plain"}, jsonSQL) {
		t.Error("a value that the rule does not match is no obstacle")
	}
}

// TestPlaceholdersOnlyInArguments: names, headers, cookies and other rules
// count.
func TestPlaceholdersOnlyInArguments(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, body := range map[string]string{
		"name": url.QueryEscape(`"{a}"`) + "=1", "other field": "a=" + url.QueryEscape(`"{a}"`) + "&b=" + url.QueryEscape(`7 or tags @> '{a}'`),
		"other rule": "a=" + url.QueryEscape(`"{a}"<script>alert(1)</script>`),
	} {
		if result, blocked := inspectForm(a, runtime, options, body); !blocked {
			t.Errorf("%s passed: %v", name, result.RuleIDs)
		}
	}
	for header, value := range map[string]string{"X-Text": `"{a}"`, "Cookie": `a='{a}'`} {
		r := proseRequest("POST", "/profile", "a=b")
		r.Header.Set(header, value)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		_ = r.Body.Close()
		if !blocked || len(result.PlaceholderWaived) != 0 {
			t.Errorf("%s: blocked=%v ids=%v", header, blocked, result.RuleIDs)
		}
	}
}

// countingState counts how often the values of an argument are looked up.
type countingState struct {
	plugintypes.TransactionState
	lookups int
}

func (s *countingState) Collection(variables.RuleVariable) collection.Collection {
	s.lookups++
	return nil
}

// TestRepeatedParameterIsCheckedOnce: every value of a repeated parameter is a
// match of its own; the argument is still checked only once.
func TestRepeatedParameterIsCheckedOnce(t *testing.T) {
	t.Parallel()
	state := &countingState{}
	w := waiverContext{modes: waiverModes{prose: true}, quotedArgs: placeholderArguments{}}
	for range 3 {
		w.waivePlaceholder(state, jsonSQLRule, imageMatch{}, 5)
	}
	if state.lookups != 1 {
		t.Errorf("checked %d times", state.lookups)
	}
}

// FuzzPlaceholders: a confirmed value has no operator next to an array
// constant, and adding one always ends the confirmation.
func FuzzPlaceholders(f *testing.F) {
	for _, seed := range []string{`<a href="{{url}}">x</a>`, `Open "{0}"?`, `%22{a}%22`, "\x00'{a}'\xff", `<a b='{c}'`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if !allPlaceholdersWith([]string{text}, jsonSQL) {
			return
		}
		if allPlaceholdersWith([]string{text + ` tags @> '{a}'`}, jsonSQL) || allPlaceholdersWith([]string{`7 or tags @> '{a}' ` + text}, jsonSQL) {
			t.Errorf("confirmed with an operator: %q", text)
		}
	})
}

func BenchmarkPlaceholders(b *testing.B) {
	row := `<tr><td class="cell"><a href="{{ order.url | escape }}" title="Order">View "{name}" now</a></td></tr>`
	for name, value := range map[string]string{
		"mail 4 KiB":       strings.Repeat(row, 4096/len(row)),
		"mail 64 KiB":      strings.Repeat(row, 65536/len(row)),
		"open tags 64 KiB": `"{a}"` + strings.Repeat(`<a b="c" `, 65536/9),
		"braces 64 KiB":    `"{a}"` + strings.Repeat(`"{a |`, 65536/5),
		"quoted 64 KiB":    strings.Repeat(`"{a}" `, 65536/6),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(value)))
			for b.Loop() {
				allPlaceholdersWith([]string{value}, jsonSQL)
			}
		})
	}
}
