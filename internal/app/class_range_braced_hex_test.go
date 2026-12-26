package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"testing"
)

// Braced-hex class ranges (issue #449). A character class written with the
// portable hex code-point bounds (`[\x{24B6}-\x{24E9}]`) must load and match
// exactly the values the literal-character form (`[Ⓐ-ⓩ]`) matches. The
// reported failure mode was a rule that compiled without error and then
// matched nothing, so these cases load both forms through the pack validation
// and runtime and through the declarative rule engine, and check the first
// value outside the range stays unmatched.

const bracedHexRuleID = 600199

// bracedHexClassRule renders a detection-pack rule whose only expression is
// the given character class.
func bracedHexClassRule(class string) string {
	return `SecRule ARGS_NAMES|ARGS|REQUEST_BODY|XML:/*|XML://@* "@rx [` + class + `]" "id:600199,phase:2,pass,t:none,t:urlDecodeUni,severity:'CRITICAL',msg:'Aegis detection pack: character class range form',tag:'attack-class/class-range-form',tag:'paranoia-level/1',setvar:tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}"` + "\n"
}

// compileClassRangePack validates and compiles a detection pack holding one
// rule through the same path a feed's pack takes.
func compileClassRangePack(t *testing.T, name, rule string) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	if e := validateDetectionFile(name, []byte(rule)); e != nil {
		t.Fatalf("pack file %s rejected at load: %v", name, e)
	}
	pack := detectionPack{Files: signatureFS{detectionPackMount + "1-" + name: []byte(rule)}}
	digest, e := mountedDetectionPackDigest(pack.Files)
	if e != nil {
		t.Fatal(e)
	}
	pack.Digest = digest
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	runtime, options, e := compilePackRuntime(t, set, options, pack)
	if e != nil {
		t.Fatalf("compile pack %s: %v", name, e)
	}
	t.Cleanup(func() { closeManagedRuntime(runtime) })
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, options
}

// packRuleIDs returns the detection-pack rule ids that matched a query value.
func packRuleIDs(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, value string) []int {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://heldout.test/?q="+url.QueryEscape(value), nil)
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	result, _, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"))
	ids := []int{}
	for _, id := range result.RuleIDs {
		if detectionPackBand(id) {
			ids = append(ids, id)
		}
	}
	return ids
}

func TestDetectionPackBracedHexClassRange(t *testing.T) {
	forms := map[string]string{
		"literal":    "Ⓐ-ⓩ",
		"braced-hex": `\x{24B6}-\x{24E9}`,
	}
	cases := []struct {
		name  string
		value string
		match bool
	}{
		{name: "first bound", value: "Ⓐ", match: true},
		{name: "inside", value: "ⓐ", match: true},
		{name: "last bound", value: "ⓩ", match: true},
		{name: "just outside", value: "⓪", match: false},
		{name: "fullwidth outside", value: "Ａ", match: false},
		{name: "ascii", value: "A", match: false},
		{name: "plain text", value: "hello", match: false},
	}
	matched := map[string]map[string]bool{}
	for form, class := range forms {
		a, runtime, options := compileClassRangePack(t, "class-range-"+form+".conf", bracedHexClassRule(class))
		matched[form] = map[string]bool{}
		for _, c := range cases {
			hit := slices.Contains(packRuleIDs(t, a, runtime, options, c.value), bracedHexRuleID)
			matched[form][c.name] = hit
			if hit != c.match {
				t.Errorf("%s form, %s (%q): matched=%v, want %v", form, c.name, c.value, hit, c.match)
			}
		}
	}
	for _, c := range cases {
		if matched["literal"][c.name] != matched["braced-hex"][c.name] {
			t.Errorf("%s (%q): literal form matched=%v, braced-hex form matched=%v", c.name, c.value, matched["literal"][c.name], matched["braced-hex"][c.name])
		}
	}
}

// The declarative rule engine's regex operator reads a class range the same
// way, so a saved rule condition with braced-hex bounds matches the same
// values as the literal form.
func TestRuleEngineBracedHexClassRange(t *testing.T) {
	forms := map[string]string{
		"literal":    "Ⓐ-ⓩ",
		"braced-hex": `\x{24B6}-\x{24E9}`,
	}
	cases := []struct {
		name  string
		value string
		match bool
	}{
		{name: "first bound", value: "Ⓐ", match: true},
		{name: "inside", value: "ⓐ", match: true},
		{name: "last bound", value: "ⓩ", match: true},
		{name: "just outside", value: "⓪", match: false},
		{name: "plain text", value: "hello", match: false},
	}
	for form, class := range forms {
		source, e := json.Marshal("[" + class + "]")
		if e != nil {
			t.Fatal(e)
		}
		compiled, e := compileRule(RuleSpec{SchemaVersion: 1, Name: "braced-hex class range", Scope: RuleScope{SiteID: 1},
			All: []RuleCondition{{Field: "query", Key: "q", Op: "regex", Value: source}}, Action: "observe", TTLSeconds: 3600})
		if e != nil {
			t.Fatalf("%s form rejected at compile: %v", form, e)
		}
		for _, c := range cases {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com/?q="+url.QueryEscape(c.value), nil)
			got := compiled.evaluate(newRequestFacts(r).get) == "matched"
			if got != c.match {
				t.Errorf("%s form, %s (%q): matched=%v, want %v", form, c.name, c.value, got, c.match)
			}
		}
	}
}
