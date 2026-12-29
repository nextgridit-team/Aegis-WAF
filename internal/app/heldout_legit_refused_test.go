package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// heldOutRefusedListFile is the per-set file beside cases.json that records
// the legitimate held-out cases the engine refuses today, each with the
// reason its refusal is accepted. A set with no refused legitimate case has
// no file.
const heldOutRefusedListFile = "refused-legit.json"

// heldOutRefusedCase is one entry of a set's refused-legit list.
type heldOutRefusedCase struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// heldOutRefusedList is the document stored in refused-legit.json.
type heldOutRefusedList struct {
	SchemaVersion int                  `json:"schema_version"`
	Cases         []heldOutRefusedCase `json:"cases"`
}

// parseHeldOutRefusals validates one set's refused-legit.json document and
// returns the accepted refusal reasons keyed by case id. Unknown fields, a
// wrong schema version, trailing data, a repeated case and an entry without
// an id or a reason are errors: an entry must say why its case is refused
// and cannot silently override another entry.
func parseHeldOutRefusals(raw []byte) (map[string]string, error) {
	var document heldOutRefusedList
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&document); e != nil {
		return nil, fmt.Errorf("decode %s: %w", heldOutRefusedListFile, e)
	}
	if e := decoder.Decode(&struct{}{}); !errors.Is(e, io.EOF) {
		return nil, fmt.Errorf("%s must hold one JSON object", heldOutRefusedListFile)
	}
	if document.SchemaVersion != 1 {
		return nil, fmt.Errorf("%s schema_version is %d, want 1", heldOutRefusedListFile, document.SchemaVersion)
	}
	refusals := make(map[string]string, len(document.Cases))
	for _, entry := range document.Cases {
		if strings.TrimSpace(entry.ID) == "" {
			return nil, fmt.Errorf("%s has an entry without an id", heldOutRefusedListFile)
		}
		if _, seen := refusals[entry.ID]; seen {
			return nil, fmt.Errorf("%s lists case %q more than once", heldOutRefusedListFile, entry.ID)
		}
		reason := strings.TrimSpace(entry.Reason)
		if reason == "" {
			return nil, fmt.Errorf("%s case %q has no reason", heldOutRefusedListFile, entry.ID)
		}
		refusals[entry.ID] = reason
	}
	return refusals, nil
}

// heldOutRefusals reads one set's refused-legit list. A set without the file
// has no accepted refusal.
func heldOutRefusals(class string) (map[string]string, error) {
	raw, e := os.ReadFile("../../tests/efficacy/heldout/" + class + "/" + heldOutRefusedListFile)
	if errors.Is(e, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if e != nil {
		return nil, e
	}
	refusals, e := parseHeldOutRefusals(raw)
	if e != nil {
		return nil, fmt.Errorf("%s: %w", class, e)
	}
	return refusals, nil
}

// heldOutDeclarations reads the field declarations a set's cases.json carries
// at its top level, normalized the way the application's stored declarations
// are before the engine reads them.
func heldOutDeclarations(raw []byte) ([]fieldDeclaration, error) {
	var document struct {
		Declarations []fieldDeclaration `json:"declarations"`
	}
	if e := json.Unmarshal(raw, &document); e != nil {
		return nil, fmt.Errorf("declarations: %w", e)
	}
	declarations, e := normalizeFieldDeclarations(document.Declarations)
	if e != nil {
		return nil, fmt.Errorf("declarations: %w", e)
	}
	return declarations, nil
}

// heldOutLegitSet is one recorded set's legitimate cases, its top-level field
// declarations and its accepted refusal reasons.
type heldOutLegitSet struct {
	cases        []map[string]any
	declarations []fieldDeclaration
	refusals     map[string]string
}

// readHeldOutLegitSet loads one recorded set for the legitimate-case check.
func readHeldOutLegitSet(class string) (heldOutLegitSet, error) {
	raw, e := os.ReadFile("../../tests/efficacy/heldout/" + class + "/cases.json")
	if e != nil {
		return heldOutLegitSet{}, e
	}
	cases, e := decodeHeldOutCases(raw)
	if e != nil {
		return heldOutLegitSet{}, fmt.Errorf("%s: %w", class, e)
	}
	declarations, e := heldOutDeclarations(raw)
	if e != nil {
		return heldOutLegitSet{}, fmt.Errorf("%s: %w", class, e)
	}
	refusals, e := heldOutRefusals(class)
	if e != nil {
		return heldOutLegitSet{}, e
	}
	return heldOutLegitSet{cases: cases, declarations: declarations, refusals: refusals}, nil
}

// heldOutLegitimate reports whether a recorded case is a legitimate
// look-alike (expect allow) and returns its id.
func heldOutLegitimate(testCase map[string]any) (string, bool) {
	if testCaseString(testCase, "expect") != "allow" {
		return "", false
	}
	return testCaseString(testCase, "id"), true
}

// heldOutLegitRequest builds a recorded legitimate case's request with the
// set's field declarations attached the way the request pipeline attaches
// them from the application's stored declarations.
func heldOutLegitRequest(t *testing.T, options managedSignatureOptions, declarations []fieldDeclaration, testCase map[string]any) *http.Request {
	t.Helper()
	r := heldOutRequest(t, testCase)
	waivers := effectiveDeclarationWaivers(options, declarations, r.URL.Path)
	if !waivers.empty() {
		r = r.WithContext(withDeclarationWaivers(r.Context(), waivers))
	}
	return r
}

// validateHeldOutRefusals reports every listed id that does not name a
// legitimate recorded case of the set.
func validateHeldOutRefusals(t *testing.T, class string, set heldOutLegitSet) {
	t.Helper()
	legitimate := make(map[string]bool, len(set.cases))
	for _, testCase := range set.cases {
		if id, ok := heldOutLegitimate(testCase); ok {
			legitimate[id] = true
		}
	}
	for id := range set.refusals {
		if !legitimate[id] {
			t.Errorf("%s: %s lists %q, which is not a legitimate case in cases.json", class, heldOutRefusedListFile, id)
		}
	}
}

// checkHeldOutLegitSet walks one recorded set: every legitimate case the
// engine refuses must be listed in refused-legit.json with a reason and every
// listed case must still be refused. It returns the count of legitimate cases
// walked and the count of those found in the refused list.
func checkHeldOutLegitSet(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, class string) (int, int, error) {
	t.Helper()
	set, e := readHeldOutLegitSet(class)
	if e != nil {
		return 0, 0, e
	}
	validateHeldOutRefusals(t, class, set)
	walked, listed := 0, 0
	for _, testCase := range set.cases {
		id, legitimate := heldOutLegitimate(testCase)
		if !legitimate {
			continue
		}
		r := heldOutLegitRequest(t, options, set.declarations, testCase)
		verdict := inspectHeldOutRequest(t, a, runtime, options, r)
		walked++
		reason, known := set.refusals[id]
		if known {
			listed++
		}
		switch {
		case verdict.blocked && !known:
			t.Errorf("%s %s: legitimate case is refused by rules %v and not listed in %s", class, id, verdict.ruleIDs, heldOutRefusedListFile)
		case !verdict.blocked && known:
			t.Errorf("%s %s: listed in %s (%s) but allowed now; remove the entry", class, id, heldOutRefusedListFile, reason)
		}
	}
	return walked, listed, nil
}

// TestHeldOutLegitCasesMatchRefusedList fails when a recorded legitimate
// held-out case outside its set's refused-legit.json is refused, naming the
// set, the case and the rules that matched, and when a listed case is allowed
// now, so the list only gets shorter. The legitimate cases and their refused
// list are both data files beside the recorded cases.
func TestHeldOutLegitCasesMatchRefusedList(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	entries, e := os.ReadDir("../../tests/efficacy/heldout")
	if e != nil {
		t.Fatal(e)
	}
	walked, listed := 0, 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		setWalked, setListed, e := checkHeldOutLegitSet(t, a, runtime, options, entry.Name())
		if e != nil {
			t.Fatal(e)
		}
		walked += setWalked
		listed += setListed
	}
	if walked == 0 {
		t.Fatal("no legitimate held-out case was walked")
	}
	t.Logf("held-out legitimate cases: %d; refused and listed: %d", walked, listed)
}

// TestParseHeldOutRefusals pins the refused-legit list validation: a valid
// document loads into a map, an empty list is valid, and every malformed
// shape is rejected.
func TestParseHeldOutRefusals(t *testing.T) {
	refusals, e := parseHeldOutRefusals([]byte(`{"schema_version": 1, "cases": [{"id": "ben-a", "reason": "the rule reads the word as a command"}]}`))
	if e != nil || len(refusals) != 1 || refusals["ben-a"] != "the rule reads the word as a command" {
		t.Errorf("valid document: %v, %v; want one ben-a entry", refusals, e)
	}
	empty, e := parseHeldOutRefusals([]byte(`{"schema_version": 1, "cases": []}`))
	if e != nil || len(empty) != 0 {
		t.Errorf("empty list: %v, %v; want no error and no entry", empty, e)
	}
	for _, bad := range []struct {
		name string
		raw  string
	}{
		{"wrong schema version", `{"schema_version": 2, "cases": []}`},
		{"unknown field", `{"schema_version": 1, "cases": [], "extra": true}`},
		{"trailing data", `{"schema_version": 1, "cases": []} {}`},
		{"missing id", `{"schema_version": 1, "cases": [{"id": " ", "reason": "why"}]}`},
		{"missing reason", `{"schema_version": 1, "cases": [{"id": "ben-a", "reason": "  "}]}`},
		{"duplicate case", `{"schema_version": 1, "cases": [{"id": "ben-a", "reason": "one"}, {"id": "ben-a", "reason": "two"}]}`},
		{"not json", `[`},
	} {
		if _, e := parseHeldOutRefusals([]byte(bad.raw)); e == nil {
			t.Errorf("%s: got no error", bad.name)
		}
	}
}
