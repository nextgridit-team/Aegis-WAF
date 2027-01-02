package app

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// TestPathDuplicateWeightNotCounted pins the CRS regression cases 920271 test 6
// and 920272 test 5: a path segment that fails UTF-8 validation is scored once
// by rule 920250 on REQUEST_FILENAME and must not be scored again for the
// path.<n> argument that repeats it (issue #1462).
func TestPathDuplicateWeightNotCounted(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.Paranoia = 2 })
	for _, target := range []string{"/%FFindex.html?test=test1", "/i%FFndex.html?test=test1"} {
		result, blocked := inspectPath(a, runtime, options, target)
		if blocked || !slices.Contains(result.RuleIDs, 920250) || !slices.Contains(result.ProseWaived, 920250) || !slices.Contains(result.PathFields, "path.1") {
			t.Errorf("%s: blocked=%v ids=%v waived=%v paths=%v; want one 920250 weight waived", target, blocked, result.RuleIDs, result.ProseWaived, result.PathFields)
		}
	}
	off, offRuntime, offOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) {
		o.Paranoia = 2
		o.ProseConfirmation = "off"
	})
	if result, blocked := inspectPath(off, offRuntime, offOptions, "/%FFindex.html?test=test1"); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("prose confirmation off must count both matches again: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
	noPath, noPathRuntime, noPathOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) {
		o.Paranoia = 2
		o.PathInspection = "off"
	})
	if result, blocked := inspectPath(noPath, noPathRuntime, noPathOptions, "/%FFindex.html?test=test1"); blocked || len(result.ProseWaived) > 0 {
		t.Errorf("path inspection off must count only the native match: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

// TestPathDuplicateKeepsOtherWeight pins what keeps its weight: the native
// match of the rule, a match on another argument of the same request, a
// match under a path argument name that path inspection did not add, and a
// path.<n> match of a rule that matched no path variable.
func TestPathDuplicateKeepsOtherWeight(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	result, blocked := inspectPath(a, runtime, options, "/x/sleep(5)")
	if !blocked || !slices.Contains(result.RuleIDs, 942100) || !slices.Equal(result.ProseWaived, []int{942160}) {
		t.Errorf("sleep path: blocked=%v ids=%v waived=%v; want 942100 counting and one 942160 weight waived", blocked, result.RuleIDs, result.ProseWaived)
	}
	result, blocked = inspectPath(a, runtime, options, "/?a=%FF&b=%FF")
	if !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("two query arguments are separate texts: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
	result, blocked = inspectPath(a, runtime, options, "/api/items/9%27union+all")
	if !blocked || len(result.ProseWaived) > 0 || !slices.Contains(result.PathFields, "path.3") {
		t.Errorf("path-only match must keep its weight: blocked=%v ids=%v waived=%v paths=%v", blocked, result.RuleIDs, result.ProseWaived, result.PathFields)
	}
}

// TestPathArgumentNameKeepsOwnWeight pins that a value the request supplies
// under a path argument name keeps its weight: the waiver applies only to the
// path arguments this request's path inspection added, and at most once per
// rule and argument name, so the request's own value under the same name is
// still counted on GET and POST.
func TestPathArgumentNameKeepsOwnWeight(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.Paranoia = 2 })
	for _, tc := range []struct {
		name   string
		method string
		target string
		form   string
	}{
		{name: "GET registered name", method: "GET", target: "/%FFindex.html?path.1=%FFpayload"},
		{name: "GET other index", method: "GET", target: "/%FFindex.html?path.2=%FFpayload"},
		{name: "POST form", method: "POST", target: "/%FFindex.html", form: "path.1=%FFpayload"},
		{name: "GET ordinary name", method: "GET", target: "/%FFindex.html?q=%FFpayload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := proseRequest(tc.method, tc.target, tc.form)
			defer func() { _ = r.Body.Close() }()
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 920250) || !slices.Contains(result.RuleIDs, 949110) {
				t.Errorf("%s %s: blocked=%v ids=%v waived=%v; want the request value counted and blocked", tc.method, tc.target, blocked, result.RuleIDs, result.ProseWaived)
			}
		})
	}
}

// TestPathSegmentPayloadsBlockAsIntended pins the CRS regression cases 942101
// tests 10 and 11 and 942160 test 12: #194 deliberately scores an injection
// payload in a path segment with the same detectors, threshold and
// confirmations as a query argument, so these requests stay blocked although
// stock CRS reads the path with only a few rules. This is a recorded known
// difference, not a false alarm.
func TestPathSegmentPayloadsBlockAsIntended(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	for _, tc := range []struct {
		target string
		rule   int
	}{
		{"/post/foo/9'union+all/bar", 942360},
		{"/post/foo/24+union+all+select+1,2,3+from+aa/bar", 942270},
		{"/BENChmARk(2999/**/999,Md5(/", 942151},
	} {
		result, blocked := inspectPath(a, runtime, options, tc.target)
		if !blocked || !slices.Contains(result.RuleIDs, tc.rule) || len(result.ProseWaived) > 0 {
			t.Errorf("%s: blocked=%v ids=%v waived=%v; want rule %d counting", tc.target, blocked, result.RuleIDs, result.ProseWaived, tc.rule)
		}
	}
}

// pathVariableMatch is a match on one variable with a key and value.
type pathVariableMatch struct {
	types.MatchData
	variable variables.RuleVariable
	key      string
}

func (m pathVariableMatch) Variable() variables.RuleVariable { return m.variable }
func (m pathVariableMatch) Key() string                      { return m.key }

// TestWaivePathDuplicateDirect pins the waiver's own guards: a path segment
// match is waived only with prose confirmation on, only when the rule matched
// a request-path variable, only for a name path inspection added, and only
// once per rule and name.
func TestWaivePathDuplicateDirect(t *testing.T) {
	t.Parallel()
	native := []types.MatchData{
		pathVariableMatch{variable: variables.RequestFilename},
		pathVariableMatch{variable: variables.Args, key: "path.1"},
	}
	if !pathDuplicateMatch(native).native || pathDuplicateMatch(native[1:]).native {
		t.Error("pathDuplicateMatch must see the request path match only")
	}
	segment := pathVariableMatch{variable: variables.Args, key: "path.1"}
	query := pathVariableMatch{variable: variables.Args, key: "q"}
	added := map[string]bool{"path.1": true}
	for name, tc := range map[string]struct {
		prose  bool
		data   types.MatchData
		added  map[string]bool
		native pathDuplicateRule
		want   bool
	}{
		"waived":           {prose: true, data: segment, added: added, native: pathDuplicateRule{native: true}, want: true},
		"prose off":        {data: segment, added: added, native: pathDuplicateRule{native: true}},
		"no native match":  {prose: true, data: segment, added: added},
		"query argument":   {prose: true, data: query, added: added, native: pathDuplicateRule{native: true}},
		"namespaced path":  {prose: true, data: pathVariableMatch{variable: variables.Args, key: "xpath.1"}, added: added, native: pathDuplicateRule{native: true}},
		"request filename": {prose: true, data: pathVariableMatch{variable: variables.RequestFilename}, added: added, native: pathDuplicateRule{native: true}},
		"not added":        {prose: true, data: pathVariableMatch{variable: variables.Args, key: "path.2"}, added: added, native: pathDuplicateRule{native: true}},
		"no added set":     {prose: true, data: segment, native: pathDuplicateRule{native: true}},
	} {
		w := waiverContext{modes: waiverModes{prose: tc.prose, pathArguments: tc.added}, prose: waiverFamily{seen: map[int]bool{}}}
		if got := w.waivePathDuplicate(920250, tc.data, 3, tc.native); got != tc.want {
			t.Errorf("%s: waived=%v, want %v", name, got, tc.want)
		}
		if tc.want && (w.removed != 3 || !slices.Equal(w.prose.ids, []int{920250})) {
			t.Errorf("%s: removed=%d ids=%v", name, w.removed, w.prose.ids)
		}
		if !tc.want && w.removed != 0 {
			t.Errorf("%s: removed %d", name, w.removed)
		}
	}
	w := waiverContext{modes: waiverModes{prose: true, pathArguments: added}, prose: waiverFamily{seen: map[int]bool{}}}
	rule := pathDuplicateRule{native: true}
	if !w.waivePathDuplicate(920250, segment, 3, rule) {
		t.Fatal("first match under an added name must be waived")
	}
	if w.waivePathDuplicate(920250, segment, 3, rule) {
		t.Error("second match under the same rule and name must keep its weight")
	}
	if !w.waivePathDuplicate(920251, segment, 3, rule) {
		t.Error("another rule under the same name has its own duplicate")
	}
	if w.removed != 6 {
		t.Errorf("removed=%d, want 6", w.removed)
	}
}
