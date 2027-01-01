package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

// formatSpecifierRunFollowerRun is one run of conversion specifiers with
// whether every member has the percent-escape spelling that ordinary encoded
// text can produce.
type formatSpecifierRunFollowerRun struct {
	name         string
	run          string
	escapeShaped bool
}

// formatSpecifierRunFollower is one character string directly behind the run.
type formatSpecifierRunFollower struct {
	name  string
	value string
	word  bool
}

// formatSpecifierRunFollowerRequests returns one request per placement for a
// value, encoded so the rule reads the value as written: a cookie value has
// no parser decoding before the rule's own decoding, while query, form and
// path values are percent-encoded twice where a parser decodes once, and a
// JSON field carries the percent-encoded spelling the rule's decoding opens.
func formatSpecifierRunFollowerRequests(t testing.TB, value string) []struct {
	name string
	r    *http.Request
} {
	t.Helper()
	once := formatSpecifierRunPercentEncode(value)
	twice := formatSpecifierRunPercentEncode(once)
	document, e := json.Marshal(map[string]string{"note": once})
	if e != nil {
		t.Fatal(e)
	}
	return []struct {
		name string
		r    *http.Request
	}{
		{"cookie", decodeRequest("GET", "/notes", "", "", map[string]string{"Cookie": "note=" + once})},
		{"query", decodeRequest("GET", "/notes?note="+twice, "", "", nil)},
		{"form", decodeRequest("POST", "/notes", "application/x-www-form-urlencoded", "note="+twice, nil)},
		{"json", decodeRequest("POST", "/api/notes", "application/json", string(document), nil)},
		{"path", decodeRequest("GET", "/files/"+twice, "", "", nil)},
	}
}

// TestFormatSpecifierRunFollowers checks rule 600201 against a table of runs
// times followers in the cookie, query, form, JSON and path placements. A run
// whose every member has the percent-escape spelling keeps its weight only
// when it ends at a word boundary; a run with any other member keeps its
// weight whatever follows it.
func TestFormatSpecifierRunFollowers(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	followers := []formatSpecifierRunFollower{
		{"nothing", "", false},
		{"space", " ", false},
		{"letter", "x", true},
		{"digit", "7", true},
		{"underscore", "_", true},
		{"dot", ".", false},
		{"percent sign", "%", false},
	}
	runs := []formatSpecifierRunFollowerRun{
		{"escape space and letter", "%20a%20s", true},
		{"escape run of three", "%20a%20s%20d", true},
		{"escape write letter", "%20s%20n", true},
		{"escape letter and run", "%3a%20a", true},
		{"hex escape letters", "%9Fe%20a", true},
		{"escape word letters", "%22a%20lo", true},
		{"bare conversion run", "%n%n", false},
		{"read conversion run", "%s%s", false},
		{"decimal conversion run", "%d%d", false},
		{"flag conversion run", "%08x%n", false},
		{"indexed conversion run", "%1$s%2$n", false},
		{"length conversion run", "%hn%hn", false},
		{"escape and conversion", "%20x%n", false},
		{"bare escape and conversion", "%3a%n", false},
	}
	for _, run := range runs {
		for _, follower := range followers {
			want := !run.escapeShaped || !follower.word
			for _, request := range formatSpecifierRunFollowerRequests(t, run.run+follower.value) {
				result, _ := inspectAdvisory(t, a, runtime, options, request.r)
				got := slices.Contains(result.RuleIDs, formatSpecifierRunRule)
				if got != want {
					t.Errorf("%s run %q behind %s, %s: rule matched=%v, want %v (rules %v)",
						run.name, run.run, follower.name, request.name, got, want, result.RuleIDs)
				}
			}
		}
	}
}
