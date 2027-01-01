package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

// formatSpecifierRunFollowerRun is one run of conversion specifiers with
// whether every member has the percent-escape spelling that ordinary encoded
// text can produce, and whether the last member has that spelling only when a
// hexadecimal digit directly follows the run.
type formatSpecifierRunFollowerRun struct {
	name         string
	run          string
	escapeShaped bool
	hexTail      bool
}

// formatSpecifierRunFollower is one character string directly behind the run.
type formatSpecifierRunFollower struct {
	name  string
	value string
	word  bool
	hex   bool
}

// formatSpecifierRunFollowerWeight reports whether a run of the given shape
// keeps its weight when the follower sits directly behind it.
func formatSpecifierRunFollowerWeight(run formatSpecifierRunFollowerRun, follower formatSpecifierRunFollower) bool {
	if !run.escapeShaped {
		return true
	}
	if run.hexTail {
		return !follower.hex
	}
	return !follower.word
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
// when it ends at a word boundary; a run whose last member reads as an
// incomplete percent escape only behind a hexadecimal digit keeps its weight
// off such a digit and loses it behind one; a run with any other member keeps
// its weight whatever follows it.
func TestFormatSpecifierRunFollowers(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	followers := []formatSpecifierRunFollower{
		{"nothing", "", false, false},
		{"space", " ", false, false},
		{"letter", "x", true, false},
		{"digit", "7", true, true},
		{"underscore", "_", true, false},
		{"dot", ".", false, false},
		{"percent sign", "%", false, false},
		{"hex digit", "3", true, true},
	}
	runs := []formatSpecifierRunFollowerRun{
		{"escape space and letter", "%20a%20s", true, false},
		{"escape run of three", "%20a%20s%20d", true, false},
		{"escape write letter", "%20s%20n", true, false},
		{"escape letter and run", "%3a%20a", true, false},
		{"hex escape letters", "%9Fe%20a", true, false},
		{"escape word letters", "%22a%20lo", true, false},
		{"bare conversion run", "%n%n", false, false},
		{"read conversion run", "%s%s", false, false},
		{"decimal conversion run", "%d%d", false, false},
		{"flag conversion run", "%08x%n", false, false},
		{"indexed conversion run", "%1$s%2$n", false, false},
		{"length conversion run", "%hn%hn", false, false},
		{"escape and conversion", "%20x%n", false, false},
		{"bare escape and conversion", "%3a%n", false, false},
		{"escape and binary conversion", "%3a%C", true, true},
		{"word run and binary conversion", "%3aaa%b", true, true},
		{"word run and upper binary conversion", "%3aaa%B", true, true},
		{"word run and wide conversion", "%3aaa%C", true, true},
		{"word run and wide decimal conversion", "%3aaa%D", true, true},
		{"hex letter run and binary conversion", "%9Fe%b", true, true},
		{"hex letter run and upper binary conversion", "%9Fe%B", true, true},
		{"hex letter run and wide conversion", "%9Fe%C", true, true},
		{"hex letter run and wide decimal conversion", "%9Fe%D", true, true},
		{"hex pair run and binary conversion", "%2faa%b", true, true},
		{"hex pair run and upper binary conversion", "%2faa%B", true, true},
		{"hex pair run and wide conversion", "%2faa%C", true, true},
		{"hex pair run and wide decimal conversion", "%2faa%D", true, true},
		{"escape run and hex letter a", "%20a%a", true, true},
		{"escape run and hex letter c", "%20a%c", true, true},
		{"escape run and hex letter d", "%20a%d", true, true},
		{"escape run and hex letter e", "%20a%e", true, true},
		{"escape run and hex letter f", "%20a%f", true, true},
		{"escape run and upper hex letter A", "%20a%A", true, true},
		{"escape run and upper hex letter E", "%20a%E", true, true},
		{"escape run and upper hex letter F", "%20a%F", true, true},
		{"word run and hex letter E", "%3aaa%E", true, true},
		{"hex letter and read conversion", "%E%n", false, false},
		{"hex letter and decimal conversion", "%a%d", false, false},
		{"two hex letters", "%E%E", false, false},
	}
	for _, run := range runs {
		for _, follower := range followers {
			want := formatSpecifierRunFollowerWeight(run, follower)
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
