package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// One spelling is matched by every path-prefix surface: dot segments removed and
// duplicate slashes merged, exactly as a front-end server routes. Case is
// deliberately preserved, and /admin stays distinct from /admin/.
func TestMatchPathNormalizesDotSegmentsAndSlashes(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "/"},
		{"/", "/"},
		{"//", "/"},
		{"/login", "/login"},
		{"/./login", "/login"},
		{"//login", "/login"},
		{"/a/../login", "/login"},
		{"/a//b", "/a/b"},
		{"/a/b/../c/", "/a/c/"},
		{"/admin/", "/admin/"},
		{"/admin/.", "/admin/"},
		{"/..", "/"},
		{"/../x", "/x"},
		{"/a/b/../../..", "/"},
		{"/Admin/./Login", "/Admin/Login"},
	} {
		if got := matchPath(tc.in); got != tc.want {
			t.Fatalf("matchPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if f := matchPathFact(Fact{State: "missing"}); f.State != "missing" {
		t.Fatalf("absent path fact changed: %+v", f)
	}
}

// The raw path stays in the facts: normalization is a match-site concern, and
// captured evidence must still show the request the client actually sent.
func TestRawPathFactIsPreservedForCapture(t *testing.T) {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.test/./admin", nil)
	if got := newRequestFacts(r).get("path", ""); len(got.Values) != 1 || got.Values[0] != "/./admin" {
		t.Fatalf("raw path fact = %+v", got)
	}
}

// An override saved for /login must also cover the spellings that reach the
// same handler: matching the raw path let a client step out of the endpoint
// budget with /./login while the client and site budgets stayed in force.
func TestEndpointRatePrefixOverrideMatchesNormalizedPath(t *testing.T) {
	policy := endpointPolicy(t, endpointRateRule{PathPattern: "/login", Match: "prefix", RequestsPerSecond: 1, Burst: 1, Scope: "per-client"})
	a := &App{}
	now := time.Now()
	ip := netip.MustParseAddr("203.0.113.9")
	if signals, blocked, _ := a.protectResolved(policy, 1, endpointRequest("/login"), ip, now, true); blocked {
		t.Fatalf("first request within burst was refused: %v", signals)
	}
	for _, path := range []string{"/./login", "//login", "/a/../login", "/login/step"} {
		signals, blocked, status := a.protectResolved(policy, 1, endpointRequest(path), ip, now, true)
		if !blocked || status != http.StatusTooManyRequests || !hasSignal(signals, "endpoint_rate") {
			t.Fatalf("%s escaped the /login endpoint budget: %v %d", path, signals, status)
		}
	}
}

// Exact overrides follow the same spelling: /./login is /login.
func TestEndpointRateExactOverrideMatchesNormalizedPath(t *testing.T) {
	policy := endpointPolicy(t, endpointRateRule{PathPattern: "/login", Match: "exact", RequestsPerSecond: 1, Burst: 1, Scope: "per-client"})
	a := &App{}
	now := time.Now()
	ip := netip.MustParseAddr("203.0.113.10")
	if _, blocked, _ := a.protectResolved(policy, 1, endpointRequest("/login"), ip, now, true); blocked {
		t.Fatal("first request within burst was refused")
	}
	signals, blocked, status := a.protectResolved(policy, 1, endpointRequest("/./login"), ip, now, true)
	if !blocked || status != http.StatusTooManyRequests || !hasSignal(signals, "endpoint_rate") {
		t.Fatalf("/./login escaped the exact override: %v %d", signals, status)
	}
	// A longer path is still not an exact match.
	if _, blocked, _ := a.protectResolved(policy, 1, endpointRequest("/./login/step"), ip, now, true); blocked {
		t.Fatal("exact override matched a longer path")
	}
}

// Custom-rule path conditions, rule scopes and group prefixes all match the
// normalized spelling; the raw path stays available to evidence capture.
func TestRulePathSurfacesMatchNormalizedPath(t *testing.T) {
	for _, test := range []struct {
		name  string
		build func(t *testing.T) compiledRule
	}{
		{"condition", func(t *testing.T) compiledRule { return mustCompileRule(t, probeRule("path", "", "prefix", "/admin")) }},
		{"scope", func(t *testing.T) compiledRule {
			c := mustCompileRule(t, probeRule("method", "", "equals", "GET"))
			c.Spec.Scope.PathPrefix = "/admin"
			return c
		}},
		{"group", func(t *testing.T) compiledRule {
			c := mustCompileRule(t, probeRule("method", "", "equals", "GET"))
			c.GroupPrefix = "/admin"
			return c
		}},
	} {
		c := test.build(t)
		for _, path := range []string{"/admin", "/admin/x", "/./admin", "//admin", "/x/../admin/y"} {
			r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.test"+path, nil)
			if got := c.evaluate(newRequestFacts(r).get); got != "matched" {
				t.Fatalf("%s: %s evaluated %q under %s", test.name, path, got, c.Spec.Scope.PathPrefix)
			}
		}
		// Normalization does not turn the prefix into a segment boundary or a
		// substring: a path outside the prefix still does not match.
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.test/blog", nil)
		if got := c.evaluate(newRequestFacts(r).get); got != "not_matched" {
			t.Fatalf("%s: /blog evaluated %q", test.name, got)
		}
	}
}

// Only prefix semantics normalize. A detection rule that matches the literal
// request target keeps seeing it verbatim, or a traversal guard would stop
// matching the very requests it exists for.
func TestNonPrefixPathOperatorsKeepRawPath(t *testing.T) {
	for _, test := range []struct {
		name string
		rule RuleSpec
		path string
	}{
		{"regex", probeRule("path", "", "regex", `^/res/\.\./`), "/res/../admin/diagnostic.jsp"},
		{"contains", probeRule("path", "", "contains", "../"), "/a/../b"},
		{"equals", probeRule("path", "", "equals", "/a//b"), "/a//b"},
	} {
		c := mustCompileRule(t, test.rule)
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.test"+test.path, nil)
		if got := c.evaluate(newRequestFacts(r).get); got != "matched" {
			t.Fatalf("%s: %s evaluated %q", test.name, test.path, got)
		}
	}
}

// A prefix VALUE written with dot or duplicate-slash segments is compiled to
// the same normalized spelling the request side matches: before this, a
// stored /x/../login silently matched nothing, because the request path was
// normalized while the stored value was compared as written.
func TestRulePrefixValueUsesNormalizedSpelling(t *testing.T) {
	c := mustCompileRule(t, probeRule("path", "", "prefix", "/x/../login"))
	for _, path := range []string{"/login", "/login/step", "/./login", "//login", "/x/../login"} {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.test"+path, nil)
		if got := c.evaluate(newRequestFacts(r).get); got != "matched" {
			t.Fatalf("%s evaluated %q against the stored prefix /x/../login", path, got)
		}
	}
	// The normalized value is still only a prefix: paths outside /login do
	// not match.
	for _, path := range []string{"/blog", "/x/login"} {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.test"+path, nil)
		if got := c.evaluate(newRequestFacts(r).get); got != "not_matched" {
			t.Fatalf("%s evaluated %q against the stored prefix /x/../login", path, got)
		}
	}
}

// The sealed-cache restore path recompiles through compileRule, so a prefix
// value restored from a cache written before this normalization still ends up
// in its normalized spelling.
func TestPrefixValueSurvivesSealedCacheRestore(t *testing.T) {
	compiled := mustCompileRule(t, probeRule("path", "", "prefix", "/x/../login"))
	compiled.ID = 7
	restored, e := restoreRules(cacheRules([]compiledRule{compiled}), newRuleCompilePool())
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.test/login", nil)
	if got := restored[0].evaluate(newRequestFacts(r).get); got != "matched" {
		t.Fatalf("restored rule evaluated %q against /login", got)
	}
}

// The bot sensitive-path heuristic scores the same normalized spelling as
// every other path surface: /x/../.env resolves to /.env and raises the
// signal, while benign paths through the same normalization do not. Before
// this the heuristic scored the lowercased raw path, so dot segments stepped
// around the probe list.
func TestBotSensitivePathProbeScoresNormalizedPath(t *testing.T) {
	settings := defaultProtection()
	settings.BotMode = "block"
	settings.BotChallenge.Enabled = true
	p, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{}
	ip := netip.MustParseAddr("198.51.100.2")
	request := func(path string) *http.Request {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "https://bot.test"+path, nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Accept-Language", "en")
		return r
	}
	for _, path := range []string{"/x/../.env", "//.env", "/x/../../.env", "/.git/config"} {
		if result := a.botScore(p, 1, request(path), ip, time.Now()); !slices.Contains(result.Reasons, "sensitive_path_probe") {
			t.Fatalf("%s evaded the sensitive-path probe: %+v", path, result)
		}
	}
	for _, path := range []string{"/x/../about", "/x/.env", "/blog"} {
		if result := a.botScore(p, 1, request(path), ip, time.Now()); result.Score != 0 || slices.Contains(result.Reasons, "sensitive_path_probe") {
			t.Fatalf("benign path %s flagged: %+v", path, result)
		}
	}
}
