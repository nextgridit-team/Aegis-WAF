package app

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// pathCommandRoutes are ordinary application routes whose last segment is a
// Unix command name.
var pathCommandRoutes = []string{
	"/api/session/whoami",
	"/api/account/whoami",
	"/api/auth/whoami",
	"/api/v1/users/whoami",
	"/api/settings/ansible",
	"/api/deploy/ansible-playbook",
	"/api/inventory/ansible",
	"/api/diagnostics/netstat",
	"/api/diagnostics/traceroute",
	"/api/stacks/docker-compose",
	"/api/files/realpath",
	"/api/network/netcat",
	"/api/session/whoami?verbose=1",
}

func TestPlainPathShape(t *testing.T) {
	t.Parallel()
	atBytes := "/api/" + strings.Repeat("a", 2036) + "/whoami"
	overBytes := "/api/" + strings.Repeat("a", 2037) + "/whoami"
	atSegments := strings.Repeat("/a", 63) + "/whoami"
	overSegments := strings.Repeat("/a", 64) + "/whoami"
	if len(atBytes) != pathCommandMaxBytes || len(overBytes) != pathCommandMaxBytes+1 {
		t.Fatalf("byte-bound cases have lengths %d and %d", len(atBytes), len(overBytes))
	}
	for path, want := range map[string]bool{
		"/api/session/whoami":                    true,
		"/a/b":                                   true,
		"/api/users/jane.doe@example.com/whoami": true,
		"/api/diagnostics/~/whoami":              true,
		"/api/v1.2/orders_9:@-~x/whoami":         true,
		atBytes:                                  true,
		atSegments:                               true,
		"":                                       false,
		"/":                                      false,
		"/whoami":                                false,
		"api/session/whoami":                     false,
		"//api/whoami":                           false,
		"/api//session/whoami":                   false,
		"/api/session/whoami/":                   false,
		"/api/./session/whoami":                  false,
		"/api/session/../whoami":                 false,
		"/api/session/%77hoami":                  false,
		"/api/session/whoami;id":                 false,
		"/api/session/whoami'":                   false,
		"/api/session/whoami\"":                  false,
		"/api/session/whoami\n":                  false,
		"/api/session/whoami\x00":                false,
		"/api/session/whoamé":                    false,
		"/api/session/whoami?verbose=1":          false,
		"/api/session/whoami id":                 false,
		overBytes:                                false,
		overSegments:                             false,
	} {
		if got := isPlainPath(path); got != want {
			t.Errorf("isPlainPath(%.60q) = %v, want %v", path, got, want)
		}
	}
}

// rawPathSingle is a single-value collection holding the raw request URI.
type rawPathSingle string

func (s rawPathSingle) Get() string                { return string(s) }
func (s rawPathSingle) FindAll() []types.MatchData { return nil }
func (s rawPathSingle) Name() string               { return "REQUEST_URI_RAW" }

// pathTestVariables carries only the raw request URI.
type pathTestVariables struct {
	plugintypes.TransactionVariables
	raw collection.Single
}

func (v pathTestVariables) RequestURIRaw() collection.Single { return v.raw }

// pathTestState carries only the variables.
type pathTestState struct {
	plugintypes.TransactionState
	vars plugintypes.TransactionVariables
}

func (s pathTestState) Variables() plugintypes.TransactionVariables { return s.vars }

// pathMatch is one match with its variable and value.
type pathMatch struct {
	types.MatchData
	variable variables.RuleVariable
	value    string
}

func (m pathMatch) Variable() variables.RuleVariable { return m.variable }
func (m pathMatch) Value() string                    { return m.value }

func pathCommandClaims(raw string, id int, variable variables.RuleVariable, value string) bool {
	state := pathTestState{vars: pathTestVariables{raw: rawPathSingle(raw)}}
	w := waiverContext{modes: waiverModes{prose: true}}
	return w.proseClaims(state, id, pathMatch{variable: variable, value: value})
}

// TestPathCommandDirectRuleScope pins that only a match of 932260 on
// REQUEST_FILENAME whose value is the raw request path is confirmed.
func TestPathCommandDirectRuleScope(t *testing.T) {
	t.Parallel()
	plain := "/api/session/whoami"
	for name, c := range map[string]struct {
		raw      string
		id       int
		variable variables.RuleVariable
		value    string
		want     bool
	}{
		"plain path":             {plain, pathCommandRule, variables.RequestFilename, plain, true},
		"path with query":        {plain + "?verbose=1", pathCommandRule, variables.RequestFilename, plain, true},
		"encoded raw path":       {"/api/session/%77hoami", pathCommandRule, variables.RequestFilename, "/api/session/%77hoami", false},
		"decoded value":          {"/api/session/%77hoami", pathCommandRule, variables.RequestFilename, plain, false},
		"argument value":         {plain, pathCommandRule, variables.ArgsGet, "whoami", false},
		"path argument segment":  {plain, pathCommandRule, variables.Args, "whoami", false},
		"other rule":             {plain, 932231, variables.RequestFilename, plain, false},
		"empty raw request URI":  {"", pathCommandRule, variables.RequestFilename, plain, false},
		"query in matched value": {plain, pathCommandRule, variables.RequestFilename, plain + "?verbose=1", false},
		"single segment path":    {"/whoami", pathCommandRule, variables.RequestFilename, "/whoami", false},
	} {
		if got := pathCommandClaims(c.raw, c.id, c.variable, c.value); got != c.want {
			t.Errorf("%s: confirmed=%v, want %v", name, got, c.want)
		}
	}
}

// legacyPathSignatureSet rebuilds the stored v4.30.0 shape of rule 932260,
// whose target list included REQUEST_FILENAME (CRS v4.32.0 removed it, #725).
// The stored set keeps its own immutable bytes, so existing installations
// still run the path-reading rule.
func legacyPathSignatureSet(t *testing.T) signatureSet {
	t.Helper()
	base, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	files := signatureFS{}
	for name, data := range base.Files {
		files[name] = data
	}
	const ruleFile = "@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf"
	text := string(files[ruleFile])
	id := strings.Index(text, `"id:932260,`)
	if id < 0 {
		t.Fatal("bundled 932260 rule not found")
	}
	start := strings.LastIndex(text[:id], "\nSecRule ") + 1
	const (
		currentTargets = "SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/*|XML://@* "
		legacyTargets  = "SecRule REQUEST_FILENAME|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/*|XML://@* "
	)
	if !strings.HasPrefix(text[start:], currentTargets) {
		t.Fatalf("bundled 932260 rule shape changed: %.120q", text[start:])
	}
	files[ruleFile] = []byte(text[:start] + legacyTargets + text[start+len(currentTargets):])
	digest, count, e := validateSignatureFiles(files)
	if e != nil {
		t.Fatal(e)
	}
	set := base
	set.ID = base.ID + "-legacy-v4.30.0"
	set.Version = "4.30.0"
	set.Digest = digest
	set.RuleCount = count
	set.Files = files
	return set
}

func pathCommandRuntime(t *testing.T, set signatureSet, mutate func(*managedSignatureOptions)) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20}
	if mutate != nil {
		mutate(&options)
	}
	runtime, validated, e := testRuntimeFor(set, options, nil)
	if e != nil {
		t.Fatal(e)
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, validated
}

func legacyPathRuntime(t *testing.T, mutate func(*managedSignatureOptions)) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	return pathCommandRuntime(t, legacyPathSignatureSet(t), mutate)
}

func TestPathCommandRoutesPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := legacyPathRuntime(t, nil)
	for _, target := range pathCommandRoutes {
		result, blocked := inspectPath(a, runtime, options, target)
		if blocked {
			t.Errorf("%s: blocked: ids=%v waived=%v", target, result.RuleIDs, result.ProseWaived)
			continue
		}
		if !slices.Contains(result.RuleIDs, pathCommandRule) || !slices.Contains(result.ProseWaived, pathCommandRule) {
			t.Errorf("%s: 932260 not reported and waived with evidence: ids=%v waived=%v", target, result.RuleIDs, result.ProseWaived)
		}
		if !slices.Contains(managedResultSignals(result), "prose_unconfirmed") {
			t.Errorf("%s: prose_unconfirmed signal missing: %v", target, managedResultSignals(result))
		}
	}
	off, offRuntime, offOptions := legacyPathRuntime(t, func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := inspectPath(off, offRuntime, offOptions, pathCommandRoutes[0]); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

// TestPathCommandInertOnBundledSet: on the bundled v4.32.0 set rule 932260 no
// longer targets REQUEST_FILENAME, so the confirmation never runs and new
// installs keep their current behavior.
func TestPathCommandInertOnBundledSet(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for _, target := range pathCommandRoutes {
		result, blocked := inspectPath(a, runtime, options, target)
		if blocked || len(result.RuleIDs) != 0 {
			t.Errorf("%s: blocked=%v ids=%v parts=%v", target, blocked, result.RuleIDs, result.Targets)
		}
	}
}

func TestPathCommandLookAlikesStayBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := legacyPathRuntime(t, nil)
	overBytes := "/api/" + strings.Repeat("a", 2050) + "/whoami"
	overSegments := strings.Repeat("/aa", 64) + "/whoami"
	lookAlikes := []string{
		"/api/session/%77hoami",
		"/api/%73ession/whoami",
		"/api/session%2Fwhoami",
		"/api//session/whoami",
		"/api/session/whoami/",
		"/api/./session/whoami",
		"/api/session/../whoami",
		"/api/session/whoami;id",
		"/api/session/" + url.QueryEscape("whoami$(id)"),
		"/api/session/" + url.QueryEscape("whoami'"),
		"/api/session/" + url.QueryEscape("whoami\""),
		"/api/session/whoami%0A",
		"/api/session/whoami%00",
		overBytes,
		overSegments,
		"/api/session/" + url.QueryEscape("whoami $(id)"),
		"/api/session/" + url.QueryEscape("whoami | id"),
	}
	for _, target := range lookAlikes {
		if result, blocked := inspectPath(a, runtime, options, target); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", target, result.RuleIDs, result.ProseWaived)
		}
	}
	// The path-command confirmation never leaves out the rule's own match on
	// the request path: with path inspection off there is no path.<n>
	// argument, and every look-alike still blocks with no weight waived (the
	// duplicate path segment weight of the same rule is the scoring waiver of
	// issue #1462).
	noPath, noPathRuntime, noPathOptions := legacyPathRuntime(t, func(o *managedSignatureOptions) { o.PathInspection = "off" })
	for _, target := range lookAlikes {
		result, blocked := inspectPath(noPath, noPathRuntime, noPathOptions, target)
		if !blocked || slices.Contains(result.ProseWaived, pathCommandRule) {
			t.Errorf("%s: native match waived: blocked=%v ids=%v waived=%v", target, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	for name, testCase := range map[string]map[string]any{
		"json value": {
			"method": "POST", "path": "/api/save",
			"headers":   map[string]any{"Content-Type": "application/json"},
			"body_json": map[string]any{"command": "whoami"},
		},
		"query value": {"method": "GET", "path": "/api/save?command=whoami"},
	} {
		r := heldOutRequest(t, testCase)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
		_ = r.Body.Close()
		if !blocked || !slices.Contains(result.RuleIDs, pathCommandRule) || slices.Contains(result.ProseWaived, pathCommandRule) {
			t.Errorf("%s: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	// Another rule's weight is never left out beside a confirmed route.
	for name, target := range map[string]string{
		"xss in query":     "/api/session/whoami?q=" + url.QueryEscape("<script>alert(1)</script>"),
		"command in query": "/api/session/whoami?cmd=" + url.QueryEscape("whoami"),
	} {
		if result, blocked := inspectPath(a, runtime, options, target); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
}

// TestPathCommandHeldOutSet replays the recorded path-command-names set: every
// attack stays blocked and every benign route passes. It runs on the bundled
// signature set, the one the efficacy replay applies to the live stack, so
// the two agree. The exception of #701 only matters on a stored v4.30.0 set,
// where rule 932260 still targets REQUEST_FILENAME and the boundary shapes
// stay blocked; those boundary checks are engine tests of the exception in
// TestPlainPathShape and TestPathCommandLookAlikesStayBlocked. On the bundled
// v4.32.0 set 932260 no longer reads REQUEST_FILENAME, path inspection adds
// only syntax-carrying segments as arguments, and the gateway does not
// normalize the path before inspection, so an unusual spelling of a harmless
// route carries no match at all.
func TestPathCommandHeldOutSet(t *testing.T) {
	raw, e := os.ReadFile("../../tests/efficacy/heldout/path-command-names/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var document struct {
		Cases []map[string]any `json:"cases"`
	}
	if e := json.Unmarshal(raw, &document); e != nil {
		t.Fatal(e)
	}
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	a, runtime, options := pathCommandRuntime(t, set, nil)
	attacks, benign := 0, 0
	for _, testCase := range document.Cases {
		r := heldOutRequest(t, testCase)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
		_ = r.Body.Close()
		id := testCaseString(testCase, "id")
		if testCaseString(testCase, "expect") == "block" {
			attacks++
			if !blocked {
				t.Errorf("%s: the engine did not block the recorded attack (rules %v)", id, result.RuleIDs)
			}
			continue
		}
		benign++
		if blocked {
			t.Errorf("%s: a benign route was blocked (rules %v waived %v)", id, result.RuleIDs, result.ProseWaived)
		}
	}
	if attacks != 18 || benign != 30 {
		t.Errorf("held-out set changed: %d attacks, %d benign", attacks, benign)
	}
}

func FuzzPlainPath(f *testing.F) {
	for _, seed := range []string{"/api/session/whoami", "/a/b", "/api/./whoami", "/api//whoami", "/api/session/%77hoami"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if !isPlainPath(path) {
			return
		}
		if len(path) < 4 || len(path) > pathCommandMaxBytes || path[0] != '/' || strings.HasSuffix(path, "/") || strings.Contains(path, "//") {
			t.Errorf("confirmed %q", path)
		}
		segments := strings.Split(path[1:], "/")
		if len(segments) < 2 || len(segments) > pathCommandMaxSegments {
			t.Errorf("confirmed %q with %d segments", path, len(segments))
		}
		for _, segment := range segments {
			if segment == "" || segment == "." || segment == ".." {
				t.Errorf("confirmed %q with segment %q", path, segment)
			}
			for i := 0; i < len(segment); i++ {
				if !isPathCommandChar(segment[i]) {
					t.Errorf("confirmed %q with byte %q", path, segment[i])
				}
			}
		}
		for _, sign := range []string{";", "|", "&", "$", "`", "'", "\"", " ", "\n", "?", "%", "\\", "\x00", "\xff"} {
			if isPlainPath(path + sign) {
				t.Errorf("confirmed %q with sign %q", path, sign)
			}
		}
	})
}

func BenchmarkPlainPath(b *testing.B) {
	longest := "/api/" + strings.Repeat("a", 2036) + "/whoami"
	for name, path := range map[string]string{
		"short":   "/api/session/whoami",
		"longest": longest,
		"over":    "/api/" + strings.Repeat("a", 2037) + "/whoami",
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				isPlainPath(path)
			}
		})
	}
}
