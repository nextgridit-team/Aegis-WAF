package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Issue #236 equivalence harness (red-first pin). Every case drives a policy
// shape through the live data plane — management save, snapshot refresh,
// proxied request, recorded access event — and pins the verdict, the
// inspection labels and the matched-rule attribution. The fingerprints were
// captured against the engine-per-config path BEFORE the shared-engine
// rework; the per-transaction path must reproduce them unchanged. To capture
// fresh values run `EQUIV_PRINT=1 go test -run TestManagedEquivalenceMatrix`
// and paste the printed table: a changed fingerprint means changed behavior
// and must be justified by the change that caused it, never edited to make
// a failing run pass.

// equivalenceCase is one policy shape plus the probes that pin its behavior.
type equivalenceCase struct {
	name         string                  // case name
	policyMode   string                  // policy mode (off/observe/block)
	traffic      string                  // site traffic profile (web when empty)
	managed      managedSignatureOptions // signature tuning (SetID filled per run)
	declarations []fieldDeclaration      // application-level field declarations (#301)
	probes       []equivalenceProbe
}

// equivalenceProbe is one request and the response status it must produce.
type equivalenceProbe struct {
	name       string
	method     string
	path       string
	content    string // request content type
	form       string // request body (raw)
	remote     string // client RemoteAddr
	wantStatus int
}

// equivalenceFingerprint renders the managed result the harness pins. The
// numeric anomaly score is internal to CRS; the matched rule set, the waiver
// lists and the inspection labels carry the same equivalence information.
func equivalenceFingerprint(r managedSignatureResult) string {
	return strings.Join([]string{
		"mode=" + r.Mode,
		"inspection=" + r.Inspection,
		"body_error=" + r.RequestBodyError,
		"rules=" + equivalenceInts(r.RuleIDs),
		"prose_waived=" + equivalenceInts(r.ProseWaived),
		"graphql_waived=" + equivalenceInts(r.GraphQLWaived),
		"richtext_waived=" + equivalenceInts(r.RichTextWaived),
		"graphql_fields=" + strings.Join(r.GraphQLFields, ","),
		"decoded=" + equivalenceDecoded(r.Decoded),
		"response_mode=" + r.ResponseMode,
		"response=" + r.ResponseInspection,
		// The window count depends on how upstream chunks coalesce in the
		// pipe; pin presence, not the exact count.
		fmt.Sprintf("stream_windows=%t", r.StreamWindows > 0),
	}, " ")
}

func equivalenceInts(values []int) string {
	parts := make([]string, len(values))
	for n, v := range values {
		parts[n] = fmt.Sprint(v)
	}
	return strings.Join(parts, ",")
}

func equivalenceDecoded(fields []decodedField) string {
	parts := make([]string, len(fields))
	for n, f := range fields {
		parts[n] = f.Field + "(" + strings.Join(f.Chain, ">") + ")=" + equivalenceInts(f.RuleIDs)
	}
	return strings.Join(parts, ",")
}

const (
	equivalenceSQLi    = "1' UNION SELECT password FROM users --"
	equivalenceProse   = "the union select a great new logo"
	equivalenceGraphQL = `query Account($id: ID!) { user(id: $id) { name schema { version } } }`
	equivalenceRichMD  = "title=Enabling+audit+logs&body=%23+Overview%0A%0AUse+%3Cstrong%3ESettings+%26gt%3B+Audit%3C%2Fstrong%3E.%0A%0A%60%60%60bash%0Aaegis+audit+enable%0A%60%60%60"
	equivalenceRichHT  = "slug=about-us&content=%3Csection+style%3D%22max-width%3A48rem%22%3E%3Ch2%3EAbout%3C%2Fh2%3E%3Cp%3EWe+build+tooling+for+small+teams.%3C%2Fp%3E%3C%2Fsection%3E"
)

func sqliPath(path string) string { return path + "?q=" + url.QueryEscape(equivalenceSQLi) }

// equivalenceCases returns the policy-shape matrix. Every case pins the
// current behavior of one tuning axis the shared-engine rework moves to
// per-transaction application: mode, thresholds, exclusions (plain and
// scoped), methods, content types, decode/prose/graphql/rich-text
// confirmation, response modes and the streaming window.
func equivalenceCases() []equivalenceCase {
	return []equivalenceCase{
		{
			name:       "block-sqli",
			policyMode: "block",
			probes: []equivalenceProbe{
				{name: "attack", method: "GET", path: sqliPath("/search"), remote: "203.0.113.4:1234", wantStatus: 403},
				{name: "benign", method: "GET", path: "/products?q=chair", remote: "203.0.113.4:1234", wantStatus: 202},
			},
		},
		{
			name:       "observe-sqli",
			policyMode: "block",
			managed:    managedSignatureOptions{Mode: "observe"},
			probes: []equivalenceProbe{
				{name: "attack", method: "GET", path: sqliPath("/search"), remote: "203.0.113.4:1234", wantStatus: 202},
			},
		},
		{
			name:       "policy-observe-caps-block",
			policyMode: "observe",
			probes: []equivalenceProbe{
				{name: "attack", method: "GET", path: sqliPath("/search"), remote: "203.0.113.4:1234", wantStatus: 202},
			},
		},
		{
			name:       "threshold-above-score",
			policyMode: "block",
			managed:    managedSignatureOptions{Threshold: 100},
			probes: []equivalenceProbe{
				{name: "attack", method: "GET", path: sqliPath("/search"), remote: "203.0.113.4:1234", wantStatus: 202},
			},
		},
		{
			name:       "paranoia-two",
			policyMode: "block",
			managed:    managedSignatureOptions{Paranoia: 2},
			probes: []equivalenceProbe{
				{name: "attack", method: "GET", path: sqliPath("/search"), remote: "203.0.113.4:1234", wantStatus: 403},
			},
		},
		{
			name:       "methods-allowlist",
			policyMode: "block",
			managed:    managedSignatureOptions{AllowedMethods: []string{"GET", "HEAD"}},
			probes: []equivalenceProbe{
				// Current path blocks via the native method check (403,
				// signal method_not_allowed), not a 405.
				{name: "post-rejected", method: "POST", path: "/submit", form: "a=1", remote: "203.0.113.4:1234", wantStatus: 403},
			},
		},
		{
			name:       "content-types-allowlist",
			policyMode: "block",
			managed:    managedSignatureOptions{AllowedContentTypes: []string{"application/json"}},
			probes: []equivalenceProbe{
				// Pinning current behavior: the form content type passes at
				// PL1 with the bundled set (920420 not enforced here).
				{name: "form-passes", method: "POST", path: "/submit", content: "application/x-www-form-urlencoded", form: "a=1", remote: "203.0.113.4:1234", wantStatus: 202},
			},
		},
		{
			name:       "body-limit-reject",
			policyMode: "block",
			managed:    managedSignatureOptions{BodyLimit: 4096, BodyLimitAction: "reject"},
			probes: []equivalenceProbe{
				{name: "oversize", method: "POST", path: "/upload", content: "text/plain", form: strings.Repeat("x", 8192), remote: "203.0.113.4:1234", wantStatus: 413},
			},
		},
		{
			name:       "argument-limit",
			policyMode: "block",
			managed:    managedSignatureOptions{ArgumentLimit: 5},
			probes: []equivalenceProbe{
				// Current path blocks with a 400 signature verdict.
				{name: "too-many", method: "GET", path: "/search?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8", remote: "203.0.113.4:1234", wantStatus: 400},
			},
		},
		{
			name:       "header-inspection",
			policyMode: "block",
			managed:    managedSignatureOptions{HeaderInspection: "on"},
			probes: []equivalenceProbe{
				{name: "attack-header", method: "GET", path: "/", remote: "203.0.113.4:1234", wantStatus: 403},
			},
		},
		{
			name:       "decode-inspection",
			policyMode: "block",
			managed:    managedSignatureOptions{DecodeInspection: "on"},
			probes: []equivalenceProbe{
				{name: "base64-sqli", method: "GET", path: "/callback?token=" + base64.RawURLEncoding.EncodeToString([]byte(equivalenceSQLi)), remote: "203.0.113.4:1234", wantStatus: 403},
			},
		},
		{
			name:       "prose-confirmation",
			policyMode: "block",
			managed:    managedSignatureOptions{ProseConfirmation: "on"},
			probes: []equivalenceProbe{
				{name: "prose", method: "POST", path: "/comments", content: "application/x-www-form-urlencoded", form: "comment=" + url.QueryEscape(equivalenceProse), remote: "203.0.113.4:1234", wantStatus: 202},
			},
		},
		{
			name:       "graphql-confirmation",
			policyMode: "block",
			managed:    managedSignatureOptions{GraphQLConfirmation: "on"},
			probes: []equivalenceProbe{
				{name: "document", method: "POST", path: "/gql", content: "application/json", form: `{"query":"` + strings.ReplaceAll(equivalenceGraphQL, `"`, `\"`) + `"}`, remote: "203.0.113.4:1234", wantStatus: 202},
			},
		},
		{
			name:         "rich-text-fields",
			policyMode:   "block",
			declarations: editorDeclarations("/kb/articles", "/pages/"),
			probes: []equivalenceProbe{
				{name: "markdown", method: "POST", path: "/kb/articles/draft", content: "application/x-www-form-urlencoded", form: equivalenceRichMD, remote: "203.0.113.4:1234", wantStatus: 202},
				{name: "html", method: "POST", path: "/pages/44/save", content: "application/x-www-form-urlencoded", form: equivalenceRichHT, remote: "203.0.113.4:1234", wantStatus: 202},
			},
		},
		{
			name:       "response-block",
			policyMode: "block",
			managed:    managedSignatureOptions{ResponseMode: "block", ResponseBodyLimit: 128 << 10},
			probes: []equivalenceProbe{
				{name: "leak", method: "GET", path: "/leak", remote: "203.0.113.4:1234", wantStatus: 502},
			},
		},
		{
			name:       "response-observe",
			policyMode: "block",
			managed:    managedSignatureOptions{ResponseMode: "observe", ResponseBodyLimit: 128 << 10},
			probes: []equivalenceProbe{
				{name: "leak", method: "GET", path: "/leak", remote: "203.0.113.4:1234", wantStatus: 200},
			},
		},
		{
			name:       "stream-block",
			policyMode: "block",
			traffic:    "streaming",
			managed:    managedSignatureOptions{ResponseMode: "block", ResponseBodyLimit: 128 << 10, StreamWindowBytes: 8192},
			probes: []equivalenceProbe{
				// Streaming inspection never delays the first chunk: a match
				// aborts one window behind, after the response headers are
				// committed, so the client status stays the upstream's 200;
				// the event fingerprint carries the stream_match verdict.
				{name: "sse", method: "GET", path: "/sse", remote: "203.0.113.4:1234", wantStatus: 200},
			},
		},
		{
			name:       "stream-observe",
			policyMode: "block",
			traffic:    "streaming",
			managed:    managedSignatureOptions{ResponseMode: "observe", ResponseBodyLimit: 128 << 10, StreamWindowBytes: 8192},
			probes: []equivalenceProbe{
				{name: "sse", method: "GET", path: "/sse", remote: "203.0.113.4:1234", wantStatus: 200},
			},
		},
	}
}

// equivalenceExcludedRules are the request detectors the SQLi probe trips at
// the default threshold (pinned by the block-sqli golden); excluding them all
// must un-block the probe while the un-excluded path still blocks.
// Deterministic for the bundled set version.
var equivalenceExcludedRules = []int{942100, 942190, 942270, 942360}

// TestManagedEquivalenceMatrix pins the per-policy behavior across the
// tuning axes. It runs every case twice as a policy shape and a control probe
// so exclusions and scoped exceptions prove both their exempting scope and
// its boundary.
func TestManagedEquivalenceMatrix(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	management := httptest.NewServer(a.Management())
	t.Cleanup(management.Close)
	jar, jarErr := cookiejar.New(nil)
	if jarErr != nil {
		t.Fatal(jarErr)
	}
	api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "equivalence fixture password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "equivalence fixture password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	api.call("POST", "/api/signature-sets", map[string]string{"id": set.ID}, 200)
	// The upstream serves the response-inspection fixtures: /leak returns a
	// database-error page, /sse a two-chunk event stream whose second chunk
	// carries the leak inside the inspection window.
	writeBody := func(w http.ResponseWriter, body string) {
		if _, e := io.WriteString(w, body); e != nil {
			t.Errorf("upstream fixture write: %v", e)
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/leak":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			writeBody(w, sqlLeak)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			writeBody(w, "data: hello\n\n")
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			writeBody(w, "data: "+sqlLeak+"\n\n")
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		default:
			w.WriteHeader(202)
		}
	}))
	t.Cleanup(upstream.Close)
	// The exclusion cases share the SQLi probe; their policies are built from
	// the base shape with the exclusion lists appended below.
	cases := equivalenceCases()
	cases = append(cases,
		equivalenceCase{
			name:       "excluded-detectors",
			policyMode: "block",
			managed:    managedSignatureOptions{Exclusions: equivalenceExcludedRules},
			probes: []equivalenceProbe{
				{name: "exempted-attack", method: "GET", path: sqliPath("/search"), remote: "203.0.113.4:1234", wantStatus: 202},
				{name: "other-attack", method: "GET", path: "/search?q=" + url.QueryEscape("<script>alert(1)</script>"), remote: "203.0.113.4:1234", wantStatus: 403},
			},
		},
		equivalenceCase{
			name:       "scoped-path-parameter",
			policyMode: "block",
			managed: managedSignatureOptions{ScopedExclusions: []signatureException{
				{RuleIDs: equivalenceExcludedRules, PathPrefix: "/search", Parameters: []string{"q"}},
			}},
			probes: []equivalenceProbe{
				{name: "scoped-attack", method: "GET", path: sqliPath("/search"), remote: "203.0.113.4:1234", wantStatus: 202},
				{name: "other-path", method: "GET", path: sqliPath("/login"), remote: "203.0.113.4:1234", wantStatus: 403},
				{name: "other-parameter", method: "GET", path: "/search?s=" + url.QueryEscape(equivalenceSQLi), remote: "203.0.113.4:1234", wantStatus: 403},
			},
		},
		equivalenceCase{
			name:       "scoped-client-cidr",
			policyMode: "block",
			managed: managedSignatureOptions{ScopedExclusions: []signatureException{
				{RuleIDs: equivalenceExcludedRules, ClientCIDRs: []string{"203.0.113.0/24"}},
			}},
			probes: []equivalenceProbe{
				{name: "in-scope", method: "GET", path: sqliPath("/search"), remote: "203.0.113.4:1234", wantStatus: 202},
				{name: "out-of-scope", method: "GET", path: sqliPath("/search"), remote: "198.51.100.9:1234", wantStatus: 403},
			},
		},
	)
	printing := os.Getenv("EQUIV_PRINT") != ""
	var printed []string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The API client fatals through its bound t; bind it to this
			// subtest so a management failure fails the case, not the matrix.
			caseAPI := testAPI{t, api.client, api.base, api.csrf}
			slug := strings.NewReplacer("/", "-", " ", "-").Replace(tc.name)
			options := managedSignatureOptions{SetID: set.ID, Mode: "block", Threshold: 5, BodyLimit: 1 << 20}
			mergeEquivalenceOptions(&options, tc.managed)
			traffic := tc.traffic
			if traffic == "" {
				traffic = "web"
			}
			site := mustID(t, caseAPI.callContext(ctx, "POST", "/api/sites", map[string]any{"initial_policy_id": 0,
				"name": "Equivalence " + tc.name, "hostnames": []string{slug + ".test"}, "upstream": upstream.URL,
				"enabled": true, "redirect_https": false, "traffic_profile": traffic, "stream_window_bytes": 8192,
				"protection": defaultProtection(),
			}, 200))
			// Rich-text waivers are application-level now (#301): the case's
			// declarations ride the site, not the policy options.
			if len(tc.declarations) > 0 {
				caseAPI.callContext(ctx, "PUT", "/api/application-declarations/"+fmt.Sprint(site), map[string]any{"declarations": tc.declarations, "revision": 0}, 200)
			}
			input := policyInput{Spec: policySpecInput{
				Name: "Equivalence " + tc.name, Mode: tc.policyMode, FloodEnabled: true,
				RequestsPerSecond: 100000, Burst: 100000, SiteRequestsPerSecond: 100000, SiteBurst: 100000,
				Groups: []policyGroupInput{}, ManagedSignatures: options,
			}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}, Priority: 10000}}}
			created := caseAPI.callContext(ctx, "POST", "/api/policies", input, 200)
			policy := mustID(t, created)
			// The create response carries only the id; the delete endpoint
			// needs the row revision, so read it back from the list.
			revision := equivalencePolicyRevision(ctx, caseAPI, policy)
			// Release the policy after the case so the engine-config count
			// stays within the pre-rework active limit while the matrix
			// (20+ distinct shapes) captures goldens.
			t.Cleanup(func() {
				equivalenceDropPolicy(ctx, caseAPI, policy, revision)
				if e := a.refresh(ctx); e != nil {
					t.Error(e)
				}
			})
			if e := a.refresh(ctx); e != nil {
				t.Fatal(e)
			}
			for _, probe := range tc.probes {
				t.Run(probe.name, func(t *testing.T) {
					r := httptest.NewRequestWithContext(ctx, probe.method, "http://"+slug+".test"+probe.path, strings.NewReader(probe.form))
					r.RemoteAddr = probe.remote
					r.Header.Set("User-Agent", "browser")
					r.Header.Set("Accept", "text/html")
					if probe.content != "" {
						r.Header.Set("Content-Type", probe.content)
					}
					if probe.name == "attack-header" {
						r.Header.Set("X-Comment", equivalenceSQLi)
					}
					w := httptest.NewRecorder()
					a.Public(w, r)
					// Read the recorded event before asserting the status so a
					// status failure does not strand the event in the channel
					// and cross-wire the next probe's read.
					event := <-a.access
					if w.Code != probe.wantStatus {
						t.Fatalf("%s: HTTP %d want %d body=%q", probe.name, w.Code, probe.wantStatus, truncateBody(w.Body.String()))
					}
					got := equivalenceFingerprint(event.managed)
					key := tc.name + "/" + probe.name
					if printing {
						printed = append(printed, fmt.Sprintf("\t\t%q: %q,", key, got))
						return
					}
					if equivalenceExpected[key] == "" {
						t.Fatalf("missing golden fingerprint for %s (got %s)", key, got)
					}
					if got != equivalenceExpected[key] {
						t.Fatalf("%s fingerprint drift:\n got %s\nwant %s", key, got, equivalenceExpected[key])
					}
				})
			}
		})
	}
	if printing {
		sort.Strings(printed)
		t.Log("// EQUIV_PRINT golden table:")
		for _, line := range printed {
			t.Log(line)
		}
	}
}

// mergeEquivalenceOptions copies the non-zero tuning fields of a case onto
// the base options; slices replace (not append) so exclusion cases stay
// exact.
func mergeEquivalenceOptions(base *managedSignatureOptions, overlay managedSignatureOptions) {
	if overlay.Mode != "" {
		base.Mode = overlay.Mode
	}
	if overlay.Threshold != 0 {
		base.Threshold = overlay.Threshold
	}
	if overlay.Paranoia != 0 {
		base.Paranoia = overlay.Paranoia
	}
	if overlay.BodyLimit != 0 {
		base.BodyLimit = overlay.BodyLimit
	}
	if overlay.BodyLimitAction != "" {
		base.BodyLimitAction = overlay.BodyLimitAction
	}
	if overlay.ArgumentLimit != 0 {
		base.ArgumentLimit = overlay.ArgumentLimit
	}
	if overlay.AllowedMethods != nil {
		base.AllowedMethods = overlay.AllowedMethods
	}
	if overlay.AllowedContentTypes != nil {
		base.AllowedContentTypes = overlay.AllowedContentTypes
	}
	if overlay.HeaderInspection != "" {
		base.HeaderInspection = overlay.HeaderInspection
	}
	if overlay.DecodeInspection != "" {
		base.DecodeInspection = overlay.DecodeInspection
	}
	if overlay.ProseConfirmation != "" {
		base.ProseConfirmation = overlay.ProseConfirmation
	}
	if overlay.GraphQLConfirmation != "" {
		base.GraphQLConfirmation = overlay.GraphQLConfirmation
	}
	if overlay.Exclusions != nil {
		base.Exclusions = overlay.Exclusions
	}
	if overlay.ScopedExclusions != nil {
		base.ScopedExclusions = overlay.ScopedExclusions
	}
	if overlay.ResponseMode != "" {
		base.ResponseMode = overlay.ResponseMode
	}
	if overlay.ResponseBodyLimit != 0 {
		base.ResponseBodyLimit = overlay.ResponseBodyLimit
	}
	if overlay.StreamWindowBytes != 0 {
		base.StreamWindowBytes = overlay.StreamWindowBytes
	}
}

// equivalenceExpected holds the pinned fingerprints captured from the
// engine-per-config path (EQUIV_PRINT=1 go test -run TestManagedEquivalenceMatrix).
var equivalenceExpected = map[string]string{
	"argument-limit/too-many": "mode=block inspection=headers body_error=argument limit 5 exceeded rules=200004 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"block-sqli/attack":       "mode=block inspection=complete body_error= rules=942100,942190,942270,942360,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"block-sqli/benign":       "mode=block inspection=complete body_error= rules= prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	// Merging main's browser-media acceptance (#296) admits text/plain into
	// inspection-by-content, so the content-type rule 920420 no longer
	// matches the probe's text/plain oversize body: the fingerprint keeps
	// every field but rules, which is now empty.
	"body-limit-reject/oversize":            "mode=block inspection=body_limit body_error= rules= prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"content-types-allowlist/form-passes":   "mode=block inspection=complete body_error= rules= prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"decode-inspection/base64-sqli":         "mode=block inspection=complete body_error= rules=942100,942190,942270,942360,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded=ARGS:token(base64)=942100,942190,942270,942360 response_mode= response= stream_windows=false",
	"excluded-detectors/exempted-attack":    "mode=block inspection=complete body_error= rules= prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"excluded-detectors/other-attack":       "mode=block inspection=complete body_error= rules=941100,941110,941160,941390,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"graphql-confirmation/document":         "mode=block inspection=complete body_error= rules=942190 prose_waived= graphql_waived=942190 richtext_waived= graphql_fields=ARGS:json.query decoded= response_mode= response= stream_windows=false",
	"header-inspection/attack-header":       "mode=block inspection=complete body_error= rules=942100,942190,942270,942360,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"methods-allowlist/post-rejected":       "mode=block inspection=complete body_error= rules=911100,920340,920640,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"observe-sqli/attack":                   "mode=observe inspection=complete body_error= rules=942100,942190,942270,942360,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"paranoia-two/attack":                   "mode=block inspection=complete body_error= rules=942100,942190,942200,942260,942270,942360,942361,942362,942480,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"policy-observe-caps-block/attack":      "mode=observe inspection=complete body_error= rules=942100,942190,942270,942360,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"prose-confirmation/prose":              "mode=block inspection=complete body_error= rules=942190 prose_waived=942190 graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"response-block/leak":                   "mode=block inspection=complete body_error= rules=951120 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode=block response=match stream_windows=false",
	"response-observe/leak":                 "mode=block inspection=complete body_error= rules=951120 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode=observe response=complete stream_windows=false",
	"rich-text-fields/html":                 "mode=block inspection=complete body_error= rules=941100,941160 prose_waived= graphql_waived= richtext_waived=941100,941160 graphql_fields= decoded= response_mode= response= stream_windows=false",
	"rich-text-fields/markdown":             "mode=block inspection=complete body_error= rules=932235,932370 prose_waived= graphql_waived= richtext_waived=932235,932370 graphql_fields= decoded= response_mode= response= stream_windows=false",
	"scoped-client-cidr/in-scope":           "mode=block inspection=complete body_error= rules= prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"scoped-client-cidr/out-of-scope":       "mode=block inspection=complete body_error= rules=942100,942190,942270,942360,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"scoped-path-parameter/other-parameter": "mode=block inspection=complete body_error= rules=942100,942190,942270,942360,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"scoped-path-parameter/other-path":      "mode=block inspection=complete body_error= rules=942100,942190,942270,942360,949110 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"scoped-path-parameter/scoped-attack":   "mode=block inspection=complete body_error= rules= prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
	"stream-block/sse":                      "mode=block inspection=complete body_error= rules=951120 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode=block response=stream_match stream_windows=true",
	"stream-observe/sse":                    "mode=block inspection=complete body_error= rules=951120 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode=observe response=stream_observed_match stream_windows=true",
	"threshold-above-score/attack":          "mode=block inspection=complete body_error= rules=942100,942190,942270,942360 prose_waived= graphql_waived= richtext_waived= graphql_fields= decoded= response_mode= response= stream_windows=false",
}

func truncateBody(body string) string {
	if len(body) > 200 {
		return body[:200] + "..."
	}
	return body
}

// equivalencePolicyRevision reads the current row revision for a policy from
// the management list endpoint (the create response carries only the id).
func equivalencePolicyRevision(ctx context.Context, api testAPI, id int64) int64 {
	api.t.Helper()
	r, e := http.NewRequestWithContext(ctx, "GET", api.base+"/api/policies", nil)
	if e != nil {
		api.t.Fatal(e)
	}
	r.Header.Set("X-Requested-With", "aegis-waf")
	r.Header.Set("X-CSRF-Token", api.csrf)
	res, e := api.client.Do(r)
	if e != nil {
		api.t.Fatal(e)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		api.t.Fatalf("GET /api/policies: %d", res.StatusCode)
	}
	var rows []struct {
		ID       int64 `json:"id"`
		Revision int64 `json:"revision"`
	}
	if e := json.NewDecoder(res.Body).Decode(&rows); e != nil {
		api.t.Fatal(e)
	}
	for _, row := range rows {
		if row.ID == id {
			return row.Revision
		}
	}
	api.t.Fatalf("policy %d not listed", id)
	return 0
}

// equivalenceDropPolicy deletes a case policy best-effort so the pre-rework
// engine-config limit is not tripped mid-matrix; failures surface on the next
// case's create instead of masking the case's own verdict.
func equivalenceDropPolicy(ctx context.Context, api testAPI, id, revision int64) {
	api.t.Helper()
	r, e := http.NewRequestWithContext(ctx, "DELETE", fmt.Sprintf("%s/api/policies/%d", api.base, id), strings.NewReader(fmt.Sprintf(`{"revision":%d}`, revision)))
	if e != nil {
		return
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Requested-With", "aegis-waf")
	r.Header.Set("X-CSRF-Token", api.csrf)
	res, e := api.client.Do(r)
	if e != nil {
		return
	}
	if e := res.Body.Close(); e != nil {
		api.t.Logf("drop policy %d: body close: %v", id, e)
	}
}
