package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// denyActionToken matches a deny action inside a rule's action list.
var denyActionToken = regexp.MustCompile(`,\s*deny\s*(?:,|:|")`)

var ruleIDToken = regexp.MustCompile(`id:\s*'(\d+)'`)

// configDenyRuleIDs walks the bundled engine configuration and returns the
// ids of every rule whose actions reject a request themselves.
func configDenyRuleIDs(t *testing.T) map[int]bool {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	rules := map[int]bool{}
	var logical strings.Builder
	flush := func() {
		text := logical.String()
		logical.Reset()
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return
		}
		if !denyActionToken.MatchString(text) {
			return
		}
		match := ruleIDToken.FindStringSubmatch(text)
		if match == nil {
			return
		}
		if id, e := strconv.Atoi(match[1]); e == nil {
			rules[id] = true
		}
	}
	for _, line := range strings.Split(string(set.Files["@coraza.conf-recommended"]), "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, "\\") {
			logical.WriteString(strings.TrimSuffix(trimmed, "\\"))
			logical.WriteString(" ")
			continue
		}
		logical.WriteString(line)
		flush()
	}
	flush()
	return rules
}

// locallyDefinedDenyRule reports whether id is a refusal rule this package
// adds beside the bundled engine configuration rather than one of its rules:
// the text/plain refusal and the gRPC-Web text refusal.
func locallyDefinedDenyRule(id int) bool {
	return id == plainRefusedRule || id == grpcWebTextRefusedRule
}

// TestEngineDenyRulesCoverBundledConfig keeps the enforced deny-rule list
// in step with the bundled engine configuration: every rule the
// configuration rejects a request with is enforced, and the list carries
// no rule the configuration does not define (beyond the locally defined
// text/plain and gRPC-Web text refusals). An engine upgrade that adds or
// removes a deny rule fails here instead of silently changing what is
// enforced.
func TestEngineDenyRulesCoverBundledConfig(t *testing.T) {
	t.Parallel()
	configured := configDenyRuleIDs(t)
	if len(configured) == 0 {
		t.Fatal("no deny rules found in the bundled engine configuration")
	}
	for id := range configured {
		if !engineDenyRules[id] {
			t.Errorf("deny rule %d of the bundled engine configuration is not in the enforced list", id)
		}
	}
	for id := range engineDenyRules {
		if !configured[id] && !locallyDefinedDenyRule(id) {
			t.Errorf("enforced deny rule %d is not a deny rule of the bundled engine configuration", id)
		}
	}
}

// engineDenialCase is one request shape that trips an engine deny rule.
type engineDenialCase struct {
	id          int
	contentType string
	body        string
	prepare     func(*http.Request)
	exclusions  []int
	reason      string
}

// engineDenialRequest runs one request through the inspection pipeline and
// returns the recorded result, the refusal and its status.
func engineDenialRequest(t *testing.T, mode string, test engineDenialCase) (managedSignatureResult, bool, int) {
	t.Helper()
	a, runtime, options := decodeRuntime(t, mode, func(o *managedSignatureOptions) { o.Exclusions = test.exclusions })
	r := decodeRequest("POST", "/collect", test.contentType, test.body, nil)
	if test.prepare != nil {
		test.prepare(r)
	}
	result, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked, status
}

// multipartPart builds a one-part multipart body with the given
// Content-Disposition parameter text.
func multipartPart(disposition string) string {
	return "--b\r\nContent-Disposition: form-data; " + disposition + "\r\n\r\nv\r\n--b--\r\n"
}

// TestEngineDenyRulesEnforced covers each deny rule of the bundled engine
// configuration the request path enforces: Block refuses the request with
// status 400, the rule ID and a short reason; Observe forwards it with the
// same record. The CRS rules that score the same shapes are excluded so
// the refusal can only come from the engine setup rule.
func TestEngineDenyRulesEnforced(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]engineDenialCase{
		"multiple content-type headers": {
			id:          200013,
			contentType: "application/json",
			body:        `{"a":1}`,
			prepare:     func(r *http.Request) { r.Header["Content-Type"] = []string{"application/json", "text/plain"} },
			exclusions:  []int{920420, 920470, 920620},
			reason:      "more than one Content-Type request header",
		},
		"content-type charset not allowed": {
			id:          200010,
			contentType: "application/json; charset=ibm037",
			body:        `{"a":1}`,
			exclusions:  []int{920480},
			reason:      "request body charset is not allowed",
		},
		"content-type charset declared twice": {
			id:          200011,
			contentType: "application/json; charset=utf-8; charset=utf-8",
			body:        `{"a":1}`,
			exclusions:  []int{920530},
			reason:      "request body charset is declared more than once",
		},
		"multipart filename charset": {
			id:          200007,
			contentType: "multipart/form-data; boundary=b",
			body:        multipartPart(`name="f"; filename="n.txt"; filename*=ibm037''n.txt`),
			reason:      "multipart filename charset is not allowed",
		},
		"multipart part name with filename parameter": {
			id:          200016,
			contentType: "multipart/form-data; boundary=b",
			body:        multipartPart(`name="a; filename=n.txt"`),
			reason:      "multipart part name carries a filename parameter",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result, blocked, status := engineDenialRequest(t, "block", test)
			if !blocked || status != http.StatusBadRequest {
				t.Fatalf("Block did not refuse: blocked=%v status=%d result=%+v", blocked, status, result)
			}
			if !slices.Contains(result.RuleIDs, test.id) || result.RequestBodyError != test.reason {
				t.Fatalf("Block missing record: rules=%v reason=%q", result.RuleIDs, result.RequestBodyError)
			}
			result, blocked, _ = engineDenialRequest(t, "observe", test)
			if blocked || !slices.Contains(result.RuleIDs, test.id) || result.RequestBodyError != test.reason {
				t.Fatalf("Observe record wrong: blocked=%v rules=%v reason=%q", blocked, result.RuleIDs, result.RequestBodyError)
			}
		})
	}
}

// TestEngineDenyRuleControlsPass pins the ordinary shapes beside each
// enforced rule: a single Content-Type header, an allowed charset, an
// extended filename with an allowed charset and a quoted part name
// without a filename parameter all pass with no setup denial recorded.
func TestEngineDenyRuleControlsPass(t *testing.T) {
	t.Parallel()
	for _, test := range []engineDenialCase{
		{contentType: "application/json", body: `{"a":1}`},
		{contentType: "application/json; charset=utf-8", body: `{"a":1}`},
		{contentType: "text/plain; charset=windows-1252", body: "ready"},
		{contentType: "multipart/form-data; boundary=b", body: multipartPart(`name="f"; filename="n.txt"; filename*=utf-8''n.txt`)},
		{contentType: "multipart/form-data; boundary=b", body: multipartPart(`name="a; note=n.txt"`)},
	} {
		if result, blocked, _ := engineDenialRequest(t, "block", test); blocked {
			t.Errorf("control request refused: %s %+v", test.contentType, result)
		}
	}
}

// responseArgumentLimitFixture builds the public fixture from a set whose
// engine configuration additionally selects the JSON response body
// processor, so the response-side argument-limit deny rule of the bundled
// configuration has the parsed response values it reads. The shipped
// configuration selects no response body processor; the deny rule is
// enforced for the day one is selected.
func responseArgumentLimitFixture(t *testing.T, upstreamURL string, options managedSignatureOptions) *App {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	files := signatureFS{}
	for name, content := range set.Files {
		files[name] = content
	}
	files["@coraza.conf-recommended"] = []byte(string(files["@coraza.conf-recommended"]) + `
SecRule RESPONSE_HEADERS:Content-Type "@beginsWith application/json" "id:200099,phase:3,pass,nolog,ctl:responseBodyProcessor=JSON"
`)
	set.Files = files
	options.SetID = set.ID
	options, e = normalizeManagedSignatures(options)
	if e != nil {
		t.Fatal(e)
	}
	runtime, options, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	target, e := url.Parse(upstreamURL)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	a := &App{managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 1024)}
	engines := newEngineCache(defaultManagedEngineMemory)
	engines.install(runtime.Key, runtime, engineEstimate(&set))
	a.engines = engines
	a.active.Store(&snapshot{routes: map[string]*route{"managed.test": {site: Site{ID: 1}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "Managed", Priority: 10000, Protection: policy, ManagedOptions: options, ManagedKey: runtime.Key, ManagedSet: &set}}}})
	return a
}

// jsonResponseServer serves a JSON response of n scalar values.
func jsonResponseServer(t *testing.T, n int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, e := io.WriteString(w, jsonValues(n)); e != nil {
			t.Error(e)
		}
	}))
}

// engineDenialGet sends one GET through the fixture and returns the
// response with the recorded access event.
func engineDenialGet(t *testing.T, a *App) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	request, e := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://managed.test/", nil)
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("User-Agent", "browser")
	response := httptest.NewRecorder()
	a.Public(response, request)
	return response, <-a.access
}

// TestResponseArgumentLimitEnforced covers the response-side deny rule of
// the bundled engine configuration: a parsed response whose values past
// the argument limit were dropped is refused in Block with the rule ID and
// the response_inspection state, and forwarded with the same record in
// Observe. A response at the limit passes unchanged.
func TestResponseArgumentLimitEnforced(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"block", "observe"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			up := jsonResponseServer(t, 1001)
			defer up.Close()
			a := responseArgumentLimitFixture(t, up.URL, managedSignatureOptions{Mode: "block", ResponseMode: mode})
			response, event := engineDenialGet(t, a)
			if mode == "block" {
				if response.Code != 502 || !event.blocked || event.responseSource != "waf" {
					t.Fatalf("response not refused: %d blocked=%v source=%s", response.Code, event.blocked, event.responseSource)
				}
			} else if response.Code != 200 || event.blocked {
				t.Fatalf("observe changed the response: %d blocked=%v", response.Code, event.blocked)
			}
			if event.managed.ResponseInspection != "argument_limit" || !hasRuleID(event, 200012) {
				t.Fatalf("record missing: inspection=%s rules=%v", event.managed.ResponseInspection, event.managed.RuleIDs)
			}
			if len(a.managedSlots) != 0 {
				t.Fatal("reservation leaked")
			}
		})
	}
	up := jsonResponseServer(t, 1000)
	defer up.Close()
	a := responseArgumentLimitFixture(t, up.URL, managedSignatureOptions{Mode: "block", ResponseMode: "block"})
	response, event := engineDenialGet(t, a)
	if response.Code != 200 || event.blocked || event.managed.ResponseInspection != "complete" || hasRuleID(event, 200012) {
		t.Fatalf("response at the limit changed: %d %+v", response.Code, event.managed)
	}
}

// TestResponseArgumentLimitStreaming covers the same deny rule on the
// streaming response path: a streamed parsed response past the argument
// limit is refused in Block and marked in Observe.
func TestResponseArgumentLimitStreaming(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"block", "observe"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			up := jsonResponseServer(t, 1001)
			defer up.Close()
			a := responseArgumentLimitFixture(t, up.URL, managedSignatureOptions{Mode: "block", ResponseMode: mode, StreamWindowBytes: 8192})
			a.active.Load().routes["managed.test"].site.TrafficProfile = "streaming"
			response, event := engineDenialGet(t, a)
			if mode == "block" {
				// Streamed headers may already be delivered when a window
				// is refused, so the refusal shows on the event, not the
				// status line.
				if !event.blocked {
					t.Fatalf("streamed response not refused: %d blocked=%v", response.Code, event.blocked)
				}
			} else if response.Code != 200 || event.blocked {
				t.Fatalf("observe changed the streamed response: %d blocked=%v", response.Code, event.blocked)
			}
			if event.managed.ResponseInspection != "argument_limit" || !hasRuleID(event, 200012) {
				t.Fatalf("record missing: inspection=%s rules=%v", event.managed.ResponseInspection, event.managed.RuleIDs)
			}
			if len(a.managedSlots) != 0 {
				t.Fatal("reservation leaked")
			}
		})
	}
}
