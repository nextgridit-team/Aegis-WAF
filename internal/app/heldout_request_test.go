package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// heldOutBody returns a recorded case's request body as tests/efficacy.py
// sends it: "body" after template expansion, or "body_json" expanded and
// rendered with the harness's own JSON rendering (jsonBody reports which).
// A case with neither has an empty body.
func heldOutBody(testCase map[string]any) (body string, jsonBody bool, e error) {
	if raw, ok := testCase["body"].(string); ok {
		body, e = expandHeldOutTemplates(raw)
		return body, false, e
	}
	document, ok := testCase["body_json"]
	if !ok {
		return "", false, nil
	}
	expanded, e := expandHeldOutJSON(document)
	if e != nil {
		return "", false, fmt.Errorf("body_json: %w", e)
	}
	encoded, e := marshalHeldOutJSON(expanded)
	if e != nil {
		return "", false, fmt.Errorf("body_json: %w", e)
	}
	return encoded, true, nil
}

// heldOutRequestBody returns a case's body as heldOutBody does, or, for a
// case with neither "body" nor "body_json", its "multipart" parts rendered
// as tests/efficacy.py renders them (corpus_request_body).
func heldOutRequestBody(t *testing.T, testCase map[string]any) (body string, jsonBody, multipartBody bool, e error) {
	t.Helper()
	if _, hasGenerate := testCase["generate"]; hasGenerate {
		// The harness sends a generated body here; the walker has no
		// rendering for one, so it must fail loudly instead of
		// inspecting an empty body.
		t.Fatalf("%s: a generated body has no walker rendering", testCaseString(testCase, "id"))
	}
	_, hasBody := testCase["body"]
	_, hasJSON := testCase["body_json"]
	if parts, ok := testCase["multipart"].([]any); ok && !hasBody && !hasJSON {
		return heldOutMultipartBody(t, parts), false, true, nil
	}
	body, jsonBody, e = heldOutBody(testCase)
	return body, jsonBody, false, e
}

// heldOutHeaders returns a recorded case's headers with {{...}} templates
// expanded, as tests/efficacy.py's heldout_expand does before corpus_headers.
// A template that fails to expand, or a header value that is not a string,
// is an error: the harness would send a different request (or none).
func heldOutHeaders(testCase map[string]any) (map[string]string, error) {
	headers := map[string]string{}
	recorded, ok := testCase["headers"].(map[string]any)
	if !ok {
		return headers, nil
	}
	for name, raw := range recorded {
		value, isText := raw.(string)
		if !isText {
			return nil, fmt.Errorf("header %q is not a string", name)
		}
		expanded, e := expandHeldOutTemplates(value)
		if e != nil {
			return nil, fmt.Errorf("header %q: %w", name, e)
		}
		headers[name] = expanded
	}
	return headers, nil
}

// heldOutRequest builds the request a recorded held-out case describes, as
// tests/efficacy.py sends it: method, expanded path, body and Content-Type
// (the case's own, else the corpus multipart type for multipart parts,
// else application/octet-stream, the default the harness's held-out loop
// applies to every case that carries a body). A template that fails to
// expand fails the test.
func heldOutRequest(t *testing.T, testCase map[string]any) *http.Request {
	t.Helper()
	id := testCaseString(testCase, "id")
	method := testCaseString(testCase, "method")
	if method == "" {
		method = "GET"
	}
	path, e := expandHeldOutTemplates(testCaseString(testCase, "path"))
	if e != nil {
		t.Fatalf("%s: path: %v", id, e)
	}
	if path == "" {
		path = "/"
	}
	body, _, _, e := heldOutRequestBody(t, testCase)
	if e != nil {
		t.Fatalf("%s: %v", id, e)
	}
	r := httptest.NewRequestWithContext(context.Background(), method, "http://heldout.test"+path, strings.NewReader(body))
	r.Header.Set("User-Agent", "Aegis-efficacy-heldout/1.0")
	r.Header.Set("Accept", "text/html")
	headers, headerErr := heldOutHeaders(testCase)
	if headerErr != nil {
		t.Fatalf("%s: %v", id, headerErr)
	}
	// The harness's held-out loop sends every case whose body is not None
	// as application/octet-stream when no Content-Type is recorded;
	// multipart parts carry the corpus boundary type, which corpus_headers
	// sets before that default applies.
	_, hasBody := testCase["body"]
	_, hasJSON := testCase["body_json"]
	_, hasParts := testCase["multipart"]
	contentType, hasContentType := headers["Content-Type"]
	switch {
	case hasContentType:
		r.Header.Set("Content-Type", contentType)
	case hasParts:
		r.Header.Set("Content-Type", heldOutMultipartContentType)
	case hasBody || hasJSON:
		r.Header.Set("Content-Type", "application/octet-stream")
	}
	// Every header the case records is sent, as tests/efficacy.py sends it:
	// a case header wins over the defaults above (a recorded Accept or
	// Cookie belongs to the request the case describes).
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	return r
}

// heldOutVerdict is what the engine did with one recorded held-out case.
type heldOutVerdict struct {
	blocked bool  // the whole engine (pack plus CRS) blocked the request
	packIDs []int // pack rules that matched, in the order the engine reported them
	ruleIDs []int // every rule that matched
}

// inspectHeldOutCase sends one recorded case through the pack runtime and
// returns the engine's verdict. The request body is closed before return.
func inspectHeldOutCase(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, testCase map[string]any) heldOutVerdict {
	t.Helper()
	r := heldOutRequest(t, testCase)
	return inspectHeldOutRequest(t, a, runtime, options, r)
}

// inspectHeldOutRequest sends one prebuilt request through the pack
// runtime and returns the engine's verdict. The request body is closed
// before return.
func inspectHeldOutRequest(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, r *http.Request) heldOutVerdict {
	t.Helper()
	defer func() {
		if e := r.Body.Close(); e != nil {
			t.Error(e)
		}
	}()
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
	verdict := heldOutVerdict{blocked: blocked, ruleIDs: result.RuleIDs}
	for _, id := range result.RuleIDs {
		if detectionPackBand(id) {
			verdict.packIDs = append(verdict.packIDs, id)
		}
	}
	return verdict
}

// TestExpandHeldOutTemplates pins the template expander to tests/efficacy.py's
// behavior: percent-encoding like urllib.parse.quote(safe=""), encoders
// applied left to right, a closing brace run, and failure on an unknown
// encoder.
func TestExpandHeldOutTemplates(t *testing.T) {
	for in, want := range map[string]string{
		"/q?a={{url:alert.call(null, 1)}}": "/q?a=alert.call%28null%2C%201%29",
		"{{url:a~b_c-d.e}}":                "a~b_c-d.e",
		`x={{url:{"k":"v"}}}`:              `x=%7B%22k%22%3A%22v%22%7D`,
		"{{b64,url:a?}}":                   "YT8%3D",
		"plain":                            "plain",
	} {
		if got, e := expandHeldOutTemplates(in); e != nil || got != want {
			t.Errorf("expandHeldOutTemplates(%q) = %q, %v; want %q", in, got, e, want)
		}
	}
	if _, e := expandHeldOutTemplates("{{rot13:x}}"); e == nil {
		t.Error("an unknown encoder must fail")
	}
}

// TestHeldOutRequestContentType pins the Content-Type the builder sends:
// the case's own, else the corpus multipart type for multipart parts,
// else application/octet-stream for every case that carries a body.
func TestHeldOutRequestContentType(t *testing.T) {
	for _, c := range []struct {
		name     string
		testCase map[string]any
		want     string
	}{
		{"own header", map[string]any{"body": "a=1", "headers": map[string]any{"Content-Type": "text/plain"}}, "text/plain"},
		{"body_json", map[string]any{"body_json": map[string]any{"q": "{{url:a b}}"}}, "application/octet-stream"},
		{"plain body", map[string]any{"body": "a=1"}, "application/octet-stream"},
		{"body beside a header map without one", map[string]any{"body": "a=1", "headers": map[string]any{"X-Note": "n"}}, "application/octet-stream"},
		{"multipart", map[string]any{"method": "POST", "multipart": []any{map[string]any{"name": "note", "content": "hi"}}}, heldOutMultipartContentType},
		{"no body", map[string]any{"path": "/x?q={{url:a b}}"}, ""},
	} {
		r := heldOutRequest(t, c.testCase)
		if got := r.Header.Get("Content-Type"); got != c.want {
			t.Errorf("%s: Content-Type %q, want %q", c.name, got, c.want)
		}
		if e := r.Body.Close(); e != nil {
			t.Fatal(e)
		}
	}
}

// TestHeldOutRequestAppliesHeaders pins that a recorded case's request headers
// reach the request the pack walker inspects, and that the defaults stand when
// the case names none of them.
func TestHeldOutRequestAppliesHeaders(t *testing.T) {
	r := heldOutRequest(t, map[string]any{
		"method": "GET", "path": "/",
		"headers": map[string]any{"User-Agent": "ExampleScanner/1.0", "X-Callback-Ref": "https://callback.example.com/x"},
	})
	if got := r.Header.Get("User-Agent"); got != "ExampleScanner/1.0" {
		t.Errorf("User-Agent %q, want the case's value", got)
	}
	if got := r.Header.Get("X-Callback-Ref"); got != "https://callback.example.com/x" {
		t.Errorf("X-Callback-Ref %q, want the case's value", got)
	}
	if got := r.Header.Get("Accept"); got != "text/html" {
		t.Errorf("Accept %q, want the default text/html", got)
	}
	if e := r.Body.Close(); e != nil {
		t.Fatal(e)
	}
	defaulted := heldOutRequest(t, map[string]any{"method": "GET", "path": "/"})
	if got := defaulted.Header.Get("User-Agent"); got != "Aegis-efficacy-heldout/1.0" {
		t.Errorf("default User-Agent %q, want the walker's own value", got)
	}
	if e := defaulted.Body.Close(); e != nil {
		t.Fatal(e)
	}
}

// TestHeldOutRequestExpandsHeaderTemplates pins header parity with
// tests/efficacy.py: the harness expands {{...}} templates across the whole
// case before sending it, so a templated header reaches the pack walker
// expanded (including one that sets Content-Type). A non-string header value
// or a broken template is an error instead of being skipped.
func TestHeldOutRequestExpandsHeaderTemplates(t *testing.T) {
	r := heldOutRequest(t, map[string]any{
		"method": "GET", "path": "/",
		"headers": map[string]any{
			"Referer":      "https://{{url:a b}}.example.com/x",
			"Content-Type": "{{url:text/plain}}",
		},
	})
	if got := r.Header.Get("Referer"); got != "https://a%20b.example.com/x" {
		t.Errorf("Referer %q, want the expanded template", got)
	}
	if got := r.Header.Get("Content-Type"); got != "text%2Fplain" {
		t.Errorf("Content-Type %q, want the expanded template", got)
	}
	if e := r.Body.Close(); e != nil {
		t.Fatal(e)
	}
}

// TestHeldOutHeadersRejectNonStringAndBadTemplate pins the two failure
// paths: a header value that is not a string and an unknown encoder.
func TestHeldOutHeadersRejectNonStringAndBadTemplate(t *testing.T) {
	if _, e := heldOutHeaders(map[string]any{"headers": map[string]any{"X-Count": 3}}); e == nil {
		t.Error("a non-string header value must be an error")
	}
	if _, e := heldOutHeaders(map[string]any{"headers": map[string]any{"X-Ref": "{{rot13:abc}}"}}); e == nil {
		t.Error("an unknown header template encoder must be an error")
	}
	if headers, e := heldOutHeaders(map[string]any{"headers": map[string]any{"X-Ref": "{{url:a b}}"}}); e != nil || headers["X-Ref"] != "a%20b" {
		t.Errorf("good header: %v, %q; want no error and a%%20b", e, headers["X-Ref"])
	}
	if headers, e := heldOutHeaders(map[string]any{}); e != nil || len(headers) != 0 {
		t.Errorf("no headers: %v, %v; want an empty map", headers, e)
	}
}

// TestInspectHeldOutCaseVerdicts pins the three outcomes the held-out test
// distinguishes: blocked with a pack rule, blocked by CRS alone (no pack
// rule), and not blocked. A not-blocked attack is what fails the held-out
// test, so this checks that the verdict reports it.
func TestInspectHeldOutCaseVerdicts(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, c := range []struct {
		name          string
		testCase      map[string]any
		blocked, pack bool
	}{
		{"pack rule", map[string]any{"method": "POST", "path": "/api/find", "headers": map[string]any{"Content-Type": "application/json"}, "body_json": map[string]any{"q": "Object.keys(this).length>5"}}, true, true},
		{"CRS only", map[string]any{"method": "GET", "path": "/api/users?user={{url:1;sleep(5000)}}"}, true, false},
		{"not blocked", map[string]any{"method": "GET", "path": "/search?q={{url:winter boots}}"}, false, false},
	} {
		verdict := inspectHeldOutCase(t, a, runtime, options, c.testCase)
		if verdict.blocked != c.blocked || (len(verdict.packIDs) != 0) != c.pack {
			t.Errorf("%s: blocked=%v packIDs=%v rules=%v; want blocked=%v pack=%v", c.name, verdict.blocked, verdict.packIDs, verdict.ruleIDs, c.blocked, c.pack)
		}
	}
}

// TestHeldOutRequestMatchesHarnessShape pins, for cases that carry a body
// without a recorded Content-Type, that the walker builds the request the
// harness sends: same method, path, body bytes and Content-Type. The
// expected bodies are the harness's own rendering of the recorded values,
// written out here so the pin never passes through the walker's code.
func TestHeldOutRequestMatchesHarnessShape(t *testing.T) {
	for _, c := range []struct {
		name                         string
		testCase                     map[string]any
		method, path, body, wantType string
	}{
		{
			name: "recorded form body",
			testCase: map[string]any{
				"id": "atk-ma-xfo-form", "expect": "block", "method": "POST", "path": "/contact",
				"body": "message=%e5%98%8aX-Frame-Options%3aevil",
			},
			method: "POST", path: "/contact",
			body:     "message=%e5%98%8aX-Frame-Options%3aevil",
			wantType: "application/octet-stream",
		},
		{
			name: "recorded json body with a non-ASCII value",
			testCase: map[string]any{
				"id": "atk-mod-ctype-json", "expect": "block", "method": "POST", "path": "/api/notes",
				"body_json": map[string]any{"text": "\u560dContent-Type: text/html"},
			},
			method: "POST", path: "/api/notes",
			body:     `{"text": "\u560dContent-Type: text/html"}`,
			wantType: "application/octet-stream",
		},
		{
			name: "recorded json body with a line separator",
			testCase: map[string]any{
				"id": "atk-u2028-setcookie-json", "expect": "block", "method": "POST", "path": "/api/notes",
				"body_json": map[string]any{"text": "\u2028Set-Cookie: ***"},
			},
			method: "POST", path: "/api/notes",
			body:     `{"text": "\u2028Set-Cookie: ***"}`,
			wantType: "application/octet-stream",
		},
		{
			name: "pinned multi-key json body without a Content-Type",
			testCase: map[string]any{
				"id": "pinned-json-shape", "method": "POST", "path": "/api/notes",
				"body_json": map[string]any{"note": "caf\u00e9 <b>menu</b>", "size": 44, "tags": []any{"a", "b"}},
			},
			method: "POST", path: "/api/notes",
			body:     `{"note": "caf\u00e9 <b>menu</b>", "size": 44, "tags": ["a", "b"]}`,
			wantType: "application/octet-stream",
		},
	} {
		r := heldOutRequest(t, c.testCase)
		body, e := io.ReadAll(r.Body)
		if e != nil {
			t.Fatal(e)
		}
		if e := r.Body.Close(); e != nil {
			t.Fatal(e)
		}
		if r.Method != c.method || r.URL.Path != c.path || string(body) != c.body || r.Header.Get("Content-Type") != c.wantType {
			t.Errorf("%s: %s %s CT=%q body=%q; want %s %s CT=%q body=%q",
				c.name, r.Method, r.URL.Path, r.Header.Get("Content-Type"), body, c.method, c.path, c.wantType, c.body)
		}
	}
}

// heldOutHarnessRequest builds, straight from the recorded fields and with
// the harness's own defaults, the request tests/efficacy.py sends for a
// case that carries a body without a recorded Content-Type — independent
// of the walker's request building.
func heldOutHarnessRequest(method, path, body, contentType string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://example.com"+path, strings.NewReader(body))
	r.Host = "example.com"
	r.Header.Set("User-Agent", "Aegis-efficacy-heldout/1.0")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

// TestHeldOutVerdictsMatchHarnessShape asserts, for the recorded cases
// that carry a body without a recorded Content-Type, that the request the
// walker inspects and the request the harness sends produce the same rule
// set: the walker must not report coverage the harness's request does not
// produce.
func TestHeldOutVerdictsMatchHarnessShape(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, c := range []struct {
		name     string
		testCase map[string]any
		harness  *http.Request
	}{
		{
			name: "recorded form body",
			testCase: map[string]any{
				"id": "atk-ma-xfo-form", "expect": "block", "method": "POST", "path": "/contact",
				"body": "message=%e5%98%8aX-Frame-Options%3aevil",
			},
			harness: heldOutHarnessRequest("POST", "/contact",
				"message=%e5%98%8aX-Frame-Options%3aevil", "application/octet-stream"),
		},
		{
			name: "recorded json body with a non-ASCII value",
			testCase: map[string]any{
				"id": "atk-mod-ctype-json", "expect": "block", "method": "POST", "path": "/api/notes",
				"body_json": map[string]any{"text": "\u560dContent-Type: text/html"},
			},
			harness: heldOutHarnessRequest("POST", "/api/notes",
				`{"text": "\u560dContent-Type: text/html"}`, "application/octet-stream"),
		},
		{
			name: "recorded json body with a line separator",
			testCase: map[string]any{
				"id": "atk-u2028-setcookie-json", "expect": "block", "method": "POST", "path": "/api/notes",
				"body_json": map[string]any{"text": "\u2028Set-Cookie: ***"},
			},
			harness: heldOutHarnessRequest("POST", "/api/notes",
				`{"text": "\u2028Set-Cookie: ***"}`, "application/octet-stream"),
		},
	} {
		walker := inspectHeldOutCase(t, a, runtime, options, c.testCase)
		harness := inspectHeldOutRequest(t, a, runtime, options, c.harness)
		walkerRules := slices.Clone(walker.ruleIDs)
		harnessRules := slices.Clone(harness.ruleIDs)
		slices.Sort(walkerRules)
		slices.Sort(harnessRules)
		if !slices.Equal(walkerRules, harnessRules) || walker.blocked != harness.blocked {
			t.Errorf("%s: walker blocked=%v rules=%v; harness blocked=%v rules=%v",
				c.name, walker.blocked, walker.ruleIDs, harness.blocked, harness.ruleIDs)
		}
	}
}
