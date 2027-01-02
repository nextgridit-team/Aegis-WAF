package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The official OWASP CRS regression cases that expect the request to be
// allowed: their query string or urlencoded form body holds a raw semicolon
// or an invalid percent escape, which Go's url.ParseQuery rejects while
// Coraza reads them like a WHATWG parser and allows the request. The gateway
// forwards the raw bytes and evaluates the rule set instead of answering 400
// before evaluation (issue #1463).
func TestCRSUnparseableCarrierNegativesAllowed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		method   string
		path     string
		content  string
		formBody string
	}{
		{name: "920230 test 2 trailing percent", method: "GET", path: "/?parm=%7%6F%6D%65%74%65%78%74%5F%31%32%33%"},
		{name: "920260 test 2 percent-u escape", method: "GET", path: "/get?test=%u0F"},
		{name: "932230 test 47 semicolon query", method: "GET", path: "/get?args=;environment"},
		{name: "932230 test 48 semicolon query", method: "GET", path: "/get?args=;performance"},
		{name: "932235 test 11 semicolon query", method: "GET", path: "/get?args=;performance"},
		{name: "932260 test 17 backslash semicolon query", method: "GET", path: "/get?x=find%20.%201%20-exec%20curl%20google.com%20\\;"},
		{name: "932311 test 2 invalid percent query", method: "GET", path: "/get?text=We%examine%20this%20mail%20from%20Mars"},
		{name: "933130 test 3 trailing semicolon query", method: "GET", path: "/get?x=$_SE%20RVER['test'];"},
		{name: "933130 test 6 encoded letter semicolon query", method: "GET", path: "/get?x=$_%53%20ERVER['request_uri'];"},
		{name: "934160 test 19 semicolon query", method: "GET", path: "/get?eval=while(!true);"},
		{name: "harness semicolon query", method: "GET", path: "/probe?a=1;b=2"},
		{name: "harness mixed percent query", method: "GET", path: "/probe?q=%41%zz"},
		{
			name: "932230 test 7 form semicolon", method: "POST", path: "/post",
			content:  "application/x-www-form-urlencoded",
			formBody: "arg=;top+Something+else+1+%26%238222%3BThe+Title%26%238221%3B.+After+space+or+new+line+more+characters",
		},
		{
			name: "932230 test 17 form semicolon", method: "POST", path: "/post",
			content:  "application/x-www-form-urlencoded",
			formBody: "arg=%26%2359%3B+;top",
		},
		{
			name: "harness form semicolon", method: "POST", path: "/probe",
			content:  "application/x-www-form-urlencoded",
			formBody: "a=1;b=2",
		},
		{
			name: "harness form invalid percent", method: "POST", path: "/probe",
			content:  "application/x-www-form-urlencoded",
			formBody: "a=%zz",
		},
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, e := io.Copy(io.Discard, r.Body); e != nil {
			t.Errorf("read upstream body: %v", e)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	a := managedPublicFixture(t, upstream.URL, managedSignatureOptions{Mode: "block"})
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var body io.Reader
			if test.formBody != "" {
				body = strings.NewReader(test.formBody)
			}
			request := httptest.NewRequestWithContext(context.Background(), test.method, "http://managed.test"+test.path, body)
			if test.content != "" {
				request.Header.Set("Content-Type", test.content)
			}
			request.Header.Set("User-Agent", "curl/8")
			response := httptest.NewRecorder()
			a.Public(response, request)
			event := <-a.access
			if response.Code != http.StatusOK || event.blocked || event.responseSource != "upstream" {
				t.Fatalf("negative CRS carrier refused: status=%d blocked=%v source=%q rules=%v signals=%v inspection=%q reason=%q",
					response.Code, event.blocked, event.responseSource, event.managed.RuleIDs, event.signals,
					event.managed.Inspection, event.managed.RequestBodyError)
			}
			if hasSignal(event.signals, "unparseable_query") || hasRuleID(event, unparseableFormRule) {
				t.Fatalf("parse refusal recorded: rules=%v signals=%v", event.managed.RuleIDs, event.signals)
			}
		})
	}
}
