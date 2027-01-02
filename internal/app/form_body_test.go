package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// The engine's unparseable-body rule ID and the access-row inspection label
// the removed urlencoded-form refusal used to record; the tests assert neither
// is recorded for these bodies any more.
const (
	unparseableFormRule       = 200002
	unparseableFormInspection = "unparseable_form"
)

// formCaptureUpstream records every request body it receives.
type formCaptureUpstream struct {
	mu     sync.Mutex
	bodies []string
}

func (u *formCaptureUpstream) take() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := append([]string(nil), u.bodies...)
	u.bodies = nil
	return out
}

func (u *formCaptureUpstream) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, e := io.ReadAll(r.Body)
		if e != nil {
			t.Errorf("read upstream body: %v", e)
			return
		}
		u.mu.Lock()
		u.bodies = append(u.bodies, string(data))
		u.mu.Unlock()
		if _, e := w.Write([]byte("ok")); e != nil {
			t.Errorf("write upstream response: %v", e)
		}
	}))
}

// A urlencoded form body Go's url.ParseQuery rejects (a raw semicolon or a
// percent sign not followed by two hex digits) is forwarded unchanged and
// scored like any other form: the engine reads the argument values a
// WHATWG/Node parser sees and no parse denial is recorded (issues #511,
// #1463).
func TestUnparseableFormBodyForwardedAndInspected(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		contentType string
		body        string
	}{
		{"semicolon", "application/x-www-form-urlencoded", "a=1;b=2"},
		{"invalid percent", "application/x-www-form-urlencoded", "a=%zz"},
		{"semicolon in value", "application/x-www-form-urlencoded", "text=hello;+world"},
		{"truncated escape", "application/x-www-form-urlencoded", "a=%4"},
		{"content type case and charset", "Application/X-WWW-Form-Urlencoded; charset=utf-8", "a=1;b=2"},
		{"recorded CRS negative shape", "application/x-www-form-urlencoded", "arg=%26%2359%3B+;top"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			upstream := &formCaptureUpstream{}
			server := upstream.server(t)
			defer server.Close()
			a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "block", BodyLimit: 1 << 20})
			response, event := postBody(t, a, test.contentType, test.body)
			if response.Code != http.StatusOK || event.blocked || event.status != http.StatusOK {
				t.Fatalf("form body refused: status=%d blocked=%v rules=%v body=%q",
					response.Code, event.blocked, event.managed.RuleIDs, response.Body.String())
			}
			if hasRuleID(event, unparseableFormRule) || hasSignal(event.signals, "request_body_parse_error") ||
				event.managed.Inspection == unparseableFormInspection || event.managed.RequestBodyError != "" {
				t.Fatalf("parse denial recorded: rules=%v signals=%v inspection=%q reason=%q",
					event.managed.RuleIDs, event.signals, event.managed.Inspection, event.managed.RequestBodyError)
			}
			if got := upstream.take(); len(got) != 1 || got[0] != test.body {
				t.Fatalf("forwarded body = %q, want %q", got, test.body)
			}
		})
	}
}

// The argument values of an unparseable form body are still inspected: markup
// placed after the separator reaches the managed signatures, which block it.
func TestUnparseableFormBodyArgumentsScored(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"semicolon":          "q=1;b=<script>alert(1)</script>",
		"invalid percent":    "q=%zz<script>alert(1)</script>",
		"script after ;post": "arg=;top+%3Cscript%3Ealert(1)%3C/script%3E",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			upstream := &formCaptureUpstream{}
			server := upstream.server(t)
			defer server.Close()
			a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "block", BodyLimit: 1 << 20})
			response, event := postBody(t, a, "application/x-www-form-urlencoded", body)
			if response.Code != http.StatusForbidden || !event.blocked {
				t.Fatalf("markup in unparseable form not blocked: status=%d blocked=%v rules=%v",
					response.Code, event.blocked, event.managed.RuleIDs)
			}
			if !hasRuleIn(event.managed.RuleIDs, 941000, 941999) {
				t.Fatalf("script payload did not reach the XSS rules: rules=%v", event.managed.RuleIDs)
			}
			if hasRuleID(event, unparseableFormRule) {
				t.Fatalf("block came from the removed parse denial: rules=%v", event.managed.RuleIDs)
			}
			if got := upstream.take(); len(got) != 0 {
				t.Fatalf("blocked body reached the upstream: %q", got)
			}
		})
	}
}

// A body limit that cuts the body inside a percent escape does not change the
// outcome: the body is forwarded unchanged and the inspected prefix is
// recorded as partial, with no parse denial.
func TestUnparseableFormBodyAtPolicyLimit(t *testing.T) {
	t.Parallel()
	const limit = 4096
	upstream := &formCaptureUpstream{}
	server := upstream.server(t)
	defer server.Close()
	a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "block", BodyLimit: limit, BodyLimitAction: "process_partial"})
	body := "a=" + strings.Repeat("v", limit) + ";tail=1"
	response, event := postBody(t, a, "application/x-www-form-urlencoded", body)
	if response.Code != http.StatusOK || event.blocked || hasRuleID(event, unparseableFormRule) {
		t.Fatalf("body past the limit refused: status=%d blocked=%v rules=%v", response.Code, event.blocked, event.managed.RuleIDs)
	}
	if event.managed.Inspection != "partial" {
		t.Fatalf("partial inspection not recorded: %q", event.managed.Inspection)
	}
	if got := upstream.take(); len(got) != 1 || got[0] != body {
		t.Fatalf("forwarded body = %q, want %q", got, body)
	}
}
