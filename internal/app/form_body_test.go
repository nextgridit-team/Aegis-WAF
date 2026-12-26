package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Unparseable urlencoded form bodies are refused before forwarding (issue
// #511). The helper's verdict must match Go's url.ParseQuery over every short
// shape: a raw semicolon or a percent sign without two hex digits, and nothing
// else.
func TestUnparseableFormBodyMatchesGoParser(t *testing.T) {
	t.Parallel()
	alphabet := []string{"%", "4", "z", "Z", ";", "&", "=", "+", "a"}
	var check func(prefix string, depth int)
	check = func(prefix string, depth int) {
		_, err := url.ParseQuery(prefix)
		if got := unparseableFormBody([]byte(prefix), false); got != (err != nil) {
			t.Fatalf("unparseableFormBody(%q) = %v, url.ParseQuery error = %v", prefix, got, err)
		}
		if depth == 0 {
			return
		}
		for _, part := range alphabet {
			check(prefix+part, depth-1)
		}
	}
	check("", 4)
	for body, want := range map[string]bool{
		"":                  false,
		"a=1&b=2":           false,
		"a=hello+world":     false,
		"a=1%3Bb%3D2":       false,
		"a=100%25":          false,
		"a=%27%3Cscript%3E": false,
		"a=1;b=2":           true,
		"a=%zz":             true,
		"text=hello;+world": true,
		"a=%4":              true,
		"a=100%":            true,
		"a=1&%zz=2":         true,
		"a=%4g":             true,
		"a=%3B%25%26b":      false,
	} {
		if got := unparseableFormBody([]byte(body), false); got != want {
			t.Errorf("unparseableFormBody(%q) = %v, want %v", body, got, want)
		}
	}
}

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

// A urlencoded form body Go's parser rejects is refused with 400 before the
// upstream sees it in Block, recorded as an engine setup denial.
func TestUnparseableFormBodyRejectedInBlock(t *testing.T) {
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
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			upstream := &formCaptureUpstream{}
			server := upstream.server(t)
			defer server.Close()
			a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "block", BodyLimit: 1 << 20})
			response, event := postBody(t, a, test.contentType, test.body)
			if response.Code != http.StatusBadRequest || !event.blocked || event.status != http.StatusBadRequest || event.responseSource != "waf" {
				t.Fatalf("unparseable form not rejected: status=%d blocked=%v event.status=%d source=%q body=%q",
					response.Code, event.blocked, event.status, event.responseSource, response.Body.String())
			}
			if !hasRuleID(event, unparseableFormRule) || !hasSignal(event.signals, "request_body_parse_error") {
				t.Fatalf("denial not recorded: rules=%v signals=%v", event.managed.RuleIDs, event.signals)
			}
			if event.managed.Inspection != unparseableFormInspection || event.managed.RequestBodyError != unparseableFormReason {
				t.Fatalf("inspection=%q reason=%q", event.managed.Inspection, event.managed.RequestBodyError)
			}
			if got := upstream.take(); len(got) != 0 {
				t.Fatalf("rejected body reached the upstream: %q", got)
			}
		})
	}
}

// Valid urlencoded forms are forwarded unchanged with their arguments
// inspected, including escaped semicolon and percent characters.
func TestParseableFormBodyForwarded(t *testing.T) {
	t.Parallel()
	for _, body := range []string{"a=1&b=2", "a=hello+world", "a=1%3Bb%3D2", "a=100%25", "a=%3B%25%26b"} {
		t.Run(body, func(t *testing.T) {
			t.Parallel()
			upstream := &formCaptureUpstream{}
			server := upstream.server(t)
			defer server.Close()
			a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "block", BodyLimit: 1 << 20})
			response, event := postBody(t, a, "application/x-www-form-urlencoded", body)
			if response.Code != http.StatusOK || event.blocked {
				t.Fatalf("valid form rejected: status=%d blocked=%v rules=%v", response.Code, event.blocked, event.managed.RuleIDs)
			}
			if hasRuleID(event, unparseableFormRule) || hasSignal(event.signals, "request_body_parse_error") {
				t.Fatalf("valid form recorded a parse denial: rules=%v signals=%v", event.managed.RuleIDs, event.signals)
			}
			if got := upstream.take(); len(got) != 1 || got[0] != body {
				t.Fatalf("forwarded body = %q, want %q", got, body)
			}
		})
	}
}

// The rejection is scoped to the urlencoded media type: the same bytes under
// another media type are not refused as an unparseable form.
func TestUnparseableFormBytesUnderAnotherMediaType(t *testing.T) {
	t.Parallel()
	upstream := &formCaptureUpstream{}
	server := upstream.server(t)
	defer server.Close()
	a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "block", BodyLimit: 1 << 20})
	response, event := postBody(t, a, "text/plain", "a=1;b=2")
	if response.Code != http.StatusOK || event.blocked || hasRuleID(event, unparseableFormRule) {
		t.Fatalf("text/plain body refused as a form: status=%d blocked=%v rules=%v", response.Code, event.blocked, event.managed.RuleIDs)
	}
	if got := upstream.take(); len(got) != 1 || got[0] != "a=1;b=2" {
		t.Fatalf("forwarded body = %q", got)
	}
}

// Observe records the denial, still scores the body's arguments and forwards
// the original bytes unchanged.
func TestUnparseableFormBodyObservedAndForwarded(t *testing.T) {
	t.Parallel()
	upstream := &formCaptureUpstream{}
	server := upstream.server(t)
	defer server.Close()
	a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "observe", BodyLimit: 1 << 20})
	body := "a=1;b=<script>alert(1)</script>"
	response, event := postBody(t, a, "application/x-www-form-urlencoded", body)
	if response.Code != http.StatusOK || event.blocked {
		t.Fatalf("observe blocked the request: status=%d blocked=%v", response.Code, event.blocked)
	}
	if !hasRuleID(event, unparseableFormRule) || !hasSignal(event.signals, "request_body_parse_error") ||
		event.managed.Inspection != unparseableFormInspection || event.managed.RequestBodyError != unparseableFormReason {
		t.Fatalf("observe did not record the denial: rules=%v signals=%v inspection=%q reason=%q",
			event.managed.RuleIDs, event.signals, event.managed.Inspection, event.managed.RequestBodyError)
	}
	if !hasRuleID(event, 941100) && !hasRuleID(event, 941110) && !hasRuleID(event, 941160) {
		t.Fatalf("lenient argument view was not scored: rules=%v", event.managed.RuleIDs)
	}
	if got := upstream.take(); len(got) != 1 || got[0] != body {
		t.Fatalf("forwarded body = %q, want %q", got, body)
	}
}

// A partial body is checked up to the policy's body limit: the bytes past the
// limit are not inspected, matching every other body rule's documented bound.
func TestUnparseableFormBodyPrefixBound(t *testing.T) {
	t.Parallel()
	upstream := &formCaptureUpstream{}
	server := upstream.server(t)
	defer server.Close()
	a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "block", BodyLimit: 4096, BodyLimitAction: "process_partial"})
	body := "a=" + strings.Repeat("v", 4096) + ";tail=1"
	response, event := postBody(t, a, "application/x-www-form-urlencoded", body)
	if response.Code != http.StatusOK || event.blocked {
		t.Fatalf("semicolon past the body limit rejected: status=%d blocked=%v inspection=%q", response.Code, event.blocked, event.managed.Inspection)
	}
	if event.managed.Inspection != "partial" {
		t.Fatalf("partial inspection not recorded: %q", event.managed.Inspection)
	}
}

// A body limit that cuts a valid percent escape in half does not manufacture
// an unparseable form: the escape can complete in the uninspected tail, so
// the truncated prefix is forwarded. Shapes invalid inside the prefix keep
// being refused.
func TestUnparseableFormBodyTruncatedPrefixBoundary(t *testing.T) {
	t.Parallel()
	const limit = 4096
	for _, test := range []struct {
		name     string
		trailer  string
		tail     string
		rejected bool
	}{
		{"escape split after percent", "%", "41", false},
		{"escape split after one hex digit", "%4", "1", false},
		{"invalid escape inside prefix", "%4z", "1", true},
		{"semicolon inside prefix", ";", "1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			body := "a=" + strings.Repeat("x", limit-2-len(test.trailer)) + test.trailer + test.tail
			if len(body) <= limit {
				t.Fatalf("test body %d bytes does not exceed the limit %d", len(body), limit)
			}
			upstream := &formCaptureUpstream{}
			server := upstream.server(t)
			defer server.Close()
			a := managedPublicFixture(t, server.URL, managedSignatureOptions{Mode: "block", BodyLimit: limit, BodyLimitAction: "process_partial"})
			response, event := postBody(t, a, "application/x-www-form-urlencoded", body)
			if test.rejected {
				if response.Code != http.StatusBadRequest || !event.blocked || event.managed.Inspection != unparseableFormInspection {
					t.Fatalf("truncated invalid shape not refused: status=%d blocked=%v inspection=%q",
						response.Code, event.blocked, event.managed.Inspection)
				}
				if got := upstream.take(); len(got) != 0 {
					t.Fatalf("rejected body reached the upstream: %q", got)
				}
				return
			}
			if response.Code != http.StatusOK || event.blocked || hasRuleID(event, unparseableFormRule) {
				t.Fatalf("truncated prefix refused: status=%d blocked=%v rules=%v", response.Code, event.blocked, event.managed.RuleIDs)
			}
			if event.managed.Inspection != "partial" {
				t.Fatalf("partial inspection not recorded: %q", event.managed.Inspection)
			}
			if got := upstream.take(); len(got) != 1 || got[0] != body {
				t.Fatalf("truncated prefix body not forwarded unchanged: got %d bodies", len(got))
			}
		})
	}
}
