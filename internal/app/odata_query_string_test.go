package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// heldOutCase finds one recorded case by id in its held-out class.
func heldOutCase(t *testing.T, class, id string) map[string]any {
	t.Helper()
	raw, e := os.ReadFile("../../tests/efficacy/heldout/" + class + "/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	cases, e := decodeHeldOutCases(raw)
	if e != nil {
		t.Fatal(e)
	}
	for _, testCase := range cases {
		if testCaseString(testCase, "id") == id {
			return testCase
		}
	}
	t.Fatalf("%s/%s is not recorded", class, id)
	return nil
}

// TestODataHeldOutQueryForwarded pins the recorded odata-options ben-expand
// request (issue #1110): the semicolon separating nested $expand options is
// valid OData syntax, so the gateway forwards the query verbatim instead of
// refusing it.
func TestODataHeldOutQueryForwarded(t *testing.T) {
	testCase := heldOutCase(t, "odata-options", "ben-expand")
	target := testCaseString(testCase, "path")
	wantQuery := strings.TrimPrefix(target[strings.Index(target, "?"):], "?")
	a, received := queryForwardingFixture(t)
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com"+target, nil)
	r.RemoteAddr = "192.0.2.10:1234"
	w := httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d (body %q)", w.Code, http.StatusNoContent, w.Body.String())
	}
	select {
	case got := <-received:
		if got != wantQuery {
			t.Fatalf("forwarded raw query = %q, want %q", got, wantQuery)
		}
	default:
		t.Fatal("request was not forwarded")
	}
}

// TestODataHeldOutQueryInspection pins that the same recorded request passes
// the engine's OData confirmation and is allowed by the rule set.
func TestODataHeldOutQueryInspection(t *testing.T) {
	a, runtime, options := packRuntime(t)
	testCase := heldOutCase(t, "odata-options", "ben-expand")
	verdict := inspectHeldOutCase(t, a, runtime, options, testCase)
	if verdict.blocked {
		t.Fatalf("ben-expand refused by rules %v", verdict.ruleIDs)
	}
}
