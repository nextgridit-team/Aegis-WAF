package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRespondReportsEncodingFailure(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	respond(w, http.StatusOK, make(chan int))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("got content type %q, want application/json", ct)
	}
	if !strings.Contains(w.Body.String(), `"error":"internal error"`) {
		t.Fatalf("got body %q, want an internal error object", w.Body.String())
	}
}

func TestLogoutWithoutSessionCookieRefuses(t *testing.T) {
	t.Parallel()
	a := &App{}
	err := a.logout(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://localhost/api/logout", nil), identity{})
	var refusal apiError
	if !errors.As(err, &refusal) || refusal.status != http.StatusUnauthorized || refusal.message != "authentication required" {
		t.Fatalf("got %v, want a 401 authentication refusal", err)
	}
}

func TestTransportPeerHandlesAddressWithoutPort(t *testing.T) {
	t.Parallel()
	got := transportPeer(&http.Request{RemoteAddr: "192.0.2.7"})
	if want := netip.MustParseAddr("192.0.2.7"); got != want {
		t.Fatalf("got peer %v, want %v", got, want)
	}
	if got := transportPeer(&http.Request{RemoteAddr: "not-an-address"}); got.IsValid() {
		t.Fatalf("got peer %v for a malformed address, want the invalid zero address", got)
	}
	if host := remotePeerHost("192.0.2.7:443"); host != "192.0.2.7" {
		t.Fatalf("got host %q, want 192.0.2.7", host)
	}
	if host := remotePeerHost("192.0.2.7"); host != "192.0.2.7" {
		t.Fatalf("got host %q for an address without a port, want 192.0.2.7", host)
	}
}

func TestManagedOptionDiffReportsEncodingFailure(t *testing.T) {
	t.Parallel()
	far := time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC)
	existing := managedSignatureOptions{SetID: "set", Mode: "observe", ScopedExclusions: []signatureException{{RuleIDs: []int{1}, ExpiresAt: &far}}}
	candidate := managedSignatureOptions{SetID: "set", Mode: "observe"}
	if _, err := managedOptionDiff(existing, candidate); err == nil {
		t.Fatal("expected managedOptionDiff to report the time encoding failure")
	}
	diffs, err := managedOptionDiff(candidate, candidate)
	if err != nil || len(diffs) != 0 {
		t.Fatalf("identical options returned diffs %v and error %v, want none", diffs, err)
	}
}
