package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// The stored host field must be NUL-free and valid UTF-8 on its own terms, not
// because requestHost's ToLower happens to repair it: NUL is valid UTF-8 and
// survives case folding, and an unencodable byte in that column fails the
// access_logs CopyFrom inside storeAccessBatch (SQLSTATE 22021), dropping the
// batch's sibling rows with it.
func TestHostFieldRepairsStoredHost(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"Example.COM.", "example.com"},
		{"example.com:8443", "example.com"},
		{"exa\x00mple.com", "example.com"},
		{"exa\x00mple.com:8443", "example.com"},
		{"ex\xffample.com", "ex\ufffdample.com"},
		{"ex\xff\xfeample.com", "ex\ufffd\ufffdample.com"},
	} {
		if got := hostField(tc.raw); got != tc.want {
			t.Fatalf("hostField(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
	// The repair is load-bearing: ToLower alone leaves the NUL in place.
	if !strings.Contains(requestHost("exa\x00mple.com"), "\x00") {
		t.Fatal("requestHost no longer passes NUL through; hostField's strip is the invariant now")
	}
	long := hostField(strings.Repeat("a", 300) + ".com")
	if len(long) > 253 || !utf8.ValidString(long) {
		t.Fatalf("hostField did not bound the stored host: len %d", len(long))
	}
}

// A Host carrying a NUL or invalid UTF-8 must still store: the row is written
// by the same batch as every other access row, so an unencodable host would
// take a valid sibling's row down with it.
func TestHostWithNULStoresThroughBatch(t *testing.T) {
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	aDB := newTestReplica(t, cfg)
	ctx := context.Background()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	aPub := &App{access: make(chan accessEvent, 10)}
	aPub.active.Store(&snapshot{version: 1, routes: map[string]*route{"app.example.com": {site: Site{ID: 1}, proxy: newProxy(u, true)}}})

	sibling := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com/", nil)
	sibling.RemoteAddr = "192.0.2.10:1234"
	aPub.Public(httptest.NewRecorder(), sibling)
	valid := <-aPub.access

	// The wire layers reject such a Host, so build the request directly: the
	// fixture stands in for a future path that forgets to.
	hostile := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com/", nil)
	hostile.Host = "exa\x00mple.\xffcom"
	hostile.RemoteAddr = "192.0.2.10:1234"
	aPub.Public(httptest.NewRecorder(), hostile)
	event := <-aPub.access
	if strings.Contains(event.host, "\x00") || !utf8.ValidString(event.host) {
		t.Fatalf("event host %q is not batch-safe", event.host)
	}
	if e := aDB.storeAccessBatch(ctx, []accessEvent{valid, event}); e != nil {
		t.Fatalf("batch store failed: %v", e)
	}
	var stored string
	if e := aDB.db.QueryRow(ctx, "SELECT host FROM access_logs WHERE request_id=$1", event.requestID).Scan(&stored); e != nil {
		t.Fatalf("hostile-host row missing: %v", e)
	}
	if strings.Contains(stored, "\x00") || !utf8.ValidString(stored) {
		t.Fatalf("stored host %q is not batch-safe", stored)
	}
	var count int
	if e := aDB.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE request_id=$1", valid.requestID).Scan(&count); e != nil || count != 1 {
		t.Fatalf("valid sibling row count %d (err %v), want 1", count, e)
	}
}
