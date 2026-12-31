package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// failingResponseWriter accepts headers but fails every body write, as a
// disconnected client does mid-export.
type failingResponseWriter struct {
	header http.Header
}

func (w *failingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = http.Header{}
	}
	return w.header
}

func (w *failingResponseWriter) WriteHeader(int) {}

func (w *failingResponseWriter) Write([]byte) (int, error) {
	return 0, errors.New("client disconnected")
}

// A JSON access-log export must report a failed response write instead of
// returning success as if the client had received the whole window.
func TestAccessLogExportReportsResponseWriteFailure(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	site := investigationSite(t, c, "Export write failure", "export-error.example.com")
	now := time.Now().Add(-time.Minute).UTC()
	if e := a.storeAccessBatch(context.Background(), []accessEvent{{
		at: now, site: site, method: "GET", status: 200, duration: 3,
		peer: "203.0.113.10", host: "export-error.example.com",
		requestID: "export-write-failure", pathClass: "/", responseSource: "upstream",
	}}); e != nil {
		t.Fatal(e)
	}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "/api/access-logs/export?format=json&site_id="+itoa(site), nil)
	writer := &failingResponseWriter{}
	if e := a.exportAccessLogs(writer, request, identity{}); e == nil {
		t.Fatal("export returned success after the response write failed")
	}
}
