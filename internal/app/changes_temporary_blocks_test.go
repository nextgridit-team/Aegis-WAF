package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// Temporary blocks are application changes: a scoped reader must see a block
// placed on or cancelled for its own application, even though the audit
// resource starts with the block id rather than the application id.
func TestChangesFeedTemporaryBlockAttributionIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	ctx := context.Background()
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	siteA := changesSite(t, c, "Changes temp block", "temp-block.example.com")
	if _, e := a.db.Exec(ctx, "UPDATE audit_events SET at = now() - interval '2 hours'"); e != nil {
		t.Fatal(e)
	}
	// A read-only administrator scoped to siteA follows the feed.
	c.call("POST", "/api/administrators", map[string]any{"username": "changes-temp-scoped", "password": "changes temp scoped password 1", "role": "read_only", "application_scope": []int64{siteA}}, 201)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	scoped := testAPI{t, &http.Client{Jar: jar, Transport: srv.Client().Transport, Timeout: 30 * time.Second}, srv.URL, ""}
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "changes-temp-scoped", "changes temp scoped password 1"))
	first := decodeChanges(t, scoped.call("GET", "/api/changes?minutes=180", nil, 200))
	// A temporary block on the scoped administrator's application.
	created := c.call("POST", "/api/temporary-blocks", map[string]any{"site_id": siteA, "source_cidrs": []string{"203.0.113.0/24"}, "ttl_seconds": 900, "reason": "live attack"}, 200)
	blockID := mustID(t, created)
	wantResource := fmt.Sprintf("temporary_block:%d site:%d", blockID, siteA)
	next := decodeChanges(t, scoped.call("GET", "/api/changes?cursor="+url.QueryEscape(first.Cursor), nil, 200))
	if !findChange(next.Changes, func(change changeEntry) bool {
		return change.Type == changesTypeConfig && change.Action == "temporary_block.created" &&
			change.Resource == wantResource && change.SiteID == siteA
	}) {
		t.Fatalf("scoped reader missed its application's temporary_block.created: %+v", next.Changes)
	}
	// Cancelling it is attributed as well.
	c.call("POST", fmt.Sprintf("/api/temporary-blocks/%d/cancel", blockID), map[string]any{}, 200)
	cancelled := decodeChanges(t, c.call("GET", "/api/changes?cursor="+url.QueryEscape(next.Cursor), nil, 200))
	if !findChange(cancelled.Changes, func(change changeEntry) bool {
		return change.Action == "temporary_block.cancelled" && change.Resource == wantResource && change.SiteID == siteA
	}) {
		t.Fatalf("workspace-wide reader missed temporary_block.cancelled: %+v", cancelled.Changes)
	}
	scopedCancelled := decodeChanges(t, scoped.call("GET", "/api/changes?cursor="+url.QueryEscape(next.Cursor), nil, 200))
	if !findChange(scopedCancelled.Changes, func(change changeEntry) bool {
		return change.Action == "temporary_block.cancelled" && change.SiteID == siteA
	}) {
		t.Fatalf("scoped reader missed temporary_block.cancelled: %+v", scopedCancelled.Changes)
	}
}
