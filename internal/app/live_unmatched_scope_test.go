package app

// The no-matching-application filter (#590): site_id=0 selects requests that
// matched no application on the live summary and the event tail for unscoped
// callers, is refused for a caller limited to some applications, and the
// access-log reader refuses site_id=0 for every caller.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// unmatchedSummaryAnswer is the application list of a live summary answer.
type unmatchedSummaryAnswer struct {
	Applications struct {
		Items []struct {
			SiteID int64  `json:"site_id"`
			Name   string `json:"name"`
		} `json:"items"`
	} `json:"applications"`
}

// storeUnmatchedScopeRows records one unmatched request and one request of
// the given application in the last minute.
func storeUnmatchedScopeRows(t *testing.T, a *App, site int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, e := a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked,host,response_source) VALUES(now(),0,'GET',421,1,'203.0.113.50',true,'unknown.test','gateway_error')"); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) VALUES(now(),$1,'GET',200,1,'203.0.113.51',false)", site); e != nil {
		t.Fatal(e)
	}
}

func TestLiveUnmatchedSiteFilterScope(t *testing.T) {
	t.Parallel()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))

	siteA := mustID(t, owner.call("POST", "/api/sites", map[string]any{"name": "Scoped app", "hostnames": []string{"scoped.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	storeUnmatchedScopeRows(t, a, siteA)

	// An unscoped caller selects the unmatched entry through the summary.
	body := owner.call("GET", "/api/live-traffic/summary?site_id=0&parts=applications", nil, 200)
	var answer unmatchedSummaryAnswer
	if e := json.Unmarshal(body, &answer); e != nil {
		t.Fatalf("summary answer is not JSON: %.200s", body)
	}
	if len(answer.Applications.Items) != 1 || answer.Applications.Items[0].SiteID != liveUnmatchedSiteID || answer.Applications.Items[0].Name != liveUnmatchedSiteName {
		t.Fatalf("summary site_id=0 applications = %+v, want only the unmatched entry", answer.Applications.Items)
	}
	tail := parseUnmatchedLive(t, owner.call("GET", "/api/live-traffic?site_id=0", nil, 200))
	if len(tail.Events) == 0 {
		t.Fatal("event tail for site_id=0 is empty, want the unmatched request")
	}
	for _, event := range tail.Events {
		if event.SiteID != liveUnmatchedSiteID {
			t.Fatalf("event tail for site_id=0 carried another application: %+v", event)
		}
	}
	// The access-log reader refuses site_id=0 for an unscoped caller.
	accessBody := owner.call("GET", "/api/access-logs?site_id=0", nil, 400)
	if !strings.Contains(string(accessBody), "site_id must be a positive integer") {
		t.Fatalf("access-log refusal names no field: %.200s", accessBody)
	}

	// A caller limited to one application is refused site_id=0 on all three
	// surfaces, on the access log by the scope check before the parser.
	owner.call("POST", "/api/administrators", map[string]any{"username": "scoped", "password": adminOperatorPW, "role": "read_only", "application_scope": []int64{siteA}}, 201)
	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "scoped", adminOperatorPW))
	scoped.call("GET", "/api/live-traffic/summary?site_id=0&parts=applications", nil, 403)
	scoped.call("GET", "/api/live-traffic?site_id=0", nil, 403)
	scoped.call("GET", "/api/access-logs?site_id=0", nil, 403)
	// Its own application stays reachable.
	scoped.call("GET", "/api/live-traffic/summary?site_id="+fmt.Sprint(siteA)+"&parts=applications", nil, 200)
	scoped.call("GET", "/api/live-traffic?site_id="+fmt.Sprint(siteA), nil, 200)
}
