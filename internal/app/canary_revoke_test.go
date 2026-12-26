package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Revoking a canary marks its row revoked instead of deleting it: it stops
// matching and leaves the listing and the per-policy cap, while the alert
// details for trips it already caused still name its placement.
func TestCanaryRevokeKeepsPlacementHistory(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	management := httptest.NewServer(a.Management())
	defer management.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "canary revoke password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "canary revoke password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	defer upstream.Close()
	protection := defaultProtection()
	protection.Mode = "observe"
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Revoked decoy app", "hostnames": []string{"revoked.test"}, "upstream": upstream.URL, "enabled": true, "redirect_https": false, "protection": protection}, 200))
	input := policyInput{Spec: policySpecInput{Name: "Revoked decoy policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	policy := mustID(t, api.call("POST", "/api/policies", input, 200))
	const placement = "decoy config file on the backup share"
	minted := struct {
		ID    int64  `json:"id"`
		Value string `json:"value"`
	}{}
	if e := json.Unmarshal(api.call("POST", "/api/policies/"+itoa(policy)+"/canary-credentials", map[string]any{"kind": "bearer", "placement": placement}, 200), &minted); e != nil {
		t.Fatal(e)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequestWithContext(ctx, "GET", "http://revoked.test/login", nil)
	r.RemoteAddr = "203.0.113.11:1234"
	r.Header.Set("Authorization", "Bearer "+minted.Value)
	w := httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != 202 {
		t.Fatal("canary trip changed the client-visible response:", w.Code)
	}
	event := <-a.access
	if !slices.Contains(event.signals, canaryTripPrefix+itoa(minted.ID)) {
		t.Fatal("canary not signalled before revoke:", event.signals)
	}
	event.at = time.Now()
	if e := a.storeAccessBatch(ctx, []accessEvent{event}); e != nil {
		t.Fatal(e)
	}
	api.call("DELETE", "/api/policies/"+itoa(policy)+"/canary-credentials/"+itoa(minted.ID), nil, 200)
	var kept int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM canary_credentials WHERE id=$1 AND revoked_at IS NOT NULL", minted.ID).Scan(&kept); e != nil || kept != 1 {
		t.Fatal("revoked canary row not kept as history:", kept, e)
	}
	var listed []map[string]any
	if e := json.Unmarshal(api.call("GET", "/api/policies/"+itoa(policy)+"/canary-credentials", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	if len(listed) != 0 {
		t.Fatal("revoked canary still listed:", listed)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	after := httptest.NewRequestWithContext(ctx, "GET", "http://revoked.test/login", nil)
	after.RemoteAddr = "203.0.113.11:1234"
	after.Header.Set("Authorization", "Bearer "+minted.Value)
	w = httptest.NewRecorder()
	a.Public(w, after)
	<-a.access
	tx, e := a.db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			t.Error("rollback:", e)
		}
	}()
	count, details, e := canaryTripMatches(ctx, tx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), site)
	if e != nil || count < 1 {
		t.Fatal("stored canary trip not counted:", count, details, e)
	}
	if !strings.Contains(details, placement) {
		t.Fatal("alert details lost the revoked canary's placement:", details)
	}
	// The revoked row no longer occupies one of the 20 slots: minting a full
	// new set succeeds, and the next mint hits the cap.
	for i := 0; i < canaryPerPolicyCap; i++ {
		api.call("POST", "/api/policies/"+itoa(policy)+"/canary-credentials", map[string]any{"kind": "bearer", "placement": "refill " + itoa(int64(i))}, 200)
	}
	api.call("POST", "/api/policies/"+itoa(policy)+"/canary-credentials", map[string]any{"kind": "bearer", "placement": "over the cap"}, 400)
	// A second revoke of the same row is a 404, not a rewrite of the history.
	api.call("DELETE", "/api/policies/"+itoa(policy)+"/canary-credentials/"+itoa(minted.ID), nil, 404)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc_unrelated:not-a-canary"))
	quiet := httptest.NewRequestWithContext(context.Background(), "POST", "http://revoked.test/login", io.NopCloser(strings.NewReader("")))
	quiet.RemoteAddr = "203.0.113.11:1234"
	quiet.Header.Set("Authorization", basic)
	w = httptest.NewRecorder()
	a.Public(w, quiet)
	if event := <-a.access; slices.Contains(event.signals, canaryTripPrefix+itoa(minted.ID)) {
		t.Fatal("unrelated credential tripped the revoked canary:", event.signals)
	}
}
