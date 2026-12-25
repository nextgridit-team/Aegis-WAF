package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Minted values must carry the shape of their kind so a harvested secret
// round-trips as the canonical form, and an unknown kind must be rejected
// with the allowed list.
func TestCanaryValueMintShapes(t *testing.T) {
	for _, kind := range []string{canaryKindAPIKey, canaryKindBearer, canaryKindBasic} {
		value, hash, e := mintCanaryValue(kind)
		if e != nil {
			t.Fatal(kind, e)
		}
		if sha256.Sum256([]byte(value)) != hash {
			t.Fatal(kind, "returned hash is not the value's SHA-256")
		}
		switch kind {
		case canaryKindAPIKey:
			if !strings.HasPrefix(value, "ak_live_") {
				t.Fatal("api_key value lacks its prefix:", value)
			}
		case canaryKindBearer:
			if strings.Contains(value, ":") {
				t.Fatal("bearer value carries a colon:", value)
			}
		case canaryKindBasic:
			if strings.Count(value, ":") != 1 {
				t.Fatal("basic value is not a user:password pair:", value)
			}
		}
		if sum := canaryMatches(map[[32]byte]canaryRef{sha256.Sum256([]byte(value)): {id: 1}}, httptest.NewRequestWithContext(context.Background(), "GET", "/", nil)); len(sum) != 0 {
			t.Fatal("empty request matched a canary")
		}
	}
	if _, _, e := mintCanaryValue("token"); e == nil || !strings.Contains(e.Error(), "api_key, bearer or basic") {
		t.Fatal("unknown kind not rejected with the allowed list:", e)
	}
}

// Candidates must cover every surface a planted value can come back on, and
// the bounded body re-wrap must leave the body readable for forwarding.
func TestCanaryCandidateExtraction(t *testing.T) {
	pair := "svc_probe:not-a-real-secret"
	encoded := base64.StdEncoding.EncodeToString([]byte(pair))
	contains := func(candidates []string, want ...string) {
		t.Helper()
		for _, item := range want {
			if !slices.Contains(candidates, item) {
				t.Fatal("candidate missing:", item)
			}
		}
	}
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://site.test/", nil)
	r.Header.Set("Authorization", "Basic "+encoded)
	contains(canaryCandidates(r), pair, encoded)

	r = httptest.NewRequestWithContext(context.Background(), "GET", "http://site.test/", nil)
	r.Header.Set("Authorization", "Bearer probe-token")
	contains(canaryCandidates(r), "probe-token")

	r = httptest.NewRequestWithContext(context.Background(), "GET", "http://site.test/", nil)
	r.Header.Set("X-Api-Key", "ak_live_header")
	r.Header.Add("Cookie", "session=cookievalue; other=secondvalue")
	contains(canaryCandidates(r), "ak_live_header", "cookievalue", "secondvalue")

	r = httptest.NewRequestWithContext(context.Background(), "POST", "http://site.test/login", strings.NewReader("apikey=ak_live_form&other=1"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	contains(canaryCandidates(r), "ak_live_form")
	rest, e := io.ReadAll(r.Body)
	if e != nil || string(rest) != "apikey=ak_live_form&other=1" {
		t.Fatal("body not restored for forwarding:", string(rest), e)
	}

	r = httptest.NewRequestWithContext(context.Background(), "POST", "http://site.test/login", strings.NewReader(`{"password":"`+pair+`","nested":{"token":"deep-token"},"list":["array-token"]}`))
	r.Header.Set("Content-Type", "application/json")
	contains(canaryCandidates(r), pair, "deep-token", "array-token")

	overLong := strings.Repeat("x", 600)
	r = httptest.NewRequestWithContext(context.Background(), "POST", "http://site.test/", strings.NewReader(`{"value":"`+overLong+`"}`))
	r.Header.Set("Content-Type", "application/json")
	if slices.Contains(canaryCandidates(r), overLong) {
		t.Fatal("over-long value was not skipped")
	}

	deep := "[" + strings.Repeat("[", 20) + "\"bottom\"" + strings.Repeat("]", 20) + "]"
	r = httptest.NewRequestWithContext(context.Background(), "POST", "http://site.test/", strings.NewReader(deep))
	r.Header.Set("Content-Type", "application/json")
	if candidates := canaryCandidates(r); slices.Contains(candidates, "bottom") {
		t.Fatal("over-deep leaf was harvested:", candidates)
	}
}

// One request carrying the same canary value in several locations trips its
// credential once: one signal and one client-risk trip, not one per copy.
// Two different canaries in the same request still trip separately.
func TestCanaryTripOncePerCredentialPerRequest(t *testing.T) {
	value, hash, e := mintCanaryValue(canaryKindBearer)
	if e != nil {
		t.Fatal(e)
	}
	other, otherHash, e := mintCanaryValue(canaryKindBearer)
	if e != nil {
		t.Fatal(e)
	}
	set := map[[32]byte]canaryRef{
		hash:      {id: 11, placement: "decoy .env on the backup share"},
		otherHash: {id: 12, placement: "trap-path response"},
	}
	body, e := json.Marshal(map[string]string{"password": value, "probe": other})
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://site.test/login", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+value)
	r.Header.Set("X-Api-Key", value)
	r.Header.Add("Cookie", "session="+value+"; other="+other)
	f := &requestFlow{selected: &compiledPolicyBinding{canaries: set}, r: r}
	f.checkCanaryCredentials()
	first, second := "canary_trip:11", "canary_trip:12"
	if !slices.Contains(f.signals, first) || !slices.Contains(f.signals, second) {
		t.Fatal("a tripped credential was not signalled:", f.signals)
	}
	if len(f.signals) != 2 {
		t.Fatal("one credential repeated across locations tripped more than once:", f.signals)
	}
	if counts := (clientRiskEvidence{signals: f.signals}).counts(); counts[riskSignalCanaryTrips] != 2 {
		t.Fatal("canary trips not counted once per tripped credential:", counts)
	}
}

// The full lifecycle: mint through the API, never see the value or hash in
// the listing again, trip from the Authorization header and a JSON body
// field with no client-visible change, stop matching after expiry or
// revoke, and never store the plaintext.
func TestCanaryCredentialLifecycle(t *testing.T) {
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
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "canary lifecycle password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "canary lifecycle password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	defer upstream.Close()
	protection := defaultProtection()
	protection.Mode = "observe"
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Decoy app", "hostnames": []string{"decoy.test"}, "upstream": upstream.URL, "enabled": true, "redirect_https": false, "protection": protection}, 200))
	input := policyInput{Spec: policySpecInput{Name: "Decoy policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	policy := mustID(t, api.call("POST", "/api/policies", input, 200))
	minted := struct {
		ID    int64  `json:"id"`
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}{}
	if e := json.Unmarshal(api.call("POST", "/api/policies/"+itoa(policy)+"/canary-credentials", map[string]any{"kind": "basic", "placement": "decoy .env on the backup share"}, 200), &minted); e != nil {
		t.Fatal(e)
	}
	if minted.Value == "" || !strings.Contains(minted.Value, ":") {
		t.Fatal("mint response lacks the one-time value:", minted)
	}
	// The listing must never return the value or its hash.
	var listed []map[string]any
	if e := json.Unmarshal(api.call("GET", "/api/policies/"+itoa(policy)+"/canary-credentials", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	row, idOK := listed[0]["id"].(float64)
	if len(listed) != 1 || !idOK || row != float64(minted.ID) || listed[0]["placement"] != "decoy .env on the backup share" {
		t.Fatal("listing missing the minted canary:", listed)
	}
	for _, forbidden := range []string{"value", "value_hash", "hash"} {
		if _, present := listed[0][forbidden]; present {
			t.Fatal("listing returned the", forbidden)
		}
	}
	// Only the hash is stored.
	var stored int
	var hash []byte
	if e := a.db.QueryRow(ctx, "SELECT length(value_hash),value_hash FROM canary_credentials WHERE id=$1", minted.ID).Scan(&stored, &hash); e != nil {
		t.Fatal(e)
	}
	if stored != 32 {
		t.Fatal("stored hash is not a SHA-256:", stored)
	}
	if slices.Contains(hash, 0) && string(hash) == minted.Value {
		t.Fatal("plaintext stored")
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	request := func(authorization string, body string, contentType string) accessEvent {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		r := httptest.NewRequestWithContext(context.Background(), "POST", "http://decoy.test/login", reader)
		r.RemoteAddr = "203.0.113.7:1234"
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		a.Public(w, r)
		if w.Code != 202 {
			t.Fatal("canary trip changed the client-visible response:", w.Code)
		}
		return <-a.access
	}
	signal := "canary_trip:" + itoa(minted.ID)
	tripped := request("Basic "+base64.StdEncoding.EncodeToString([]byte(minted.Value)), "", "")
	if !slices.Contains(tripped.signals, signal) {
		t.Fatal("Authorization canary not signalled:", tripped.signals)
	}
	encoded, e := json.Marshal(minted.Value)
	if e != nil {
		t.Fatal(e)
	}
	fromBody := request("", `{"password":`+string(encoded)+`}`, "application/json")
	if !slices.Contains(fromBody.signals, signal) {
		t.Fatal("JSON body canary not signalled:", fromBody.signals)
	}
	quiet := request("Basic "+base64.StdEncoding.EncodeToString([]byte("svc_other:wrong")), "", "")
	if slices.Contains(quiet.signals, signal) {
		t.Fatal("unrelated credential tripped the canary:", quiet.signals)
	}
	// The trip is the strongest client-risk contribution.
	counts := clientRiskEvidence{path: "/login", signals: []string{signal, "canary_trip:" + itoa(minted.ID+1)}}.counts()
	if counts[riskSignalCanaryTrips] != 2 {
		t.Fatal("canary trips not counted:", counts)
	}
	if defaultClientRiskWeights().CanaryTrip != 100 {
		t.Fatal("canary trip is not the strongest default weight")
	}
	// The canary_trip alert rule names the placement.
	channel := mustID(t, api.call("POST", "/api/notification-channels", map[string]any{"name": "Canary receiver", "provider": "automation", "enabled": true, "config": notificationConfig{URL: "http://127.0.0.1:1/noop", Secret: strings.Repeat("secret", 8), AllowPrivate: true}}, 200))
	rule := mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Harvested decoy", Enabled: true, Kind: "canary_trip", SiteID: site, Threshold: 1, WindowMinutes: 5, CooldownMinutes: 10, ChannelIDs: []int64{channel}}, 200))
	// Alert rules never evaluate retroactively: the window starts at the
	// rule's creation, so the stored trip is re-stamped at store time.
	tripped.at = time.Now()
	if e := a.storeAccessBatch(ctx, []accessEvent{tripped}); e != nil {
		t.Fatal(e)
	}
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	var details string
	if e := a.db.QueryRow(ctx, "SELECT data->>'details' FROM alerts WHERE (data->>'rule_id')::bigint=$1", rule).Scan(&details); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(details, "decoy .env on the backup share") {
		t.Fatal("alert details do not name the placement:", details)
	}
	// Expiry: an expired canary never matches, and the row stays as history.
	if _, e := a.db.Exec(ctx, "UPDATE canary_credentials SET expires_at=now()-interval '1 minute' WHERE id=$1", minted.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "UPDATE config_version SET version=version+1"); e != nil {
		t.Fatal(e)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	expired := request("Basic "+base64.StdEncoding.EncodeToString([]byte(minted.Value)), "", "")
	if slices.Contains(expired.signals, signal) {
		t.Fatal("expired canary still matched:", expired.signals)
	}
	var remaining int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM canary_credentials WHERE id=$1", minted.ID).Scan(&remaining); e != nil || remaining != 1 {
		t.Fatal("expired canary row not retained:", remaining, e)
	}
	// Revoke: rotation is mint-and-revoke, and a revoked canary stops matching.
	api.call("DELETE", "/api/policies/"+itoa(policy)+"/canary-credentials/"+itoa(minted.ID), nil, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	revoked := request("Basic "+base64.StdEncoding.EncodeToString([]byte(minted.Value)), "", "")
	if slices.Contains(revoked.signals, signal) {
		t.Fatal("revoked canary still matched:", revoked.signals)
	}
	// Validation: unknown policy, bad kind, empty placement, past expiry, cap.
	api.call("POST", "/api/policies/999999/canary-credentials", map[string]any{"kind": "basic", "placement": "x"}, 404)
	api.call("POST", "/api/policies/"+itoa(policy)+"/canary-credentials", map[string]any{"kind": "token", "placement": "x"}, 400)
	api.call("POST", "/api/policies/"+itoa(policy)+"/canary-credentials", map[string]any{"kind": "basic", "placement": ""}, 400)
	api.call("POST", "/api/policies/"+itoa(policy)+"/canary-credentials", map[string]any{"kind": "basic", "placement": "x", "expires_at": time.Now().Add(-time.Minute)}, 400)
}

// The snapshot cache carries canaries with the binding, so a replica that
// boots from cache — before the database is reachable — still matches trips.
func TestCanarySnapshotCacheRoundTrip(t *testing.T) {
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	defer upstream.Close()
	if _, e := a.db.Exec(ctx, "INSERT INTO sites(name,hostnames,upstream,enabled,redirect_https) VALUES('Cached decoy',ARRAY['cached.test'],$1,true,false)", upstream.URL); e != nil {
		t.Fatal(e)
	}
	var site int64
	if e := a.db.QueryRow(ctx, "SELECT id FROM sites WHERE name='Cached decoy'").Scan(&site); e != nil {
		t.Fatal(e)
	}
	var policy int64
	spec, e := json.Marshal(policySpec{Name: "Cached policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000})
	if e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", spec).Scan(&policy); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,'{}',10000)", policy, site); e != nil {
		t.Fatal(e)
	}
	value, hash, e := mintCanaryValue(canaryKindBearer)
	if e != nil {
		t.Fatal(e)
	}
	var cid int64
	if e = a.db.QueryRow(ctx, "INSERT INTO canary_credentials(policy_id,kind,placement,value_hash) VALUES($1,'bearer','cached decoy comment',$2) RETURNING id", policy, hash[:]).Scan(&cid); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, "UPDATE config_version SET version=version+1"); e != nil {
		t.Fatal(e)
	}
	if e = a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	b, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	b.db.Close()
	if !b.cacheRestored.Load() {
		t.Fatal("cache did not restore")
	}
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://cached.test/probe", nil)
	r.RemoteAddr = "203.0.113.9:1234"
	r.Header.Set("Authorization", "Bearer "+value)
	w := httptest.NewRecorder()
	b.Public(w, r)
	if w.Code != 202 {
		t.Fatal("cached proxy unavailable:", w.Code)
	}
	event := <-b.access
	if !slices.Contains(event.signals, "canary_trip:"+itoa(cid)) {
		t.Fatal("cached canary not signalled:", event.signals)
	}
}
