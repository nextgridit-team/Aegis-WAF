package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// requestDetailsInventoryView is the rules route response shape used to read
// the inventory of a recorded identifier.
type requestDetailsInventoryView struct {
	Set                 signatureSet     `json:"set"`
	Loaded              bool             `json:"loaded"`
	Rules               []signatureEntry `json:"rules"`
	ManagedPackMetadata string           `json:"managed_pack_metadata"`
}

// storedDetectionPack reads the seeded community detection pack row the way
// loadDetectionPack does and returns its feed id and member files.
func storedDetectionPack(t *testing.T, a *App) (int64, map[string]string) {
	t.Helper()
	var feed int64
	var raw []byte
	if e := a.db.QueryRow(context.Background(), "SELECT feed_id,files FROM detection_packs ORDER BY feed_id LIMIT 1").Scan(&feed, &raw); e != nil {
		t.Fatal(e)
	}
	files := map[string]string{}
	if e := json.Unmarshal(raw, &files); e != nil {
		t.Fatal(e)
	}
	if len(files) == 0 {
		t.Fatal("seeded detection pack carries no detection files")
	}
	return feed, files
}

// storedDetectionPackDigest derives the pack digest loadDetectionPack records
// in a derived set identifier from the stored feed id and member names.
func storedDetectionPackDigest(feed int64, files map[string]string) string {
	members := map[string]bool{}
	for name := range files {
		members[name] = true
	}
	return mountedPackContributionsDigest(map[string]map[string]bool{strconv.FormatInt(feed, 10): members})
}

// dropDetectionPackFile removes the detection file that carries ruleID from
// the stored pack, changing its revision while keeping the remaining pack
// files intact.
func dropDetectionPackFile(t *testing.T, a *App, feed int64, files map[string]string, ruleID int) {
	t.Helper()
	kept := map[string]string{}
	for name, content := range files {
		if strings.Contains(content, fmt.Sprintf("id:%d,", ruleID)) {
			continue
		}
		kept[name] = content
	}
	trimmed, e := json.Marshal(kept)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if _, e = a.db.Exec(ctx, "UPDATE detection_packs SET revision=revision+1,files=$1 WHERE feed_id=$2", trimmed, feed); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, "UPDATE rule_feeds SET next_sync=now()+interval '1 day' WHERE id=$1", feed); e != nil {
		t.Fatal(e)
	}
}

// TestRequestDetailsResolveDetectionPackRules runs one blocked request
// through a policy with the detection pack and reads its details: the
// recorded derived identifier must resolve both the curated and the
// detection-pack rules, and the signature rules route must accept the
// identifier the access row shows.
func TestRequestDetailsResolveDetectionPackRules(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar, Timeout: 10 * time.Second}, server.URL, ""}
	password := "detection pack details password 123"
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": password, "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": password}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	var catalogue []struct {
		Set signatureSet `json:"set"`
	}
	if e = json.Unmarshal(api.call("GET", "/api/signature-sets/catalogue", nil, 200), &catalogue); e != nil {
		t.Fatal(e)
	}
	if len(catalogue) != 1 {
		t.Fatal("bundled signature set missing from catalogue")
	}
	set := catalogue[0].Set
	api.call("POST", "/api/signature-sets", map[string]string{"id": set.ID}, 200)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(202)
	}))
	defer upstream.Close()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Pack details app", "hostnames": []string{"pack-details.test"}, "upstream": upstream.URL, "enabled": true, "redirect_https": false}, 200))
	packFeed, packFiles := storedDetectionPack(t, a)
	packDigest := storedDetectionPackDigest(packFeed, packFiles)
	policy := mustID(t, api.call("POST", "/api/policies", policyInput{
		Spec:         policySpecInput{Name: "Detection pack policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}},
		Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}},
	}, 200))
	if e = a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequestWithContext(ctx, "POST", "http://pack-details.test/contact?q="+url.QueryEscape("1' UNION SELECT password FROM users --"), strings.NewReader("subject=Hello%0d%0aRCPT+TO%3Aattacker%40evil.com"))
	r.RemoteAddr = "203.0.113.4:1234"
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != 403 {
		t.Fatalf("detection pack request was not blocked: HTTP %d %s", w.Code, w.Body.String())
	}
	event := <-a.access
	if event.policyID != policy {
		t.Fatalf("wrong policy selected: got %d want %d", event.policyID, policy)
	}
	recorded := event.managed.SetID
	if recorded != set.ID+"+pack:"+packDigest {
		t.Fatalf("recorded set id %q, want the detection-pack derived id %q", recorded, set.ID+"+pack:"+packDigest)
	}
	packRule, curatedRule := 0, 0
	for _, id := range event.managed.RuleIDs {
		if detectionPackBand(id) && packRule == 0 {
			packRule = id
		}
		if !detectionPackBand(id) && id >= 910000 && id < 949000 && curatedRule == 0 {
			curatedRule = id
		}
	}
	if packRule == 0 || curatedRule == 0 {
		t.Fatalf("blocked request did not record both a pack and a curated detection: %v", event.managed.RuleIDs)
	}
	if e = a.storeAccessBatch(ctx, []accessEvent{event}); e != nil {
		t.Fatal(e)
	}
	var id int64
	if e = a.db.QueryRow(ctx, "SELECT id FROM access_logs ORDER BY id DESC LIMIT 1").Scan(&id); e != nil {
		t.Fatal(e)
	}
	detailsPath := fmt.Sprintf("/api/access-logs/%d", id)
	type detailsView struct {
		Managed      []signatureEntry `json:"managed_rules"`
		Metadata     string           `json:"managed_metadata"`
		PackMetadata string           `json:"managed_pack_metadata"`
	}
	loadDetails := func() detailsView {
		t.Helper()
		var detail detailsView
		if e := json.Unmarshal(api.call("GET", detailsPath, nil, 200), &detail); e != nil {
			t.Fatal(e)
		}
		return detail
	}
	byID := func(entries []signatureEntry) map[int]signatureEntry {
		out := map[int]signatureEntry{}
		for _, entry := range entries {
			out[entry.ID] = entry
		}
		return out
	}
	detail := loadDetails()
	if detail.Metadata != "available" || detail.PackMetadata != "available" {
		t.Fatalf("metadata states: managed=%q pack=%q", detail.Metadata, detail.PackMetadata)
	}
	attributed := byID(detail.Managed)
	packEntry, ok := attributed[packRule]
	if !ok || packEntry.Name == "" || packEntry.Category == "" || packEntry.Severity == "" {
		t.Fatalf("pack rule %d not attributed with metadata: %+v", packRule, detail.Managed)
	}
	curatedEntry, ok := attributed[curatedRule]
	if !ok || curatedEntry.Name == "" || curatedEntry.Category == "" || curatedEntry.Severity == "" {
		t.Fatalf("curated rule %d not attributed with metadata: %+v", curatedRule, detail.Managed)
	}
	rulesPath := "/api/signature-sets/" + url.PathEscape(recorded) + "/rules"
	var inventory requestDetailsInventoryView
	if e = json.Unmarshal(api.call("GET", rulesPath, nil, 200), &inventory); e != nil {
		t.Fatal(e)
	}
	if inventory.Set.ID != recorded || !inventory.Loaded || inventory.ManagedPackMetadata != "available" {
		t.Fatalf("signature rules route did not resolve the recorded id: set=%q loaded=%v pack=%q", inventory.Set.ID, inventory.Loaded, inventory.ManagedPackMetadata)
	}
	listed := byID(inventory.Rules)
	if _, ok := listed[packRule]; !ok {
		t.Fatalf("signature rules route omitted matched pack rule %d", packRule)
	}
	if _, ok := listed[curatedRule]; !ok {
		t.Fatalf("signature rules route omitted matched curated rule %d", curatedRule)
	}
	// A plain stored identifier reports no detection pack recorded.
	var plain requestDetailsInventoryView
	if e = json.Unmarshal(api.call("GET", "/api/signature-sets/"+url.PathEscape(set.ID)+"/rules", nil, 200), &plain); e != nil {
		t.Fatal(e)
	}
	if plain.Set.ID != set.ID || plain.ManagedPackMetadata != "not_recorded" {
		t.Fatalf("plain signature rules response: set=%q pack=%q", plain.Set.ID, plain.ManagedPackMetadata)
	}
	if _, ok := byID(plain.Rules)[curatedRule]; !ok {
		t.Fatalf("signature rules route omitted curated rule %d for the plain identifier", curatedRule)
	}
	// A row recorded without the pack keeps the same pack metadata state.
	plainManaged, e := json.Marshal(managedSignatureResult{SetID: set.ID, Version: set.Version, Mode: "block", RuleIDs: []int{curatedRule}, Inspection: "complete"})
	if e != nil {
		t.Fatal(e)
	}
	var plainID int64
	if e = a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,policy_id,policy_revision,policy_name,event_id,rule_results,managed_signatures,blocked) VALUES(now(),$1,'GET',403,1,'198.51.100.3',$2,1,'Detection pack policy','','[]'::jsonb,$3,true) RETURNING id`, site, policy, plainManaged).Scan(&plainID); e != nil {
		t.Fatal(e)
	}
	var plainDetail detailsView
	if e = json.Unmarshal(api.call("GET", fmt.Sprintf("/api/access-logs/%d", plainID), nil, 200), &plainDetail); e != nil {
		t.Fatal(e)
	}
	if plainDetail.Metadata != "available" || plainDetail.PackMetadata != "not_recorded" {
		t.Fatalf("plain row metadata states: managed=%q pack=%q", plainDetail.Metadata, plainDetail.PackMetadata)
	}
	if _, ok := byID(plainDetail.Managed)[curatedRule]; !ok {
		t.Fatalf("plain row did not attribute curated rule %d: %+v", curatedRule, plainDetail.Managed)
	}
	// An older pack revision: the current pack no longer carries the file of
	// the matched pack rule. Curated rules must still resolve, pack rule
	// metadata must be reported unavailable, and the exact recorded id no
	// longer resolves to a loaded bundle.
	dropDetectionPackFile(t, a, packFeed, packFiles, packRule)
	detail = loadDetails()
	if detail.Metadata != "available" || detail.PackMetadata != "unavailable" {
		t.Fatalf("stale pack metadata states: managed=%q pack=%q", detail.Metadata, detail.PackMetadata)
	}
	attributed = byID(detail.Managed)
	if _, ok := attributed[curatedRule]; !ok {
		t.Fatalf("curated rule %d did not resolve for an older pack revision: %+v", curatedRule, detail.Managed)
	}
	for ruleID := range attributed {
		if detectionPackBand(ruleID) {
			t.Fatalf("pack rule %d resolved although the recorded pack revision is unavailable", ruleID)
		}
	}
	// The rules route accepts the recorded id too: the curated inventory still
	// resolves and the pack part is reported unavailable.
	var stale requestDetailsInventoryView
	if e = json.Unmarshal(api.call("GET", rulesPath, nil, 200), &stale); e != nil {
		t.Fatal(e)
	}
	if stale.Set.ID != set.ID || stale.ManagedPackMetadata != "unavailable" {
		t.Fatalf("stale signature rules response: set=%q pack=%q", stale.Set.ID, stale.ManagedPackMetadata)
	}
	if _, ok := byID(stale.Rules)[curatedRule]; !ok {
		t.Fatalf("signature rules route omitted curated rule %d for an older pack revision", curatedRule)
	}
	for ruleID := range byID(stale.Rules) {
		if detectionPackBand(ruleID) {
			t.Fatalf("signature rules route returned pack rule %d for an older pack revision", ruleID)
		}
	}
}

func TestParseRecordedSignatureSet(t *testing.T) {
	base, digest, derived := parseRecordedSignatureSet("owasp-crs-v4.30.0-abc123")
	if derived || base != "owasp-crs-v4.30.0-abc123" || digest != "" {
		t.Fatalf("plain identifier parsed as derived: %q %q %v", base, digest, derived)
	}
	base, digest, derived = parseRecordedSignatureSet("owasp-crs-v4.30.0-abc123+pack:deadbeef")
	if !derived || base != "owasp-crs-v4.30.0-abc123" || digest != "deadbeef" {
		t.Fatalf("derived identifier parsed as %q %q %v", base, digest, derived)
	}
	for _, id := range []string{"+pack:deadbeef", "set+pack:"} {
		if got, extra, isDerived := parseRecordedSignatureSet(id); isDerived || got != id || extra != "" {
			t.Fatalf("%q parsed as derived: %q %q %v", id, got, extra, isDerived)
		}
	}
}
