package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// blockFixture is a replica with enabled, baseline-protected applications, a
// management owner and one MCP agent key.
type blockFixture struct {
	t       *testing.T
	a       *App
	owner   testAPI
	key     boundaryClient
	siteIDs []int64
	hosts   []string
}

func newBlockFixture(t *testing.T, siteCount int, scopeIndexes []int, keyExtra map[string]any) blockFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	a.simulationTimeout = 30 * time.Second
	a.simulationEngines = a.engines
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	owner := testAPI{t, client, srv.URL, ""}
	owner.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "block fixture long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(owner.call("POST", "/api/login", map[string]string{"username": "admin", "password": "block fixture long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	owner.csrf = login["csrf"]
	peer := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Block fixture peer", "value": "127.0.0.1"}, 200))
	var baseline int64
	if e := a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baseline); e != nil {
		t.Fatal(e)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "ok"); e != nil {
			return
		}
	}))
	t.Cleanup(up.Close)
	sites := make([]int64, 0, siteCount)
	hosts := make([]string, 0, siteCount)
	for n := 0; n < siteCount; n++ {
		host := fmt.Sprintf("block%d.test", n+1)
		id := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": baseline, "name": fmt.Sprintf("Block app %d", n+1), "hostnames": []string{host}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
		sites = append(sites, id)
		hosts = append(hosts, host)
	}
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	body := map[string]any{"name": "Block fixture key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": []string{"read", "evidence", "enforce", "configuration"}}
	if scopeIndexes != nil {
		scope := make([]int64, 0, len(scopeIndexes))
		for _, index := range scopeIndexes {
			scope = append(scope, sites[index])
		}
		body["application_scope"] = scope
	}
	for key, value := range keyExtra {
		body[key] = value
	}
	secret := boundaryKey(t, owner, body)
	return blockFixture{t: t, a: a, owner: owner, key: boundaryKeySession(t, srv, secret), siteIDs: sites, hosts: hosts}
}

// simulate runs simulate_rule_impact for one POST /api/temporary-blocks call
// and returns its summary, or the refusal text.
func (f blockFixture) simulate(path string, input any, payloads []any) (simulationSummary, string, bool) {
	f.t.Helper()
	text, isErr := f.key.call("simulate_rule_impact", map[string]any{"method": "POST", "path": path, "input": input, "test_payloads": payloads})
	if isErr {
		return simulationSummary{}, text, true
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(text), &summary); e != nil {
		f.t.Fatalf("simulation summary: %v %.200s", e, text)
	}
	return summary, text, false
}

// apply simulates then submits the same operation with its receipt.
func (f blockFixture) apply(path string, input any, payloads []any) (string, bool) {
	f.t.Helper()
	summary, text, refused := f.simulate(path, input, payloads)
	if refused {
		return text, true
	}
	if summary.ID == "" {
		f.t.Fatalf("simulation issued no receipt: %.300s", text)
	}
	return f.key.call("management_operation", map[string]any{"method": "POST", "path": path, "input": input, "simulation_id": summary.ID})
}

// probe refreshes the snapshot and sends one ordinary public request.
func (f blockFixture) probe(host, ip string) (int, accessEvent) {
	f.t.Helper()
	if e := f.a.refresh(context.Background()); e != nil {
		f.t.Fatal(e)
	}
	w, event := temporaryProbe(f.t, f.a, host, ip, "/products")
	return w.Code, event
}

type temporaryBlockCreateView struct {
	ID     int64 `json:"id"`
	SiteID int64 `json:"site_id"`
	Blocks []struct {
		ID        int64     `json:"id"`
		SiteID    int64     `json:"site_id"`
		ExpiresAt time.Time `json:"expires_at"`
		Status    string    `json:"status"`
	} `json:"blocks"`
	Count     int       `json:"count"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

func temporaryBlockApplyPayloads(hosts ...string) []any {
	payloads := make([]any, 0, len(hosts))
	for _, host := range hosts {
		payloads = append(payloads, map[string]any{"host": host, "path": "/products", "client_ip": "203.0.113.50", "headers": map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, "expected": "block"})
	}
	return payloads
}

// One call naming several applications creates one block per application,
// with shared expiry, reason and audit, and each block is cancelled on its
// own; all_applications covers every application and the selectors are
// validated (issue #1177).
func TestTemporaryBlockMultipleApplications(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	before := adminAuditCount(t, f.a, "temporary_block.created")
	created := f.api.call("POST", "/api/temporary-blocks", map[string]any{
		"site_ids": []int64{f.siteA, f.siteB}, "source_cidrs": []string{"203.0.113.0/24"},
		"ttl_seconds": 900, "reason": "campaign block",
	}, 200)
	var view temporaryBlockCreateView
	if e := json.Unmarshal(created, &view); e != nil {
		t.Fatal(e)
	}
	if view.Count != 2 || len(view.Blocks) != 2 || view.Blocks[0].SiteID != f.siteA || view.Blocks[1].SiteID != f.siteB || view.Blocks[0].Status != "active" || view.Status != "active" || !view.ExpiresAt.Equal(view.Blocks[0].ExpiresAt) {
		t.Fatalf("multi-application create response = %+v", view)
	}
	if n := adminAuditCount(t, f.a, "temporary_block.created") - before; n != 2 {
		t.Fatalf("created audit rows = %d, want 2", n)
	}
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	for _, host := range []string{"bound.test", "other.test"} {
		blocked, event := temporaryProbe(t, f.a, host, "203.0.113.50", "/products")
		if blocked.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "temporary_block") {
			t.Fatalf("%s attack not blocked by multi-application block: %d %v", host, blocked.Code, event.signals)
		}
		allowed, allowedEvent := temporaryProbe(t, f.a, host, "198.51.100.20", "/products")
		if allowed.Code != 200 || allowedEvent.blocked {
			t.Fatalf("%s ordinary visitor blocked: %d", host, allowed.Code)
		}
	}

	// Each block is cancelled on its own; the other application stays blocked.
	f.api.call("POST", fmt.Sprintf("/api/temporary-blocks/%d/cancel", view.Blocks[0].ID), map[string]any{}, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	first, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.50", "/products")
	second, _ := temporaryProbe(t, f.a, "other.test", "203.0.113.50", "/products")
	if first.Code != 200 || second.Code != http.StatusForbidden {
		t.Fatalf("after cancelling one block: first=%d second=%d", first.Code, second.Code)
	}

	// all_applications covers every application; duplicate ids collapse to one.
	all := f.api.call("POST", "/api/temporary-blocks", map[string]any{
		"all_applications": true, "path_prefix": "/secret", "ttl_seconds": 600, "reason": "all applications",
	}, 200)
	var allView temporaryBlockCreateView
	if e := json.Unmarshal(all, &allView); e != nil || allView.Count != 2 || len(allView.Blocks) != 2 {
		t.Fatalf("all_applications response = %+v (%v)", allView, e)
	}
	dedup := f.api.call("POST", "/api/temporary-blocks", map[string]any{
		"site_ids": []int64{f.siteA, f.siteA}, "path_prefix": "/dup", "ttl_seconds": 600, "reason": "dedup",
	}, 200)
	var dedupView temporaryBlockCreateView
	if e := json.Unmarshal(dedup, &dedupView); e != nil || dedupView.ID == 0 || dedupView.SiteID != f.siteA || len(dedupView.Blocks) != 0 {
		t.Fatalf("deduplicated single-site response = %+v (%v)", dedupView, e)
	}
	// Invalid selectors fail with clear structured refusals.
	base := map[string]any{"path_prefix": "/x", "ttl_seconds": 60, "reason": "invalid"}
	refuse := func(mutate func(map[string]any), wantCode, wantField string, status int) {
		t.Helper()
		body := map[string]any{}
		for k, v := range base {
			body[k] = v
		}
		mutate(body)
		got := decodeRefusalBody(t, string(f.api.call("POST", "/api/temporary-blocks", body, status)))
		if got.Code != wantCode || got.Field != wantField {
			t.Fatalf("refusal = %+v, want code=%s field=%s", got, wantCode, wantField)
		}
	}
	refuse(func(b map[string]any) { b["site_id"], b["site_ids"] = f.siteA, []int64{f.siteB} }, codeInvalidValue, "site_id", 400)
	refuse(func(b map[string]any) { b["all_applications"], b["site_id"] = true, f.siteA }, codeInvalidValue, "site_id", 400)
	refuse(func(b map[string]any) { b["site_ids"] = []int64{} }, codeMissingField, "site_id", 400)
	refuse(func(b map[string]any) { b["site_ids"] = []int64{f.siteA, 999999} }, codeNotFound, "site_ids[1]", 404)
	refuse(func(b map[string]any) { b["site_ids"] = []int64{-1} }, codeInvalidValue, "site_ids[0]", 400)
	tooMany := make([]int64, maxTemporaryBlockSites+1)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	refuse(func(b map[string]any) { b["site_ids"] = tooMany }, codeTooMany, "site_ids", 400)
}

// A tighten-only key reaches only its own applications with all_applications
// or site_ids, cannot cancel another actor's block, and every block it
// creates counts against its active-block cap and lifetime cap (issue #1177).
func TestTemporaryBlockTightenOnlyScopeAndCaps(t *testing.T) {
	t.Parallel()
	f := newBlockFixture(t, 3, []int{0, 1}, map[string]any{"tighten_only": true, "caps": map[string]any{"max_active_blocks": 3, "max_exclusion_seconds": 600}})
	blockPath := "/api/temporary-blocks"
	payloads := temporaryBlockApplyPayloads(f.hosts[0], f.hosts[1])
	outOfScope := map[string]any{"site_ids": []int64{f.siteIDs[0], f.siteIDs[2]}, "source_cidrs": []string{"203.0.113.0/24"}, "ttl_seconds": 300, "reason": "scoped attack"}
	if _, text, refused := f.simulate(blockPath, outOfScope, payloads); !refused || !strings.Contains(text, "outside this key's application scope") {
		t.Fatalf("out-of-scope site_ids: refused=%v %.300s", refused, text)
	}
	if text, refused := f.key.call("management_operation", map[string]any{"method": "POST", "path": blockPath, "input": outOfScope}); !refused || !strings.Contains(text, "outside this key's application scope") {
		t.Fatalf("unsimulated out-of-scope site_ids: refused=%v %.300s", refused, text)
	}
	var rows int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM temporary_blocks").Scan(&rows); e != nil || rows != 0 {
		t.Fatalf("out-of-scope request stored rows: %d %v", rows, e)
	}

	allInput := map[string]any{"all_applications": true, "source_cidrs": []string{"203.0.113.0/24"}, "ttl_seconds": 300, "reason": "scoped attack"}
	summary, _, refused := f.simulate(blockPath, allInput, payloads)
	if refused || summary.ID == "" {
		t.Fatalf("all_applications simulation refused or no receipt: %+v", summary)
	}
	if len(summary.Applications) != 2 || summary.Applications[0].SiteID != f.siteIDs[0] || summary.Applications[1].SiteID != f.siteIDs[1] {
		t.Fatalf("scoped all_applications report = %+v", summary.Applications)
	}
	text := f.key.mustCall("management_operation", map[string]any{"method": "POST", "path": blockPath, "input": allInput, "simulation_id": summary.ID})
	var view temporaryBlockCreateView
	if e := json.Unmarshal([]byte(text), &view); e != nil || view.Count != 2 || len(view.Blocks) != 2 || view.Blocks[0].SiteID != f.siteIDs[0] || view.Blocks[1].SiteID != f.siteIDs[1] {
		t.Fatalf("scoped all_applications apply = %s (%v)", text, e)
	}
	for _, pair := range [][2]string{{f.hosts[0], "blocked"}, {f.hosts[1], "blocked"}, {f.hosts[2], "untouched"}} {
		code, event := f.probe(pair[0], "203.0.113.50")
		if pair[1] == "blocked" && code != http.StatusForbidden {
			t.Fatalf("%s not blocked: %d", pair[0], code)
		}
		if pair[1] == "untouched" && (code == http.StatusForbidden || event.blocked) {
			t.Fatalf("%s was blocked outside the key's scope: %d", pair[0], code)
		}
	}

	third := map[string]any{"site_id": f.siteIDs[0], "source_cidrs": []string{"198.51.100.7/32"}, "ttl_seconds": 300, "reason": "third block"}
	thirdText, thirdRefused := f.apply(blockPath, third, temporaryBlockApplyPayloads(f.hosts[0]))
	if thirdRefused {
		t.Fatalf("third block within cap refused: %.300s", thirdText)
	}
	overCap := map[string]any{"site_id": f.siteIDs[0], "source_cidrs": []string{"198.51.100.8/32"}, "ttl_seconds": 300, "reason": "over cap"}
	if _, text, refused = f.simulate(blockPath, overCap, temporaryBlockApplyPayloads(f.hosts[0])); !refused || !strings.Contains(text, "at most 3 active blocking rules") {
		t.Fatalf("over-cap block: refused=%v %.300s", refused, text)
	}
	tooLong := map[string]any{"site_ids": []int64{f.siteIDs[0], f.siteIDs[1]}, "source_cidrs": []string{"203.0.113.0/24"}, "ttl_seconds": 900, "reason": "too long"}
	if _, text, refused = f.simulate(blockPath, tooLong, payloads); !refused || !strings.Contains(text, "at most 600 seconds") {
		t.Fatalf("over-lifetime block: refused=%v %.300s", refused, text)
	}

	// The key cancels one of its own blocks, and cannot cancel the owner's.
	cancelPath := fmt.Sprintf("/api/temporary-blocks/%d/cancel", view.Blocks[0].ID)
	cancelText, cancelRefused := f.apply(cancelPath, map[string]any{}, []any{map[string]any{"host": f.hosts[0], "path": "/products", "client_ip": "203.0.113.50", "headers": map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, "expected": "allow"}})
	if cancelRefused {
		t.Fatalf("own block cancel refused: %.300s", cancelText)
	}
	ownerBlock := f.owner.call("POST", blockPath, map[string]any{"site_id": f.siteIDs[0], "path_prefix": "/owner", "ttl_seconds": 300, "reason": "owner block"}, 200)
	var ownerView temporaryBlockCreateView
	if e := json.Unmarshal(ownerBlock, &ownerView); e != nil || ownerView.ID == 0 {
		t.Fatalf("owner block = %s (%v)", ownerBlock, e)
	}
	ownerCancel := fmt.Sprintf("/api/temporary-blocks/%d/cancel", ownerView.ID)
	if _, text, refused = f.simulate(ownerCancel, map[string]any{}, []any{map[string]any{"host": f.hosts[0], "path": "/products", "expected": "allow"}}); !refused || !strings.Contains(text, "only cancel their own temporary blocks") {
		t.Fatalf("foreign block cancel: refused=%v %.300s", refused, text)
	}
}

// A scoped key's out-of-scope refusal names the selector the payload used:
// input.site_id for a single application and input.site_ids for a list.
func TestTemporaryBlockScopeRefusalField(t *testing.T) {
	t.Parallel()
	f := newBlockFixture(t, 2, []int{0}, nil)
	single := map[string]any{"site_id": f.siteIDs[1], "path_prefix": "/x", "ttl_seconds": 60, "reason": "out of scope"}
	text, refused := f.key.call("block_temporary", map[string]any{"input": single})
	if !refused {
		t.Fatalf("out-of-scope single site_id accepted: %.300s", text)
	}
	if body := decodeRefusalBody(t, text); body.Field != "input.site_id" {
		t.Fatalf("single site_id refusal field = %q, want input.site_id", body.Field)
	}
	list := map[string]any{"site_ids": []int64{f.siteIDs[0], f.siteIDs[1]}, "path_prefix": "/x", "ttl_seconds": 60, "reason": "out of scope"}
	text, refused = f.key.call("block_temporary", map[string]any{"input": list})
	if !refused {
		t.Fatalf("out-of-scope site_ids accepted: %.300s", text)
	}
	if body := decodeRefusalBody(t, text); body.Field != "input.site_ids" {
		t.Fatalf("site_ids refusal field = %q, want input.site_ids", body.Field)
	}
}

// simulate_rule_impact reports sampled ordinary traffic and test outcomes for
// each application a multi-application block touches, and one receipt applies
// the block to every target in one call (issue #1177).
func TestSimulationReportsPerApplicationTraffic(t *testing.T) {
	t.Parallel()
	f := newBlockFixture(t, 2, nil, nil)
	ctx := context.Background()
	for _, site := range f.siteIDs {
		if _, e := f.a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) VALUES(now(),$1,'GET',200,1,'203.0.113.50',false)", site); e != nil {
			t.Fatal(e)
		}
	}
	input := map[string]any{"site_ids": f.siteIDs, "source_cidrs": []string{"203.0.113.0/24"}, "ttl_seconds": 300, "reason": "campaign block"}
	payloads := []any{}
	for _, host := range f.hosts {
		payloads = append(payloads,
			map[string]any{"host": host, "path": "/products", "client_ip": "203.0.113.50", "headers": map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, "expected": "block"},
			map[string]any{"host": host, "path": "/products", "client_ip": "198.51.100.20", "headers": map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, "expected": "allow"},
		)
	}
	summary, text, refused := f.simulate("/api/temporary-blocks", input, payloads)
	if refused || summary.ID == "" {
		t.Fatalf("simulation failed: refused=%v %.300s", refused, text)
	}
	bySite := map[int64]simulationApplicationTraffic{}
	for _, entry := range summary.Applications {
		bySite[entry.SiteID] = entry
	}
	for n, site := range f.siteIDs {
		entry, ok := bySite[site]
		if !ok {
			t.Fatalf("application %d missing from report %+v", site, summary.Applications)
		}
		if entry.Name != fmt.Sprintf("Block app %d", n+1) || entry.Sampled < 1 || entry.PreviouslyAllowed < 1 || entry.NewlyBlocked < 1 || entry.Unknown != 0 || entry.TestsPassed != 2 || entry.TestsFailed != 0 {
			t.Fatalf("application %d report = %+v", site, entry)
		}
	}
	applied := f.key.mustCall("management_operation", map[string]any{"method": "POST", "path": "/api/temporary-blocks", "input": input, "simulation_id": summary.ID})
	var view temporaryBlockCreateView
	if e := json.Unmarshal([]byte(applied), &view); e != nil || view.Count != 2 || len(view.Blocks) != 2 {
		t.Fatalf("apply response = %s (%v)", applied, e)
	}
	for _, host := range f.hosts {
		blocked, event := f.probe(host, "203.0.113.50")
		if blocked != http.StatusForbidden || !event.blocked {
			t.Fatalf("%s attack not blocked: %d", host, blocked)
		}
		allowed, allowedEvent := f.probe(host, "198.51.100.20")
		if allowed != 200 || allowedEvent.blocked {
			t.Fatalf("%s ordinary visitor blocked: %d", host, allowed)
		}
	}
	for _, block := range view.Blocks {
		f.owner.call("POST", fmt.Sprintf("/api/temporary-blocks/%d/cancel", block.ID), map[string]any{}, 200)
	}
	after, _ := f.probe(f.hosts[0], "203.0.113.50")
	if after != 200 {
		t.Fatalf("cancelled block still enforced: %d", after)
	}
}
