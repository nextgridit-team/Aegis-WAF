package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func temporaryProbe(t *testing.T, a *App, host, ip, path string) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://"+host+path, nil)
	r.RemoteAddr = ip + ":34567"
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return w, event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
		return nil, accessEvent{}
	}
}

type temporaryFixture struct {
	cfg      Config
	a        *App
	server   *httptest.Server
	api      testAPI
	upstream *httptest.Server
	siteA    int64
	siteB    int64
	baseline int64
	upCalls  int
}

func newTemporaryFixture(t *testing.T) temporaryFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	// The full parallel suite loads the database harder than a single run, so
	// the temporary-block fixture leaves room above the product's ten-second
	// simulation limit, as the refusal, proposal and tighten fixtures do.
	a.simulationTimeout = 30 * time.Second
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar, Timeout: 20 * time.Second}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "temporary block test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "temporary block test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	var baseline int64
	if e := a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baseline); e != nil {
		t.Fatal(e)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application-ok"); e != nil {
			t.Error(e)
		}
	}))
	t.Cleanup(up.Close)
	create := func(name, host string) int64 {
		return mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": baseline, "name": name, "hostnames": []string{host}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	}
	siteA := create("Bound app", "bound.test")
	siteB := create("Other bound app", "other.test")
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	return temporaryFixture{cfg, a, server, api, up, siteA, siteB, baseline, 0}
}

func TestTemporaryBlockAppliesOverBaselinePolicyAndIsIsolated(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ctx := context.Background()
	var revisionBefore int64
	var specBefore []byte
	if e := f.a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", f.baseline).Scan(&revisionBefore, &specBefore); e != nil {
		t.Fatal(e)
	}
	created := f.api.call("POST", "/api/temporary-blocks", map[string]any{"site_id": f.siteA, "source_cidrs": []string{"203.0.113.0/24"}, "ttl_seconds": 900, "reason": "live attack"}, 200)
	blockID := mustID(t, created)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	attack, event := temporaryProbe(t, f.a, "bound.test", "203.0.113.50", "/products")
	if attack.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "temporary_block") {
		t.Fatalf("attack client not blocked by temporary overlay: code=%d blocked=%v signals=%v", attack.Code, event.blocked, event.signals)
	}
	legit, legitEvent := temporaryProbe(t, f.a, "bound.test", "198.51.100.20", "/products")
	if legit.Code != 200 || legitEvent.blocked {
		t.Fatalf("legitimate client blocked: code=%d body=%s", legit.Code, legit.Body.String())
	}
	other, otherEvent := temporaryProbe(t, f.a, "other.test", "203.0.113.50", "/products")
	if other.Code != 200 || otherEvent.blocked {
		t.Fatalf("another application sharing the policy was affected: code=%d", other.Code)
	}
	var revisionAfter int64
	var specAfter []byte
	if e := f.a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", f.baseline).Scan(&revisionAfter, &specAfter); e != nil {
		t.Fatal(e)
	}
	if revisionAfter != revisionBefore || string(specAfter) != string(specBefore) {
		t.Fatal("temporary block changed the assigned policy revision or community selection")
	}
	var rows []temporaryBlockView
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/temporary-blocks?site_id=%d", f.siteA), nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	if len(rows) != 1 || rows[0].ID != blockID || rows[0].Status != "active" || rows[0].CreatedBy != "admin" || rows[0].Reason != "live attack" || rows[0].RemainingSeconds <= 0 {
		t.Fatalf("unexpected list view: %+v", rows)
	}
	if n := adminAuditCount(t, f.a, "temporary_block.created"); n != 1 {
		t.Fatalf("created audit rows = %d", n)
	}
	// Filtering by another application's id returns nothing.
	var none []temporaryBlockView
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/temporary-blocks?site_id=%d", f.siteB), nil, 200), &none); e != nil || len(none) != 0 {
		t.Fatalf("other application saw blocks: %+v %v", none, e)
	}
}

func TestTemporaryBlockCancelExpiryAndAudit(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ctx := context.Background()
	id := mustID(t, f.api.call("POST", "/api/temporary-blocks", map[string]any{"site_id": f.siteA, "path_prefix": "/secret", "ttl_seconds": 600, "reason": "path block"}, 200))
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	blocked, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.30", "/secret/page")
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("path block did not apply: %d", blocked.Code)
	}
	allowed, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.30", "/public")
	if allowed.Code != 200 {
		t.Fatalf("unmatched path blocked: %d", allowed.Code)
	}
	f.api.call("POST", fmt.Sprintf("/api/temporary-blocks/%d/cancel", id), map[string]any{}, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	afterCancel, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.30", "/secret/page")
	if afterCancel.Code != 200 {
		t.Fatalf("cancelled block still enforced: %d", afterCancel.Code)
	}
	if n := adminAuditCount(t, f.a, "temporary_block.cancelled"); n != 1 {
		t.Fatalf("cancelled audit rows = %d", n)
	}
	f.api.call("POST", fmt.Sprintf("/api/temporary-blocks/%d/cancel", id), map[string]any{}, 409)

	expiring := mustID(t, f.api.call("POST", "/api/temporary-blocks", map[string]any{"site_id": f.siteA, "path_prefix": "/secret", "ttl_seconds": 60, "reason": "expiring block"}, 200))
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE temporary_blocks SET expires_at=now()-interval '1 second' WHERE id=$1", expiring); e != nil {
		t.Fatal(e)
	}
	// The request path stops matching at expiry even before the snapshot
	// refreshes: the compiled block keeps its own expiry timestamp.
	snapshot := f.a.active.Load()
	for n := range snapshot.temporaryBlocks[f.siteA] {
		if snapshot.temporaryBlocks[f.siteA][n].ID == expiring {
			snapshot.temporaryBlocks[f.siteA][n].ExpiresAt = time.Now().Add(-time.Second)
		}
	}
	stopped, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.30", "/secret/page")
	if stopped.Code != 200 {
		t.Fatalf("expired block still matched before refresh: %d", stopped.Code)
	}
	count, e := f.a.expireTemporaryBlocks(ctx)
	if e != nil || count != 1 {
		t.Fatalf("expiry sweep = %d, %v", count, e)
	}
	if n := adminAuditCount(t, f.a, "temporary_block.expired"); n != 1 {
		t.Fatalf("expired audit rows = %d", n)
	}
	if again, e := f.a.expireTemporaryBlocks(ctx); e != nil || again != 0 {
		t.Fatalf("second expiry sweep = %d, %v", again, e)
	}
	if n := adminAuditCount(t, f.a, "temporary_block.expired"); n != 1 {
		t.Fatalf("expiry audit duplicated: %d", n)
	}
	var status string
	if e := f.a.db.QueryRow(ctx, "SELECT CASE WHEN cancelled_at IS NOT NULL THEN 'cancelled' WHEN expires_at<=now() THEN 'expired' ELSE 'active' END FROM temporary_blocks WHERE id=$1", expiring).Scan(&status); e != nil || status != "expired" {
		t.Fatalf("expired status = %q %v", status, e)
	}
}

func TestTemporaryBlockNeverAffectsManagementAccess(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ctx := context.Background()
	id := mustID(t, f.api.call("POST", "/api/temporary-blocks", map[string]any{"site_id": f.siteA, "source_cidrs": []string{"0.0.0.0/0", "::/0"}, "path_prefix": "/", "ttl_seconds": 900, "reason": "block everything"}, 200))
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	public, _ := temporaryProbe(t, f.a, "bound.test", "127.0.0.1", "/api/login")
	if public.Code != http.StatusForbidden {
		t.Fatalf("public application should be blocked: %d", public.Code)
	}
	for _, path := range []string{"/livez", "/api/setup", "/"} {
		req, e := http.NewRequestWithContext(ctx, "GET", f.server.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		if e := res.Body.Close(); e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != 200 {
			t.Fatalf("management GET %s returned %d while overlay active", path, res.StatusCode)
		}
	}
	fresh := adminClient(t, f.server)
	if login := adminLogin(t, fresh, "admin", "temporary block test password"); login["csrf"] == nil {
		t.Fatal("management sign-in failed while overlay active")
	}
	f.api.call("GET", "/api/sites", nil, 200)
	f.api.call("GET", "/api/temporary-blocks", nil, 200)
	f.api.call("GET", "/api/temporary-blocks?site_id="+fmt.Sprint(f.siteA), nil, 200)
	// Read-only administrators share the same API checks: list works, mutations do not.
	f.api.call("POST", "/api/administrators", map[string]any{"username": "viewer", "password": "viewer temporary password", "role": "read_only"}, 201)
	viewer := adminClient(t, f.server)
	viewerLogin := adminLogin(t, viewer, "viewer", "viewer temporary password")
	viewerCSRF, ok := viewerLogin["csrf"].(string)
	if !ok {
		t.Fatal("viewer login missing csrf")
	}
	viewer.csrf = viewerCSRF
	viewer.call("GET", "/api/temporary-blocks", nil, 200)
	viewer.call("POST", "/api/temporary-blocks", map[string]any{"site_id": f.siteB, "path_prefix": "/x", "ttl_seconds": 60, "reason": "denied"}, 403)
	viewer.call("POST", fmt.Sprintf("/api/temporary-blocks/%d/cancel", id), map[string]any{}, 403)
	f.api.call("POST", fmt.Sprintf("/api/temporary-blocks/%d/cancel", id), map[string]any{}, 200)
}

func temporaryToolText(t *testing.T, result *mcp.CallToolResult) string {
	t.Helper()
	content, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("tool returned %T, want text", result.Content[0])
	}
	return content.Text
}

// temporaryToolError renders a tool result for a failure message. The SDK
// prints Content elements as pointers under %+v, which hides the reason a
// refused call gave, so the test spells the returned text out.
func temporaryToolError(result *mcp.CallToolResult) string {
	if result == nil {
		return "<nil result>"
	}
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			return text.Text
		}
	}
	return fmt.Sprintf("%+v", result)
}

func TestTemporaryBlockMCPEnforceFlowSimulatesAndApplies(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	obj := mustID(t, f.api.call("POST", "/api/address-objects", map[string]string{"name": "Agent loopback", "value": "127.0.0.1"}, 200))
	var key struct {
		ID     int64  `json:"id"`
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(f.api.call("POST", "/api/agent-keys", map[string]any{"name": "Enforce block agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read", "enforce"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	f.api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	mcpServer := httptest.NewTLSServer(f.a.Management())
	t.Cleanup(mcpServer.Close)
	transport := &http.Client{Transport: agentTestTransport{mcpServer.Client().Transport, key.Secret}}
	mc := mcp.NewClient(&mcp.Implementation{Name: "temporary-block-test", Version: "1"}, nil)
	session, e := mc.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpServer.URL + "/mcp", HTTPClient: transport}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { session.Close() })
	input := map[string]any{"site_id": f.siteA, "source_cidrs": []string{"203.0.113.0/24"}, "ttl_seconds": 900, "reason": "MCP live attack block"}
	simulation, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "simulate_rule_impact", Arguments: map[string]any{
		"method": "POST", "path": "/api/temporary-blocks", "input": input,
		"test_payloads": []any{
			map[string]any{"host": "bound.test", "path": "/products", "client_ip": "203.0.113.50", "headers": map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, "expected": "block"},
			map[string]any{"host": "bound.test", "path": "/products", "client_ip": "198.51.100.20", "headers": map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, "expected": "allow"},
		},
	}})
	if e != nil || simulation.IsError {
		t.Fatalf("simulation rejected: %v %s", e, temporaryToolError(simulation))
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(temporaryToolText(t, simulation)), &summary); e != nil {
		t.Fatal(e)
	}
	if summary.ID == "" || !summary.Eligible || len(summary.Harness) != 2 || !summary.Harness[0].Passed || !summary.Harness[1].Passed {
		t.Fatalf("simulation did not prove block and allow: %+v", summary)
	}
	result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "block_temporary", Arguments: map[string]any{"input": input, "simulation_id": summary.ID}})
	if e != nil || result.IsError {
		t.Fatalf("apply failed: %v %s", e, temporaryToolError(result))
	}
	var blockID int64
	if e := f.a.db.QueryRow(ctx, "SELECT id FROM temporary_blocks ORDER BY id DESC LIMIT 1").Scan(&blockID); e != nil {
		t.Fatal(e)
	}
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	attack, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.50", "/products")
	legit, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.20", "/products")
	if attack.Code != http.StatusForbidden || legit.Code != 200 {
		t.Fatalf("applied block results: attack=%d legit=%d", attack.Code, legit.Code)
	}
	cancelSim, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "simulate_rule_impact", Arguments: map[string]any{
		"method": "POST", "path": fmt.Sprintf("/api/temporary-blocks/%d/cancel", blockID), "input": map[string]any{},
		"test_payloads": []any{map[string]any{"host": "bound.test", "path": "/products", "client_ip": "203.0.113.50", "headers": map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, "expected": "allow"}},
	}})
	if e != nil || cancelSim.IsError {
		t.Fatalf("cancel simulation rejected: %v %s", e, temporaryToolError(cancelSim))
	}
	var cancelSummary simulationSummary
	if e := json.Unmarshal([]byte(temporaryToolText(t, cancelSim)), &cancelSummary); e != nil || cancelSummary.ID == "" || !cancelSummary.Eligible {
		t.Fatalf("cancel simulation failed: %v %+v", e, cancelSummary)
	}
	result, e = session.CallTool(ctx, &mcp.CallToolParams{Name: "cancel_temporary_block", Arguments: map[string]any{"id": blockID, "simulation_id": cancelSummary.ID}})
	if e != nil || result.IsError {
		t.Fatalf("cancel failed: %v %s", e, temporaryToolError(result))
	}
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	after, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.50", "/products")
	if after.Code != 200 {
		t.Fatalf("cancelled MCP block still enforced: %d", after.Code)
	}
	if n := adminAuditCount(t, f.a, "temporary_block.cancelled"); n != 1 {
		t.Fatalf("cancelled audit rows = %d", n)
	}
}

func TestTemporaryBlockValidationAndMatcher(t *testing.T) {
	t.Parallel()
	valid := temporaryBlockInput{SiteID: 1, SourceCIDRs: []string{"203.0.113.0/24", "203.0.113.0/24"}, TTLSeconds: 60, Reason: "  live attack  "}
	normalized, e := normalizeTemporaryBlockInput(valid)
	if e != nil || len(normalized.SourceCIDRs) != 1 || normalized.SourceCIDRs[0] != "203.0.113.0/24" || normalized.Reason != "live attack" {
		t.Fatalf("normalize = %+v, %v", normalized, e)
	}
	hosts := temporaryBlockInput{SiteID: 1, SourceCIDRs: []string{"203.0.113.7", "2001:db8::7", "::ffff:203.0.113.8"}, TTLSeconds: 60, Reason: "single hosts"}
	normalizedHosts, e := normalizeTemporaryBlockInput(hosts)
	if e != nil || len(normalizedHosts.SourceCIDRs) != 3 || normalizedHosts.SourceCIDRs[0] != "203.0.113.7/32" || normalizedHosts.SourceCIDRs[1] != "2001:db8::7/128" || normalizedHosts.SourceCIDRs[2] != "203.0.113.8/32" {
		t.Fatalf("bare address normalize = %+v, %v", normalizedHosts, e)
	}
	for _, mutate := range []func(*temporaryBlockInput){
		func(v *temporaryBlockInput) { v.SiteID = 0 },
		func(v *temporaryBlockInput) { v.TTLSeconds = 59 },
		func(v *temporaryBlockInput) { v.TTLSeconds = 86401 },
		func(v *temporaryBlockInput) { v.Reason = "   " },
		func(v *temporaryBlockInput) { v.Reason = strings.Repeat("x", 501) },
		func(v *temporaryBlockInput) { v.SourceCIDRs = []string{"not-a-cidr"} },
		func(v *temporaryBlockInput) { v.SourceCIDRs = []string{"fe80::1%eth0"} },
		func(v *temporaryBlockInput) { v.SourceCIDRs = nil },
		func(v *temporaryBlockInput) { v.PathPrefix = "login" },
		func(v *temporaryBlockInput) { v.PathPrefix = "/" + strings.Repeat("x", 1024) },
		func(v *temporaryBlockInput) {
			v.SourceCIDRs = make([]string, 17)
			for i := range v.SourceCIDRs {
				v.SourceCIDRs[i] = fmt.Sprintf("198.51.100.%d", i)
			}
		},
	} {
		in := valid
		mutate(&in)
		if _, e := normalizeTemporaryBlockInput(in); e == nil {
			t.Fatalf("accepted invalid input: %+v", in)
		}
	}
	now := time.Now()
	block, e := compileTemporaryBlock(1, 1, []string{"203.0.113.0/24"}, "/./secret//path", now.Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	if matched, _ := block.matches(netip.MustParseAddr("203.0.113.9"), Fact{State: "present", Values: []string{"/secret/path/x"}}, now); !matched {
		t.Fatal("normalized path/cidr block did not match")
	}
	if matched, _ := block.matches(netip.MustParseAddr("198.51.100.9"), Fact{State: "present", Values: []string{"/secret/path/x"}}, now); matched {
		t.Fatal("other source matched")
	}
	if matched, _ := block.matches(netip.MustParseAddr("203.0.113.9"), Fact{State: "present", Values: []string{"/secret/path/x"}}, now.Add(2*time.Minute)); matched {
		t.Fatal("expired block matched")
	}
	if matched, unknown := block.matches(netip.MustParseAddr("203.0.113.9"), Fact{State: "unknown"}, now); matched || !unknown {
		t.Fatal("missing path evidence must be unknown, not a match")
	}
	hostBlock, e := compileTemporaryBlock(2, 1, []string{"203.0.113.7", "2001:db8::7"}, "/secret", now.Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	if matched, _ := hostBlock.matches(netip.MustParseAddr("203.0.113.7"), Fact{State: "present", Values: []string{"/secret/x"}}, now); !matched {
		t.Fatal("bare IPv4 address did not match its host")
	}
	if matched, _ := hostBlock.matches(netip.MustParseAddr("203.0.113.8"), Fact{State: "present", Values: []string{"/secret/x"}}, now); matched {
		t.Fatal("bare IPv4 host matched a neighbouring address")
	}
	if matched, _ := hostBlock.matches(netip.MustParseAddr("2001:db8::7"), Fact{State: "present", Values: []string{"/secret/x"}}, now); !matched {
		t.Fatal("bare IPv6 address did not match its host")
	}
}

func TestTemporaryBlockSnapshotCacheRestoresOverlay(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cfg := Config{Key: make([]byte, 32), KeyID: "primary", DatabaseURL: "postgres://temporary-cache-test"}
	a := &App{cfg: cfg}
	block, e := compileTemporaryBlock(7, 2, []string{"203.0.113.0/24"}, "/secret", now.Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	sealed, e := a.archiveSnapshot(&snapshot{version: 2, temporaryBlocks: map[int64][]compiledTemporaryBlock{2: {block}}}, now)
	if e != nil {
		t.Fatal(e)
	}
	restored, e := a.decodeSnapshot(sealed, now)
	if e != nil {
		t.Fatal(e)
	}
	blocks := restored.temporaryBlocks[2]
	if len(blocks) != 1 || blocks[0].ID != 7 || blocks[0].PathPrefix != "/secret" {
		t.Fatalf("cached overlay lost: %+v", blocks)
	}
	if matched, _ := blocks[0].matches(netip.MustParseAddr("203.0.113.9"), Fact{State: "present", Values: []string{"/secret/x"}}, now); !matched {
		t.Fatal("restored overlay does not match")
	}
}

func TestActivateRuleResponseReportsPolicyBoundEffect(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	boundRule := probeRule("path", "", "equals", "/.env")
	boundRule.Scope.SiteID = f.siteA
	boundID := mustID(t, f.api.call("POST", "/api/rules", boundRule, 200))
	var response map[string]any
	if e := json.Unmarshal(f.api.call("POST", fmt.Sprintf("/api/rules/%d/activate", boundID), map[string]any{"action": "block", "ttl_seconds": 300}, 200), &response); e != nil {
		t.Fatal(e)
	}
	if response["activated"] != true || response["in_effect"] != false || response["policy_bound"] != true || response["effective_source"] != "assigned_policy" || response["message"] == nil {
		t.Fatalf("policy-bound activation response misreports effect: %v", response)
	}
	freeSite := mustID(t, f.api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Standalone app", "hostnames": []string{"free.test"}, "upstream": f.upstream.URL, "enabled": true, "redirect_https": false}, 200))
	freeRule := probeRule("path", "", "equals", "/.env")
	freeRule.Scope.SiteID = freeSite
	freeID := mustID(t, f.api.call("POST", "/api/rules", freeRule, 200))
	var freeResponse map[string]any
	if e := json.Unmarshal(f.api.call("POST", fmt.Sprintf("/api/rules/%d/activate", freeID), map[string]any{"action": "block", "ttl_seconds": 300}, 200), &freeResponse); e != nil {
		t.Fatal(e)
	}
	if freeResponse["activated"] != true || freeResponse["in_effect"] != true || freeResponse["policy_bound"] != false || freeResponse["effective_source"] != "standalone_rule" {
		t.Fatalf("standalone activation response wrong: %v", freeResponse)
	}
}

// TestTemporaryBlockExplanationMatchesLiveTraffic proves the explanation and
// simulation layer answers a temporary block exactly as the live request path
// does: the matched client is blocked with the temporary_block layer at 403
// and another client is unaffected.
func TestTemporaryBlockExplanationMatchesLiveTraffic(t *testing.T) {
	t.Parallel()
	f := newExplainFixture(t)
	block, e := compileTemporaryBlock(3, 1, []string{"203.0.113.0/24"}, "", time.Now().Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	f.snapshot.temporaryBlocks = map[int64][]compiledTemporaryBlock{1: {block}}
	status, event := liveExplainProbe(t, f.app, "/allowed", "203.0.113.9")
	if status != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "temporary_block") {
		t.Fatalf("live temporary block: %d blocked=%v signals=%v", status, event.blocked, event.signals)
	}
	explained := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/allowed", ClientIP: "203.0.113.9"}})
	if explained.Decision != "block" || explained.Layer != "temporary_block" || explained.Status != http.StatusForbidden || !hasExplanationLayer(explained, "temporary_block", "block") {
		t.Fatalf("explanation temporary block: %+v", explained)
	}
	allowed, allowedEvent := liveExplainProbe(t, f.app, "/allowed", "198.51.100.5")
	if allowed != http.StatusOK || allowedEvent.blocked {
		t.Fatalf("live other client: %d blocked=%v", allowed, allowedEvent.blocked)
	}
	unblocked := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/allowed", ClientIP: "198.51.100.5"}})
	if unblocked.Decision != "allow" || hasExplanationLayer(unblocked, "temporary_block", "block") {
		t.Fatalf("explanation other client: %+v", unblocked)
	}
}
