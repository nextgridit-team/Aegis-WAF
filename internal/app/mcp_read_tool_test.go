package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type managementReadFixture struct {
	a      *App
	api    testAPI
	read   boundaryClient
	full   boundaryClient
	scoped boundaryClient
	readID int64
	siteA  int64
	siteB  int64
}

func managementReadKey(t *testing.T, api testAPI, base, extra map[string]any) (int64, string) {
	t.Helper()
	var key struct {
		ID     int64  `json:"id"`
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(api.call("POST", "/api/agent-keys", boundaryInput(base, extra), 201), &key); e != nil || key.Secret == "" {
		t.Fatalf("create agent key: %v %q", e, key.Secret)
	}
	return key.ID, key.Secret
}

func newManagementReadFixture(t *testing.T) managementReadFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	api := testAPI{t, client, srv.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "management read tool password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "management read tool password 123"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	peer := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Read tool peer", "value": "127.0.0.1"}, 200))
	siteA := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Read app", "hostnames": []string{"read-a.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Other read app", "hostnames": []string{"read-b.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}}
	readID, readSecret := managementReadKey(t, api, base, map[string]any{"name": "Read tool reader", "scopes": []string{"read"}})
	_, fullSecret := managementReadKey(t, api, base, map[string]any{"name": "Read tool full", "scopes": []string{"read", "evidence", "draft", "enforce", "configuration", "certificates", "agent_admin"}})
	_, scopedSecret := managementReadKey(t, api, base, map[string]any{"name": "Read tool scoped", "scopes": []string{"read"}, "application_scope": []int64{siteA}})
	return managementReadFixture{
		a:      a,
		api:    api,
		read:   boundaryKeySession(t, srv, readSecret),
		full:   boundaryKeySession(t, srv, fullSecret),
		scoped: boundaryKeySession(t, srv, scopedSecret),
		readID: readID,
		siteA:  siteA,
		siteB:  siteB,
	}
}

func TestAgentSkillMentionsManagementRead(t *testing.T) {
	files, e := agentSkillFiles()
	if e != nil {
		t.Fatal(e)
	}
	wanted := map[string]bool{
		"aegis-waf/SKILL.md":                  true,
		"aegis-waf/references/permissions.md": true,
		"aegis-waf/references/playbooks.md":   true,
	}
	for _, file := range files {
		if !wanted[file.Path] {
			continue
		}
		if !strings.Contains(file.Content, "management_read") {
			t.Fatalf("%s does not use management_read for reads", file.Path)
		}
		delete(wanted, file.Path)
	}
	if len(wanted) != 0 {
		t.Fatalf("missing bundled skill files: %v", wanted)
	}
}

func TestManagementReadToolHints(t *testing.T) {
	f := newManagementReadFixture(t)
	for name, session := range map[string]boundaryClient{"read": f.read, "full": f.full, "scoped": f.scoped} {
		tools, e := mcpListTools(session.session)
		if e != nil {
			t.Fatal(e)
		}
		byName := map[string]*mcp.Tool{}
		for _, tool := range tools.Tools {
			byName[tool.Name] = tool
		}
		readTool, ok := byName["management_read"]
		if !ok {
			t.Fatalf("%s key does not see management_read", name)
		}
		if readTool.Annotations == nil || !readTool.Annotations.ReadOnlyHint {
			t.Fatalf("%s key management_read ReadOnlyHint = %+v, want true", name, readTool.Annotations)
		}
		opTool, ok := byName["management_operation"]
		if !ok {
			t.Fatalf("%s key does not see management_operation", name)
		}
		if opTool.Annotations == nil || opTool.Annotations.ReadOnlyHint {
			t.Fatalf("%s key management_operation ReadOnlyHint = %+v, want false for changes", name, opTool.Annotations)
		}
		if opTool.Annotations.DestructiveHint != nil && !*opTool.Annotations.DestructiveHint {
			t.Fatalf("%s key management_operation DestructiveHint = false for a tool that can delete or replace configuration", name)
		}
	}
	if help := f.read.mustCall("list_management_operations", nil); !strings.Contains(help, "management_read") {
		t.Fatalf("list_management_operations does not mention management_read: %.300s", help)
	}
}

// GET /api/acme/directory looks like a read but makes an outbound HTTPS
// request to the caller's url parameter, so the read-only tool refuses it and
// it stays on management_operation, which asks for confirmation.
func TestManagementReadRefusesDirectoryLookup(t *testing.T) {
	f := newManagementReadFixture(t)
	ca := newTestCA(t)
	defer ca.server.Close()
	swapDefaultTransport(t, ca.server.Client().Transport)
	path := "/api/acme/directory?url=" + url.QueryEscape(ca.server.URL+"/directory")
	f.full.mustRefuse("management_read", map[string]any{"method": "GET", "path": path}, "management_operation")
	f.full.mustCall("management_operation", map[string]any{"method": "GET", "path": path})
	if help := f.full.mustCall("list_management_operations", nil); !strings.Contains(help, "GET /api/acme/directory") {
		t.Fatalf("list_management_operations no longer offers the directory lookup through management_operation: %.300s", help)
	}
}

func TestManagementReadToolPerformsGetOnly(t *testing.T) {
	f := newManagementReadFixture(t)
	got := f.read.mustCall("management_read", map[string]any{"method": "GET", "path": "/api/policies"})
	assertReadAuditRows := func(want int) {
		t.Helper()
		var count int
		if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE actor=$1 AND action='agent.management_called' AND resource='GET /api/policies'", fmt.Sprintf("agent-key:%d", f.readID)).Scan(&count); e != nil || count != want {
			t.Fatalf("management_read audit rows = %d, want %d (err %v)", count, want, e)
		}
	}
	assertReadAuditRows(1)
	legacy := f.read.mustCall("management_operation", map[string]any{"method": "GET", "path": "/api/policies"})
	assertReadAuditRows(2)
	if got != legacy {
		t.Fatalf("management_read body %.200q differs from management_operation GET body %.200q", got, legacy)
	}
	// Permissions and application boundaries match management_operation.
	f.read.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/access-logs"}, "unavailable or requires")
	f.full.mustCall("management_read", map[string]any{"method": "GET", "path": "/api/access-logs"})
	f.scoped.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/dashboard?site_id=%d", f.siteA)})
	f.scoped.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/dashboard?site_id=%d", f.siteB)}, "outside this key's application scope")
	f.scoped.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/sites"}, "outside this key's application scope", "operation is unavailable")
	// Every other method is refused, including case and whitespace variants,
	// and nothing reaches the mutating handler behind the route.
	var objectsBefore, versionBefore int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM address_objects").Scan(&objectsBefore); e != nil {
		t.Fatal(e)
	}
	if e := f.a.db.QueryRow(context.Background(), "SELECT version FROM config_version WHERE id").Scan(&versionBefore); e != nil {
		t.Fatal(e)
	}
	probeInput := map[string]any{"name": "Read tool forbidden write", "value": "192.0.2.1"}
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "get", "Get", "gET", " get", "GET ", "GET\t", "GET\n"} {
		text, isErr := f.full.call("management_read", map[string]any{"method": method, "path": "/api/address-objects", "input": probeInput})
		if !isErr || !strings.Contains(text, "GET") {
			t.Fatalf("management_read method %q: isErr=%v text=%.200s", method, isErr, text)
		}
	}
	if text, isErr := f.full.call("management_read", map[string]any{"path": "/api/address-objects", "input": probeInput}); !isErr || (!strings.Contains(text, "GET") && !strings.Contains(text, "method")) {
		t.Fatalf("management_read without method: isErr=%v text=%.200s", isErr, text)
	}
	var objectsAfter, versionAfter int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM address_objects").Scan(&objectsAfter); e != nil {
		t.Fatal(e)
	}
	if e := f.a.db.QueryRow(context.Background(), "SELECT version FROM config_version WHERE id").Scan(&versionAfter); e != nil {
		t.Fatal(e)
	}
	if objectsAfter != objectsBefore || versionAfter != versionBefore {
		t.Fatalf("refused management_read attempts changed configuration: objects %d->%d version %d->%d", objectsBefore, objectsAfter, versionBefore, versionAfter)
	}
}

// TestManagementReadShowsCertificateRenewalPlan proves the MCP read tool
// returns the planned renewal time and whether it came from the CA, the
// default window or a manual window.
func TestManagementReadShowsCertificateRenewalPlan(t *testing.T) {
	f := newManagementReadFixture(t)
	ctx := context.Background()
	var id int64
	if e := f.a.db.QueryRow(ctx, `INSERT INTO certificates(name,origin,domains,chain_pem,not_before,not_after,renew_before_days,ari_suggested_at) VALUES('MCP plan','acme','{mcp.test}','chain',now()-interval '40 days',now()+interval '50 days',14,now()+interval '5 days') RETURNING id`).Scan(&id); e != nil {
		t.Fatal(e)
	}
	body := f.read.mustCall("management_read", map[string]any{"method": "GET", "path": "/api/certificates"})
	var records []struct {
		ID     int64   `json:"id"`
		Due    *string `json:"renewal_due_at"`
		Source *string `json:"renewal_source"`
	}
	if e := json.Unmarshal([]byte(body), &records); e != nil {
		t.Fatalf("management_read response is not the certificate list: %v %.200s", e, body)
	}
	for _, record := range records {
		if record.ID != id {
			continue
		}
		if record.Due == nil || record.Source == nil || *record.Source != "ca" {
			t.Fatalf("MCP certificate renewal plan = %+v, want a CA-sourced renewal time", record)
		}
		return
	}
	t.Fatal("MCP certificate list omitted the inserted certificate")
}
