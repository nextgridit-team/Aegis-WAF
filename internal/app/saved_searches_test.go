package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Saved investigation searches: named filter sets over the existing
// access-log filters, private to the administrator or agent key that saved
// them. Applying one resolves to exactly the query the same filters produce
// when entered manually — the same parser validates both paths.

// The headline red case: on main there is no saved-search surface at all, so
// every call below fails before the lifecycle can run.
func TestSavedSearchLifecycle(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	site := investigationSite(t, c, "Saved search", "saved.example.com")
	base := time.Now().Add(-time.Hour).UTC()
	if e := a.storeAccessBatch(context.Background(), []accessEvent{
		{at: base, site: site, method: "POST", status: 403, duration: 4, peer: "198.51.100.7", blocked: true, responseSource: "waf", host: "saved.example.com", requestID: "saved-1", pathClass: "/login", policyID: 5, policyName: "P", results: []RuleResult{{RuleID: 942100, Action: "block", Result: "matched"}}},
		{at: base.Add(time.Second), site: site, method: "GET", status: 200, duration: 5, peer: "198.51.100.8", blocked: false, responseSource: "upstream", host: "saved.example.com", requestID: "saved-2", pathClass: "/health"},
	}); e != nil {
		t.Fatal(e)
	}
	created := c.call("POST", "/api/saved-searches", map[string]any{"name": "Blocked requests", "filters": map[string]any{"site_id": site, "blocked": true}}, 201)
	var saved savedSearchView
	if e := json.Unmarshal(created, &saved); e != nil || saved.ID == 0 {
		t.Fatalf("create response wrong: %v (%s)", e, created)
	}
	if saved.Name != "Blocked requests" || saved.Filters["site_id"] != itoa(site) || saved.Filters["blocked"] != "true" {
		t.Fatalf("create did not round-trip the filter set: %s", created)
	}
	// Duplicate names (case-insensitive) are rejected rather than shadowed.
	c.call("POST", "/api/saved-searches", map[string]any{"name": "blocked REQUESTS", "filters": map[string]any{}}, 409)
	// Listing shows the saved set with its filters.
	var listed []savedSearchView
	mustDecode(t, c.call("GET", "/api/saved-searches", nil, 200), &listed)
	if len(listed) != 1 || listed[0].ID != saved.ID || listed[0].Filters["blocked"] != "true" {
		t.Fatalf("list response wrong: %+v", listed)
	}
	// Applying resolves the stored filter set into the exact query the manual
	// path would send; the rows are identical to entering them by hand.
	body := c.call("GET", fmt.Sprintf("/api/saved-searches/%d/apply", saved.ID), nil, 200)
	var applied struct {
		ID      int64             `json:"id"`
		Name    string            `json:"name"`
		Filters map[string]string `json:"filters"`
		Query   string            `json:"query"`
	}
	if e := json.Unmarshal(body, &applied); e != nil {
		t.Fatalf("apply response not JSON: %v (%s)", e, body)
	}
	if strings.Contains(string(body), "rows") {
		t.Fatalf("apply must resolve filters, not return traffic rows: %s", body)
	}
	if applied.ID != saved.ID || applied.Filters["site_id"] != itoa(site) {
		t.Fatalf("apply returned the wrong search: %s", body)
	}
	if applied.Query != "blocked=true&site_id="+itoa(site) {
		t.Fatalf("apply returned wrong query: %q", applied.Query)
	}
	manual := decodeAccessRows(t, c.call("GET", "/api/access-logs?site_id="+itoa(site)+"&blocked=true", nil, 200))
	resolved := decodeAccessRows(t, c.call("GET", "/api/access-logs?"+applied.Query, nil, 200))
	if fmt.Sprint(manual) != fmt.Sprint(resolved) {
		t.Fatalf("applied search rows differ from manual entry:\nmanual:   %v\nresolved: %v", manual, resolved)
	}
	if len(resolved) != 1 || resolved[0]["request_id"] != "saved-1" {
		t.Fatalf("applied search returned wrong rows: %v", resolved)
	}
	// Apply takes no query parameters of its own.
	c.call("GET", fmt.Sprintf("/api/saved-searches/%d/apply?limit=5", saved.ID), nil, 400)
	// Rename, then the list shows the new name.
	c.call("PUT", fmt.Sprintf("/api/saved-searches/%d", saved.ID), map[string]string{"name": "Blocked on saved"}, 200)
	mustDecode(t, c.call("GET", "/api/saved-searches", nil, 200), &listed)
	if len(listed) != 1 || listed[0].Name != "Blocked on saved" {
		t.Fatalf("rename not visible in list: %+v", listed)
	}
	// Delete, then every owner-scoped route reports not found.
	c.call("DELETE", fmt.Sprintf("/api/saved-searches/%d", saved.ID), nil, 200)
	c.call("GET", fmt.Sprintf("/api/saved-searches/%d/apply", saved.ID), nil, 404)
	c.call("PUT", fmt.Sprintf("/api/saved-searches/%d", saved.ID), map[string]string{"name": "Gone"}, 404)
	c.call("DELETE", fmt.Sprintf("/api/saved-searches/%d", saved.ID), nil, 404)
	// All three mutations are audited.
	for _, action := range []string{"saved_search.created", "saved_search.renamed", "saved_search.deleted"} {
		var n int
		if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action=$1", action).Scan(&n); e != nil || n == 0 {
			t.Fatalf("audit action %s: %v (rows %d)", action, e, n)
		}
	}
}

// A saved search can only store keys and values the listing route itself
// accepts: unknown keys (including pagination) and malformed values are
// rejected at save time, with names and counts bounded.
func TestSavedSearchValidation(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	for _, filters := range []map[string]any{
		{"mystery": "1"},
		{"limit": "50"},
		{"cursor": "abc"},
		{"format": "csv"},
	} {
		body := c.call("POST", "/api/saved-searches", map[string]any{"name": "Bad", "filters": filters}, 400)
		if !strings.Contains(strings.ToLower(string(body)), "filter") {
			t.Fatalf("unknown filter rejection must name the filter: %s", body)
		}
	}
	for _, filters := range []map[string]any{
		{"client_ip": "not-an-ip"},
		{"client_ip": "198.51.100.0/99"},
		{"from": "banana"},
		{"to": "banana"},
		{"site_id": -1},
		{"status": 999},
		{"rule_id": "abc"},
		{"policy_id": "abc"},
		{"host": []any{"a.example.com"}},
		{"site_id": 2.5},
	} {
		c.call("POST", "/api/saved-searches", map[string]any{"name": "Bad values", "filters": filters}, 400)
	}
	// Names are trimmed and bounded; a missing filter object is rejected.
	c.call("POST", "/api/saved-searches", map[string]any{"name": "", "filters": map[string]any{}}, 400)
	c.call("POST", "/api/saved-searches", map[string]any{"name": "   ", "filters": map[string]any{}}, 400)
	c.call("POST", "/api/saved-searches", map[string]any{"name": strings.Repeat("x", 121), "filters": map[string]any{}}, 400)
	c.call("POST", "/api/saved-searches", map[string]any{"name": "No filters"}, 400)
	// Unknown top-level keys are rejected.
	c.call("POST", "/api/saved-searches", map[string]any{"name": "X", "filters": map[string]any{}, "extra": true}, 400)
	// NUL bytes are rejected at save time with a 400 naming the field. They
	// cannot be stored — Postgres rejects NUL in text and jsonb — and
	// before this rejection existed they surfaced as a misleading 503.
	if body := c.call("POST", "/api/saved-searches", map[string]any{"name": "a\x00b", "filters": map[string]any{}}, 400); !strings.Contains(strings.ToLower(string(body)), "nul") {
		t.Fatalf("NUL in a name must be rejected in so many words: %s", body)
	}
	for key, value := range map[string]string{
		"host": "a\x00b.example.com", "request_id": "a\x00b", "path_class": "/a\x00b",
		"client_ip": "198.51.100.0\x00", "from": "2026-01-01T00:00:00\x00", "to": "2026-01-01T00:00:00\x00",
	} {
		body := c.call("POST", "/api/saved-searches", map[string]any{"name": "NUL in " + key, "filters": map[string]any{key: value}}, 400)
		if !strings.Contains(strings.ToLower(string(body)), "nul") {
			t.Fatalf("NUL in %s must be rejected in so many words: %s", key, body)
		}
	}
	// Boundary values are accepted: a 120-byte name and every filter key.
	base := time.Now().Add(-time.Hour).UTC()
	full := map[string]any{
		"from": base.Format(time.RFC3339Nano), "to": base.Add(time.Hour).Format(time.RFC3339Nano),
		"site_id": 1, "client_ip": "198.51.100.0/24", "blocked": false, "status": 403,
		"rule_id": 942100, "request_id": "abc", "host": "a.example.com", "policy_id": 5, "path_class": "/login",
	}
	mustID(t, c.call("POST", "/api/saved-searches", map[string]any{"name": strings.Repeat("y", 120), "filters": full}, 201))
	// An empty filter set is the unfiltered view.
	c.call("POST", "/api/saved-searches", map[string]any{"name": "Everything", "filters": map[string]any{}}, 201)

	// The schema backs the API's duplicate detection: case-variant names
	// cannot coexist even when written directly, so the unique constraint
	// is case-insensitive like the 409 the API returns.
	c.call("POST", "/api/saved-searches", map[string]any{"name": "Case twin", "filters": map[string]any{}}, 201)
	_, e := a.db.Exec(context.Background(), "INSERT INTO saved_searches(owner,name,filters) SELECT owner,'case twin','{}'::jsonb FROM saved_searches WHERE name='Case twin' LIMIT 1")
	var pgErr *pgconn.PgError
	if !errors.As(e, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("case-variant duplicate must violate the schema constraint: %v", e)
	}
}

// The count of saved searches is bounded per owner, and owners never see or
// touch each other's sets.
func TestSavedSearchCountAndOwnership(t *testing.T) {
	t.Parallel()
	_, c := investigationReplica(t)
	for n := 0; n < 50; n++ {
		c.call("POST", "/api/saved-searches", map[string]any{"name": fmt.Sprintf("Search %02d", n), "filters": map[string]any{"status": 403}}, 201)
	}
	body := c.call("POST", "/api/saved-searches", map[string]any{"name": "One too many", "filters": map[string]any{}}, 400)
	if !strings.Contains(string(body), "limit") {
		t.Fatalf("over-cap save must explain the limit: %s", body)
	}
	// A second administrator owns a separate, empty space.
	c.call("POST", "/api/administrators", map[string]string{"username": "investigator2", "password": "second investigator long password", "role": "operator"}, 201)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	c2 := &testAPI{t, &http.Client{Jar: jar, Timeout: 20 * time.Second}, c.base, ""}
	var login map[string]string
	mustDecode(t, c2.call("POST", "/api/login", map[string]string{"username": "investigator2", "password": "second investigator long password"}, 200), &login)
	c2.csrf = login["csrf"]
	var listed []savedSearchView
	mustDecode(t, c2.call("GET", "/api/saved-searches", nil, 200), &listed)
	if len(listed) != 0 {
		t.Fatalf("second administrator must start with an empty list: %+v", listed)
	}
	theirs := mustID(t, c2.call("POST", "/api/saved-searches", map[string]any{"name": "Theirs", "filters": map[string]any{"status": 200}}, 201))
	// The first administrator cannot see, apply, rename or delete it.
	c.call("GET", fmt.Sprintf("/api/saved-searches/%d/apply", theirs), nil, 404)
	c.call("PUT", fmt.Sprintf("/api/saved-searches/%d", theirs), map[string]string{"name": "Stolen"}, 404)
	c.call("DELETE", fmt.Sprintf("/api/saved-searches/%d", theirs), nil, 404)
	mustDecode(t, c.call("GET", "/api/saved-searches", nil, 200), &listed)
	if len(listed) != 50 {
		t.Fatalf("cross-owner search became visible: %+v", listed)
	}
}

// Read-only administrators can list and apply saved searches but cannot
// create, rename or delete them — the same split the agent scopes enforce.
func TestSavedSearchReadOnlyRole(t *testing.T) {
	t.Parallel()
	_, c := investigationReplica(t)
	c.call("POST", "/api/administrators", map[string]string{"username": "watcher", "password": "read only watcher long password", "role": "read_only"}, 201)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	ro := &testAPI{t, &http.Client{Jar: jar, Timeout: 20 * time.Second}, c.base, ""}
	var login map[string]string
	mustDecode(t, ro.call("POST", "/api/login", map[string]string{"username": "watcher", "password": "read only watcher long password"}, 200), &login)
	ro.csrf = login["csrf"]
	id := mustID(t, c.call("POST", "/api/saved-searches", map[string]any{"name": "Owner only", "filters": map[string]any{"blocked": true}}, 201))
	ro.call("GET", "/api/saved-searches", nil, 200)
	ro.call("GET", fmt.Sprintf("/api/saved-searches/%d/apply", id), nil, 404)
	ro.call("POST", "/api/saved-searches", map[string]any{"name": "Nope", "filters": map[string]any{}}, 403)
	ro.call("PUT", fmt.Sprintf("/api/saved-searches/%d", id), map[string]string{"name": "Nope"}, 403)
	ro.call("DELETE", fmt.Sprintf("/api/saved-searches/%d", id), nil, 403)
}

// A read-only agent key can list and apply saved searches but never create,
// rename or delete them; a configuration-scoped key owns its own set, and
// keys never see each other's searches.
func TestSavedSearchAgentScopes(t *testing.T) {
	t.Parallel()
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
	c := &testAPI{t, client, srv.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "saved search scope long password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	mustDecode(t, c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "saved search scope long password"}, 200), &login)
	c.csrf = login["csrf"]
	obj := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Saved search peer", "value": "127.0.0.1"}, 200))
	mkkey := func(name string, scopes []string) string {
		var key struct {
			Secret string `json:"api_key"`
		}
		mustDecode(t, c.call("POST", "/api/agent-keys", map[string]any{"name": name, "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": scopes}, 201), &key)
		if key.Secret == "" {
			t.Fatalf("missing one-time key for %s", name)
		}
		return key.Secret
	}
	readerKey := mkkey("Saved search reader", []string{"read"})
	managerKey := mkkey("Saved search manager", []string{"read", "configuration"})
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	connect := func(secret string) *mcp.ClientSession {
		t.Helper()
		connectCtx, cancelConnect := mcpCallContext()
		defer cancelConnect()
		mc := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1"}, nil)
		session, e := mc.Connect(connectCtx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{srv.Client().Transport, secret}}}, nil)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { session.Close() })
		return session
	}
	call := func(session *mcp.ClientSession, name string, args map[string]any) (string, bool) {
		t.Helper()
		result, e := mcpCallTool(session, &mcp.CallToolParams{Name: name, Arguments: args})
		if e != nil {
			t.Fatalf("%s failed: %v", name, e)
		}
		text, ok := result.Content[0].(*mcp.TextContent)
		if !ok || text == nil {
			t.Fatalf("%s returned no text", name)
		}
		return text.Text, result.IsError
	}
	// The catalogue carries the saved-search surface with the right scopes.
	for _, op := range agentOperations() {
		switch op.Pattern {
		case "GET /api/saved-searches", "GET /api/saved-searches/{id}/apply":
			if op.Scope != "read" {
				t.Fatalf("%s has scope %s, want read", op.Pattern, op.Scope)
			}
		case "POST /api/saved-searches", "PUT /api/saved-searches/{id}", "DELETE /api/saved-searches/{id}":
			if op.Scope != "configuration" {
				t.Fatalf("%s has scope %s, want configuration", op.Pattern, op.Scope)
			}
		}
	}
	reader := connect(readerKey)
	// The read-only key lists (empty: its own space) but cannot create.
	if text, isErr := call(reader, "management_operation", map[string]any{"method": "GET", "path": "/api/saved-searches"}); isErr || strings.TrimSpace(text) != "[]" {
		t.Fatalf("read-only key list: isErr=%v body=%s", isErr, text)
	}
	if _, isErr := call(reader, "management_operation", map[string]any{"method": "POST", "path": "/api/saved-searches", "input": map[string]any{"name": "Reader's view", "filters": map[string]any{"status": 403}}}); !isErr {
		t.Fatal("read-only key created a saved search")
	}
	// A configuration-scoped key owns and manages its searches end to end.
	manager := connect(managerKey)
	created, isErr := call(manager, "management_operation", map[string]any{"method": "POST", "path": "/api/saved-searches", "input": map[string]any{"name": "Agent view", "filters": map[string]any{"blocked": true, "status": 403}}})
	if isErr {
		t.Fatalf("configuration key create failed: %s", created)
	}
	var saved savedSearchView
	if e := json.Unmarshal([]byte(created), &saved); e != nil || saved.ID == 0 {
		t.Fatalf("create response not JSON with id: %v (%s)", e, created)
	}
	if saved.Filters["blocked"] != "true" || saved.Filters["status"] != "403" {
		t.Fatalf("agent-saved filters wrong: %s", created)
	}
	applied, isErr := call(manager, "management_operation", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/saved-searches/%d/apply", saved.ID)})
	if isErr || !strings.Contains(applied, "blocked=true") || !strings.Contains(applied, "query") {
		t.Fatalf("agent apply failed: isErr=%v body=%s", isErr, applied)
	}
	if strings.Contains(applied, "rows") {
		t.Fatalf("agent apply must resolve filters, not rows: %s", applied)
	}
	if _, isErr = call(manager, "management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/saved-searches/%d", saved.ID), "input": map[string]any{"name": "Agent view renamed"}}); isErr {
		t.Fatal("agent rename failed")
	}
	listed, isErr := call(manager, "management_operation", map[string]any{"method": "GET", "path": "/api/saved-searches"})
	if isErr || !strings.Contains(listed, "Agent view renamed") {
		t.Fatalf("agent list after rename: isErr=%v body=%s", isErr, listed)
	}
	if _, isErr = call(manager, "management_operation", map[string]any{"method": "DELETE", "path": fmt.Sprintf("/api/saved-searches/%d", saved.ID)}); isErr {
		t.Fatal("agent delete failed")
	}
	// The read-only key never saw the manager's searches, and cannot touch them.
	if text, isErr := call(reader, "management_operation", map[string]any{"method": "GET", "path": "/api/saved-searches"}); isErr || strings.Contains(text, "Agent view") {
		t.Fatalf("read-only key saw another key's searches: %s", text)
	}
	if _, isErr := call(reader, "management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/saved-searches/%d", saved.ID), "input": map[string]any{"name": "Nope"}}); !isErr {
		t.Fatal("read-only key renamed a saved search")
	}
	if _, isErr := call(reader, "management_operation", map[string]any{"method": "DELETE", "path": fmt.Sprintf("/api/saved-searches/%d", saved.ID)}); !isErr {
		t.Fatal("read-only key deleted a saved search")
	}
}
