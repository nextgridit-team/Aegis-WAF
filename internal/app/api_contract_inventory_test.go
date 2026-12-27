package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Observed-traffic inventory tests (API contract stage 1, #593): first seen,
// last seen and request count per endpoint, declared or undeclared, preserved
// across contract re-imports, bounded per application, and visible only to
// keys scoped to the application.

func TestContractObserveRequestEndpointIdentity(t *testing.T) {
	t.Parallel()
	validator := contractCompileDoc(t, map[string]any{
		"openapi": "3.1.0",
		"paths": map[string]any{
			"/pets":         map[string]any{"get": map[string]any{}},
			"/pets/{petId}": map[string]any{"get": map[string]any{}},
		},
	})
	cases := []struct {
		name, method, target, wantMethod, wantPath string
		wantDeclared                               bool
	}{
		{"declared literal", "GET", "/pets", "GET", "/pets", true},
		{"declared template", "GET", "/pets/42", "GET", "/pets/{petId}", true},
		{"undeclared method keeps template", "DELETE", "/pets/42", "DELETE", "/pets/{petId}", false},
		{"undeclared path keeps observed path", "GET", "/internal/keys", "GET", "/internal/keys", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), c.method, "http://api.example.test"+c.target, nil)
			got := validator.observeRequest(r)
			if got.Method != c.wantMethod || got.Path != c.wantPath || got.Declared != c.wantDeclared {
				t.Fatalf("observeRequest = %s %s declared=%v, want %s %s declared=%v",
					got.Method, got.Path, got.Declared, c.wantMethod, c.wantPath, c.wantDeclared)
			}
			if len(got.Violations) == 0 && !c.wantDeclared {
				t.Fatalf("undeclared endpoint recorded no violation: %+v", got)
			}
		})
	}
	// The bounded observed path is cleaned and length-capped.
	long := "/scan/" + strings.Repeat("x", 2048)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "http://api.example.test"+long, nil)
	got := validator.observeRequest(r)
	if got.Declared || len(got.Path) > contractValidatePathBytes || !strings.HasPrefix(got.Path, "/scan/") {
		t.Fatalf("long undeclared path not bounded: declared=%v len=%d path=%q", got.Declared, len(got.Path), got.Path)
	}
	// The bounded observed method is cleaned and length-capped the same way.
	longMethod := strings.Repeat("0123456789abcdef", 256)
	r = httptest.NewRequestWithContext(t.Context(), longMethod, "http://api.example.test/pets/42", nil)
	got = validator.observeRequest(r)
	if got.Declared || len(got.Method) != contractValidateMethodBytes || len(got.Method) > 0 && got.Method != strings.ToUpper(longMethod)[:contractValidateMethodBytes] || got.Path != "/pets/{petId}" {
		t.Fatalf("long undeclared method not bounded: declared=%v len=%d method=%q path=%q", got.Declared, len(got.Method), got.Method, got.Path)
	}
}

func TestAPIContractObservedInventoryOversizedMethod(t *testing.T) {
	t.Parallel()
	a, owner, site, received := contractValidationFixture(t)
	contractImport(t, owner, site, contractSpecDocument(t))
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	method := strings.Repeat("0123456789abcdef", 256)
	bounded := strings.ToUpper(method)[:contractValidateMethodBytes]
	for _, target := range []string{"/users", "/internal/keys"} {
		event := inventoryProbe(t, a, contractProbeRequest{method: method, target: target})
		<-received
		if len(event.contractMethod) > contractValidateMethodBytes {
			t.Fatalf("observed method not bounded: len=%d", len(event.contractMethod))
		}
		if e := a.storeAccessBatch(t.Context(), []accessEvent{event}); e != nil {
			t.Fatalf("store access batch for oversized method %s: %v", target, e)
		}
	}
	endpoints := readContractInventory(t, owner, site)
	for _, path := range []string{"/users", "/internal/keys"} {
		entry := findInventoryEndpoint(t, endpoints, bounded, path)
		if entry.Declared || entry.RequestCount != 1 {
			t.Fatalf("bounded observed endpoint %s %s wrong: %+v", bounded, path, entry)
		}
	}
}

func inventoryProbe(t *testing.T, a *App, probe contractProbeRequest) accessEvent {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), probe.method, "http://contract.test"+probe.target, strings.NewReader(probe.body))
	if probe.body == "" {
		r.Body = nil
		r.ContentLength = 0
	}
	r.RemoteAddr = "198.51.100.20:3000"
	for key, value := range probe.headers {
		r.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("probe %s %s status %d", probe.method, probe.target, w.Code)
	}
	select {
	case event := <-a.access:
		return event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
	}
	return accessEvent{}
}

func readContractInventory(t *testing.T, c testAPI, site int64) []contractInventoryEndpoint {
	t.Helper()
	var response struct {
		Endpoints []contractInventoryEndpoint `json:"endpoints"`
	}
	contractDecode(t, c.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/endpoints", site), nil, 200), &response)
	return response.Endpoints
}

func findInventoryEndpoint(t *testing.T, endpoints []contractInventoryEndpoint, method, path string) contractInventoryEndpoint {
	t.Helper()
	for _, endpoint := range endpoints {
		if endpoint.Method == method && endpoint.Path == path {
			return endpoint
		}
	}
	t.Fatalf("inventory has no %s %s: %+v", method, path, endpoints)
	return contractInventoryEndpoint{}
}

func TestAPIContractObservedInventoryEndToEnd(t *testing.T) {
	t.Parallel()
	a, owner, site, received := contractValidationFixture(t)
	contractImport(t, owner, site, contractSpecDocument(t))
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	headers := map[string]string{"X-Request-ID": uuid}
	probes := []contractProbeRequest{
		{method: "GET", target: "/users?role=admin&limit=25", headers: headers},
		{method: "GET", target: "/users?role=admin&limit=25", headers: headers},
		{method: "GET", target: "/users?role=superuser", headers: nil},
		{method: "POST", target: "/users", body: `{"email":"ada@example.com","name":"Ada Lovelace"}`, headers: map[string]string{"Content-Type": "application/json", "X-Request-ID": uuid}},
		{method: "DELETE", target: "/users/42", headers: headers},
		{method: "GET", target: "/internal/keys"},
		{method: "GET", target: "/internal/keys"},
	}
	events := make([]accessEvent, 0, len(probes))
	for _, probe := range probes {
		events = append(events, inventoryProbe(t, a, probe))
		<-received
	}
	if e := a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}

	endpoints := readContractInventory(t, owner, site)
	users := findInventoryEndpoint(t, endpoints, "GET", "/users")
	if !users.Declared || users.RequestCount != 3 || users.FirstSeen == nil || users.LastSeen == nil || users.FirstSeen.After(*users.LastSeen) {
		t.Fatalf("declared GET /users stats wrong: %+v", users)
	}
	if created := findInventoryEndpoint(t, endpoints, "POST", "/users"); !created.Declared || created.RequestCount != 1 {
		t.Fatalf("declared POST /users stats wrong: %+v", created)
	}
	unseen := findInventoryEndpoint(t, endpoints, "GET", "/search")
	if !unseen.Declared || unseen.RequestCount != 0 || unseen.FirstSeen != nil || unseen.LastSeen != nil {
		t.Fatalf("unseen declared endpoint wrong: %+v", unseen)
	}
	if method := findInventoryEndpoint(t, endpoints, "DELETE", "/users/{userId}"); method.Declared || method.RequestCount != 1 {
		t.Fatalf("undeclared method stats wrong: %+v", method)
	}
	undeclared := findInventoryEndpoint(t, endpoints, "GET", "/internal/keys")
	if undeclared.Declared || undeclared.RequestCount != 2 || undeclared.FirstSeen == nil || undeclared.LastSeen == nil {
		t.Fatalf("undeclared path stats wrong: %+v", undeclared)
	}
	firstSeen, lastSeen := *undeclared.FirstSeen, *undeclared.LastSeen

	// A further request increments the count and keeps first seen unchanged.
	events = events[:0]
	events = append(events, inventoryProbe(t, a, contractProbeRequest{method: "GET", target: "/internal/keys"}))
	<-received
	if e := a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	endpoints = readContractInventory(t, owner, site)
	undeclared = findInventoryEndpoint(t, endpoints, "GET", "/internal/keys")
	if undeclared.RequestCount != 3 || !undeclared.FirstSeen.Equal(firstSeen) || undeclared.LastSeen.Before(lastSeen) {
		t.Fatalf("repeat observation wrong: count=%d first=%v last=%v (was %v..%v)",
			undeclared.RequestCount, undeclared.FirstSeen, undeclared.LastSeen, firstSeen, lastSeen)
	}

	// A re-import preserves statistics and reclassifies stored rows against
	// the new inventory: /users GET stays declared, /users POST becomes
	// undeclared with its count kept, and a new endpoint starts unseen.
	replacement := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{
			"/users":  map[string]any{"get": map[string]any{"responses": map[string]any{}}},
			"/v2/new": map[string]any{"get": map[string]any{}},
		},
	}
	contractImport(t, owner, site, replacement)
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	endpoints = readContractInventory(t, owner, site)
	if kept := findInventoryEndpoint(t, endpoints, "GET", "/users"); !kept.Declared || kept.RequestCount != 3 {
		t.Fatalf("statistics lost across re-import: %+v", kept)
	}
	if reclassified := findInventoryEndpoint(t, endpoints, "POST", "/users"); reclassified.Declared || reclassified.RequestCount != 1 {
		t.Fatalf("re-import did not reclassify POST /users: %+v", reclassified)
	}
	if added := findInventoryEndpoint(t, endpoints, "GET", "/v2/new"); !added.Declared || added.RequestCount != 0 || added.FirstSeen != nil {
		t.Fatalf("new endpoint stats wrong: %+v", added)
	}
	if kept := findInventoryEndpoint(t, endpoints, "GET", "/internal/keys"); kept.Declared || kept.RequestCount != 3 {
		t.Fatalf("undeclared statistics lost across re-import: %+v", kept)
	}
}

func TestAPIContractObservedInventoryUndeclaredLimit(t *testing.T) {
	t.Parallel()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	site := contractSite(t, owner, "Inventory limit app")
	doc := map[string]any{"openapi": "3.0.3", "paths": map[string]any{"/known": map[string]any{"get": map[string]any{}}}}
	contractImport(t, owner, site, doc)

	base := time.Now().UTC()
	extra := 8
	batch := make([]accessEvent, 0, contractUndeclaredTrafficLimit+extra+1)
	batch = append(batch, accessEvent{
		at: base, site: site, method: "GET", status: http.StatusOK, peer: "198.51.100.20", requestID: "limit-known",
		host: "inventory-limit-app.test", siteName: "Inventory limit app", pathClass: "/known",
		contractMethod: "GET", contractPath: "/known", contractDeclared: true,
	})
	for i := 0; i < contractUndeclaredTrafficLimit+extra; i++ {
		batch = append(batch, accessEvent{
			at: base.Add(time.Duration(i+1) * time.Millisecond), site: site, method: "GET", status: http.StatusOK,
			peer: "198.51.100.20", requestID: fmt.Sprintf("limit-scan-%d", i), host: "inventory-limit-app.test",
			siteName: "Inventory limit app", pathClass: "/scan", contractMethod: "GET",
			contractPath: fmt.Sprintf("/scan/%d", i), contractDeclared: false,
		})
	}
	if e := a.storeAccessBatch(t.Context(), batch); e != nil {
		t.Fatal(e)
	}
	var undeclared int
	if e := a.db.QueryRow(t.Context(), "SELECT count(*) FROM api_endpoint_traffic WHERE site_id=$1 AND NOT declared", site).Scan(&undeclared); e != nil {
		t.Fatal(e)
	}
	if undeclared != contractUndeclaredTrafficLimit {
		t.Fatalf("undeclared traffic rows = %d, want cap %d", undeclared, contractUndeclaredTrafficLimit)
	}
	endpoints := readContractInventory(t, owner, site)
	if known := findInventoryEndpoint(t, endpoints, "GET", "/known"); !known.Declared || known.RequestCount != 1 {
		t.Fatalf("declared row evicted or miscounted: %+v", known)
	}
	newest := fmt.Sprintf("/scan/%d", contractUndeclaredTrafficLimit+extra-1)
	if got := findInventoryEndpoint(t, endpoints, "GET", newest); got.Declared || got.RequestCount != 1 {
		t.Fatalf("newest undeclared endpoint missing: %+v", got)
	}
	for _, endpoint := range endpoints {
		if endpoint.Path == "/scan/0" {
			t.Fatalf("oldest undeclared endpoint survived the cap: %+v", endpoint)
		}
	}
}

func TestAPIContractInventoryScopedVisibility(t *testing.T) {
	t.Parallel()
	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	siteA := contractSite(t, owner, "Inventory in scope")
	siteB := contractSite(t, owner, "Inventory out of scope")
	doc := map[string]any{"openapi": "3.0.3", "paths": map[string]any{"/scoped": map[string]any{"get": map[string]any{}}}}
	contractImport(t, owner, siteA, doc)
	contractImport(t, owner, siteB, doc)

	owner.call("POST", "/api/administrators", map[string]any{"username": "scoped", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteA}}, 201)
	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "scoped", adminOperatorPW))
	if endpoints := readContractInventory(t, scoped, siteA); len(endpoints) != 1 || endpoints[0].Path != "/scoped" {
		t.Fatalf("scoped administrator inventory = %+v", endpoints)
	}
	scoped.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/endpoints", siteB), nil, 403)

	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	object := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Inventory key", "value": "127.0.0.1"}, 200))
	base := map[string]any{"name": "Inventory key", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}}
	secret := boundaryKey(t, owner, boundaryInput(base, map[string]any{"scopes": []string{"read"}, "application_scope": []int64{siteA}}))
	bc := boundaryKeySession(t, s, secret)
	body := bc.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/sites/%d/api-contract/endpoints", siteA)})
	var response struct {
		Endpoints []contractInventoryEndpoint `json:"endpoints"`
	}
	if e := json.Unmarshal([]byte(body), &response); e != nil || len(response.Endpoints) != 1 || response.Endpoints[0].Path != "/scoped" {
		t.Fatalf("scoped key inventory = %s (%v)", body, e)
	}
	if text, isErr := bc.call("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/sites/%d/api-contract/endpoints", siteB)}); !isErr || !strings.Contains(text, "scope") {
		t.Fatalf("scoped key read another application's inventory: %q", text)
	}
}
