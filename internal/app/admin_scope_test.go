package app

import (
	"encoding/json"
	"fmt"
	"testing"
)

// Per-application administrator authority scoping (#142). An administrator
// record carries an application scope: "all" — the default, and the behavior
// every existing administrator keeps — or an explicit set of application ids.
// A scoped administrator may only touch those applications; every
// workspace-wide authority and every unfiltered collection read is denied
// with 403 by the wrap middleware, before any handler runs. Self-service
// (password, MFA, sessions) stays available to every administrator.
//
// These tests are written red-first: on the pre-fix tree a scoped
// administrator cannot even be created (application_scope is rejected as an
// unknown field), and the out-of-scope probes they pin to 403 would succeed.

// adminScopeCSRF extracts the csrf token from a login response, failing the
// test when the response carries none.
func adminScopeCSRF(t *testing.T, login map[string]any) string {
	t.Helper()
	csrf, ok := login["csrf"].(string)
	if !ok {
		t.Fatalf("login response missing csrf: %v", login)
	}
	return csrf
}

// adminScopeID returns the id of the named administrator in a listing.
func adminScopeID(t *testing.T, rows []map[string]any, username string) int64 {
	t.Helper()
	for _, row := range rows {
		name, ok := row["username"].(string)
		if !ok {
			t.Fatalf("administrator row missing username: %v", row)
		}
		if name != username {
			continue
		}
		id, ok := row["id"].(float64)
		if !ok {
			t.Fatalf("administrator row missing id: %v", row)
		}
		return int64(id)
	}
	t.Fatalf("administrator %q not found in listing", username)
	return 0
}

func TestAdministratorApplicationScope(t *testing.T) {
	t.Parallel()
	cfg, a, s := adminFixture(t)
	_ = cfg
	_ = a

	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))

	// Two applications to scope between.
	siteA := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Scoped app", "hostnames": []string{"scoped.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Other app", "hostnames": []string{"other.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))

	// Creation validates the scope: unknown application ids are rejected.
	owner.call("POST", "/api/administrators", map[string]any{"username": "ghost-scoped", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteB + 1000}}, 400)
	owner.call("POST", "/api/administrators", map[string]any{"username": "empty-scoped", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{}}, 400)

	// A scoped administrator is created with an explicit application set.
	owner.call("POST", "/api/administrators", map[string]any{"username": "scoped", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteA}}, 201)
	// Unscoped creation is unchanged, and the default scope is "all".
	owner.call("POST", "/api/administrators", map[string]any{"username": "broad", "password": adminOperatorPW, "role": "read_only"}, 201)
	var admins []map[string]any
	if e := json.Unmarshal(owner.call("GET", "/api/administrators", nil, 200), &admins); e != nil {
		t.Fatal(e)
	}
	scopes := map[string]any{}
	for _, row := range admins {
		name, ok := row["username"].(string)
		if !ok {
			t.Fatalf("administrator row missing username: %v", row)
		}
		scopes[name] = row["application_scope"]
	}
	if scopes["scoped"] == nil || fmt.Sprint(scopes["scoped"]) != fmt.Sprintf("[%d]", siteA) {
		t.Fatalf("scoped administrator application_scope = %v, want [%d]", scopes["scoped"], siteA)
	}
	if fmt.Sprint(scopes["broad"]) != "all" {
		t.Fatalf("unscoped administrator application_scope = %v, want all", scopes["broad"])
	}

	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "scoped", adminOperatorPW))

	// In-scope application operations succeed for the scoped administrator.
	scoped.call("GET", "/api/access-logs?site_id="+fmt.Sprint(siteA), nil, 200)
	scoped.call("GET", "/api/live-traffic?site_id="+fmt.Sprint(siteA), nil, 200)
	scoped.call("GET", "/api/dashboard?site_id="+fmt.Sprint(siteA), nil, 200)

	// Out-of-scope application operations are denied before any handler runs.
	scoped.call("DELETE", "/api/sites/"+fmt.Sprint(siteB), nil, 403)
	scoped.call("PUT", "/api/traffic-settings/"+fmt.Sprint(siteB), map[string]any{}, 403)
	scoped.call("GET", "/api/access-logs?site_id="+fmt.Sprint(siteB), nil, 403)
	ruleSpec := probeRule("path", "", "equals", "/forbidden")
	ruleSpec.Scope.SiteID = siteB
	scoped.call("POST", "/api/rules", ruleSpec, 403)

	// Unfiltered collection reads are workspace-wide, not per-application.
	scoped.call("GET", "/api/access-logs", nil, 403)
	scoped.call("GET", "/api/rules", nil, 403)
	scoped.call("GET", "/api/sites", nil, 403)

	// Workspace-wide authorities stay out of a scoped administrator's reach.
	scoped.call("GET", "/api/administrators", nil, 403)
	scoped.call("GET", "/api/audit", nil, 403)
	scoped.call("GET", "/api/certificates", nil, 403)
	scoped.call("POST", "/api/upstreams/test", map[string]any{"url": "http://127.0.0.1:9/x"}, 403)

	// Self-service remains available to a scoped administrator.
	scoped.call("GET", "/api/me", nil, 200)
	scoped.call("GET", "/api/sessions", nil, 200)
	scoped.call("GET", "/api/status", nil, 200)

	// The out-of-scope denial did not touch anything.
	var sites []map[string]any
	if e := json.Unmarshal(owner.call("GET", "/api/sites", nil, 200), &sites); e != nil {
		t.Fatal(e)
	}
	if len(sites) != 2 {
		t.Fatalf("want both applications intact after denials, got %d", len(sites))
	}

	// Unscoped administrators keep today's behavior everywhere.
	owner.call("GET", "/api/access-logs", nil, 200)
	owner.call("GET", "/api/administrators", nil, 200)

	// Scope changes are audited with the transition recorded.
	scopedID := adminScopeID(t, admins, "scoped")
	owner.call("PUT", "/api/administrators/"+fmt.Sprint(scopedID)+"/scope", map[string]any{"application_scope": "all"}, 200)
	if n := adminAuditCount(t, a, "administrator.scope_changed"); n != 1 {
		t.Fatalf("scope change audit rows = %d, want 1", n)
	}

	// Widening to "all" restores the administrator's authority.
	scoped.call("GET", "/api/access-logs", nil, 200)
	scoped.call("GET", "/api/administrators", nil, 403) // role still gates owners-only routes
}

func TestAdministratorApplicationScopeReassignment(t *testing.T) {
	t.Parallel()
	cfg, a, s := adminFixture(t)
	_ = a
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))

	siteA := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "First", "hostnames": []string{"first.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Second", "hostnames": []string{"second.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))

	owner.call("POST", "/api/administrators", map[string]any{"username": "mover", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteA}}, 201)
	var admins []map[string]any
	if e := json.Unmarshal(owner.call("GET", "/api/administrators", nil, 200), &admins); e != nil {
		t.Fatal(e)
	}
	moverID := adminScopeID(t, admins, "mover")
	owner.call("PUT", "/api/administrators/"+fmt.Sprint(moverID)+"/scope", map[string]any{"application_scope": []int64{siteB + 100}}, 400)
	owner.call("PUT", "/api/administrators/"+fmt.Sprint(moverID)+"/scope", map[string]any{"application_scope": []int64{}}, 400)
	owner.call("PUT", "/api/administrators/999/scope", map[string]any{"application_scope": []int64{siteA}}, 404)
	owner.call("PUT", "/api/administrators/"+fmt.Sprint(moverID)+"/scope", map[string]any{"application_scope": []int64{siteA, siteB, siteA}}, 200)

	mover := adminClient(t, s)
	mover.csrf = adminScopeCSRF(t, adminLogin(t, mover, "mover", adminOperatorPW))
	mover.call("GET", "/api/access-logs?site_id="+fmt.Sprint(siteB), nil, 200)
	mover.call("GET", "/api/access-logs?site_id="+fmt.Sprint(siteA), nil, 200)
	if n := adminAuditCount(t, a, "administrator.scope_changed"); n != 1 {
		t.Fatalf("scope change audit rows = %d, want 1", n)
	}

	// A scoped administrator cannot reach scope administration at all.
	mover.call("PUT", "/api/administrators/"+fmt.Sprint(moverID)+"/scope", map[string]any{"application_scope": "all"}, 403)

	// An administrator cannot change their own scope.
	ownerID := adminScopeID(t, admins, "owner-admin")
	owner.call("PUT", "/api/administrators/"+fmt.Sprint(ownerID)+"/scope", map[string]any{"application_scope": []int64{siteA}}, 400)
}

// A scoped administrator naming more applications than one temporary block
// accepts gets the handler's structured too-many refusal, not a scope denial:
// the list is inside the caller's scope and only its length is wrong.
func TestAdministratorTemporaryBlockTooManySites(t *testing.T) {
	t.Parallel()
	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	siteA := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Scoped block app", "hostnames": []string{"scoped-block.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Other block app", "hostnames": []string{"other-block.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	owner.call("POST", "/api/administrators", map[string]any{"username": "blocker", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteA}}, 201)
	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "blocker", adminOperatorPW))

	tooMany := make([]int64, maxTemporaryBlockSites+1)
	for n := range tooMany {
		tooMany[n] = siteA
	}
	body := map[string]any{"site_ids": tooMany, "path_prefix": "/x", "ttl_seconds": 60, "reason": "too many"}
	got := decodeRefusalBody(t, string(scoped.call("POST", "/api/temporary-blocks", body, 400)))
	if got.Code != codeTooMany || got.Field != "site_ids" {
		t.Fatalf("over-long in-scope site_ids refusal = %+v, want code=%s field=site_ids", got, codeTooMany)
	}

	// A list that also names an out-of-scope application stays a scope denial.
	foreign := make([]int64, maxTemporaryBlockSites+1)
	for n := range foreign {
		foreign[n] = siteA
	}
	foreign[0] = siteB
	scoped.call("POST", "/api/temporary-blocks", map[string]any{"site_ids": foreign, "path_prefix": "/x", "ttl_seconds": 60, "reason": "foreign"}, 403)
}
