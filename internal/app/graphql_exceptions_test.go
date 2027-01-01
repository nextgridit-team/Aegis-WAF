package app

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// graphqlPreset is the scoped exception the policy editor's "Add GraphQL
// exception" button writes. Rules 942190 (SQL function-call heuristic) and
// 932235 (Unix command-name list) both read GraphQL query syntax as an
// attack; every other rule and every other argument (notably variables)
// keeps inspecting the request. "query" covers GET/form submissions;
// "json.query" is the name the JSON body processor assigns the same
// argument inside {"query": ...} bodies.
func graphqlPreset() signatureException {
	return signatureException{RuleIDs: []int{942190, 932235}, PathPrefix: "/graphql", Parameters: []string{"query", "json.query"}}
}

// TestGraphQLTriggerIsolation pins the exact false-positive triggers on an
// unmodified Baseline runtime, so the corpus test cannot silently pass by
// losing the behaviour it exists to cover.
func TestGraphQLTriggerIsolation(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	// GraphQL confirmation (#166) clears these documents by default; it is
	// off here so the CRS triggers themselves stay pinned.
	runtime, options, e := compileManagedSignatures(set, managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, GraphQLConfirmation: "off"})
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	a := &App{managedSlots: make(chan struct{}, 64)}
	// 942190's regex \b(?:user|database|schema|current_user|connection_id)\s*?\(
	// matches GraphQL field-with-arguments syntax when the field name is also
	// a SQL keyword; updateUser escapes it because "user" has no word boundary.
	// 932235's command-name alternation matches the Relay pagination field
	// "node" after a brace. Both are syntax, not attack content.
	for _, test := range []struct {
		body        string
		blocked     bool
		mustFire    int
		mustNotFire int
	}{
		{`{"query":"{ user(id: 42) { name email } }"}`, true, 942190, 0},
		{`{"query":"mutation { updateUser(id: 42, input: {name: \"Jane\"}) { id } }"}`, false, 0, 0},
		{`{"query":"{ a { node { id } } }"}`, true, 932235, 0},
		{`{"query":"{ viewer { login } }"}`, false, 0, 0},
	} {
		r := httptest.NewRequestWithContext(context.Background(), "POST", "http://regression.test/graphql", strings.NewReader(test.body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Regression client")
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
		if blocked != test.blocked {
			t.Fatalf("%s blocked=%v want=%v ids=%v", test.body, blocked, test.blocked, result.RuleIDs)
		}
		for _, id := range []int{test.mustFire, test.mustNotFire} {
			if id == 0 {
				continue
			}
			found := false
			for _, fired := range result.RuleIDs {
				found = found || fired == id
			}
			if found != (id == test.mustFire) {
				t.Fatalf("%s rule %d fired=%v ids=%v", test.body, id, found, result.RuleIDs)
			}
		}
		r.Body.Close()
	}
}

// TestGraphQLScopedExceptions runs the #119 corpus: real-world-shaped
// GraphQL requests must pass under the preset, while injection payloads in
// variables (and elsewhere) stay blocked.
func TestGraphQLScopedExceptions(t *testing.T) {
	preset := graphqlPreset()
	if _, e := normalizeSignatureExceptions([]signatureException{preset}); e != nil {
		t.Fatalf("preset must survive server-side validation: %v", e)
	}
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	// The preset is tested on its own: GraphQL confirmation (#166), which
	// clears the same documents by default, is off so the preset's path and
	// parameter scope stay what decides.
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, ScopedExclusions: []signatureException{preset}, GraphQLConfirmation: "off"}
	runtime, options, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	a := &App{managedSlots: make(chan struct{}, 64)}
	post := func(path, body string) managedSignatureResult {
		r := httptest.NewRequestWithContext(context.Background(), "POST", "http://regression.test"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Regression client")
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
		r.Body.Close()
		if blocked {
			t.Fatalf("corpus request blocked: %s ids=%v", body, result.RuleIDs)
		}
		return result
	}
	// The corpus: field arguments, query variables, fragments, aliases,
	// directives, input objects, subscriptions, introspection, mutations and
	// a batched request. Each entry's syntax is exactly what 942190/932235
	// misread on an unmodified runtime (see TestGraphQLTriggerIsolation).
	corpus := []string{
		`{"query":"{ user(id: 42) { name email } }"}`,
		`{"query":"query Q($id: ID!) { user(id: $id) { name } }","variables":{"id":"42"}}`,
		`{"query":"{ viewer { login } }"}`,
		`{"query":"mutation { updateUser(id: 42, input: {name: \"Jane\"}) { id } }"}`,
		`{"query":"query GetUser($id: ID!) { user(id: $id) { id name email orders(first: 10) { edges { node { id total } } } } }","variables":{"id":"7"}}`,
		`{"query":"query { user(id: 1) { ...userFields } } fragment userFields on User { id name }"}`,
		`{"query":"{ first: user(id: 1) { name } second: user(id: 2) { name } }"}`,
		`{"query":"query ($withEmail: Boolean!) { user(id: 1) { name email @include(if: $withEmail) } }","variables":{"withEmail":true}}`,
		`{"query":"mutation { createOrder(input: { items: [{ sku: \"A-1\", qty: 2 }], currency: USD }) { id total } }"}`,
		`{"query":"subscription { orderCreated { id customer { name orders(first: 5) { edges { node { id total } } } } } }"}`,
		`{"query":"{ __schema { queryType { name } } }"}`,
		`[{"query":"{ viewer { login } }"},{"query":"mutation { updateUser(id: \"1\", input: {name: \"A\"}) { id } }"}]`,
	}
	for _, body := range corpus {
		post("/graphql", body)
	}
	// The query-string form (GET ?query=...) is the other evidence shape.
	get := func(query string) {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://regression.test/graphql?query="+url.QueryEscape(query), nil)
		r.Header.Set("User-Agent", "Regression client")
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
		if blocked {
			t.Fatalf("GET corpus request blocked ids=%v", result.RuleIDs)
		}
	}
	get("{ user(id: 1) { name } }")

	// Attack controls: the preset excludes only two rules from one argument
	// on one path. Everything else must still block.
	blockedWith := func(path, body string, wantID int) managedSignatureResult {
		r := httptest.NewRequestWithContext(context.Background(), "POST", "http://regression.test"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Regression client")
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
		r.Body.Close()
		if !blocked {
			t.Fatalf("attack passed: %s", body)
		}
		if wantID != 0 {
			found := false
			for _, id := range result.RuleIDs {
				found = found || id == wantID
			}
			if !found {
				t.Fatalf("attack %s: rule %d not firing ids=%v", body, wantID, result.RuleIDs)
			}
		}
		return result
	}
	// SQLi in variables: still blocked, including by the excluded rule 942190
	// itself (it keeps inspecting json.variables.*).
	blockedWith("/graphql", `{"query":"query Q($id: ID!) { user(id: $id) { name } }","variables":{"id":"1' UNION SELECT password FROM users --"}}`, 942190)
	// SQLi in a nested variables object.
	blockedWith("/graphql", `{"query":"{ user(id: 42) { name } }","variables":{"filter":{"q":"1' OR '1'='1'"}}}`, 0)
	// XSS in variables.
	blockedWith("/graphql", `{"query":"{ user(id: 42) { name } }","variables":{"note":"<script>alert(1)</script>"}}`, 0)
	// SQLi in operationName (not part of the preset's parameter scope).
	blockedWith("/graphql", `{"query":"{ viewer { login } }","operationName":"1' OR '1'='1' --"}`, 0)
	// SQLi inside the excluded query argument itself: 942190 no longer fires
	// on it (that is the trade-off), but sibling detectors such as 942100 do.
	result := blockedWith("/graphql", `{"query":"{ user(id: \"1' OR '1'='1' --\") { name } }"}`, 942100)
	for _, id := range result.RuleIDs {
		if id == 942190 || id == 932235 {
			t.Fatalf("excluded rule %d still fires on the query argument ids=%v", id, result.RuleIDs)
		}
	}
	// Path scoping: the same benign body on another path keeps full coverage.
	blockedWith("/api", `{"query":"{ user(id: 42) { name } }"}`, 942190)
	// Documented limitation, pinned so a change in the flattening surfaces
	// here: batched requests flatten to json.<index>.query, which an exact
	// parameter name cannot enumerate, so a triggering batch stays blocked.
	blockedWith("/graphql", `[{"query":"{ viewer { login } }"},{"query":"{ user(id: 1) { name } }"}]`, 942190)
}
