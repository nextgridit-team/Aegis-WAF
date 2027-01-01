package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestApplicationDeclarationsMCPWorkflow drives the documented MCP workflow for
// application field declarations (#1390): read the set and revision, simulate
// the exact save with legitimate and suspicious cases, apply with its receipt,
// read back, revert to the recorded prior set with a fresh receipt, and respect
// the application-scope and tighten-only boundaries. The bundled playbook in
// skills/aegis-waf/references/playbooks.md follows this same sequence.
func TestApplicationDeclarationsMCPWorkflow(t *testing.T) {
	a, api, upstreamURL := fieldLearningAPI(t)
	ctx := context.Background()
	newSite := func(name, host string) int64 {
		t.Helper()
		return mustID(t, api.call("POST", "/api/sites", map[string]any{
			"initial_policy_id": 0, "name": name, "hostnames": []string{host}, "upstream": upstreamURL,
			"enabled": true, "redirect_https": false, "protection": defaultProtection(),
		}, 200))
	}
	site := newSite("Declarations agent app", "declarations.test")
	other := newSite("Declarations other app", "other-declarations.test")
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	api.call("POST", "/api/policies", policyInput{
		Spec: policySpecInput{
			Name: "Declarations block", Mode: "block", RequestsPerSecond: 1000, Burst: 1000,
			SiteRequestsPerSecond: 1000, SiteBurst: 1000,
			ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, MarkupConfirmation: "off"},
			Groups:            []policyGroupInput{},
		},
		Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}},
	}, 200)
	if e = a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	peer := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Declarations agent peer", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Declarations agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}}
	scopedSecret := boundaryKey(t, api, boundaryInput(base, map[string]any{
		"scopes": []string{"read", "evidence", "enforce"}, "application_scope": []int64{site},
	}))
	srv := httptest.NewServer(a.Management())
	t.Cleanup(srv.Close)
	scoped := boundaryKeySession(t, srv, scopedSecret)

	declarationPath := fmt.Sprintf("/api/application-declarations/%d", site)
	declaration := map[string]any{"path_prefix": "/pages/", "location": "form", "field_name": "content", "content_type": "rich-text"}
	declarationInput := func(declarations []any, revision int64) map[string]any {
		return map[string]any{"declarations": declarations, "revision": revision}
	}
	readSet := func(c boundaryClient, path string) applicationDeclarations {
		t.Helper()
		var out applicationDeclarations
		if e := json.Unmarshal([]byte(c.mustCall("management_read", map[string]any{"method": "GET", "path": path})), &out); e != nil {
			t.Fatal(e)
		}
		return out
	}

	// Read state: the empty set at revision 0. An application-scoped key can
	// read its own application but neither the workspace-wide list nor another
	// application.
	before := readSet(scoped, declarationPath)
	if before.SiteID != site || before.Revision != 0 || len(before.Declarations) != 0 {
		t.Fatalf("initial declaration set = %+v", before)
	}
	scoped.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/application-declarations"}, "outside this key's application scope")
	scoped.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/application-declarations/%d", other)}, "outside this key's application scope")

	// Precondition: the benign editor save blocks without the declaration.
	sendEditorSave := func(body string) (int, accessEvent) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, "POST", "http://declarations.test/pages/44/save", strings.NewReader(body))
		r.RemoteAddr = "198.51.100.7:3000"
		r.Header.Set("User-Agent", "browser")
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		a.Public(w, r)
		return w.Code, <-a.access
	}
	if code, event := sendEditorSave(richTextHTMLBody); code != 403 || len(event.managed.FieldDeclarationWaivers) != 0 {
		t.Fatalf("precondition: benign inline HTML must block without a declaration: status %d waivers %+v", code, event.managed.FieldDeclarationWaivers)
	}

	// The save is a guarded mutation: no receipt is refused.
	scoped.mustRefuse("management_operation", map[string]any{
		"method": "PUT", "path": declarationPath, "input": declarationInput([]any{declaration}, 0),
	}, "receipt_required")

	// Simulate the exact update with a legitimate, a suspicious and a sibling
	// case that proves the narrow scope.
	payload := func(name, path, body, expected string) map[string]any {
		return map[string]any{
			"name": name, "host": "declarations.test", "method": "POST", "path": path, "client_ip": "198.51.100.7",
			"headers": map[string]string{"User-Agent": "browser", "Accept": "text/html", "Content-Type": "application/x-www-form-urlencoded"},
			"body":    body, "expected": expected,
		}
	}
	scriptBody := "content=" + url.QueryEscape("<script>alert(document.cookie)</script>")
	simulate := func(input map[string]any, payloads []any) simulationSummary {
		t.Helper()
		raw := scoped.mustCall("simulate_rule_impact", map[string]any{
			"method": "PUT", "path": declarationPath, "input": input, "test_payloads": payloads,
		})
		var summary simulationSummary
		if e := json.Unmarshal([]byte(raw), &summary); e != nil {
			t.Fatalf("simulation answer: %v %.300s", e, raw)
		}
		if summary.ID == "" || !summary.Eligible {
			t.Fatalf("simulation did not issue a receipt: %.600s", raw)
		}
		for _, result := range summary.Harness {
			if !result.Passed {
				t.Fatalf("simulation test %q did not pass: %.600s", result.Name, raw)
			}
		}
		return summary
	}
	first := simulate(declarationInput([]any{declaration}, 0), []any{
		payload("legit-inline-html", "/pages/44/save", richTextHTMLBody, "allow"),
		payload("script-in-declared-field", "/pages/44/save", scriptBody, "block"),
		payload("same-field-on-other-path", "/kb/44/save", richTextHTMLBody, "block"),
	})
	if len(first.Harness) != 3 {
		t.Fatalf("simulation ran %d tests, want 3", len(first.Harness))
	}

	// Apply the identical operation with its receipt and read back the stored
	// set and bumped revision.
	scoped.mustCall("management_operation", map[string]any{
		"method": "PUT", "path": declarationPath, "input": declarationInput([]any{declaration}, 0), "simulation_id": first.ID,
	})
	after := readSet(scoped, declarationPath)
	if after.Revision != 1 || len(after.Declarations) != 1 || after.Declarations[0].ContentType != "rich-text" ||
		after.Declarations[0].PathPrefix != "/pages/" || after.Declarations[0].Location != "form" || after.Declarations[0].FieldName != "content" {
		t.Fatalf("stored declaration set = %+v", after)
	}
	if e = a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	code, event := sendEditorSave(richTextHTMLBody)
	if code != 200 {
		t.Fatalf("declared field still blocks after the save: status %d", code)
	}
	if len(event.managed.FieldDeclarationWaivers) != 1 || len(event.managed.FieldDeclarationWaivers[0].WaivedRuleIDs) == 0 {
		t.Fatalf("request record does not name the declaration and its waived rules: %+v", event.managed.FieldDeclarationWaivers)
	}
	if len(event.managed.RuleIDs) == 0 {
		t.Fatal("waived hits must stay in the request's rule ids")
	}

	// Reverting to the recorded prior set needs a fresh receipt: the spent one
	// is bound to another candidate and configuration.
	revertedInput := declarationInput([]any{}, 1)
	scoped.mustRefuse("management_operation", map[string]any{
		"method": "PUT", "path": declarationPath, "input": revertedInput, "simulation_id": first.ID,
	}, "receipt_stale")
	second := simulate(revertedInput, []any{
		payload("prior-state-inline-html", "/pages/44/save", richTextHTMLBody, "block"),
		payload("script-still-blocked", "/pages/44/save", scriptBody, "block"),
		payload("ordinary-prose", "/pages/44/save", "content=hello+world", "allow"),
	})
	scoped.mustCall("management_operation", map[string]any{
		"method": "PUT", "path": declarationPath, "input": revertedInput, "simulation_id": second.ID,
	})
	reverted := readSet(scoped, declarationPath)
	if reverted.Revision != 2 || len(reverted.Declarations) != 0 {
		t.Fatalf("reverted declaration set = %+v", reverted)
	}
	if e = a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, event = sendEditorSave(richTextHTMLBody); code != 403 || len(event.managed.FieldDeclarationWaivers) != 0 {
		t.Fatalf("reverted application must block again: status %d waivers %+v", code, event.managed.FieldDeclarationWaivers)
	}

	// A tighten-only key cannot save declarations at all: the route loosens
	// protection and is outside its write allowlist.
	tightSecret := boundaryKey(t, api, boundaryInput(base, map[string]any{
		"name": "Declarations tighten only", "scopes": []string{"read", "enforce"}, "tighten_only": true, "application_scope": []int64{site},
	}))
	tighten := boundaryKeySession(t, srv, tightSecret)
	tighten.mustRefuse("management_operation", map[string]any{
		"method": "PUT", "path": declarationPath, "input": declarationInput([]any{declaration}, 2),
	}, "tighten_only_refused")
}
