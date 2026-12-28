package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fieldLearningReviewFixture starts a replica with an administrator session
// and an upstream, creates an application observing field learning, and
// teaches it one prose form field and one search query field from three
// distinct clients so each drafts.
type fieldLearningReviewFixture struct {
	a      *App
	api    testAPI
	site   int64
	drafts map[string]fieldDeclarationDraft // keyed by declaration field name
}

func newFieldLearningReviewFixture(t *testing.T) fieldLearningReviewFixture {
	t.Helper()
	a, api, upstreamURL := fieldLearningAPI(t)
	ctx := context.Background()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Field learning review app", "hostnames": []string{"review.test"}, "upstream": upstreamURL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	learning := &fieldLearningSettings{Mode: "observe", MinSamples: 3, MinClients: 3, WindowSeconds: 3600}
	api.call("POST", "/api/policies", fieldLearningPolicyInput(t, "Learning review", site, learning), 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	f := fieldLearningReviewFixture{a: a, api: api, site: site}
	sendQuery := func(ip string) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, "GET", "http://review.test/search?q=status:ok", nil)
		r.RemoteAddr = ip + ":3000"
		w := httptest.NewRecorder()
		a.Public(w, r)
		if w.Code != 200 {
			t.Fatalf("query teaching request must forward, got %d", w.Code)
		}
	}
	sendForm := func(path, body, name string, ips []string) {
		t.Helper()
		for _, ip := range ips {
			r := httptest.NewRequestWithContext(ctx, "POST", "http://review.test"+path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.RemoteAddr = ip + ":3000"
			w := httptest.NewRecorder()
			a.Public(w, r)
			if w.Code != 200 {
				t.Fatalf("%s teaching request must forward, got %d", name, w.Code)
			}
		}
	}
	clients := []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"}
	for _, ip := range clients {
		sendQuery(ip)
	}
	sendForm("/notes", "note=thanks+that+helps", "note", clients)
	sendForm("/browse", "term=thanks+that+helps", "term", clients)
	f.drafts = map[string]fieldDeclarationDraft{}
	for _, draft := range f.listDrafts(t) {
		f.drafts[draft.Declaration.FieldName] = draft
	}
	if len(f.drafts) != 3 {
		t.Fatalf("expected the query, note and term drafts, got %+v", f.drafts)
	}
	return f
}

// listDrafts reads the pending drafts through the management API.
func (f fieldLearningReviewFixture) listDrafts(t *testing.T) []fieldDeclarationDraft {
	t.Helper()
	var out struct {
		Thresholds fieldLearningThresholds `json:"thresholds"`
		Drafts     []fieldDeclarationDraft `json:"drafts"`
	}
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/field-learning/drafts?site_id=%d", f.site), nil, 200), &out); e != nil {
		t.Fatal(e)
	}
	return out.Drafts
}

// declarations reads the application's stored declarations.
func (f fieldLearningReviewFixture) declarations(t *testing.T) applicationDeclarations {
	t.Helper()
	var out applicationDeclarations
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/application-declarations/%d", f.site), nil, 200), &out); e != nil {
		t.Fatal(e)
	}
	return out
}

// decisions reads the recorded review decisions.
func (f fieldLearningReviewFixture) decisions(t *testing.T) []fieldDeclarationDecision {
	t.Helper()
	var out fieldLearningDecisions
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/field-learning/decisions?site_id=%d", f.site), nil, 200), &out); e != nil {
		t.Fatal(e)
	}
	return out.Decisions
}

// decisionByAction returns the single recorded decision with one action.
func (f fieldLearningReviewFixture) decisionByAction(t *testing.T, action string) fieldDeclarationDecision {
	t.Helper()
	var found *fieldDeclarationDecision
	for _, decision := range f.decisions(t) {
		if decision.Action != action {
			continue
		}
		if found != nil {
			t.Fatalf("more than one %s decision recorded", action)
		}
		copy := decision
		found = &copy
	}
	if found == nil {
		t.Fatalf("no %s decision recorded", action)
	}
	return *found
}

// auditCount counts one audit action for the fixture's application.
func (f fieldLearningReviewFixture) auditCount(t *testing.T, action, resourcePrefix string) int {
	t.Helper()
	var n int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action=$1 AND resource LIKE $2", action, resourcePrefix+"%").Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func TestFieldLearningReviewAcceptEditReject(t *testing.T) {
	f := newFieldLearningReviewFixture(t)
	query := f.drafts["q"]
	form := f.drafts["note"]
	if query.ID == "" || form.ID == "" || query.ID == form.ID {
		t.Fatalf("drafts must carry distinct stable ids: query=%+v form=%+v", query, form)
	}
	if len(f.decisions(t)) != 0 {
		t.Fatal("a fresh application must have no recorded decisions")
	}

	// Reject: recorded with who and why, declarations stay untouched.
	body := f.api.call("POST", "/api/field-learning/drafts/reject", map[string]any{
		"site_id": f.site, "draft_id": form.ID, "reason": "computed field, not operator text",
	}, 200)
	if !strings.Contains(string(body), `"rejected":true`) {
		t.Fatalf("reject response = %s", body)
	}
	if got := f.declarations(t); got.Revision != 0 || len(got.Declarations) != 0 {
		t.Fatalf("reject must not write declarations, got %+v", got)
	}
	rejected := f.decisionByAction(t, "rejected")
	if rejected.Actor != "admin" || rejected.Reason == "" || rejected.Declaration != nil || rejected.DraftID != form.ID {
		t.Fatalf("rejected decision record = %+v", rejected)
	}
	if !sameDeclaration(rejected.Proposed, fieldDeclaration{PathPrefix: "/notes", Location: "form", FieldName: "note", ContentType: "rich-text"}) {
		t.Fatalf("rejected decision lost the proposed declaration: %+v", rejected)
	}
	if n := f.auditCount(t, "field_declaration.rejected", fmt.Sprintf("%d draft:%s", f.site, form.ID)); n != 1 {
		t.Fatalf("reject audit rows = %d, want 1", n)
	}
	// The rejected draft leaves the pending listing and cannot be decided again.
	if drafts := f.listDrafts(t); len(drafts) != 2 || drafts[0].ID == form.ID || drafts[1].ID == form.ID {
		t.Fatalf("pending drafts after reject = %+v", drafts)
	}
	f.api.call("POST", "/api/field-learning/drafts/reject", map[string]any{"site_id": f.site, "draft_id": form.ID}, 409)
	f.api.call("POST", "/api/field-learning/drafts/accept", map[string]any{"site_id": f.site, "draft_id": form.ID, "declaration": form.Declaration, "revision": 0}, 409)

	// Accept refuses a declaration that is not the draft's, and a stale revision.
	f.api.call("POST", "/api/field-learning/drafts/accept", map[string]any{"site_id": f.site, "draft_id": query.ID, "declaration": map[string]any{"path_prefix": "/search", "location": "query", "field_name": "q", "content_type": "rich-text"}, "revision": 0}, 400)
	stale := f.api.call("POST", "/api/field-learning/drafts/accept", map[string]any{"site_id": f.site, "draft_id": query.ID, "declaration": query.Declaration, "revision": 1}, 409)
	if !strings.Contains(string(stale), "reload") {
		t.Fatalf("revision conflict does not say what to do: %s", stale)
	}

	// Accept writes the proposed declaration to the application's declarations.
	body = f.api.call("POST", "/api/field-learning/drafts/accept", map[string]any{
		"site_id": f.site, "draft_id": query.ID, "declaration": query.Declaration, "revision": 0,
	}, 200)
	if !strings.Contains(string(body), `"accepted":true`) || !strings.Contains(string(body), `"revision":1`) {
		t.Fatalf("accept response = %s", body)
	}
	stored := f.declarations(t)
	if stored.Revision != 1 || len(stored.Declarations) != 1 || !sameDeclaration(stored.Declarations[0], query.Declaration) {
		t.Fatalf("accepted declarations = %+v", stored)
	}
	if n := f.auditCount(t, "field_declaration.accepted", fmt.Sprintf("%d draft:%s", f.site, query.ID)); n != 1 {
		t.Fatalf("accept audit rows = %d, want 1", n)
	}
	if n := f.auditCount(t, "application_declarations.saved", fmt.Sprintf("%d", f.site)); n != 1 {
		t.Fatalf("declaration save audit rows = %d, want 1", n)
	}
	accepted := f.decisionByAction(t, "accepted")
	if accepted.Actor != "admin" || accepted.Declaration == nil || !sameDeclaration(*accepted.Declaration, query.Declaration) || !sameDeclaration(accepted.Proposed, query.Declaration) {
		t.Fatalf("accepted decision record = %+v", accepted)
	}
	if drafts := f.listDrafts(t); len(drafts) != 1 || drafts[0].Declaration.FieldName != "term" {
		t.Fatalf("decided drafts must leave the pending listing, got %+v", drafts)
	}
	f.api.call("POST", "/api/field-learning/drafts/accept", map[string]any{"site_id": f.site, "draft_id": query.ID, "declaration": query.Declaration, "revision": 1}, 409)

	// Edit: the edited declaration is written and both forms are recorded.
	term := f.drafts["term"]
	f.api.call("POST", "/api/field-learning/drafts/edit", map[string]any{"site_id": f.site, "draft_id": term.ID, "declaration": term.Declaration, "revision": 1}, 400)
	f.api.call("POST", "/api/field-learning/drafts/edit", map[string]any{"site_id": f.site, "draft_id": term.ID, "declaration": map[string]any{"path_prefix": "", "field_name": "term"}, "revision": 1}, 400)
	edited := map[string]any{"path_prefix": "/browse", "location": "query", "field_name": "term", "content_type": "markdown"}
	body = f.api.call("POST", "/api/field-learning/drafts/edit", map[string]any{
		"site_id": f.site, "draft_id": term.ID, "declaration": edited, "revision": 1, "reason": "markdown article body",
	}, 200)
	if !strings.Contains(string(body), `"edited":true`) || !strings.Contains(string(body), `"revision":2`) {
		t.Fatalf("edit response = %s", body)
	}
	stored = f.declarations(t)
	if stored.Revision != 2 || len(stored.Declarations) != 2 {
		t.Fatalf("edited declarations = %+v", stored)
	}
	editDecision := f.decisionByAction(t, "edited")
	if editDecision.Actor != "admin" || editDecision.Reason != "markdown article body" {
		t.Fatalf("edited decision record = %+v", editDecision)
	}
	if editDecision.Declaration == nil || editDecision.Declaration.ContentType != "markdown" || editDecision.Proposed.ContentType != "rich-text" {
		t.Fatalf("edit must record both the proposed and the written declaration: %+v", editDecision)
	}
	if n := f.auditCount(t, "field_declaration.edited", fmt.Sprintf("%d draft:%s", f.site, term.ID)); n != 1 {
		t.Fatalf("edit audit rows = %d, want 1", n)
	}
	if n := f.auditCount(t, "application_declarations.saved", fmt.Sprintf("%d", f.site)); n != 2 {
		t.Fatalf("declaration save audit rows after edit = %d, want 2", n)
	}

	// Unknown drafts and applications are refused.
	f.api.call("POST", "/api/field-learning/drafts/reject", map[string]any{"site_id": f.site, "draft_id": "does-not-exist"}, 404)
	f.api.call("POST", "/api/field-learning/drafts/reject", map[string]any{"site_id": 99999, "draft_id": "any"}, 404)
	f.api.call("POST", "/api/field-learning/drafts/accept", map[string]any{"site_id": f.site, "draft_id": "does-not-exist", "declaration": query.Declaration, "revision": 2}, 404)
}

// TestFieldLearningAcceptanceRelaxesDetection proves the safety property the
// stage exists for: a draft alone changes no inspection decision, and only an
// accepted declaration lets the field be inspected less strictly. A blocked
// attack teaches nothing, the same attack is refused before acceptance and
// passes once the draft is accepted.
func TestFieldLearningAcceptanceRelaxesDetection(t *testing.T) {
	a, api, upstreamURL := fieldLearningAPI(t)
	ctx := context.Background()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Field learning block app", "hostnames": []string{"review.test"}, "upstream": upstreamURL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	input := fieldLearningPolicyInput(t, "Learning block", site, &fieldLearningSettings{Mode: "observe", MinSamples: 3, MinClients: 3, WindowSeconds: 3600})
	input.Spec.Mode = "block"
	input.Spec.ManagedSignatures.Mode = "block"
	api.call("POST", "/api/policies", input, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	send := func(ip, target string) int {
		r := httptest.NewRequestWithContext(ctx, "GET", target, nil)
		r.RemoteAddr = ip + ":3000"
		w := httptest.NewRecorder()
		a.Public(w, r)
		return w.Code
	}
	for _, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
		if code := send(ip, "http://review.test/search?q=status:ok"); code != 200 {
			t.Fatalf("teaching request must forward, got %d", code)
		}
	}
	attack := "http://review.test/search?q=" + url.QueryEscape("1 UNION SELECT password FROM users")
	if code := send("198.51.100.20", attack); code != 403 {
		t.Fatalf("precondition: the attack must block before acceptance, got %d", code)
	}
	if snap := a.learning().snapshot(site); len(snap.Endpoints) != 1 || snap.Endpoints[0].Fields["query:q"].Samples != 3 {
		t.Fatalf("a blocked request must not teach the observer: %+v", snap)
	}
	var listed struct {
		Drafts []fieldDeclarationDraft `json:"drafts"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/field-learning/drafts?site_id=%d", site), nil, 200), &listed); e != nil || len(listed.Drafts) != 1 {
		t.Fatalf("drafts = %v %+v", e, listed.Drafts)
	}
	draft := listed.Drafts[0]
	if draft.Declaration.PathPrefix != "/search" || draft.Declaration.Location != "query" || draft.Declaration.FieldName != "q" || draft.Declaration.ContentType != "sql" {
		t.Fatalf("draft declaration = %+v", draft.Declaration)
	}
	// Listing the draft relaxes nothing: the attack still blocks.
	if code := send("198.51.100.21", attack); code != 403 {
		t.Fatalf("an unaccepted draft must not relax detection, got %d", code)
	}
	api.call("POST", "/api/field-learning/drafts/accept", map[string]any{
		"site_id": site, "draft_id": draft.ID, "declaration": draft.Declaration, "revision": 0,
	}, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code := send("198.51.100.22", attack); code != 200 {
		t.Fatalf("the accepted sql declaration must let the field's search value through, got %d", code)
	}
}

// TestFieldLearningDraftListingHidesDeclaredDraft proves a draft whose
// declaration is already stored on the application is not proposed again,
// even without a recorded decision.
func TestFieldLearningDraftListingHidesDeclaredDraft(t *testing.T) {
	f := newFieldLearningReviewFixture(t)
	query := f.drafts["q"]
	f.api.call("PUT", fmt.Sprintf("/api/application-declarations/%d", f.site), map[string]any{
		"revision": 0, "declarations": []any{query.Declaration},
	}, 200)
	drafts := f.listDrafts(t)
	if len(drafts) != 2 {
		t.Fatalf("a declared draft must leave the pending listing, got %+v", drafts)
	}
	for _, draft := range drafts {
		if draft.Declaration.FieldName == "q" {
			t.Fatalf("the declared draft stayed in the pending listing: %+v", drafts)
		}
	}
}

// TestFieldLearningReviewDecisionLimit proves the 32-declaration cap is
// checked before a decision is recorded.
func TestFieldLearningReviewDecisionLimit(t *testing.T) {
	f := newFieldLearningReviewFixture(t)
	query := f.drafts["q"]
	declarations := make([]any, 0, declarationLimit)
	for n := 0; n < declarationLimit; n++ {
		declarations = append(declarations, map[string]any{"path_prefix": fmt.Sprintf("/p%d", n), "location": "form", "field_name": "f", "content_type": "rich-text"})
	}
	f.api.call("PUT", fmt.Sprintf("/api/application-declarations/%d", f.site), map[string]any{"revision": 0, "declarations": declarations}, 200)
	body := f.api.call("POST", "/api/field-learning/drafts/accept", map[string]any{
		"site_id": f.site, "draft_id": query.ID, "declaration": query.Declaration, "revision": 1,
	}, 400)
	if !strings.Contains(string(body), "at most 32 field declarations") {
		t.Fatalf("limit refusal = %s", body)
	}
	if len(f.decisions(t)) != 0 {
		t.Fatal("a refused accept must not record a decision")
	}
}

// TestFieldLearningReviewAdministratorScope proves the review surface follows
// an administrator's application scope: in-scope reads and decisions work,
// out-of-scope reads and body-named decisions are refused before any handler,
// and the recorded actor is the scoped administrator.
func TestFieldLearningReviewAdministratorScope(t *testing.T) {
	f := newFieldLearningReviewFixture(t)
	other := mustID(t, f.api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Other review app", "hostnames": []string{"other-review.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "protection": defaultProtection()}, 200))
	f.api.call("POST", "/api/administrators", map[string]any{"username": "scoped-review", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{f.site}}, 201)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	scoped := testAPI{t, &http.Client{Jar: jar}, f.api.base, ""}
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "scoped-review", adminOperatorPW))
	scoped.call("GET", fmt.Sprintf("/api/field-learning?site_id=%d", f.site), nil, 200)
	scoped.call("GET", fmt.Sprintf("/api/field-learning/drafts?site_id=%d", f.site), nil, 200)
	scoped.call("GET", fmt.Sprintf("/api/field-learning/decisions?site_id=%d", f.site), nil, 200)
	scoped.call("GET", fmt.Sprintf("/api/field-learning/drafts?site_id=%d", other), nil, 403)
	scoped.call("GET", fmt.Sprintf("/api/field-learning/decisions?site_id=%d", other), nil, 403)
	scoped.call("POST", "/api/field-learning/drafts/reject", map[string]any{"site_id": other, "draft_id": "x"}, 403)
	term := f.drafts["term"]
	scoped.call("POST", "/api/field-learning/drafts/reject", map[string]any{"site_id": f.site, "draft_id": term.ID}, 200)
	var out fieldLearningDecisions
	if e := json.Unmarshal(scoped.call("GET", fmt.Sprintf("/api/field-learning/decisions?site_id=%d", f.site), nil, 200), &out); e != nil || len(out.Decisions) != 1 || out.Decisions[0].Actor != "scoped-review" {
		t.Fatalf("scoped administrator decision = %+v %v", out, e)
	}
}

func TestFieldLearningReviewCatalog(t *testing.T) {
	t.Parallel()
	for pattern, want := range map[string]string{
		"GET /api/field-learning/decisions":      "read",
		"POST /api/field-learning/drafts/accept": "enforce",
		"POST /api/field-learning/drafts/edit":   "enforce",
		"POST /api/field-learning/drafts/reject": "enforce",
	} {
		if got := agentOperationCatalog()[pattern]; got != want {
			t.Errorf("catalog scope for %s = %q, want %q", pattern, got, want)
		}
	}
	if !requiresRuleSimulation("POST /api/field-learning/drafts/accept") || !requiresRuleSimulation("POST /api/field-learning/drafts/edit") {
		t.Fatal("accept and edit write declarations and must require simulation")
	}
	if requiresRuleSimulation("POST /api/field-learning/drafts/reject") {
		t.Fatal("reject changes no live configuration and must not require simulation")
	}
	if agentTightenWriteRoutes["POST /api/field-learning/drafts/accept"] || agentTightenWriteRoutes["POST /api/field-learning/drafts/edit"] {
		t.Fatal("a tighten-only key must not write declarations")
	}
	builders := (&App{}).proposalDiffBuilders()
	for _, pattern := range []string{"POST /api/field-learning/drafts/accept", "POST /api/field-learning/drafts/edit"} {
		if _, ok := builders[pattern]; !ok {
			t.Errorf("proposable review operation %q has no readable difference", pattern)
		}
	}
}

// TestFieldLearningReviewThroughAgentToolkit drives the review surface
// through the generic MCP tools: the decision read under the read scope, the
// reject mutation under enforce, and accept behind the simulation gate with
// the agent's actor recorded in the decision and the audit trail.
func TestFieldLearningReviewThroughAgentToolkit(t *testing.T) {
	f := newManagementReadFixture(t)
	protection := defaultProtection()
	protection.FieldLearning = &fieldLearningSettings{Mode: "observe", MinSamples: 3, MinClients: 3, WindowSeconds: 3600}
	f.api.call("PUT", fmt.Sprintf("/api/sites/%d", f.siteA), map[string]any{"name": "Read app", "hostnames": []string{"read-a.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "protection": protection}, 200)
	f.api.call("PUT", fmt.Sprintf("/api/sites/%d", f.siteB), map[string]any{"name": "Other read app", "hostnames": []string{"read-b.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "protection": protection}, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	fields := []learningField{{source: "query", name: "q", value: "status:ok"}, {source: "body", name: "note", value: "thanks that helps"}}
	for i := 0; i < 6; i++ {
		client := fmt.Sprintf("client-%d", i%3)
		f.a.learning().observe(learnVisit(f.siteA, "GET", "/search", client).withFields(fields, time.Hour))
	}
	listed := f.read.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/drafts?site_id=%d", f.siteA)})
	var drafts struct {
		Drafts []fieldDeclarationDraft `json:"drafts"`
	}
	if e := json.Unmarshal([]byte(listed), &drafts); e != nil || len(drafts.Drafts) != 2 {
		t.Fatalf("management_read drafts = %v %s", e, listed)
	}
	byName := map[string]fieldDeclarationDraft{}
	for _, d := range drafts.Drafts {
		byName[d.Declaration.FieldName] = d
	}
	// The scoped read key sees its own application and is refused outside it.
	f.scoped.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/drafts?site_id=%d", f.siteA)})
	f.scoped.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/decisions?site_id=%d", f.siteA)})
	f.scoped.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/drift?site_id=%d", f.siteA)})
	f.scoped.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/drafts?site_id=%d", f.siteB)}, "outside this key's application scope")
	f.scoped.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/drift?site_id=%d", f.siteB)}, "outside this key's application scope")
	f.scoped.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/field-learning/drafts/reject", "input": map[string]any{"site_id": f.siteA, "draft_id": byName["note"].ID}}, "additional permission")

	// Reject through management_operation records the agent actor.
	f.full.mustCall("management_operation", map[string]any{"method": "POST", "path": "/api/field-learning/drafts/reject", "input": map[string]any{"site_id": f.siteA, "draft_id": byName["note"].ID, "reason": "not needed"}})
	decisionsText := f.read.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/decisions?site_id=%d", f.siteA)})
	var decisions fieldLearningDecisions
	if e := json.Unmarshal([]byte(decisionsText), &decisions); e != nil || len(decisions.Decisions) != 1 {
		t.Fatalf("decisions read = %v %.400s", e, decisionsText)
	}
	if decisions.Decisions[0].Action != "rejected" || !strings.HasPrefix(decisions.Decisions[0].Actor, "agent-key:") {
		t.Fatalf("rejected decision = %+v", decisions.Decisions[0])
	}
	actor := decisions.Decisions[0].Actor
	var audited int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action='field_declaration.rejected' AND actor=$1", actor).Scan(&audited); e != nil || audited != 1 {
		t.Fatalf("reject audit rows for %s = %d %v", actor, audited, e)
	}

	// Accept is refused without a simulation receipt.
	accept := map[string]any{"site_id": f.siteA, "draft_id": byName["q"].ID, "declaration": byName["q"].Declaration, "revision": 0}
	f.full.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/field-learning/drafts/accept", "input": accept}, "simulation_id")
	simText, isErr := f.full.call("simulate_rule_impact", map[string]any{
		"method": "POST", "path": "/api/field-learning/drafts/accept", "input": accept,
		"test_payloads": []any{map[string]any{"host": "read-a.test", "path": "/", "expected": "allow"}},
	})
	if isErr {
		t.Fatalf("accept simulation refused: %.400s", simText)
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(simText), &summary); e != nil || summary.ID == "" {
		t.Fatalf("accept simulation receipt = %v %.400s", e, simText)
	}
	f.full.mustCall("management_operation", map[string]any{"method": "POST", "path": "/api/field-learning/drafts/accept", "input": accept, "simulation_id": summary.ID})
	var stored applicationDeclarations
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/application-declarations/%d", f.siteA), nil, 200), &stored); e != nil || len(stored.Declarations) != 1 || !sameDeclaration(stored.Declarations[0], byName["q"].Declaration) {
		t.Fatalf("agent accept wrote declarations = %+v %v", stored, e)
	}
}
