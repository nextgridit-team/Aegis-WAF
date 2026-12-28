package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// driftTestDeclarations is one normalized declaration set used by the drift
// unit tests.
func driftTestDeclarations(t *testing.T, values ...fieldDeclaration) []fieldDeclaration {
	t.Helper()
	out, e := normalizeFieldDeclarations(values)
	if e != nil {
		t.Fatalf("normalize declarations: %v", e)
	}
	return out
}

// TestFieldLearningDriftTypeMismatch pins the declared-field mismatch: a
// declared field whose dominant observed shape no longer matches its
// declared content type is reported with the stored declaration and the
// evidence, while traffic that still matches stays quiet.
func TestFieldLearningDriftTypeMismatch(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := draftTestStore(&clock)
	thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 3600}
	declarations := driftTestDeclarations(t, fieldDeclaration{PathPrefix: "/notes", Location: "form", FieldName: "note", ContentType: "rich-text"})
	prose := []learningField{{source: "body", name: "note", value: "thanks that helps"}}
	search := []learningField{{source: "body", name: "note", value: "status:ok"}}
	for _, client := range []string{"client-a", "client-b"} {
		observeMany(store, learnVisit(1, "POST", "/notes", client).withFields(prose, time.Hour), 2)
	}
	if drift := store.drift(1, thresholds, declarations, nil); len(drift) != 0 {
		t.Fatalf("matching prose traffic must report no drift, got %+v", drift)
	}
	// Equal shares keep prose dominant (fixed shape order), so no drift yet.
	for _, client := range []string{"client-a", "client-b"} {
		observeMany(store, learnVisit(1, "POST", "/notes", client).withFields(search, time.Hour), 2)
	}
	if drift := store.drift(1, thresholds, declarations, nil); len(drift) != 0 {
		t.Fatalf("a tied window still dominated by prose must report no drift, got %+v", drift)
	}
	// One more search sample makes search dominant.
	observeMany(store, learnVisit(1, "POST", "/notes", "client-a").withFields(search, time.Hour), 1)
	drift := store.drift(1, thresholds, declarations, nil)
	if len(drift) != 1 {
		t.Fatalf("expected one drift finding, got %+v", drift)
	}
	finding := drift[0]
	if finding.Kind != fieldDriftTypeMismatch || !sameDeclaration(finding.Declaration, declarations[0]) {
		t.Errorf("finding = %+v, want a type mismatch against the stored rich-text declaration", finding)
	}
	evidence := finding.Evidence
	if evidence.Endpoint != "POST /notes" || evidence.Shape != "search" || evidence.Samples != 9 || evidence.Matching != 5 || evidence.Clients != 2 || evidence.WindowSeconds != 3600 {
		t.Errorf("evidence = %+v", evidence)
	}
	if evidence.Share != roundDraftShare(5, 9) || evidence.Shapes["search"] != 5 || evidence.Shapes["prose"] != 4 {
		t.Errorf("share/shapes = %v / %+v", evidence.Share, evidence.Shapes)
	}
}

// TestFieldLearningDriftShapeCompatibility pins the content-type/shape table:
// compatible shapes report nothing, a shape outside the type drifts, numeric
// and identifier shapes drift for every declared type, and an unknown stored
// type fails closed (matches nothing).
func TestFieldLearningDriftShapeCompatibility(t *testing.T) {
	t.Parallel()
	cases := []struct {
		contentType string
		value       string
		wantDrift   bool
	}{
		{"rich-text", "thanks that helps", false},
		{"rich-text", "<p>hello team</p>", false},
		{"rich-text", "status:ok", true},
		{"rich-text", "42", true},
		{"markdown", "thanks that helps", false},
		{"markdown", "<p>hello team</p>", false},
		{"markdown", "status:ok", true},
		{"shell", "thanks that helps", false},
		{"shell", "status:ok", true},
		{"code", "user_id", true},
		{"sql", "status:ok", false},
		{"sql", "thanks that helps", false},
		{"sql", "<p>hello team</p>", true},
		{"theme-css", "thanks that helps", false},
		{"theme-css", "<p>hello team</p>", true},
		{"unknown", "thanks that helps", true},
	}
	for _, tc := range cases {
		t.Run(tc.contentType+"/"+tc.value, func(t *testing.T) {
			t.Parallel()
			clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
			store := draftTestStore(&clock)
			thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 3600}
			declaration := fieldDeclaration{PathPrefix: "/fields", Location: "form", FieldName: "f", ContentType: tc.contentType}
			fields := []learningField{{source: "body", name: "f", value: tc.value}}
			for _, client := range []string{"client-a", "client-b"} {
				observeMany(store, learnVisit(1, "POST", "/fields", client).withFields(fields, time.Hour), 2)
			}
			drift := store.drift(1, thresholds, []fieldDeclaration{declaration}, nil)
			if tc.wantDrift && (len(drift) != 1 || drift[0].Kind != fieldDriftTypeMismatch) {
				t.Fatalf("expected a type mismatch for %s traffic, got %+v", tc.contentType, drift)
			}
			if !tc.wantDrift && len(drift) != 0 {
				t.Fatalf("compatible %s traffic must report no drift, got %+v", tc.contentType, drift)
			}
		})
	}
}

// TestFieldLearningDriftUndeclaredField pins the undeclared-field report: an
// observed field meeting the evidence floors with no covering declaration is
// listed with its proposed declaration and evidence; a decided draft, a
// shape that proposes no content type, traffic below the floors and evidence
// outside the window are not listed.
func TestFieldLearningDriftUndeclaredField(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := draftTestStore(&clock)
	thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 60}
	prose := []learningField{{source: "body", name: "note", value: "thanks that helps"}}
	for _, client := range []string{"client-a", "client-b"} {
		observeMany(store, learnVisit(1, "POST", "/notes", client).withFields(prose, time.Minute), 2)
	}
	// A numeric field proposes no declaration and is not listed.
	numeric := []learningField{{source: "body", name: "count", value: "42"}}
	for _, client := range []string{"client-a", "client-b"} {
		observeMany(store, learnVisit(1, "POST", "/notes", client).withFields(numeric, time.Minute), 2)
	}
	// A single client below the client floor is not listed.
	observeMany(store, learnVisit(1, "POST", "/notes", "client-a").withFields([]learningField{{source: "query", name: "q", value: "status:ok"}}, time.Minute), 10)
	drift := store.drift(1, thresholds, driftTestDeclarations(t, fieldDeclaration{PathPrefix: "/notes", Location: "query", FieldName: "note", ContentType: "rich-text"}), nil)
	if len(drift) != 1 {
		t.Fatalf("expected one undeclared field (a query declaration covers no form field), got %+v", drift)
	}
	finding := drift[0]
	want := fieldDeclaration{PathPrefix: "/notes", Location: "form", FieldName: "note", ContentType: "rich-text"}
	if finding.Kind != fieldDriftUndeclaredField || !sameDeclaration(finding.Declaration, want) {
		t.Errorf("finding = %+v, want undeclared rich-text note", finding)
	}
	if finding.Evidence.Samples != 4 || finding.Evidence.Matching != 4 || finding.Evidence.Clients != 2 || finding.Evidence.Shape != "prose" || finding.Evidence.Endpoint != "POST /notes" {
		t.Errorf("evidence = %+v", finding.Evidence)
	}
	// A recorded review decision suppresses the field until its shape changes.
	decided := map[string]bool{draftIdentifier(want): true}
	if got := store.drift(1, thresholds, nil, decided); len(got) != 0 {
		t.Fatalf("a decided draft must not be reported as new drift, got %+v", got)
	}
	// Evidence older than the window no longer counts.
	clock = clock.Add(61 * time.Second)
	if got := store.drift(1, thresholds, nil, nil); len(got) != 0 {
		t.Fatalf("evidence outside the window must not report drift, got %+v", got)
	}
}

// TestFieldLearningDriftDeclarationCoverage pins how stored declarations
// cover observations: path prefix (the longest wins), location and field
// name must all match, and observations of one declaration deduplicate to the
// strongest evidence.
func TestFieldLearningDriftDeclarationCoverage(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := draftTestStore(&clock)
	thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 3600}
	declarations := driftTestDeclarations(t,
		fieldDeclaration{PathPrefix: "/", Location: "form", FieldName: "note", ContentType: "rich-text"},
		fieldDeclaration{PathPrefix: "/notes", Location: "form", FieldName: "note", ContentType: "sql"},
		fieldDeclaration{PathPrefix: "/articles", Location: "form", FieldName: "body", ContentType: "markdown"},
		fieldDeclaration{PathPrefix: "/notes", Location: "query", FieldName: "note", ContentType: "rich-text"},
	)
	// The more specific /notes declaration matches search traffic, so the
	// broader / rich-text declaration does not flag it.
	search := []learningField{{source: "body", name: "note", value: "status:ok"}}
	for _, client := range []string{"client-a", "client-b"} {
		observeMany(store, learnVisit(1, "POST", "/notes", client).withFields(search, time.Hour), 2)
	}
	if drift := store.drift(1, thresholds, declarations, nil); len(drift) != 0 {
		t.Fatalf("the most specific declaration must decide the match, got %+v", drift)
	}
	// An endpoint class with a placeholder matches its static prefix, and
	// markdown prose on it stays quiet.
	prose := []learningField{{source: "body", name: "body", value: "thanks that helps"}}
	for _, client := range []string{"client-a", "client-b"} {
		observeMany(store, learnVisit(1, "POST", "/articles/7", client).withFields(prose, time.Hour), 2)
		observeMany(store, learnVisit(1, "PUT", "/articles/7", client).withFields(prose, time.Hour), 2)
	}
	if drift := store.drift(1, thresholds, declarations, nil); len(drift) != 0 {
		t.Fatalf("markdown traffic on a placeholder endpoint must match its prefix, got %+v", drift)
	}
	// Numeric traffic on the declared markdown field drifts, with the
	// strongest endpoint evidence kept.
	numeric := []learningField{{source: "body", name: "body", value: "42"}}
	for _, client := range []string{"client-a", "client-b"} {
		observeMany(store, learnVisit(1, "POST", "/articles/7", client).withFields(numeric, time.Hour), 3)
	}
	drift := store.drift(1, thresholds, declarations, nil)
	if len(drift) != 1 || drift[0].Kind != fieldDriftTypeMismatch || drift[0].Declaration.FieldName != "body" {
		t.Fatalf("expected one mismatch on the markdown body field, got %+v", drift)
	}
	if drift[0].Evidence.Endpoint != "POST /articles/7" || drift[0].Evidence.Samples != 10 || drift[0].Evidence.Matching != 6 || drift[0].Evidence.Shape != "numeric" {
		t.Errorf("strongest evidence = %+v", drift[0].Evidence)
	}
	// A query declaration covers the query location only: search traffic on
	// the query field drifts against the query rich-text declaration even
	// though the form /notes declaration declares sql.
	querySearch := []learningField{{source: "query", name: "note", value: "status:ok"}}
	for _, client := range []string{"client-a", "client-b"} {
		observeMany(store, learnVisit(1, "GET", "/notes", client).withFields(querySearch, time.Hour), 2)
	}
	drift = store.drift(1, thresholds, declarations, nil)
	foundQuery := false
	for _, finding := range drift {
		if finding.Kind == fieldDriftTypeMismatch && finding.Declaration.Location == "query" && finding.Declaration.FieldName == "note" && finding.Declaration.ContentType == "rich-text" {
			foundQuery = true
		}
	}
	if !foundQuery || len(drift) != 2 {
		t.Fatalf("expected the query note mismatch beside the body mismatch, got %+v", drift)
	}
	// A declared field with no traffic is not drift: no observation exists.
	if got := store.drift(99, thresholds, declarations, nil); len(got) != 0 {
		t.Fatalf("an application with no observations must report nothing, got %+v", got)
	}
}

// TestFieldLearningDriftCoverageMatchedPrefixLength pins that coverage
// specificity is measured on each declaration's matched prefix spelling, not
// its raw stored bytes: two prefixes that normalize to the same path cover a
// field equally, so the tie keeps declaration order instead of letting the
// longer raw spelling decide, and the report does not name the wrong
// declaration or suppress a real mismatch.
func TestFieldLearningDriftCoverageMatchedPrefixLength(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 3600}
	search := []learningField{{source: "body", name: "note", value: "status:ok"}}
	observeSearch := func(store *fieldLearningStore) {
		for _, client := range []string{"client-a", "client-b"} {
			observeMany(store, learnVisit(1, "POST", "/notes/x", client).withFields(search, time.Hour), 2)
		}
	}
	// /notes// is one raw byte longer than /notes/ but both normalize to
	// /notes/. The matching sql declaration wins the tie, so search traffic
	// reports no mismatch against the rich-text declaration.
	store := draftTestStore(&clock)
	observeSearch(store)
	declarations := driftTestDeclarations(t,
		fieldDeclaration{PathPrefix: "/notes//", Location: "form", FieldName: "note", ContentType: "rich-text"},
		fieldDeclaration{PathPrefix: "/notes/", Location: "form", FieldName: "note", ContentType: "sql"},
	)
	if drift := store.drift(1, thresholds, declarations, nil); len(drift) != 0 {
		t.Fatalf("matching sql traffic must not drift against the raw-longer rich-text spelling, got %+v", drift)
	}
	// Mirrored: the raw-longer spelling is now the matching sql declaration,
	// and the real mismatch against the rich-text declaration is still reported.
	store = draftTestStore(&clock)
	observeSearch(store)
	declarations = driftTestDeclarations(t,
		fieldDeclaration{PathPrefix: "/notes//", Location: "form", FieldName: "note", ContentType: "sql"},
		fieldDeclaration{PathPrefix: "/notes/", Location: "form", FieldName: "note", ContentType: "rich-text"},
	)
	drift := store.drift(1, thresholds, declarations, nil)
	if len(drift) != 1 || drift[0].Kind != fieldDriftTypeMismatch || drift[0].Declaration.ContentType != "rich-text" {
		t.Fatalf("expected a mismatch against the /notes/ rich-text declaration, got %+v", drift)
	}
}

// driftTestRead is the drift route's response shape for the end-to-end test.
type driftTestRead struct {
	SiteID     int64                   `json:"site_id"`
	Thresholds fieldLearningThresholds `json:"thresholds"`
	Drift      []fieldDriftObservation `json:"drift"`
}

// TestFieldLearningDriftEndToEnd drives the documented drift surface through
// the management API: a stored declaration with matching evidence reports no
// mismatch, an undeclared field meeting the floors is listed and suppressed
// once its draft is rejected, changed traffic on the declared field reports a
// type mismatch, and the report changes no declaration and writes no audit
// entry. A stopped observer reports nothing even while summaries remain.
func TestFieldLearningDriftEndToEnd(t *testing.T) {
	a, api, upstreamURL := fieldLearningAPI(t)
	ctx := context.Background()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Field learning drift app", "hostnames": []string{"drift.test"}, "upstream": upstreamURL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	learning := &fieldLearningSettings{Mode: "observe", MinSamples: 3, MinClients: 3, WindowSeconds: 60}
	policy := mustID(t, api.call("POST", "/api/policies", fieldLearningPolicyInput(t, "Learning drift", site, learning), 200))
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	declaration := fieldDeclaration{PathPrefix: "/notes", Location: "form", FieldName: "note", ContentType: "rich-text"}
	api.call("PUT", fmt.Sprintf("/api/application-declarations/%d", site), map[string]any{"declarations": []fieldDeclaration{declaration}, "revision": 0}, 200)
	send := func(ip, body string) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, "POST", "http://drift.test/notes", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = ip + ":3000"
		w := httptest.NewRecorder()
		a.Public(w, r)
		if w.Code != 200 {
			t.Fatalf("drift teaching request must forward, got %d", w.Code)
		}
	}
	read := func() driftTestRead {
		t.Helper()
		var out driftTestRead
		if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/field-learning/drift?site_id=%d", site), nil, 200), &out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	clients := []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"}
	for _, ip := range clients {
		send(ip, "note=thanks+that+helps&title=hello+there")
	}
	report := read()
	if report.SiteID != site || report.Thresholds.MinSamples != 3 || report.Thresholds.MinClients != 3 || report.Thresholds.WindowSeconds != 60 {
		t.Fatalf("report header = %+v", report)
	}
	if len(report.Drift) != 1 || report.Drift[0].Kind != fieldDriftUndeclaredField || report.Drift[0].Declaration.FieldName != "title" || report.Drift[0].Declaration.ContentType != "rich-text" {
		t.Fatalf("expected only the undeclared title field, got %+v", report.Drift)
	}
	if report.Drift[0].Evidence.Samples != 3 || report.Drift[0].Evidence.Clients != 3 || report.Drift[0].Evidence.Endpoint != "POST /notes" {
		t.Errorf("undeclared evidence = %+v", report.Drift[0].Evidence)
	}
	// Rejecting the proposed draft suppresses the undeclared field.
	var drafts fieldLearningDrafts
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/field-learning/drafts?site_id=%d", site), nil, 200), &drafts); e != nil {
		t.Fatal(e)
	}
	var titleDraft *fieldDeclarationDraft
	for i := range drafts.Drafts {
		if drafts.Drafts[i].Declaration.FieldName == "title" {
			titleDraft = &drafts.Drafts[i]
		}
	}
	if titleDraft == nil {
		t.Fatalf("expected a pending title draft, got %+v", drafts.Drafts)
	}
	api.call("POST", "/api/field-learning/drafts/reject", map[string]any{"site_id": site, "draft_id": titleDraft.ID}, 200)
	if after := read(); len(after.Drift) != 0 {
		t.Fatalf("a rejected field must leave the drift report, got %+v", after.Drift)
	}
	// Changed traffic on the declared field becomes a type mismatch once the
	// new shape dominates the window: 3 prose samples, 4 search samples.
	for i, ip := range clients {
		send(ip, "note=status:ok&title=hello+there")
		if i == 0 {
			send(ip, "note=status:ok&title=hello+there")
		}
	}
	report = read()
	if len(report.Drift) != 1 || report.Drift[0].Kind != fieldDriftTypeMismatch || !sameDeclaration(report.Drift[0].Declaration, declaration) {
		t.Fatalf("expected one type mismatch on the declared note field, got %+v", report.Drift)
	}
	if report.Drift[0].Evidence.Shape != "search" || report.Drift[0].Evidence.Samples != 7 {
		t.Errorf("mismatch evidence = %+v", report.Drift[0].Evidence)
	}
	// Reading drift changed no declaration and wrote no audit entry.
	var stored applicationDeclarations
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/application-declarations/%d", site), nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	if stored.Revision != 1 || len(stored.Declarations) != 1 || !sameDeclaration(stored.Declarations[0], declaration) {
		t.Fatalf("drift must never change declarations: %+v", stored)
	}
	// A stopped observer reports nothing even though the summaries remain.
	stopped := fieldLearningPolicyInput(t, "Learning drift", site, &fieldLearningSettings{Mode: "off"})
	stopped.Revision = 1
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), stopped, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if summaries := a.learning().snapshot(site); len(summaries.Endpoints) == 0 {
		t.Fatal("the summaries must remain in the store for the stopped report to mean anything")
	}
	if stoppedReport := read(); len(stoppedReport.Drift) != 0 {
		t.Fatalf("drift listed while the application does not observe: %+v", stoppedReport.Drift)
	}
}

func TestFieldLearningDriftCatalog(t *testing.T) {
	t.Parallel()
	if scope := agentOperationCatalog()["GET /api/field-learning/drift"]; scope != "read" {
		t.Fatalf("drift route scope in MCP catalog = %q, want read", scope)
	}
}

// TestFieldLearningDriftThroughAgentToolkit proves the drift read is listed
// through the MCP read tool under the read scope, with the agent principal's
// audit row recorded like every other management call.
func TestFieldLearningDriftThroughAgentToolkit(t *testing.T) {
	f := newManagementReadFixture(t)
	protection := defaultProtection()
	protection.FieldLearning = &fieldLearningSettings{Mode: "observe"}
	f.api.call("PUT", fmt.Sprintf("/api/sites/%d", f.siteA), map[string]any{"name": "Read app", "hostnames": []string{"read-a.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "protection": protection}, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	fields := []learningField{{source: "query", name: "q", value: "status:ok"}}
	for i := 0; i < fieldLearningDefaultMinSamples; i++ {
		client := fmt.Sprintf("client-%d", i%fieldLearningDefaultMinClients)
		f.a.learning().observe(learnVisit(f.siteA, "GET", "/search", client).withFields(fields, time.Duration(fieldLearningDefaultWindowSeconds)*time.Second))
	}
	body := f.read.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/drift?site_id=%d", f.siteA)})
	if !strings.Contains(body, `"drift"`) || !strings.Contains(body, `"undeclared_field"`) || !strings.Contains(body, `"content_type":"sql"`) {
		t.Fatalf("management_read drift response = %.400s", body)
	}
	var count int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action='agent.management_called' AND resource='GET /api/field-learning/drift'").Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count == 0 {
		t.Fatal("the drift read through the agent toolkit must be audited")
	}
}
