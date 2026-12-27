package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// draftTestStore returns a store with a settable clock so window and expiry
// behaviour is driven without sleeping.
func draftTestStore(clock *time.Time) *fieldLearningStore {
	store := newFieldLearningStore()
	store.now = func() time.Time { return *clock }
	return store
}

// learnVisit names one observation for the store; withFields adds what it
// carries and the evidence window.
func learnVisit(site int64, method, path, client string) learningObservation {
	return learningObservation{site: site, method: method, path: path, client: client}
}

func (o learningObservation) withFields(fields []learningField, window time.Duration) learningObservation {
	o.fields = fields
	o.window = window
	return o
}

// observeMany folds one observation into the store the given number of times.
func observeMany(store *fieldLearningStore, observation learningObservation, times int) {
	for i := 0; i < times; i++ {
		store.observe(observation)
	}
}

func TestFieldLearningDraftThresholds(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := draftTestStore(&clock)
	thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 60}
	window := time.Minute
	fields := []learningField{{source: "query", name: "q", value: "thanks that helps"}}
	// One client, above the sample floor, never reaches the client floor.
	observeMany(store, learnVisit(1, "GET", "/search", "client-a").withFields(fields, window), 6)
	if drafts := store.drafts(1, thresholds); len(drafts) != 0 {
		t.Fatalf("a single client must not produce a draft, got %+v", drafts)
	}
	// Two clients below the sample floor draft nothing.
	observeMany(store, learnVisit(2, "GET", "/search", "client-a").withFields(fields, window), 2)
	observeMany(store, learnVisit(2, "GET", "/search", "client-b").withFields(fields, window), 1)
	if drafts := store.drafts(2, thresholds); len(drafts) != 0 {
		t.Fatalf("below the sample floor must produce no draft, got %+v", drafts)
	}
	// The fourth sample on site 2 meets both floors.
	observeMany(store, learnVisit(2, "GET", "/search", "client-b").withFields(fields, window), 1)
	drafts := store.drafts(2, thresholds)
	if len(drafts) != 1 {
		t.Fatalf("expected one draft, got %+v", drafts)
	}
	draft := drafts[0]
	if draft.Declaration.PathPrefix != "/search" || draft.Declaration.Location != "query" || draft.Declaration.FieldName != "q" || draft.Declaration.ContentType != "rich-text" {
		t.Errorf("declaration = %+v", draft.Declaration)
	}
	if draft.Confidence != 1 || draft.Evidence.Share != 1 || draft.Evidence.Samples != 4 || draft.Evidence.Matching != 4 || draft.Evidence.Clients != 2 {
		t.Errorf("confidence/evidence = %+v / %+v", draft.Confidence, draft.Evidence)
	}
	if draft.Warning != "" {
		t.Errorf("prose draft must carry no warning, got %q", draft.Warning)
	}
	// Site 1 drafts once a second client joins it.
	observeMany(store, learnVisit(1, "GET", "/search", "client-b").withFields(fields, window), 1)
	if drafts := store.drafts(1, thresholds); len(drafts) != 1 || drafts[0].Evidence.Samples != 7 {
		t.Errorf("site 1 draft after a second client = %+v", drafts)
	}
	// The summary still reports the stage-1 cumulative sample count.
	if snapshot := store.snapshot(1); snapshot.Endpoints[0].Fields["query:q"].Samples != 7 {
		t.Errorf("snapshot samples = %d, want 7", snapshot.Endpoints[0].Fields["query:q"].Samples)
	}
}

func TestFieldLearningDraftWindow(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := draftTestStore(&clock)
	thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 60}
	window := time.Minute
	fields := []learningField{{source: "body", name: "note", value: "thanks that helps"}}
	observeMany(store, learnVisit(1, "POST", "/notes", "client-a").withFields(fields, window), 3)
	observeMany(store, learnVisit(1, "POST", "/notes", "client-b").withFields(fields, window), 1)
	if drafts := store.drafts(1, thresholds); len(drafts) != 1 {
		t.Fatalf("fresh evidence must draft, got %+v", drafts)
	}
	// Past the window the old samples no longer count.
	clock = clock.Add(61 * time.Second)
	if drafts := store.drafts(1, thresholds); len(drafts) != 0 {
		t.Fatalf("evidence older than the window must not draft, got %+v", drafts)
	}
	// New traffic inside the next window drafts again, counting only the
	// samples inside that window.
	observeMany(store, learnVisit(1, "POST", "/notes", "client-a").withFields(fields, window), 2)
	observeMany(store, learnVisit(1, "POST", "/notes", "client-b").withFields(fields, window), 2)
	drafts := store.drafts(1, thresholds)
	if len(drafts) != 1 {
		t.Fatalf("fresh evidence after the window must draft, got %+v", drafts)
	}
	if got := drafts[0].Evidence.Samples; got != 4 {
		t.Errorf("window samples = %d, want 4 (old samples excluded)", got)
	}
}

func TestFieldLearningDraftDominantShape(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := draftTestStore(&clock)
	thresholds := fieldLearningThresholds{MinSamples: 10, MinClients: 2, WindowSeconds: 3600}
	for i := 0; i < 6; i++ {
		observeMany(store, learnVisit(1, "POST", "/notes", "client-a").withFields([]learningField{{source: "body", name: "note", value: "thanks that helps"}}, time.Hour), 1)
	}
	for i := 0; i < 4; i++ {
		observeMany(store, learnVisit(1, "POST", "/notes", "client-b").withFields([]learningField{{source: "body", name: "note", value: "<p>hello team</p>"}}, time.Hour), 1)
	}
	drafts := store.drafts(1, thresholds)
	if len(drafts) != 1 {
		t.Fatalf("expected one draft, got %+v", drafts)
	}
	draft := drafts[0]
	if draft.Evidence.Shape != "prose" || draft.Evidence.Matching != 6 || draft.Evidence.Samples != 10 || draft.Confidence != 0.6 || draft.Evidence.Share != 0.6 {
		t.Errorf("dominant-shape evidence = %+v confidence %v", draft.Evidence, draft.Confidence)
	}
	if draft.Evidence.Shapes["prose"] != 6 || draft.Evidence.Shapes["markup"] != 4 {
		t.Errorf("window shape counts = %+v", draft.Evidence.Shapes)
	}
}

// TestFieldLearningDraftWarnsOnObservedMarkup pins the warning for a
// rich-text draft whose window holds markup that is not the dominant shape:
// the waiver exempts the HTML-tag and script families in the field whether or
// not markup outnumbers prose, so any observed markup sample must warn.
func TestFieldLearningDraftWarnsOnObservedMarkup(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := draftTestStore(&clock)
	thresholds := fieldLearningThresholds{MinSamples: 10, MinClients: 2, WindowSeconds: 3600}
	prose := []learningField{{source: "body", name: "note", value: "thanks that helps"}}
	markup := []learningField{{source: "body", name: "note", value: "<p>hello team</p>"}}
	for i := 0; i < 6; i++ {
		store.observe(learnVisit(1, "POST", "/notes", "client-a").withFields(prose, time.Hour))
	}
	for i := 0; i < 4; i++ {
		store.observe(learnVisit(1, "POST", "/notes", "client-b").withFields(markup, time.Hour))
	}
	drafts := store.drafts(1, thresholds)
	if len(drafts) != 1 {
		t.Fatalf("expected one draft, got %+v", drafts)
	}
	draft := drafts[0]
	if draft.Declaration.ContentType != "rich-text" || draft.Evidence.Shape != "prose" {
		t.Fatalf("prose-dominant window drafted %+v with shape %q", draft.Declaration, draft.Evidence.Shape)
	}
	if draft.Evidence.Shapes["markup"] != 4 || draft.Evidence.Shapes["prose"] != 6 {
		t.Fatalf("window shape counts = %+v", draft.Evidence.Shapes)
	}
	if !strings.Contains(draft.Warning, "markup") {
		t.Fatalf("a rich-text draft whose window holds markup must carry the markup warning, got %q", draft.Warning)
	}
}

func TestFieldLearningDraftContentTypesAndWarnings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		value      string
		wantType   string
		wantWarned bool
	}{
		{"prose", "thanks that helps", "rich-text", false},
		{"markup", "<p>hello team</p>", "rich-text", true},
		{"search", "status:ok", "sql", true},
		{"numeric", "42", "", false},
		{"identifier", "user_id", "", false},
		{"mixed", "A1B2-C3D4", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := classifyFieldShape(tc.value); got != tc.name {
				t.Fatalf("fixture shape = %q, want %q", got, tc.name)
			}
			clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
			store := draftTestStore(&clock)
			thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 3600}
			fields := []learningField{{source: "query", name: "q", value: tc.value}}
			observeMany(store, learnVisit(1, "GET", "/search", "client-a").withFields(fields, time.Hour), 2)
			observeMany(store, learnVisit(1, "GET", "/search", "client-b").withFields(fields, time.Hour), 2)
			drafts := store.drafts(1, thresholds)
			if tc.wantType == "" {
				if len(drafts) != 0 {
					t.Fatalf("shape %q must produce no draft, got %+v", tc.name, drafts)
				}
				return
			}
			if len(drafts) != 1 {
				t.Fatalf("expected one draft, got %+v", drafts)
			}
			if drafts[0].Declaration.ContentType != tc.wantType {
				t.Errorf("content type = %q, want %q", drafts[0].Declaration.ContentType, tc.wantType)
			}
			if warned := drafts[0].Warning != ""; warned != tc.wantWarned {
				t.Errorf("warning = %q, want warned=%v", drafts[0].Warning, tc.wantWarned)
			}
		})
	}
}

func TestFieldLearningDraftLocationsAndPrefix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		method     string
		path       string
		source     string
		field      string
		wantDraft  bool
		wantPrefix string
		wantLoc    string
		wantName   string
	}{
		{"query", "GET", "/kb/articles", "query", "q", true, "/kb/articles", "query", "q"},
		{"form body", "POST", "/kb/articles", "body", "notes", true, "/kb/articles", "form", "notes"},
		{"json body", "POST", "/api/snippets", "body", "json.post.content", true, "/api/snippets", "json", "post.content"},
		{"id placeholder", "GET", "/items/{id}", "query", "q", true, "/items", "query", "q"},
		{"leading placeholder", "GET", "/{uuid}/edit", "query", "q", true, "/", "query", "q"},
		{"bracketed name", "GET", "/search", "query", "a[0]", false, "", "", ""},
		{"empty json name", "POST", "/search", "body", "json.", false, "", "", ""},
		{"too long name", "GET", "/search", "query", strings.Repeat("a", 65), false, "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
			store := draftTestStore(&clock)
			thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 3600}
			fields := []learningField{{source: tc.source, name: tc.field, value: "thanks that helps"}}
			observeMany(store, learnVisit(1, tc.method, tc.path, "client-a").withFields(fields, time.Hour), 2)
			observeMany(store, learnVisit(1, tc.method, tc.path, "client-b").withFields(fields, time.Hour), 2)
			drafts := store.drafts(1, thresholds)
			if !tc.wantDraft {
				if len(drafts) != 0 {
					t.Fatalf("expected no draft, got %+v", drafts)
				}
				return
			}
			if len(drafts) != 1 {
				t.Fatalf("expected one draft, got %+v", drafts)
			}
			declaration := drafts[0].Declaration
			if declaration.PathPrefix != tc.wantPrefix || declaration.Location != tc.wantLoc || declaration.FieldName != tc.wantName {
				t.Errorf("declaration = %+v, want prefix %q location %q name %q", declaration, tc.wantPrefix, tc.wantLoc, tc.wantName)
			}
		})
	}
}

func TestFieldLearningDraftDeduplicatesEndpoints(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	store := draftTestStore(&clock)
	thresholds := fieldLearningThresholds{MinSamples: 4, MinClients: 2, WindowSeconds: 3600}
	fields := []learningField{{source: "query", name: "q", value: "status:ok"}}
	// Two methods on one path draft the same application declaration; the
	// stronger evidence (more samples) wins.
	observeMany(store, learnVisit(1, "GET", "/search", "client-a").withFields(fields, time.Hour), 2)
	observeMany(store, learnVisit(1, "GET", "/search", "client-b").withFields(fields, time.Hour), 2)
	observeMany(store, learnVisit(1, "POST", "/search", "client-a").withFields(fields, time.Hour), 4)
	observeMany(store, learnVisit(1, "POST", "/search", "client-b").withFields(fields, time.Hour), 2)
	drafts := store.drafts(1, thresholds)
	if len(drafts) != 1 {
		t.Fatalf("two endpoints with the same declaration must deduplicate, got %+v", drafts)
	}
	if drafts[0].Evidence.Samples != 6 || drafts[0].Evidence.Endpoint != "POST /search" {
		t.Errorf("expected the stronger POST evidence, got %+v", drafts[0].Evidence)
	}
}

func TestFieldLearningDraftSettingsValidation(t *testing.T) {
	t.Parallel()
	settings := &fieldLearningSettings{Mode: "observe"}
	if e := settings.normalize(); e != nil {
		t.Fatalf("valid settings refused: %v", e)
	}
	if settings.MinSamples != fieldLearningDefaultMinSamples || settings.MinClients != fieldLearningDefaultMinClients || settings.WindowSeconds != fieldLearningDefaultWindowSeconds {
		t.Errorf("defaults = %+v", settings)
	}
	bad := []fieldLearningSettings{
		{Mode: "observe", MinSamples: -1},
		{Mode: "observe", MinSamples: fieldLearningMaxMinSamples + 1},
		{Mode: "observe", MinClients: 1},
		{Mode: "observe", MinClients: fieldLearningMaxClients + 1},
		{Mode: "observe", WindowSeconds: fieldLearningMinWindowSeconds - 1},
		{Mode: "observe", WindowSeconds: fieldLearningMaxWindowSeconds + 1},
	}
	for _, candidate := range bad {
		if e := candidate.normalize(); e == nil {
			t.Errorf("settings %+v must be refused", candidate)
		}
	}
	edges := fieldLearningSettings{Mode: "observe", MinSamples: 1, MinClients: fieldLearningMinClients, WindowSeconds: fieldLearningMinWindowSeconds}
	edges2 := fieldLearningSettings{Mode: "observe", MinSamples: fieldLearningMaxMinSamples, MinClients: fieldLearningMaxClients, WindowSeconds: fieldLearningMaxWindowSeconds}
	if e := edges.normalize(); e != nil {
		t.Errorf("lower bounds refused: %v", e)
	}
	if e := edges2.normalize(); e != nil {
		t.Errorf("upper bounds refused: %v", e)
	}
	if got := fieldLearningThresholdsFor(nil); got.MinSamples != fieldLearningDefaultMinSamples || got.MinClients != fieldLearningDefaultMinClients || got.WindowSeconds != fieldLearningDefaultWindowSeconds {
		t.Errorf("nil settings thresholds = %+v", got)
	}
	if got := fieldLearningThresholdsFor(&fieldLearningSettings{Mode: "observe"}); got.MinSamples != fieldLearningDefaultMinSamples {
		t.Errorf("zero-valued thresholds must fall back to defaults, got %+v", got)
	}
}

// TestFieldLearningDraftSettingsResolution pins how the drafts listing picks
// the option it measures against: the first observing binding in priority
// order, the application's protection settings only when no unfiltered
// binding serves its traffic, and nothing while the application does not
// observe.
func TestFieldLearningDraftSettingsResolution(t *testing.T) {
	t.Parallel()
	compile := func(learning *fieldLearningSettings) *protectionPolicy {
		settings := defaultProtection()
		settings.FieldLearning = learning
		compiled, e := compileProtection(settings)
		if e != nil {
			t.Fatalf("compile protection: %v", e)
		}
		return compiled
	}
	observe := compile(&fieldLearningSettings{Mode: "observe", MinSamples: 5, MinClients: 2, WindowSeconds: 86400})
	off := compile(&fieldLearningSettings{Mode: "off"})
	siteObserve := compile(&fieldLearningSettings{Mode: "observe", MinSamples: 7, MinClients: 2, WindowSeconds: 120})
	scoped := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	cases := []struct {
		name       string
		bindings   []compiledPolicyBinding
		protection *protectionPolicy
		want       *fieldLearningSettings
	}{
		{"observing range before unfiltered off", []compiledPolicyBinding{{CIDRs: scoped, Protection: observe}, {Protection: off}}, nil, observe.FieldLearning},
		{"unfiltered off shadows a later observing range", []compiledPolicyBinding{{Protection: off}, {CIDRs: scoped, Protection: observe}}, nil, nil},
		{"observing range only", []compiledPolicyBinding{{CIDRs: scoped, Protection: observe}}, nil, observe.FieldLearning},
		{"unfiltered observe", []compiledPolicyBinding{{Protection: observe}}, nil, observe.FieldLearning},
		{"filtered off falls back to observing protection settings", []compiledPolicyBinding{{CIDRs: scoped, Protection: off}}, siteObserve, siteObserve.FieldLearning},
		{"no bindings uses protection settings", nil, siteObserve, siteObserve.FieldLearning},
		{"unfiltered off over observing protection settings", []compiledPolicyBinding{{Protection: off}}, siteObserve, nil},
		{"nothing configured", nil, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := &App{}
			snap := &snapshot{policyBindings: map[int64][]compiledPolicyBinding{1: tc.bindings}, protection: map[int64]*protectionPolicy{}}
			if tc.protection != nil {
				snap.protection[1] = tc.protection
			}
			a.active.Store(snap)
			if got := a.fieldLearningSettingsForSite(1); got != tc.want {
				t.Fatalf("resolved settings = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestFieldLearningDraftListingFollowsObservingBinding drives the listing
// through the management API: an address-filtered binding observing with its
// own thresholds drafts even though the unfiltered binding is off, the
// listing reports the observing policy's thresholds, and turning observation
// off hides drafts the store still holds.
func TestFieldLearningDraftListingFollowsObservingBinding(t *testing.T) {
	a, api, upstreamURL := fieldLearningAPI(t)
	ctx := context.Background()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Field learning range app", "hostnames": []string{"drafts.test"}, "upstream": upstreamURL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	unfiltered := fieldLearningPolicyInput(t, "Unfiltered off", site, &fieldLearningSettings{Mode: "off"})
	api.call("POST", "/api/policies", unfiltered, 200)
	inspecting := fieldLearningPolicyInput(t, "Observing range", site, &fieldLearningSettings{Mode: "observe", MinSamples: 3, MinClients: 3, WindowSeconds: 60})
	inspecting.Applications = []policyAssignment{{SiteID: site, SourceCIDRs: []string{"203.0.113.0/24"}, Priority: 10}}
	observing := mustID(t, api.call("POST", "/api/policies", inspecting, 200))
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	send := func(ip string) int {
		r := httptest.NewRequestWithContext(ctx, "GET", "http://drafts.test/search?q=status:ok", nil)
		r.RemoteAddr = ip + ":3000"
		w := httptest.NewRecorder()
		a.Public(w, r)
		return w.Code
	}
	for _, ip := range []string{"203.0.113.5", "203.0.113.6", "203.0.113.7"} {
		if code := send(ip); code != 200 {
			t.Fatalf("request from %s must forward, got %d", ip, code)
		}
	}
	read := func() struct {
		Thresholds fieldLearningThresholds `json:"thresholds"`
		Drafts     []fieldDeclarationDraft `json:"drafts"`
	} {
		t.Helper()
		var out struct {
			Thresholds fieldLearningThresholds `json:"thresholds"`
			Drafts     []fieldDeclarationDraft `json:"drafts"`
		}
		if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/field-learning/drafts?site_id=%d", site), nil, 200), &out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	listed := read()
	if listed.Thresholds.MinSamples != 3 || listed.Thresholds.MinClients != 3 || listed.Thresholds.WindowSeconds != 60 {
		t.Fatalf("thresholds = %+v, want the observing binding's", listed.Thresholds)
	}
	if len(listed.Drafts) != 1 || listed.Drafts[0].Declaration.PathPrefix != "/search" {
		t.Fatalf("expected the observing binding's draft, got %+v", listed.Drafts)
	}
	// Turning observation off hides drafts the store still holds.
	stopped := inspecting
	stopped.Spec.FieldLearning = &fieldLearningSettings{Mode: "off"}
	stopped.Revision = 1
	api.call("PUT", fmt.Sprintf("/api/policies/%d", observing), stopped, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if stored := a.learning().snapshot(site); len(stored.Endpoints) == 0 {
		t.Fatalf("the summaries must remain in the store for the refusal to mean anything")
	}
	if after := read(); len(after.Drafts) != 0 {
		t.Fatalf("drafts listed while the application does not observe: %+v", after.Drafts)
	}
}

func TestFieldLearningDraftCatalog(t *testing.T) {
	t.Parallel()
	if scope := agentOperationCatalog()["GET /api/field-learning/drafts"]; scope != "read" {
		t.Fatalf("drafts route scope in MCP catalog = %q, want read", scope)
	}
}

// TestFieldLearningDraftsThroughAgentToolkit proves the drafts route is listed
// through the MCP read tool under the read scope, with the agent principal's
// audit row recorded like every other management call.
func TestFieldLearningDraftsThroughAgentToolkit(t *testing.T) {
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
	body := f.read.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/field-learning/drafts?site_id=%d", f.siteA)})
	if !strings.Contains(body, `"drafts"`) || !strings.Contains(body, `"path_prefix":"/search"`) || !strings.Contains(body, `"content_type":"sql"`) {
		t.Fatalf("management_read drafts response = %.400s", body)
	}
	var count int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action='agent.management_called' AND resource='GET /api/field-learning/drafts'").Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count == 0 {
		t.Fatal("the drafts read through the agent toolkit must be audited")
	}
}

// TestFieldLearningDraftsEndToEnd drives the documented surface end to end:
// a policy saves the thresholds, allowed requests from distinct clients teach
// the observer, the management read returns the draft, and the application's
// declarations stay untouched (nothing applies automatically).
func TestFieldLearningDraftsEndToEnd(t *testing.T) {
	a, api, upstreamURL := fieldLearningAPI(t)
	ctx := context.Background()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Field learning drafts app", "hostnames": []string{"drafts.test"}, "upstream": upstreamURL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	learning := &fieldLearningSettings{Mode: "observe", MinSamples: 3, MinClients: 3, WindowSeconds: 60}
	api.call("POST", "/api/policies", fieldLearningPolicyInput(t, "Learning drafts", site, learning), 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	send := func(ip, query string) int {
		r := httptest.NewRequestWithContext(ctx, "GET", "http://drafts.test/search"+query, nil)
		r.RemoteAddr = ip + ":3000"
		w := httptest.NewRecorder()
		a.Public(w, r)
		return w.Code
	}
	for i, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
		if code := send(ip, "?q=status:ok"); code != 200 {
			t.Fatalf("request %d must forward, got %d", i, code)
		}
	}
	var read struct {
		Thresholds fieldLearningThresholds `json:"thresholds"`
		Drafts     []fieldDeclarationDraft `json:"drafts"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/field-learning/drafts?site_id=%d", site), nil, 200), &read); e != nil {
		t.Fatal(e)
	}
	if read.Thresholds.MinSamples != 3 || read.Thresholds.MinClients != 3 || read.Thresholds.WindowSeconds != 60 {
		t.Fatalf("thresholds = %+v", read.Thresholds)
	}
	if len(read.Drafts) != 1 {
		t.Fatalf("expected one draft, got %+v", read.Drafts)
	}
	draft := read.Drafts[0]
	if draft.Declaration.PathPrefix != "/search" || draft.Declaration.Location != "query" || draft.Declaration.FieldName != "q" || draft.Declaration.ContentType != "sql" {
		t.Errorf("declaration = %+v", draft.Declaration)
	}
	if draft.Evidence.Samples != 3 || draft.Evidence.Clients != 3 || draft.Confidence != 1 || draft.Warning == "" {
		t.Errorf("evidence = %+v confidence %v warning %q", draft.Evidence, draft.Confidence, draft.Warning)
	}
	// Nothing applies automatically: the application still has no declarations.
	var declarations applicationDeclarations
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/application-declarations/%d", site), nil, 200), &declarations); e != nil {
		t.Fatal(e)
	}
	if len(declarations.Declarations) != 0 {
		t.Fatalf("drafts must not write declarations, got %+v", declarations.Declarations)
	}
}
