package app

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Application field declarations (issue #301): the declaration set lives on
// the application, so validation, storage and the management API are tested
// against that surface, not against a policy save.

func TestNormalizeFieldDeclarations(t *testing.T) {
	t.Parallel()
	// Canonicalization sorts and dedupes so two applications declaring the
	// same fields hold identical rows.
	normalized, e := normalizeFieldDeclarations([]fieldDeclaration{
		{PathPrefix: "/b", Location: "form", FieldName: "z"},
		{PathPrefix: "/b", Location: "form", FieldName: "a"},
		{PathPrefix: "/b", Location: "form", FieldName: "a"},
		{PathPrefix: "/a", Location: "query", FieldName: "x"},
		{PathPrefix: "/a", Location: "query", FieldName: "x"},
	})
	if e != nil {
		t.Fatal(e)
	}
	want := []fieldDeclaration{
		{PathPrefix: "/a", Location: "query", FieldName: "x", ContentType: "rich-text"},
		{PathPrefix: "/b", Location: "form", FieldName: "a", ContentType: "rich-text"},
		{PathPrefix: "/b", Location: "form", FieldName: "z", ContentType: "rich-text"},
	}
	if !slices.EqualFunc(normalized, want, sameDeclaration) {
		t.Fatalf("declarations not canonical: %+v want %+v", normalized, want)
	}
	// Defaults: a missing location is a form argument and a missing content
	// type is rich-text, so a minimal declaration stays valid.
	minimal, e := normalizeFieldDeclarations([]fieldDeclaration{{PathPrefix: "/kb", FieldName: "body"}})
	if e != nil || len(minimal) != 1 || minimal[0].Location != "form" || minimal[0].ContentType != "rich-text" {
		t.Fatalf("minimal declaration not defaulted: %+v %v", minimal, e)
	}
	// An empty set stays empty, not nil-storing.
	if empty, e := normalizeFieldDeclarations(nil); e != nil || len(empty) != 0 {
		t.Fatalf("empty declaration set rejected: %+v %v", empty, e)
	}
	// Invalid declarations are rejected by name.
	for name, declarations := range map[string][]fieldDeclaration{
		"empty path":         {{PathPrefix: "", FieldName: "body"}},
		"path without /":     {{PathPrefix: "kb/articles", FieldName: "body"}},
		"path too long":      {{PathPrefix: "/" + strings.Repeat("a", 1024), FieldName: "body"}},
		"bad location":       {{PathPrefix: "/kb", Location: "header", FieldName: "body"}},
		"bad content type":   {{PathPrefix: "/kb", ContentType: "csv", FieldName: "body"}},
		"bad field name":     {{PathPrefix: "/kb", FieldName: "body content"}},
		"empty field name":   {{PathPrefix: "/kb", FieldName: ""}},
		"hosts on rich text": {{PathPrefix: "/kb", ContentType: "rich-text", FieldName: "body", ImportHosts: []string{"fonts.example.com"}}},
		"host with port":     {{PathPrefix: "/kb", ContentType: themeCSSContentType, FieldName: "css", ImportHosts: []string{"fonts.example.com:8443"}}},
		"host with at sign":  {{PathPrefix: "/kb", ContentType: themeCSSContentType, FieldName: "css", ImportHosts: []string{"user@fonts.example.com"}}},
		"host with percent":  {{PathPrefix: "/kb", ContentType: themeCSSContentType, FieldName: "css", ImportHosts: []string{"fonts%2eexample.com"}}},
		"host with scheme":   {{PathPrefix: "/kb", ContentType: themeCSSContentType, FieldName: "css", ImportHosts: []string{"https://fonts.example.com"}}},
		"host too long":      {{PathPrefix: "/kb", ContentType: themeCSSContentType, FieldName: "css", ImportHosts: []string{strings.Repeat("a", 254)}}},
		"too many hosts":     {{PathPrefix: "/kb", ContentType: themeCSSContentType, FieldName: "css", ImportHosts: []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com", "g.example.com", "h.example.com", "i.example.com", "j.example.com", "k.example.com", "l.example.com", "m.example.com", "n.example.com", "o.example.com", "p.example.com", "q.example.com"}}},
		"too many entries": func() []fieldDeclaration {
			entries := make([]fieldDeclaration, 33)
			for n := range entries {
				entries[n] = fieldDeclaration{PathPrefix: "/kb", FieldName: "body"}
			}
			return entries
		}(),
	} {
		if _, e := normalizeFieldDeclarations(declarations); e == nil {
			t.Errorf("%s: invalid declarations accepted", name)
		}
	}
	// A theme-css declaration's import hosts are canonicalized: lower case,
	// sorted and deduplicated; an empty list is dropped.
	theme, e := normalizeFieldDeclarations([]fieldDeclaration{
		{PathPrefix: "/admin/theme", Location: "form", FieldName: "css", ContentType: themeCSSContentType, ImportHosts: []string{"Fonts.Example.COM", "fonts.example.com", "cdn.example.org"}},
	})
	if e != nil {
		t.Fatalf("theme-css declaration rejected: %v", e)
	}
	if !slices.Equal(theme[0].ImportHosts, []string{"cdn.example.org", "fonts.example.com"}) {
		t.Fatalf("import hosts not canonicalized: %v", theme[0].ImportHosts)
	}
	bare, e := normalizeFieldDeclarations([]fieldDeclaration{{PathPrefix: "/admin/theme", FieldName: "css", ContentType: themeCSSContentType}})
	if e != nil || len(bare) != 1 || bare[0].ContentType != themeCSSContentType {
		t.Fatalf("theme-css declaration without hosts rejected: %+v %v", bare, e)
	}
	// The policy-side switches validate too: on/off with on as the default,
	// and the content-type allowlist accepts only known types.
	if value, e := normalizeDeclarationSwitch(""); e != nil || value != "on" {
		t.Fatalf("declarations switch default: %q %v", value, e)
	}
	for _, value := range []string{"on", "off"} {
		if _, e := normalizeDeclarationSwitch(value); e != nil {
			t.Fatalf("declarations switch %q rejected: %v", value, e)
		}
	}
	if _, e := normalizeDeclarationSwitch("sometimes"); e == nil {
		t.Fatal("invalid declarations switch accepted")
	}
	if types, e := normalizeDeclarationContentTypes([]string{"rich-text", "rich-text", "csv"}); e == nil {
		t.Fatalf("unknown content type accepted: %v", types)
	}
	if types, e := normalizeDeclarationContentTypes([]string{"rich-text"}); e != nil || !slices.Equal(types, []string{"rich-text"}) {
		t.Fatalf("content type allowlist not canonicalized: %v %v", types, e)
	}
	allTypes := []string{"rich-text", "shell", "sql", "code", "markdown"}
	if types, e := normalizeDeclarationContentTypes([]string{"sql", "markdown", "rich-text", "code", "shell", "sql"}); e != nil || !slices.Equal(types, []string{"code", "markdown", "rich-text", "shell", "sql"}) {
		t.Fatalf("new content types not accepted and canonicalized: %v %v", types, e)
	}
	for _, contentType := range allTypes {
		if normalized, e := normalizeFieldDeclarations([]fieldDeclaration{{PathPrefix: "/api", FieldName: "body", ContentType: contentType}}); e != nil || len(normalized) != 1 || normalized[0].ContentType != contentType {
			t.Fatalf("content type %q rejected or changed: %+v %v", contentType, normalized, e)
		}
	}
	if types, e := normalizeDeclarationContentTypes(nil); e != nil || types != nil {
		t.Fatalf("empty allowlist must stay empty: %v %v", types, e)
	}
}

// A policy save that still carries rich_text_fields is refused with the
// route the declarations moved to, so an operator following old
// documentation lands on the new surface instead of silently losing the
// waivers.
func TestPolicySaveRejectsRichTextFieldKeys(t *testing.T) {
	api := exceptionsAPITest(t)
	body := api.call("POST", "/api/policies", map[string]any{
		"spec": map[string]any{
			"name":                     "Rich text policy",
			"mode":                     "observe",
			"requests_per_second":      100,
			"burst":                    200,
			"site_requests_per_second": 100,
			"site_burst":               200,
			"groups":                   []any{},
			"managed_signatures": map[string]any{
				"mode":             "off",
				"rich_text_fields": []any{map[string]any{"path_prefix": "/kb", "argument_names": []string{"body"}}},
				"declarations":     "on",
			},
		},
		"applications": []any{},
	}, 400)
	if !strings.Contains(string(body), "application-declarations") {
		t.Fatalf("rejection does not name the new route: %s", body)
	}
	// The same policy without the removed key saves, and the switch
	// round-trips.
	mustID(t, api.call("POST", "/api/policies", map[string]any{
		"spec": map[string]any{
			"name":                     "Declarations switch",
			"mode":                     "observe",
			"requests_per_second":      100,
			"burst":                    200,
			"site_requests_per_second": 100,
			"site_burst":               200,
			"groups":                   []any{},
			"managed_signatures":       map[string]any{"mode": "off", "declarations": "off", "declaration_content_types": []string{"rich-text"}},
		},
		"applications": []any{},
	}, 200))
}

// The application-declarations API stores a declaration set per
// application: saves are canonicalized, revision-guarded and audited, and
// the read-back returns the application's set.
func TestApplicationDeclarationsAPI(t *testing.T) {
	api := exceptionsAPITest(t)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0,
		"name": "Declarations app", "hostnames": []string{"declarations.test"},
		"upstream": "http://127.0.0.1:9", "enabled": true,
	}, 200))
	// An application with no row reads an empty set, like application access.
	var current applicationDeclarations
	if e := json.Unmarshal(api.call("GET", "/api/application-declarations/"+itoa(site), nil, 200), &current); e != nil {
		t.Fatal(e)
	}
	if current.SiteID != site || current.Revision != 0 || len(current.Declarations) != 0 {
		t.Fatalf("empty declaration set not returned: %+v", current)
	}
	// A save canonicalizes the set and bumps the revision.
	api.call("PUT", "/api/application-declarations/"+itoa(site), map[string]any{
		"revision": 0,
		"declarations": []any{
			map[string]any{"path_prefix": "/kb", "location": "form", "field_name": "body"},
			map[string]any{"path_prefix": "/kb", "field_name": "body"},
			map[string]any{"path_prefix": "/kb", "location": "query", "field_name": "body"},
		},
	}, 200)
	if e := json.Unmarshal(api.call("GET", "/api/application-declarations/"+itoa(site), nil, 200), &current); e != nil {
		t.Fatal(e)
	}
	if current.Revision != 1 || len(current.Declarations) != 2 {
		t.Fatalf("declaration set not canonicalized or revision not bumped: %+v", current)
	}
	for _, declaration := range current.Declarations {
		if declaration.ContentType != "rich-text" {
			t.Fatalf("content type not defaulted: %+v", declaration)
		}
	}
	// A stale revision is refused.
	body := api.call("PUT", "/api/application-declarations/"+itoa(site), map[string]any{
		"revision":     0,
		"declarations": []any{},
	}, 409)
	if !strings.Contains(string(body), "reload") {
		t.Fatalf("revision conflict does not say what to do: %s", body)
	}
	// An invalid declaration is refused by name and changes nothing.
	api.call("PUT", "/api/application-declarations/"+itoa(site), map[string]any{
		"revision":     1,
		"declarations": []any{map[string]any{"path_prefix": "/kb", "field_name": "bad name"}},
	}, 400)
	var after applicationDeclarations
	if e := json.Unmarshal(api.call("GET", "/api/application-declarations/"+itoa(site), nil, 200), &after); e != nil {
		t.Fatal(e)
	}
	if len(after.Declarations) != 2 || after.Revision != 1 {
		t.Fatalf("refused save changed the stored set: %+v", after)
	}
	// The list route carries every application, with an empty set for the
	// ones without a row.
	var listed []applicationDeclarations
	if e := json.Unmarshal(api.call("GET", "/api/application-declarations", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	if len(listed) != 1 || listed[0].SiteID != site {
		t.Fatalf("declaration list wrong: %+v", listed)
	}
	// An unknown application is a 404, not an empty set.
	api.call("GET", "/api/application-declarations/99999", nil, 404)
	api.call("PUT", "/api/application-declarations/99999", map[string]any{"revision": 0, "declarations": []any{}}, 404)
	// The save is audited.
	if body := api.call("GET", "/api/audit", nil, 200); !strings.Contains(string(body), "application_declarations.saved") {
		t.Fatalf("declaration save not audited: %s", string(body)[:200])
	}
}

// TestRichTextFieldMigrationMovesLegacyPolicyEntries proves the schema-38
// migration on a populated database: every application assigned to a shared
// policy that still carries legacy rich_text_fields receives the field
// declarations the old waiver matched — a plain argument name in both
// request placements, a json.-prefixed name as one JSON body-path
// declaration — the policy keeps everything except the removed key, and
// re-running the shipped block copies nothing. The migrated rows are then
// read the way the request path reads them, so the test asserts decisions,
// not row shapes: the waivers they grant per path equal the waivers the
// legacy entry granted before the move.
func TestRichTextFieldMigrationMovesLegacyPolicyEntries(t *testing.T) {
	a := newTestReplica(t, testDB(t))
	ctx := context.Background()
	// Seed the pre-migration state an upgraded deployment holds: two
	// applications share one policy whose managed_signatures carries
	// rich_text_fields. The API refuses that key now, so the fixture is
	// written directly.
	legacy := `{"name":"Shared policy","mode":"block","managed_signatures":{"mode":"block","rich_text_fields":[{"path_prefix":"/kb/articles","argument_names":["body","summary"]},{"path_prefix":"/api","argument_names":["json.post.content","body"]}]}}`
	var cmsID, shopID, policyID int64
	if e := a.db.QueryRow(ctx, "INSERT INTO sites(name,hostnames,upstream) VALUES('CMS',ARRAY['cms.test'],'http://127.0.0.1:9') RETURNING id").Scan(&cmsID); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "INSERT INTO sites(name,hostnames,upstream) VALUES('Shop',ARRAY['shop.test'],'http://127.0.0.1:9') RETURNING id").Scan(&shopID); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", legacy).Scan(&policyID); e != nil {
		t.Fatal(e)
	}
	for _, site := range []int64{cmsID, shopID} {
		if _, e := a.db.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,'{}',10000)", policyID, site); e != nil {
			t.Fatal(e)
		}
	}
	// The shipped version-41 block, extracted from the embedded schema, so
	// the test runs what deployments run rather than a copy of it.
	start := strings.Index(schema, "\n-- Version 41:")
	if start < 0 {
		t.Fatal("schema.sql lost its version 41 block")
	}
	block := schema[start:]
	if next := strings.Index(block[1:], "\n-- Version "); next >= 0 {
		block = block[:next+1]
	}
	runMigration := func() {
		if _, e := a.db.Exec(ctx, block); e != nil {
			t.Fatalf("version 41 migration failed: %v", e)
		}
	}
	runMigration()
	read := func(site int64) applicationDeclarations {
		var row applicationDeclarations
		var raw []byte
		if e := a.db.QueryRow(ctx, "SELECT site_id,declarations,revision FROM application_declarations WHERE site_id=$1", site).Scan(&row.SiteID, &raw, &row.Revision); e != nil {
			t.Fatalf("application %d was left without declarations: %v", site, e)
		}
		if e := json.Unmarshal(raw, &row.Declarations); e != nil {
			t.Fatal(e)
		}
		return row
	}
	// Both applications of the shared policy hold the same mapped set.
	// jsonb_agg does not promise an order, so the comparison runs through
	// the canonicalization the API applies.
	for _, site := range []int64{cmsID, shopID} {
		row := read(site)
		canonical, e := normalizeFieldDeclarations(row.Declarations)
		if e != nil {
			t.Fatalf("migrated declarations invalid: %v", e)
		}
		want := []fieldDeclaration{
			{PathPrefix: "/api", Location: "form", FieldName: "body", ContentType: "rich-text"},
			{PathPrefix: "/api", Location: "json", FieldName: "post.content", ContentType: "rich-text"},
			{PathPrefix: "/api", Location: "query", FieldName: "body", ContentType: "rich-text"},
			{PathPrefix: "/kb/articles", Location: "form", FieldName: "body", ContentType: "rich-text"},
			{PathPrefix: "/kb/articles", Location: "form", FieldName: "summary", ContentType: "rich-text"},
			{PathPrefix: "/kb/articles", Location: "query", FieldName: "body", ContentType: "rich-text"},
			{PathPrefix: "/kb/articles", Location: "query", FieldName: "summary", ContentType: "rich-text"},
		}
		if !slices.EqualFunc(canonical, want, sameDeclaration) || row.Revision != 1 {
			t.Fatalf("application %d migrated to %+v (revision %d)", site, canonical, row.Revision)
		}
	}
	before := read(cmsID)
	runMigration() // the block is idempotent: nothing changes on a re-run
	if after := read(cmsID); after.Revision != before.Revision || !slices.EqualFunc(before.Declarations, after.Declarations, sameDeclaration) {
		t.Fatalf("re-running the migration changed the stored set: %+v -> %+v", before.Declarations, after.Declarations)
	}
	// The policy keeps everything except the removed key.
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", policyID).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var spec map[string]any
	if e := json.Unmarshal(raw, &spec); e != nil {
		t.Fatal(e)
	}
	managed, ok := spec["managed_signatures"].(map[string]any)
	if !ok {
		t.Fatal("migration dropped managed_signatures")
	}
	if _, has := managed["rich_text_fields"]; has {
		t.Fatal("policy kept rich_text_fields after the migration")
	}
	if spec["name"] != "Shared policy" || spec["mode"] != "block" || managed["mode"] != "block" {
		t.Fatalf("migration damaged the rest of the policy: %s", raw)
	}
	// Decision equivalence: on every legacy path the migrated
	// declarations grant exactly the waivers the legacy entry granted —
	// a plain name in either placement, the json. path as a JSON
	// body-path declaration — and nothing anywhere else. The options
	// carry only the switches, which default to honouring declarations.
	options := managedSignatureOptions{}
	for path, want := range map[string]map[string]map[string]bool{
		"/kb/articles/12": {"form": {"body": true, "summary": true}, "query": {"body": true, "summary": true}},
		"/api/v2":         {"form": {"body": true}, "query": {"body": true}, "json": {"post.content": true}},
		"/shop/checkout":  {},
	} {
		if got := declaredFieldNames(effectiveDeclarationWaivers(options, read(cmsID).Declarations, path)); !reflect.DeepEqual(got, want) {
			t.Fatalf("migrated declarations changed the waivers on %s: %+v want %+v", path, got, want)
		}
	}
}

// declaredFieldNames renders a waiver set as placement -> field name -> true
// for equality checks in tests.
func declaredFieldNames(w declarationWaivers) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for location, fields := range map[string]map[string][]fieldDeclaration{"form": w.form, "query": w.query, "json": w.json} {
		if len(fields) == 0 {
			continue
		}
		out[location] = map[string]bool{}
		for name := range fields {
			out[location][name] = true
		}
	}
	return out
}
