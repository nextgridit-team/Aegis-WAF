package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// Application technology labels (#551): an application carries optional
// bounded stack labels that read back on GET /api/sites and list_applications,
// filterable without reading policy specs, and decide technology-scoped
// catalogue guards per application.

type technologySiteRow struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Hostnames    []string `json:"hostnames"`
	Technologies []string `json:"technologies"`
	Upstream     string   `json:"upstream"`
}

func TestListApplicationsInputQuery(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ input, want string }{
		{`{}`, "?summary=true"},
		{`{"detail":"full"}`, ""},
		{`{"technology":" php "}`, "?summary=true&technology=php"},
		{`{"detail":"full","technology":"node js"}`, "?technology=node+js"},
	} {
		got, e := listApplicationsQuery(json.RawMessage(tc.input))
		if e != nil || got != tc.want {
			t.Fatalf("listApplicationsQuery(%s) = %q, %v; want %q", tc.input, got, e, tc.want)
		}
	}
	for _, input := range []string{
		`{"detail":"bad"}`, `{"technology":""}`, `{"technology":"   "}`, `{"unknown":1}`,
		`{"technology":"` + strings.Repeat("a", 65) + `"}`,
	} {
		if _, e := listApplicationsQuery(json.RawMessage(input)); e == nil {
			t.Fatalf("listApplicationsQuery(%s) accepted invalid input", input)
		}
	}
}

func TestNormalizeTechnologyLabels(t *testing.T) {
	t.Parallel()
	labels, e := normalizeTechnologyLabels([]string{" php ", "nodejs"})
	if e != nil || len(labels) != 2 || labels[0] != "php" || labels[1] != "nodejs" {
		t.Fatalf("normalizeTechnologyLabels trimmed = %v, %v", labels, e)
	}
	empty, e := normalizeTechnologyLabels(nil)
	if e != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("normalizeTechnologyLabels(nil) = %v, %v; want empty non-nil", empty, e)
	}
	tooMany := []string{}
	for n := 0; n < 17; n++ {
		tooMany = append(tooMany, fmt.Sprintf("stack-%d", n))
	}
	for name, invalid := range map[string][]string{
		"too many": tooMany, "empty": {""}, "too long": {strings.Repeat("a", 65)}, "duplicate": {"php", "php"},
	} {
		if _, e := normalizeTechnologyLabels(invalid); e == nil {
			t.Fatalf("normalizeTechnologyLabels accepted %s", name)
		}
	}
}

func technologySites(t *testing.T, api testAPI, query string) []technologySiteRow {
	t.Helper()
	var rows []technologySiteRow
	if e := json.Unmarshal(api.call("GET", "/api/sites"+query, nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	return rows
}

func technologyFilterIDs(t *testing.T, api testAPI, query string) []int64 {
	t.Helper()
	rows := technologySites(t, api, query)
	ids := []int64{}
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	return ids
}

func TestApplicationTechnologiesReadWriteAndFilter(t *testing.T) {
	t.Parallel()
	a, _, api, _, _ := captchaFixture(t)
	phpSite := technologySiteRow{}
	raw := api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "PHP shop", "hostnames": []string{"php-site.test"},
		"technologies": []string{" php ", "nodejs"}, "upstream": "http://127.0.0.1:9",
		"enabled": true, "redirect_https": false,
	}, 200)
	if e := json.Unmarshal(raw, &phpSite); e != nil {
		t.Fatal(e)
	}
	if len(phpSite.Technologies) != 2 || phpSite.Technologies[0] != "php" || phpSite.Technologies[1] != "nodejs" {
		t.Fatalf("saved technologies = %v, want trimmed [php nodejs]", phpSite.Technologies)
	}
	plainRaw := api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "Unlabelled app", "hostnames": []string{"plain-site.test"},
		"upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false,
	}, 200)
	if !strings.Contains(string(plainRaw), `"technologies":[]`) {
		t.Fatalf("unlabelled application must read as an empty list: %s", plainRaw)
	}
	// Existing configuration predating the column loads unlabelled.
	var legacyID int64
	if e := a.db.QueryRow(context.Background(), "INSERT INTO sites(name,hostnames,upstream,redirect_https,enabled) VALUES('Legacy app',ARRAY['legacy-site.test'],'http://127.0.0.1:9',false,true) RETURNING id").Scan(&legacyID); e != nil {
		t.Fatal(e)
	}

	all := technologySites(t, api, "")
	if len(all) != 4 {
		t.Fatalf("applications = %d, want 4", len(all))
	}
	for _, row := range all {
		if row.Technologies == nil {
			t.Fatalf("application %d technologies serialized as null", row.ID)
		}
	}
	if raw := string(api.call("GET", "/api/sites", nil, 200)); strings.Contains(raw, `"technologies":null`) {
		t.Fatalf("application list carried null technologies: %s", raw)
	}
	summaryRaw := api.call("GET", "/api/sites?summary=true", nil, 200)
	if strings.Contains(string(summaryRaw), `"upstream"`) || !strings.Contains(string(summaryRaw), `"technologies"`) {
		t.Fatalf("summary rows must carry technologies without settings: %s", summaryRaw)
	}

	// The technology filter selects applications without reading policy specs.
	for _, query := range []string{"?technology=php", "?summary=true&technology=php"} {
		if ids := technologyFilterIDs(t, api, query); len(ids) != 1 || ids[0] != phpSite.ID {
			t.Fatalf("%s returned %v, want only application %d", query, ids, phpSite.ID)
		}
	}
	if ids := technologyFilterIDs(t, api, "?technology=nodejs"); len(ids) != 1 || ids[0] != phpSite.ID {
		t.Fatalf("nodejs filter returned %v, want only application %d", ids, phpSite.ID)
	}
	if ids := technologyFilterIDs(t, api, "?technology=ruby"); len(ids) != 0 {
		t.Fatalf("ruby filter returned %v, want none", ids)
	}
	var totals struct {
		Applications     []technologySiteRow `json:"applications"`
		ProtectionTotals protectionTotals    `json:"protection_totals"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/sites?include_totals=1&technology=php", nil, 200), &totals); e != nil {
		t.Fatal(e)
	}
	if len(totals.Applications) != 1 || totals.Applications[0].ID != phpSite.ID {
		t.Fatalf("include_totals filter returned %+v", totals.Applications)
	}
	// The totals describe the returned applications, not every readable one.
	if totals.ProtectionTotals != (protectionTotals{Unprotected: 1}) {
		t.Fatalf("filtered protection_totals = %+v, want only the returned application", totals.ProtectionTotals)
	}
	var allTotals struct {
		Applications     []technologySiteRow `json:"applications"`
		ProtectionTotals protectionTotals    `json:"protection_totals"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/sites?include_totals=1", nil, 200), &allTotals); e != nil {
		t.Fatal(e)
	}
	if allTotals.ProtectionTotals != (protectionTotals{Unprotected: 4}) {
		t.Fatalf("unfiltered protection_totals = %+v, want all four applications", allTotals.ProtectionTotals)
	}
	for _, query := range []string{"?technology=", "?technology=" + strings.Repeat("a", 65), "?technology=php&technology=nodejs"} {
		api.call("GET", "/api/sites"+query, nil, 400)
	}

	// Validation bounds; every refusal leaves stored labels unchanged.
	tooMany := []string{}
	for n := 0; n < 17; n++ {
		tooMany = append(tooMany, fmt.Sprintf("stack-%d", n))
	}
	for name, labels := range map[string][]string{
		"too many":  tooMany,
		"empty":     {""},
		"too long":  {strings.Repeat("a", 65)},
		"duplicate": {"php", "php"},
	} {
		api.call("POST", "/api/sites", map[string]any{
			"initial_policy_id": 0, "name": "Invalid " + name, "hostnames": []string{"invalid-" + strings.ReplaceAll(name, " ", "-") + ".test"},
			"technologies": labels, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false,
		}, 400)
	}

	// PUT omitting technologies preserves the stored labels; an explicit
	// empty list clears them; an invalid list is refused.
	putBody := func(technologies any) map[string]any {
		body := map[string]any{"name": "PHP shop", "hostnames": []string{"php-site.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false}
		if technologies != nil {
			body["technologies"] = technologies
		}
		return body
	}
	var preserved technologySiteRow
	if e := json.Unmarshal(api.call("PUT", fmt.Sprintf("/api/sites/%d", phpSite.ID), putBody(nil), 200), &preserved); e != nil {
		t.Fatal(e)
	}
	if len(preserved.Technologies) != 2 {
		t.Fatalf("update without technologies dropped the labels: %v", preserved.Technologies)
	}
	// A configuration bundle carries the labels and a same-deployment import
	// (dry run) keeps them.
	var exported struct {
		Sites []technologySiteRow `json:"sites"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/config-export", nil, 200), &exported); e != nil {
		t.Fatal(e)
	}
	bundleLabels := []string(nil)
	for _, site := range exported.Sites {
		if site.Name == "PHP shop" {
			bundleLabels = site.Technologies
		}
	}
	if len(bundleLabels) != 2 || bundleLabels[0] != "php" || bundleLabels[1] != "nodejs" {
		t.Fatalf("config bundle technologies = %v, want [php nodejs]", bundleLabels)
	}
	api.call("POST", "/api/config-import", map[string]any{"bundle": json.RawMessage(api.call("GET", "/api/config-export", nil, 200)), "dry_run": true}, 200)
	if rows := technologySites(t, api, "?technology=php"); len(rows) != 1 || rows[0].ID != phpSite.ID {
		t.Fatalf("import round trip changed stored labels: %+v", rows)
	}
	api.call("PUT", fmt.Sprintf("/api/sites/%d", phpSite.ID), putBody([]string{"php", ""}), 400)
	if rows := technologySites(t, api, "?technology=php"); len(rows) != 1 || rows[0].ID != phpSite.ID {
		t.Fatalf("refused update changed stored labels: %+v", rows)
	}
	var cleared technologySiteRow
	if e := json.Unmarshal(api.call("PUT", fmt.Sprintf("/api/sites/%d", phpSite.ID), putBody([]string{}), 200), &cleared); e != nil {
		t.Fatal(e)
	}
	if cleared.Technologies == nil || len(cleared.Technologies) != 0 {
		t.Fatalf("explicit empty list did not clear labels: %v", cleared.Technologies)
	}
	if ids := technologyFilterIDs(t, api, "?technology=php"); len(ids) != 0 {
		t.Fatalf("cleared labels still matched the filter: %v", ids)
	}
}

func TestListApplicationsTechnologyFilterMCP(t *testing.T) {
	t.Parallel()
	a, _, api, _, _ := captchaFixture(t)
	phpID := mustID(t, api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "PHP shop", "hostnames": []string{"php-mcp.test"},
		"technologies": []string{"php"}, "upstream": "http://127.0.0.1:9",
		"enabled": true, "redirect_https": false,
	}, 200))
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Technology agent", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, api, map[string]any{
		"name": "Technology agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}, "scopes": []string{"read"},
	})
	server := httptest.NewTLSServer(a.Management())
	t.Cleanup(server.Close)
	client := boundaryKeySession(t, server, secret)

	var rows []map[string]json.RawMessage
	if e := json.Unmarshal([]byte(client.mustCall("list_applications", map[string]any{})), &rows); e != nil {
		t.Fatal(e)
	}
	seenPHP := false
	for _, row := range rows {
		raw, ok := row["technologies"]
		if !ok {
			t.Fatalf("list_applications row lacks technologies: %v", row)
		}
		var labels []string
		if e := json.Unmarshal(raw, &labels); e != nil || labels == nil {
			t.Fatalf("row technologies = %s (%v), want a JSON list", raw, e)
		}
		var id int64
		if e := json.Unmarshal(row["id"], &id); e != nil {
			t.Fatal(e)
		}
		if id == phpID {
			seenPHP = len(labels) == 1 && labels[0] == "php"
		}
	}
	if !seenPHP {
		t.Fatalf("list_applications did not return the labelled application: %v", rows)
	}

	var filtered []technologySiteRow
	if e := json.Unmarshal([]byte(client.mustCall("list_applications", map[string]any{"input": map[string]any{"technology": "php"}})), &filtered); e != nil {
		t.Fatal(e)
	}
	if len(filtered) != 1 || filtered[0].ID != phpID {
		t.Fatalf("list_applications technology filter returned %+v", filtered)
	}
	var full []technologySiteRow
	fullText := client.mustCall("list_applications", map[string]any{"input": map[string]any{"detail": "full", "technology": "php"}})
	if e := json.Unmarshal([]byte(fullText), &full); e != nil {
		t.Fatal(e)
	}
	if len(full) != 1 || full[0].Upstream == "" {
		t.Fatalf("list_applications full filter returned %+v", full)
	}
	for _, input := range []map[string]any{
		{"technology": ""},
		{"technology": strings.Repeat("a", 65)},
		{"unknown": true},
		{"detail": "bad", "technology": "php"},
	} {
		if _, isErr := client.call("list_applications", map[string]any{"input": input}); !isErr {
			t.Fatalf("list_applications accepted invalid input %v", input)
		}
	}
}

// technologyProbe refreshes and probes both replicas with one shared context.
type technologyProbe struct {
	t        *testing.T
	ctx      context.Context
	replicas []*App
}

func (p technologyProbe) refresh() {
	p.t.Helper()
	for _, replica := range p.replicas {
		if e := replica.refresh(p.ctx); e != nil {
			p.t.Fatal(e)
		}
	}
}

func (p technologyProbe) expect(host, key, value string, want int) {
	p.t.Helper()
	for _, replica := range p.replicas {
		r := httptest.NewRequestWithContext(p.ctx, "GET", "http://"+host+"/", nil)
		r.Header.Set("User-Agent", "browser")
		r.Header.Set(key, value)
		w := httptest.NewRecorder()
		replica.Public(w, r)
		if w.Code != want {
			p.t.Fatalf("%s %s=%q: got %d want %d", host, key, value, w.Code, want)
		}
	}
}

// Two applications with different stacks share one policy: each stack-scoped
// guard enforces against its own application's labels, not the policy's. An
// unlabelled application keeps the policy-level fallback it had before.
func TestApplicationTechnologyScopedGuardEnforcement(t *testing.T) {
	t.Parallel()
	a, b, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	var upstream string
	if e := a.db.QueryRow(ctx, "SELECT upstream FROM sites WHERE id=(SELECT min(id) FROM sites)").Scan(&upstream); e != nil {
		t.Fatal(e)
	}
	newSite := func(name, host string, technologies []string) int64 {
		body := map[string]any{"initial_policy_id": 0, "name": name, "hostnames": []string{host}, "upstream": upstream, "enabled": true, "redirect_https": false}
		if technologies != nil {
			body["technologies"] = technologies
		}
		return mustID(t, api.call("POST", "/api/sites", body, 200))
	}
	phpSite := newSite("PHP stack", "php-stack.test", []string{"php"})
	nodeSite := newSite("Node stack", "node-stack.test", []string{"nodejs"})
	plainSite := newSite("Unlabelled stack", "plain-stack.test", nil)
	ids := []int64{}
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id int64
		if e := rows.Scan(&id); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	rows.Close()
	p := policyInput{Spec: policySpecInput{Name: "Shared stack policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, Community: &policyCommunityInput{Enabled: true, RuleIDs: ids}}, Applications: []policyAssignment{{SiteID: phpSite, SourceCIDRs: []string{}}, {SiteID: nodeSite, SourceCIDRs: []string{}}, {SiteID: plainSite, SourceCIDRs: []string{}}}}
	policyID := mustID(t, api.call("POST", "/api/policies", p, 200))
	probe := technologyProbe{t: t, ctx: ctx, replicas: []*App{a, b}}
	type pair struct{ multipart, brotli int }
	expect := func(php, node, plain pair) {
		t.Helper()
		probe.refresh()
		// A multipart content type matches the PHP guard; Content-Encoding br
		// matches the Node.js guard. Neither may leak into the other stack.
		probe.expect("php-stack.test", "Content-Type", "multipart/form-data; boundary=test", php.multipart)
		probe.expect("php-stack.test", "Content-Encoding", "br", php.brotli)
		probe.expect("node-stack.test", "Content-Type", "multipart/form-data; boundary=test", node.multipart)
		probe.expect("node-stack.test", "Content-Encoding", "br", node.brotli)
		probe.expect("plain-stack.test", "Content-Type", "multipart/form-data; boundary=test", plain.multipart)
		probe.expect("plain-stack.test", "Content-Encoding", "br", plain.brotli)
	}
	// Without policy labels only the labelled applications enforce.
	expect(pair{403, 200}, pair{200, 403}, pair{200, 200})
	// A policy label must not widen an application that names its own stack;
	// the unlabelled application follows the policy selection.
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policyID), scopingWriteFromView(t, api, policyID, map[string]any{"technologies": []string{"nodejs"}}), 200)
	expect(pair{403, 200}, pair{200, 403}, pair{200, 403})
}

// The one-click protection fix judges technology-scoped guards with the
// application's own labels, the same way the protection status read does.
func TestProtectionFixUsesApplicationTechnologyLabels(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	ctx := context.Background()
	var phpRule int64
	if e := f.a.db.QueryRow(ctx, "SELECT id FROM rule_catalog WHERE entry_id='php-multipart-request-guard'").Scan(&phpRule); e != nil {
		t.Fatal(e)
	}
	newSite := func(name string, technologies []string) int64 {
		return mustID(t, f.api.call("POST", "/api/sites", map[string]any{
			"initial_policy_id": 0, "name": name, "hostnames": []string{protectionSlug(name) + ".test"},
			"technologies": technologies, "upstream": f.up.URL, "enabled": true, "redirect_https": false,
		}, 200))
	}
	stackPolicy := func(name string, site int64, technologies []string) {
		mustID(t, f.api.call("POST", "/api/policies", policyInput{
			Spec: policySpecInput{Name: name, Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{},
				Community: &policyCommunityInput{Enabled: true, RuleIDs: []int64{phpRule}, Technologies: technologies}},
			Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}},
		}, 200))
	}
	// A Node.js application under a policy naming PHP: the PHP guard only
	// observes, so the status read says watching and the fix may start
	// blocking instead of refusing the scope as already protected.
	nodeSite := newSite("Fix node stack", []string{"nodejs"})
	stackPolicy("PHP guard for nodejs app", nodeSite, []string{"php"})
	if got := fetchSiteStatuses(t, f.api)[nodeSite].State; got != protectionStateWatching {
		t.Fatalf("nodejs application status %q, want watching", got)
	}
	protectionFixCall(t, f.api, nodeSite, "block", 200)

	// A PHP application under a policy naming Node.js: its own label selects
	// the PHP guard, so the status read says protected and the fix refuses
	// starting blocking as already blocking.
	phpSite := newSite("Fix php stack", []string{"php"})
	stackPolicy("PHP guard for php app", phpSite, []string{"nodejs"})
	if got := fetchSiteStatuses(t, f.api)[phpSite].State; got != protectionStateProtected {
		t.Fatalf("php application status %q, want protected", got)
	}
	raw := protectionFixCall(t, f.api, phpSite, "block", 409)
	if !strings.Contains(string(raw), "already blocks attacks") {
		t.Fatalf("php application start blocking refused with %s, want already blocking", raw)
	}
}
