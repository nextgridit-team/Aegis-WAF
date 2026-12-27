package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

type ruleCatalogueRow struct {
	ID               int64           `json:"id"`
	FeedID           int64           `json:"feed_id"`
	EntryID          string          `json:"entry_id"`
	Name             string          `json:"name"`
	Revision         int             `json:"revision"`
	Digest           string          `json:"digest"`
	Spec             json.RawMessage `json:"spec"`
	Metadata         json.RawMessage `json:"metadata"`
	Pack             string          `json:"pack"`
	CVEs             []string        `json:"cves"`
	Technology       []string        `json:"technology"`
	TechnologyScoped bool            `json:"technology_scoped"`
	FeedName         string          `json:"feed_name"`
	Official         bool            `json:"official"`
	Available        bool            `json:"available"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

func readRuleCatalogueRows(t *testing.T, api testAPI, path string) ([]ruleCatalogueRow, []byte) {
	t.Helper()
	body := api.call("GET", path, nil, 200)
	var rows []ruleCatalogueRow
	if e := json.Unmarshal(body, &rows); e != nil {
		t.Fatalf("decode %s: %v", path, e)
	}
	return rows, body
}

func TestRuleCatalogueLookupFilters(t *testing.T) {
	t.Parallel()
	_, _, api, _, _ := captchaFixture(t)
	full, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog")
	if len(full) < 2 {
		t.Fatalf("bundled catalogue has %d rules", len(full))
	}
	for _, row := range full {
		if len(row.Spec) == 0 || row.EntryID == "" || row.FeedName == "" || row.Revision < 1 || row.Digest == "" {
			t.Fatalf("complete catalogue row lost fields: %+v", row)
		}
	}
	var target ruleCatalogueRow
	for _, row := range full {
		for _, cve := range row.CVEs {
			if cve == "CVE-2026-63077" {
				target = row
			}
		}
	}
	if target.ID == 0 {
		t.Fatal("bundled TeamCity rule missing")
	}
	// A CVE lookup in summary form stays small and states technology,
	// revision and provenance.
	matches, body := readRuleCatalogueRows(t, api, "/api/rule-catalog?cve=cve-2026-63077&summary=true")
	if len(body) > 4096 {
		t.Fatalf("CVE lookup is %d bytes, want a few KB", len(body))
	}
	if len(matches) != 1 || matches[0].ID != target.ID {
		t.Fatalf("CVE lookup returned %+v, want rule %d", matches, target.ID)
	}
	match := matches[0]
	if match.Spec != nil || strings.Contains(string(body), `"spec"`) || match.Name == "" {
		t.Fatalf("summary form carried a spec or lost the name: %s", body)
	}
	if !match.Official || match.FeedID == 0 || match.FeedName == "" || match.EntryID != target.EntryID || match.Digest == "" || match.Revision != target.Revision || match.Pack != target.Pack {
		t.Fatalf("lookup lost provenance: %+v", match)
	}
	if len(match.Technology) != 2 || match.Technology[0] != "jetbrains" || match.Technology[1] != "http" {
		t.Fatalf("lookup lost technology: %+v", match.Technology)
	}
	if match.UpdatedAt.IsZero() {
		t.Fatal("lookup lost the catalogue change time")
	}
	// Technology and pack filters select matching rows only.
	tech, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?technology=jetbrains&summary=true")
	if len(tech) == 0 {
		t.Fatal("technology filter returned nothing")
	}
	for _, row := range tech {
		if !containsLabel(row.Technology, "jetbrains") {
			t.Fatalf("technology filter leaked %+v", row.Technology)
		}
	}
	pack, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?pack="+url.QueryEscape(target.Pack)+"&summary=true")
	if len(pack) == 0 {
		t.Fatal("pack filter returned nothing")
	}
	for _, row := range pack {
		if row.Pack != target.Pack {
			t.Fatalf("pack filter leaked %q", row.Pack)
		}
	}
	if noMatch, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?cve=CVE-2026-63077&technology=php&summary=true"); len(noMatch) != 0 {
		t.Fatalf("contradictory filters returned %+v", noMatch)
	}
	// updated_since narrows to rows changed after the cursor; the returned
	// updated_at feeds the next check.
	since := url.QueryEscape(target.UpdatedAt.Add(-time.Second).UTC().Format(time.RFC3339Nano))
	if changed, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?updated_since="+since+"&summary=true"); len(changed) == 0 {
		t.Fatal("updated_since excluded an unchanged row")
	}
	future := url.QueryEscape(time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339Nano))
	if none, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?updated_since="+future+"&summary=true"); len(none) != 0 {
		t.Fatalf("future updated_since returned %+v", none)
	}
	// Full list form still works and bounded paging keeps working.
	if one, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?limit=1&offset=0"); len(one) != 1 || len(one[0].Spec) == 0 {
		t.Fatalf("full read with limit returned %+v", one)
	}
	second, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?limit=1&offset=1&summary=true")
	if len(second) != 1 || second[0].ID != full[1].ID {
		t.Fatalf("offset read returned %+v", second)
	}
	for _, path := range []string{
		"/api/rule-catalog?cve=not-a-cve",
		"/api/rule-catalog?technology=" + strings.Repeat("x", 65),
		"/api/rule-catalog?pack=" + strings.Repeat("x", 121),
		"/api/rule-catalog?updated_since=yesterday",
		"/api/rule-catalog?summary=maybe",
		"/api/rule-catalog?limit=0",
		"/api/rule-catalog?limit=201",
		"/api/rule-catalog?offset=-1",
		"/api/rule-catalog?unknown=1",
	} {
		api.call("GET", path, nil, 400)
	}
}

func containsLabel(labels []string, want string) bool {
	for _, label := range labels {
		if label == want {
			return true
		}
	}
	return false
}

type feedListRow struct {
	ID                   int64      `json:"id"`
	URL                  string     `json:"url"`
	LastSuccess          *time.Time `json:"last_success"`
	CataloguePublishedAt *time.Time `json:"catalogue_published_at"`
	CatalogueRevision    int        `json:"catalogue_revision"`
	RuleCount            int        `json:"rule_count"`
}

func TestCatalogueFreshnessAndRuleSyncNotice(t *testing.T) {
	t.Parallel()
	a, _, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	var feeds []feedListRow
	if e := json.Unmarshal(api.call("GET", "/api/rule-feeds", nil, 200), &feeds); e != nil {
		t.Fatal(e)
	}
	var official feedListRow
	for _, feed := range feeds {
		if feed.URL == communityFeedURL {
			official = feed
		}
	}
	if official.ID == 0 || official.RuleCount < 2 {
		t.Fatalf("bundled catalogue feed missing: %+v", feeds)
	}
	if official.LastSuccess != nil {
		t.Fatalf("bundled seed reported a completed network sync: %v", official.LastSuccess)
	}
	if official.CataloguePublishedAt == nil || official.CataloguePublishedAt.IsZero() || official.CatalogueRevision < 1 {
		t.Fatalf("bundled seed has no publication time or revision: %+v", official)
	}
	start := decodeChanges(t, api.call("GET", "/api/changes", nil, 200))
	manifest, archive := growthCatalogue(t, 1, 1)
	growthTransport(t, a, manifest, archive)
	id := mustID(t, api.call("POST", "/api/rule-feeds", map[string]any{"name": "Synthetic catalogue", "url": "https://example.com/growth/release.json"}, 201))
	var before time.Time
	if e := a.db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&before); e != nil {
		t.Fatal(e)
	}
	first := syncCatalogueResult(t, api, id)
	if !first.Synced || len(first.RulesAdded) != 1 || len(first.RulesUpdated) != 0 || first.RulesAdded[0] == 0 {
		t.Fatalf("first sync result: %+v", first)
	}
	addedID := first.RulesAdded[0]
	var entryID string
	if e := a.db.QueryRow(ctx, "SELECT entry_id FROM rule_catalog WHERE id=$1 AND feed_id=$2 AND available", addedID, id).Scan(&entryID); e != nil || entryID != "growth-000" {
		t.Fatalf("added rule row: %q %v", entryID, e)
	}
	// updated_since finds the newly published rule without a full read.
	since := url.QueryEscape(before.UTC().Format(time.RFC3339Nano))
	changed, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?updated_since="+since+"&summary=true")
	if len(changed) != 1 || changed[0].ID != addedID || changed[0].EntryID != entryID {
		t.Fatalf("updated_since lookup: %+v", changed)
	}
	// An unchanged sync names nothing and leaves the change cursor quiet.
	second := syncCatalogueResult(t, api, id)
	if len(second.RulesAdded) != 0 || len(second.RulesUpdated) != 0 {
		t.Fatalf("unchanged sync named changes: %+v", second)
	}
	unchanged, _ := readRuleCatalogueRows(t, api, "/api/rule-catalog?updated_since="+since+"&summary=true")
	if len(unchanged) != 1 || !unchanged[0].UpdatedAt.Equal(changed[0].UpdatedAt) {
		t.Fatalf("unchanged sync moved the catalogue change time: %+v", unchanged)
	}
	// A revised rule is named as updated, not added.
	manifest, archive = growthCatalogue(t, 2, 1)
	growthTransport(t, a, manifest, archive)
	third := syncCatalogueResult(t, api, id)
	if len(third.RulesAdded) != 0 || len(third.RulesUpdated) != 1 || third.RulesUpdated[0] != addedID {
		t.Fatalf("revision sync result: %+v", third)
	}
	// The change feed names the added rule and the revised rule.
	next := decodeChanges(t, api.call("GET", "/api/changes?cursor="+url.QueryEscape(start.Cursor), nil, 200))
	addedResource := fmt.Sprintf("rule:%d %s", addedID, entryID)
	var sawAdded, sawUpdated bool
	for _, change := range next.Changes {
		if change.Type != changesTypeRule {
			continue
		}
		if change.Action == "feed.rule_added" && strings.Contains(change.Resource, addedResource) {
			sawAdded = true
		}
		if change.Action == "feed.rule_updated" && strings.Contains(change.Resource, addedResource) {
			sawUpdated = true
		}
	}
	if !sawAdded || !sawUpdated {
		t.Fatalf("change feed missed catalogue notices: %+v", next.Changes)
	}
}

type catalogueSyncResult struct {
	Synced          bool    `json:"synced"`
	PoliciesUpdated int     `json:"policies_updated"`
	RulesDeselected int     `json:"rules_deselected"`
	RulesAdded      []int64 `json:"rules_added"`
	RulesUpdated    []int64 `json:"rules_updated"`
}

func syncCatalogueResult(t *testing.T, api testAPI, id int64) catalogueSyncResult {
	t.Helper()
	body := api.call("POST", fmt.Sprintf("/api/rule-feeds/%d/sync", id), map[string]any{}, 200)
	var result catalogueSyncResult
	if e := json.Unmarshal(body, &result); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(body), `"rules_added":null`) || strings.Contains(string(body), `"rules_updated":null`) {
		t.Fatalf("sync result returned null arrays: %s", body)
	}
	return result
}
