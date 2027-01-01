package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// communityReleaseWithSelection builds one signed official release carrying the
// given curated selection, so a sync fixture keeps the real Recommended list.
func communityReleaseWithSelection(t *testing.T, authority testReleaseAuthority, revision int, files map[string][]byte, selection *releaseSelection) *followRelease {
	t.Helper()
	names := []string{}
	ruleIDs := []string{}
	for name := range files {
		names = append(names, name)
		ruleIDs = append(ruleIDs, strings.TrimSuffix(name, ".json"))
	}
	sort.Strings(names)
	if len(ruleIDs) > maxRulesPerSite {
		ruleIDs = ruleIDs[:maxRulesPerSite]
	}
	chosen := releaseSelection{Recommended: ruleIDs, Rationale: "Fixture release selects every packaged rule."}
	if selection != nil {
		chosen = *selection
	}
	if len(chosen.Recommended) == 0 {
		chosen.Recommended = ruleIDs
	}
	paths, contents := []string{}, [][]byte{}
	for _, name := range names {
		paths = append(paths, "rules/"+name)
		contents = append(contents, files[name])
	}
	selectionRaw, e := json.Marshal(&chosen)
	if e != nil {
		t.Fatal(e)
	}
	paths = append(paths, selectionMemberName)
	contents = append(contents, selectionRaw)
	archive := testArchive(t, paths, contents, false)
	manifest := packageDescriptor(archive, len(files))
	manifest.SchemaVersion = 5
	manifest.Package.Path = "community-rules-v5.zip"
	manifest.Selection = &chosen
	manifest.Revision = revision
	manifest.Signature = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	return &followRelease{raw, archive, "release-" + itoa(int64(revision))}
}

// bundledSelection reads the shipped release descriptor's curated selection.
func bundledSelection(t *testing.T) *releaseSelection {
	t.Helper()
	raw, e := os.ReadFile("../../rules/community/release-v5.json")
	if e != nil {
		t.Fatal(e)
	}
	base, e := url.Parse(communityFeedURL)
	if e != nil {
		t.Fatal(e)
	}
	desc, e := parseRuleManifest(raw, base)
	if e != nil {
		t.Fatal(e)
	}
	if desc.Selection == nil || len(desc.Selection.Recommended) == 0 {
		t.Fatal("bundled release descriptor carries no curated selection")
	}
	return desc.Selection
}

// officialCatalogueRuleIDs lists every available official catalogue row id.
func officialCatalogueRuleIDs(ctx context.Context, tx pgx.Tx) ([]int64, error) {
	rows, e := tx.Query(ctx, "SELECT id FROM rule_catalog WHERE feed_id=(SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community') AND available ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func communityRuleIDSet(rules []policyRule) map[int64]bool {
	out := map[int64]bool{}
	for _, rule := range rules {
		out[rule.RuleID] = true
	}
	return out
}

// TestCommunitySelectionUpgradeKeepsExistingRules reproduces a schema-49
// (v1.0) installation whose basic protection and a following policy both hold
// every official community rule with no stored selection. After the one-time
// upgrade and a feed synchronization both policies keep every rule they had.
func TestCommunitySelectionUpgradeKeepsExistingRules(t *testing.T) {
	a, _, _, _, _ := captchaFixture(t)
	ctx := context.Background()
	var baselineID int64
	if e := a.db.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baselineID); e != nil {
		t.Fatal(e)
	}
	fresh, _ := readFollowingPolicy(ctx, t, a, baselineID)
	if fresh.Community == nil || fresh.Community.UpdateMode != "follow" || fresh.Community.Selection != "recommended" {
		t.Fatalf("a new installation must keep starting on Recommended: update_mode=%q selection=%q", fresh.Community.UpdateMode, fresh.Community.Selection)
	}
	allRules := []policyRule{}
	followingID := int64(0)
	if e := a.change(ctx, func(tx pgx.Tx) error {
		ids, e := officialCatalogueRuleIDs(ctx, tx)
		if e != nil {
			return e
		}
		for _, id := range ids {
			rule, e := a.readPolicyLibraryRule(ctx, tx, id)
			if e != nil {
				return e
			}
			allRules = append(allRules, rule)
		}
		if len(allRules) < 100 {
			t.Fatalf("official catalogue has %d available rules, want at least 100", len(allRules))
		}
		legacy := fresh
		legacy.Community = &policyCommunity{Enabled: true, Mode: "inherit", UpdateMode: "follow", Rules: allRules}
		raw, e := json.Marshal(legacy)
		if e != nil {
			return e
		}
		if bytes.Contains(raw, []byte(`"selection"`)) {
			t.Fatal("fixture unexpectedly carries a stored selection")
		}
		if _, e = tx.Exec(ctx, "UPDATE policies SET spec=$2,revision=1 WHERE id=$1", baselineID, raw); e != nil {
			return e
		}
		following := legacy
		following.Name = "Following policy"
		followingRaw, e := json.Marshal(following)
		if e != nil {
			return e
		}
		return tx.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", followingRaw).Scan(&followingID)
	}); e != nil {
		t.Fatal(e)
	}
	// The update runs the same one-time step the application performs on start.
	if e := a.change(ctx, func(tx pgx.Tx) error { return upgradeCommunityFollowing(ctx, tx) }); e != nil {
		t.Fatal(e)
	}
	for _, id := range []int64{baselineID, followingID} {
		got, _ := readFollowingPolicy(ctx, t, a, id)
		if got.Community.Selection != "all" {
			t.Fatalf("policy %d selection after update = %q, want all", id, got.Community.Selection)
		}
		if len(got.Community.Rules) != len(allRules) || len(communityRuleIDSet(got.Community.Rules)) != len(allRules) {
			t.Fatalf("policy %d has %d community rules after update, want %d", id, len(got.Community.Rules), len(allRules))
		}
	}
	// Synchronize the official feed: nothing may be taken away by the sync.
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	manifest, all := communityFixture(t)
	var release atomic.Pointer[followRelease]
	release.Store(communityReleaseWithSelection(t, authority, manifest.Revision+1, all, bundledSelection(t)))
	a.feedHTTP = dnsTestTransport(func(r *http.Request) (*http.Response, error) {
		current := release.Load()
		raw := current.manifest
		if strings.HasSuffix(r.URL.Path, ".zip") {
			raw = current.archive
		}
		status := 200
		if r.Header.Get("If-None-Match") == current.etag && !strings.HasSuffix(r.URL.Path, ".zip") {
			status = 304
			raw = nil
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Etag": []string{current.etag}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	var feedID int64
	if e := a.db.QueryRow(ctx, "SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community'").Scan(&feedID); e != nil {
		t.Fatal(e)
	}
	if _, e := a.syncFeedNow(ctx, feedID, "test"); e != nil {
		t.Fatal(e)
	}
	for _, id := range []int64{baselineID, followingID} {
		got, _ := readFollowingPolicy(ctx, t, a, id)
		if got.Community.Selection != "all" {
			t.Fatalf("policy %d selection after sync = %q, want all", id, got.Community.Selection)
		}
		if len(got.Community.Rules) != len(allRules) || len(communityRuleIDSet(got.Community.Rules)) != len(allRules) {
			t.Fatalf("policy %d has %d community rules after sync, want %d", id, len(got.Community.Rules), len(allRules))
		}
	}
}
