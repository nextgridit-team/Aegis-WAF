package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// selectionReleaseSpec describes one signed schema-5 release fixture.
type selectionReleaseSpec struct {
	revision    int
	ids         []string
	files       map[string][]byte
	recommended []string
}

// signedSelectionRelease builds a signed schema-5 release from the given rule
// files and curated selection.
func signedSelectionRelease(t *testing.T, authority testReleaseAuthority, spec selectionReleaseSpec) *followRelease {
	t.Helper()
	names, contents := []string{}, [][]byte{}
	for _, id := range spec.ids {
		raw, ok := spec.files[id+".json"]
		if !ok {
			t.Fatalf("missing fixture rule %s", id)
		}
		names = append(names, "rules/"+id+".json")
		contents = append(contents, raw)
	}
	selection := &releaseSelection{Recommended: spec.recommended, Rationale: "Test follow selection."}
	names = append(names, selectionMemberName)
	contents = append(contents, retirementJSON(t, selection))
	archive := testArchive(t, names, contents, false)
	manifest := packageDescriptor(archive, len(spec.ids))
	manifest.SchemaVersion = 5
	manifest.Revision = spec.revision
	manifest.Selection = selection
	manifest.Signature = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	return &followRelease{manifest: retirementJSON(t, manifest), archive: archive, etag: fmt.Sprintf("selection-%d", spec.revision)}
}

// bumpRuleRevision increments one fixture rule's numeric revision.
func bumpRuleRevision(t *testing.T, rule map[string]any) {
	t.Helper()
	revision, ok := rule["revision"].(float64)
	if !ok {
		t.Fatal("fixture rule has no numeric revision")
	}
	rule["revision"] = int(revision) + 1
}

func retirementFiles(t *testing.T) (map[string][]byte, []string) {
	t.Helper()
	_, files := communityFixture(t)
	picked := map[string][]byte{}
	for id, raw := range files {
		picked[id] = raw
	}
	ids := []string{"kev-ahsay-fromservlet-bypass", "kev-biotime-file-traversal", "kev-cisco-webvpn-traversal", "kev-craft-configpath-directive"}
	return picked, ids
}

// TestCommunityRetirementAndSelectionSync exercises the official sync path:
// curated recommended adoption, explicit all-available adoption, in-place
// retirement substitution with audit, pinned visibility and catalogue flags.
func TestCommunityRetirementAndSelectionSync(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	files, ids := retirementFiles(t)
	const oldID, newID = "kev-ahsay-fromservlet-bypass", "kev-biotime-file-traversal"
	const otherID = "kev-cisco-webvpn-traversal"
	var release atomic.Pointer[followRelease]
	release.Store(signedSelectionRelease(t, authority, selectionReleaseSpec{revision: 100, ids: ids, files: files, recommended: []string{oldID, otherID}}))
	a.feedHTTP = dnsTestTransport(func(r *http.Request) (*http.Response, error) {
		current := release.Load()
		raw := current.manifest
		if strings.HasSuffix(r.URL.Path, ".zip") {
			raw = current.archive
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Etag": []string{current.etag}}, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})
	var feedID int64
	if e := a.db.QueryRow(ctx, "SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community'").Scan(&feedID); e != nil {
		t.Fatal(e)
	}
	if _, e := a.syncFeedNow(ctx, feedID, "test-setup"); e != nil {
		t.Fatal(e)
	}
	catalogueIDs := func() map[string]int64 {
		rows, e := a.db.Query(ctx, "SELECT id,entry_id FROM rule_catalog WHERE feed_id=$1 AND available", feedID)
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		out := map[string]int64{}
		for rows.Next() {
			var id int64
			var entry string
			if e = rows.Scan(&id, &entry); e != nil {
				t.Fatal(e)
			}
			out[entry] = id
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		return out
	}
	first := catalogueIDs()
	allIDs := make([]int64, 0, len(ids))
	for _, id := range ids {
		allIDs = append(allIDs, first[id])
	}
	create := func(name, update, selection string, ruleIDs []int64) int64 {
		t.Helper()
		input := policyInput{Spec: policySpecInput{Name: name, Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{},
			Community: &policyCommunityInput{Enabled: true, UpdateMode: update, Selection: selection, RuleIDs: ruleIDs}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
		return mustID(t, api.call("POST", "/api/policies", input, 200))
	}
	recommendedID := create("Recommended follower", "follow", "", allIDs)
	allID := create("All follower", "follow", "all", allIDs)
	pinnedID := create("Pinned follower", "pinned", "", []int64{first[oldID]})
	recSpec, _ := readFollowingPolicy(ctx, t, a, recommendedID)
	if recSpec.Community.Selection != "recommended" || len(recSpec.Community.Rules) != 2 || recSpec.Community.Rules[0].Feed.EntryID != oldID || recSpec.Community.Rules[1].Feed.EntryID != otherID {
		t.Fatalf("recommended adoption selected the wrong set: selection=%q rules=%v", recSpec.Community.Selection, len(recSpec.Community.Rules))
	}
	allSpec, _ := readFollowingPolicy(ctx, t, a, allID)
	if allSpec.Community.Selection != "all" || len(allSpec.Community.Rules) != len(ids) {
		t.Fatalf("all-available adoption selected the wrong set: selection=%q rules=%d", allSpec.Community.Selection, len(allSpec.Community.Rules))
	}
	// Release 2 retires old in favour of new and updates the curated default.
	retiredFiles := map[string][]byte{}
	for name, raw := range files {
		retiredFiles[name] = raw
	}
	var oldRule, newRule map[string]any
	decodeRetirementJSON(t, files[oldID+".json"], &oldRule)
	decodeRetirementJSON(t, files[newID+".json"], &newRule)
	oldRule["schema_version"] = 2
	oldRule["deprecated_by"] = newID
	bumpRuleRevision(t, oldRule)
	newRule["schema_version"] = 2
	newRule["supersedes"] = []string{oldID}
	bumpRuleRevision(t, newRule)
	oldRaw := retirementJSON(t, oldRule)
	newRaw := retirementJSON(t, newRule)
	retiredFiles[oldID+".json"] = oldRaw
	retiredFiles[newID+".json"] = newRaw
	release.Store(signedSelectionRelease(t, authority, selectionReleaseSpec{revision: 101, ids: ids, files: retiredFiles, recommended: []string{newID, otherID}}))
	if _, e := a.syncFeedNow(ctx, feedID, "test-retire"); e != nil {
		t.Fatal(e)
	}
	second := catalogueIDs()
	if second[newID] == 0 || second[otherID] == 0 {
		t.Fatal("successor not present in catalogue", second)
	}
	recSpec, _ = readFollowingPolicy(ctx, t, a, recommendedID)
	if len(recSpec.Community.Rules) != 2 || recSpec.Community.Rules[0].RuleID != second[newID] || recSpec.Community.Rules[1].RuleID != second[otherID] {
		t.Fatalf("retirement was not substituted in place: %+v", recSpec.Community.Rules)
	}
	allSpec, _ = readFollowingPolicy(ctx, t, a, allID)
	if len(allSpec.Community.Rules) != len(ids)-1 {
		t.Fatalf("all-available follower kept the retired rule: %d rules", len(allSpec.Community.Rules))
	}
	for _, rule := range allSpec.Community.Rules {
		if rule.Feed.EntryID == oldID {
			t.Fatal("retired rule still selected by all-available follower")
		}
	}
	var retiredAudit int
	retiredPattern := fmt.Sprintf("%%%s -> %s%%", oldID, newID)
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='policy.feed_rule_retired' AND (resource LIKE $1 OR resource LIKE $2) AND resource LIKE $3", fmt.Sprintf("%d %%", recommendedID), fmt.Sprintf("%d %%", allID), retiredPattern).Scan(&retiredAudit); e != nil || retiredAudit != 2 {
		t.Fatalf("retirement audit missing: %d %v", retiredAudit, e)
	}
	pinnedSpec, pinnedRev := readFollowingPolicy(ctx, t, a, pinnedID)
	if len(pinnedSpec.Community.Rules) != 1 || pinnedSpec.Community.Rules[0].RuleID != first[oldID] || pinnedRev != 1 {
		t.Fatalf("pinned policy mutated: rev=%d rules=%+v", pinnedRev, pinnedSpec.Community.Rules)
	}
	// An ordinary save of a following policy resolves a retired rule the same
	// way the sync does: replaced in place by its in-set successor.
	staleID := create("Stale follower save", "follow", "recommended", []int64{second[oldID], second[otherID]})
	staleSpec, _ := readFollowingPolicy(ctx, t, a, staleID)
	if len(staleSpec.Community.Rules) != 2 || staleSpec.Community.Rules[0].RuleID != second[newID] || staleSpec.Community.Rules[1].RuleID != second[otherID] || len(staleSpec.Community.Deselected) != 0 {
		t.Fatalf("save path did not substitute the retired rule: rules=%+v deselected=%v", staleSpec.Community.Rules, staleSpec.Community.Deselected)
	}
	var items []struct {
		Entry      string `json:"entry_id"`
		Retired    bool   `json:"retired"`
		ReplacedBy string `json:"replaced_by"`
	}
	decodeRetirementJSON(t, api.call("GET", fmt.Sprintf("/api/rule-feeds/%d/items", feedID), nil, 200), &items)
	found := false
	for _, item := range items {
		if item.Entry == oldID {
			found = true
			if !item.Retired || item.ReplacedBy != newID {
				t.Fatalf("items retirement fields wrong: %+v", item)
			}
		}
	}
	if !found {
		t.Fatal("retired item missing from feed items")
	}
	var catalogue []struct {
		Entry       string `json:"entry_id"`
		Retired     bool   `json:"retired"`
		ReplacedBy  string `json:"replaced_by"`
		Recommended bool   `json:"recommended"`
	}
	decodeRetirementJSON(t, api.call("GET", "/api/rule-catalog", nil, 200), &catalogue)
	for _, item := range catalogue {
		if item.Entry == oldID && (!item.Retired || item.ReplacedBy != newID || item.Recommended) {
			t.Fatalf("catalogue retirement fields wrong: %+v", item)
		}
		if item.Entry == newID && (!item.Recommended || item.Retired) {
			t.Fatalf("catalogue recommended fields wrong: %+v", item)
		}
	}
}
