package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

type communityCatalogueRow struct {
	ID          int64 `json:"id"`
	Official    bool  `json:"official"`
	Retired     bool  `json:"retired"`
	Recommended bool  `json:"recommended"`
}

func communityCatalogue(t *testing.T, api testAPI) (all, recommended []int64) {
	t.Helper()
	var rows []communityCatalogueRow
	if e := json.Unmarshal(api.call("GET", "/api/rule-catalog", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	all, recommended = []int64{}, []int64{}
	for _, row := range rows {
		if !row.Official || row.Retired {
			continue
		}
		all = append(all, row.ID)
		if row.Recommended {
			recommended = append(recommended, row.ID)
		}
	}
	if len(all) == 0 || len(recommended) == 0 || len(recommended) >= len(all) {
		t.Fatalf("official catalogue all=%d recommended=%d", len(all), len(recommended))
	}
	return all, recommended
}

// createCommunityFollowPolicy creates one enabled following policy through the
// management API.
func createCommunityFollowPolicy(t *testing.T, api testAPI, name, selection string) int64 {
	t.Helper()
	all, _ := communityCatalogue(t, api)
	input := policyInput{Spec: policySpecInput{Name: name, Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, Community: &policyCommunityInput{Enabled: true, Mode: "inherit", UpdateMode: "follow", Selection: selection, RuleIDs: all}}, Applications: []policyAssignment{}}
	return mustID(t, api.call("POST", "/api/policies", input, 200))
}

// insertMigrationAudit writes one one-time migration audit row for a policy,
// as an earlier build's startup migration did.
func insertMigrationAudit(t *testing.T, a *App, action string, id int64) {
	t.Helper()
	if _, e := a.db.Exec(context.Background(), "INSERT INTO audit_events(actor,action,resource) VALUES('feed-worker',$1,$2)", action, strconv.FormatInt(id, 10)); e != nil {
		t.Fatal(e)
	}
}

func auditCommunitySelectionMoved(t *testing.T, a *App, id int64) {
	t.Helper()
	ctx := context.Background()
	insertMigrationAudit(t, a, "policy.feed_selection_migrated", id)
	// The fixed build records the durable marker at startup while the audit
	// rows exist; run the same backfill here.
	tx, e := a.db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e = backfillCommunitySelectionMoved(ctx, tx); e != nil {
		if rollback := tx.Rollback(ctx); rollback != nil {
			t.Fatal(rollback)
		}
		t.Fatal(e)
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
}

type communityNoticeView struct {
	ID                       int64                 `json:"id"`
	Revision                 int64                 `json:"revision"`
	Spec                     policySpec            `json:"spec"`
	Applications             []policyAssignment    `json:"applications"`
	CommunitySelectionNotice bool                  `json:"community_selection_notice"`
	Offer                    *policyCommunityOffer `json:"community_selection_offer"`
}

func readCommunityNoticePolicy(t *testing.T, api testAPI, id int64) communityNoticeView {
	t.Helper()
	var rows []communityNoticeView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	for _, row := range rows {
		if row.ID == id {
			return row
		}
	}
	t.Fatalf("policy %d missing from GET /api/policies", id)
	return communityNoticeView{}
}

func noticeDecision(t *testing.T, a *App, id int64) string {
	t.Helper()
	var choice string
	e := a.db.QueryRow(context.Background(), "SELECT choice FROM policy_notice_decisions WHERE policy_id=$1 AND notice=$2", id, policyNoticeCommunitySelectionMigrated).Scan(&choice)
	if errors.Is(e, pgx.ErrNoRows) {
		return ""
	}
	if e != nil {
		t.Fatal(e)
	}
	return choice
}

// TestCommunitySelectionNotice covers a policy the earlier build moved to
// Recommended: the notice appears, the one-click All available save goes
// through the normal policy save path and records restore_defaults, and the
// dismiss endpoint records keep_off without touching the stored policy.
func TestCommunitySelectionNotice(t *testing.T) {
	_, a, _, owner := clientRiskNoticeFixture(t)
	moved := createCommunityFollowPolicy(t, owner, "Moved to recommended", "recommended")
	if row := readCommunityNoticePolicy(t, owner, moved); row.CommunitySelectionNotice {
		t.Fatal("a policy without a migration audit row must not show the notice")
	}
	auditCommunitySelectionMoved(t, a, moved)
	row := readCommunityNoticePolicy(t, owner, moved)
	if !row.CommunitySelectionNotice || row.Spec.Community.Selection != "recommended" {
		t.Fatalf("moved policy must show the notice: notice=%v selection=%q", row.CommunitySelectionNotice, row.Spec.Community.Selection)
	}
	var summary []struct {
		ID     int64 `json:"id"`
		Notice bool  `json:"community_selection_notice"`
	}
	if e := json.Unmarshal(owner.call("GET", "/api/policies?summary=true", nil, 200), &summary); e != nil {
		t.Fatal(e)
	}
	for _, item := range summary {
		if item.ID == moved && !item.Notice {
			t.Fatal("summary read lost the community selection notice")
		}
	}
	var single struct {
		Notice bool `json:"community_selection_notice"`
	}
	if e := json.Unmarshal(owner.call("GET", fmt.Sprintf("/api/policies/%d", moved), nil, 200), &single); e != nil || !single.Notice {
		t.Fatalf("get_policy notice=%v err=%v", single.Notice, e)
	}

	// The one-click All available goes through the normal save path.
	var listed []struct {
		ID           int64              `json:"id"`
		Revision     int64              `json:"revision"`
		Spec         map[string]any     `json:"spec"`
		Applications []policyAssignment `json:"applications"`
	}
	if e := json.Unmarshal(owner.call("GET", "/api/policies", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	var target struct {
		Revision     int64
		Spec         map[string]any
		Applications []policyAssignment
	}
	for _, item := range listed {
		if item.ID == moved {
			target.Revision, target.Spec, target.Applications = item.Revision, item.Spec, item.Applications
		}
	}
	community, ok := target.Spec["community_mitigations"].(map[string]any)
	if !ok {
		t.Fatal("policy read has no community_mitigations object")
	}
	community["selection"] = "all"
	owner.call("PUT", fmt.Sprintf("/api/policies/%d", moved), map[string]any{"revision": target.Revision, "spec": target.Spec, "applications": target.Applications}, 200)
	after := readCommunityNoticePolicy(t, owner, moved)
	if after.CommunitySelectionNotice || after.Spec.Community.Selection != "all" || len(after.Spec.Community.Rules) == 0 {
		t.Fatalf("All available save: notice=%v selection=%q rules=%d", after.CommunitySelectionNotice, after.Spec.Community.Selection, len(after.Spec.Community.Rules))
	}
	if choice := noticeDecision(t, a, moved); choice != "restore_defaults" {
		t.Fatalf("one-click choice = %q, want restore_defaults", choice)
	}

	// The dismiss endpoint keeps the migrated Recommended selection.
	dismissed := createCommunityFollowPolicy(t, owner, "Kept recommended", "recommended")
	auditCommunitySelectionMoved(t, a, dismissed)
	before := storedPolicySpecText(t, a, dismissed)
	path := fmt.Sprintf("/api/policies/%d/community-selection-notice/keep-recommended", dismissed)
	owner.call("POST", path, map[string]any{"revision": 99}, 409)
	owner.call("POST", "/api/policies/999999/community-selection-notice/keep-recommended", map[string]any{"revision": 1}, 404)
	plain := createCommunityFollowPolicy(t, owner, "Chosen recommended", "recommended")
	owner.call("POST", fmt.Sprintf("/api/policies/%d/community-selection-notice/keep-recommended", plain), map[string]any{"revision": 1}, 409)
	if body := string(owner.call("POST", path, map[string]any{"revision": 1}, 200)); !strings.Contains(body, `"kept_recommended":true`) {
		t.Fatalf("keep-recommended response = %q", body)
	}
	if got := storedPolicySpecText(t, a, dismissed); got != before {
		t.Fatal("keep-recommended changed the stored policy spec")
	}
	if got := readCommunityNoticePolicy(t, owner, dismissed); got.CommunitySelectionNotice || got.Revision != 1 || got.Spec.Community.Selection != "recommended" {
		t.Fatalf("keep-recommended must hide the notice and keep the spec: %+v", got)
	}
	if choice := noticeDecision(t, a, dismissed); choice != "keep_off" {
		t.Fatalf("dismiss choice = %q, want keep_off", choice)
	}
	if n := adminAuditCount(t, a, "policy.community_selection_kept"); n != 1 {
		t.Fatalf("policy.community_selection_kept audit rows = %d, want 1", n)
	}
	// A second dismiss for the same policy is idempotent.
	owner.call("POST", path, map[string]any{"revision": 1}, 200)
}

// TestCommunitySelectionNoticeSurvivesAuditCleanup pins the durable marker:
// after the audit rows the earlier migration wrote are removed, the notice and
// the keep-recommended choice still work.
func TestCommunitySelectionNoticeSurvivesAuditCleanup(t *testing.T) {
	_, a, _, owner := clientRiskNoticeFixture(t)
	moved := createCommunityFollowPolicy(t, owner, "Moved before cleanup", "recommended")
	auditCommunitySelectionMoved(t, a, moved)
	if row := readCommunityNoticePolicy(t, owner, moved); !row.CommunitySelectionNotice {
		t.Fatal("moved policy must show the notice before audit cleanup")
	}
	ctx := context.Background()
	if _, e := a.db.Exec(ctx, "DELETE FROM audit_events WHERE resource=$1 AND action IN ('policy.feed_selection_migrated','policy.feed_follow_migrated')", strconv.FormatInt(moved, 10)); e != nil {
		t.Fatal(e)
	}
	if row := readCommunityNoticePolicy(t, owner, moved); !row.CommunitySelectionNotice {
		t.Fatal("notice disappeared when the migration audit rows were removed")
	}
	var summary []struct {
		ID     int64 `json:"id"`
		Notice bool  `json:"community_selection_notice"`
	}
	if e := json.Unmarshal(owner.call("GET", "/api/policies?summary=true", nil, 200), &summary); e != nil {
		t.Fatal(e)
	}
	for _, item := range summary {
		if item.ID == moved && !item.Notice {
			t.Fatal("summary read lost the notice after audit cleanup")
		}
	}
	owner.call("POST", fmt.Sprintf("/api/policies/%d/community-selection-notice/keep-recommended", moved), map[string]any{"revision": 1}, 200)
	if row := readCommunityNoticePolicy(t, owner, moved); row.CommunitySelectionNotice {
		t.Fatal("keep-recommended after audit cleanup did not hide the notice")
	}
}

// TestCommunitySelectionNoticeAbsentOnNewInstallation pins that a new
// installation starts with the Recommended baseline and never shows the
// moved-policy notice or the Recommended offer.
func TestCommunitySelectionNoticeAbsentOnNewInstallation(t *testing.T) {
	_, a, _, owner := clientRiskNoticeFixture(t)
	var rows []struct {
		ID                       int64                 `json:"id"`
		BuiltInKey               *string               `json:"built_in_key"`
		Spec                     policySpec            `json:"spec"`
		CommunitySelectionNotice bool                  `json:"community_selection_notice"`
		Offer                    *policyCommunityOffer `json:"community_selection_offer"`
	}
	if e := json.Unmarshal(owner.call("GET", "/api/policies", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	found := false
	for _, row := range rows {
		if row.BuiltInKey == nil || *row.BuiltInKey != baselinePolicyKey {
			continue
		}
		found = true
		if row.Spec.Community == nil || row.Spec.Community.Selection != "recommended" {
			t.Fatalf("new installation baseline selection = %+v, want recommended", row.Spec.Community)
		}
		if row.CommunitySelectionNotice || row.Offer != nil {
			t.Fatalf("new installation baseline shows a migration notice or offer: notice=%v offer=%v", row.CommunitySelectionNotice, row.Offer)
		}
	}
	if !found {
		t.Fatal("new installation baseline policy missing")
	}
	var markers int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM policy_notice_decisions WHERE notice=$1", policyNoticeCommunitySelectionMoved).Scan(&markers); e != nil || markers != 0 {
		t.Fatalf("new installation moved markers = %d, err=%v", markers, e)
	}
}

// TestCommunitySelectionOffer covers the Recommended offer on a following
// policy that still carries All available, on every read surface, and the
// existing recorded-traffic preview for the offered change.
func TestCommunitySelectionOffer(t *testing.T) {
	_, _, _, owner := clientRiskNoticeFixture(t)
	all, recommended := communityCatalogue(t, owner)
	allPolicy := createCommunityFollowPolicy(t, owner, "Offered policy", "all")
	chosen := createCommunityFollowPolicy(t, owner, "Recommended policy", "recommended")

	row := readCommunityNoticePolicy(t, owner, allPolicy)
	if row.Offer == nil {
		t.Fatal("a following policy on All available must carry the Recommended offer")
	}
	if row.Offer.RecommendedCount != len(recommended) {
		t.Fatalf("offer header = %+v, want recommended %d", row.Offer, len(recommended))
	}
	if len(row.Offer.RulesThatWouldGo) != 0 || row.Offer.RulesThatWouldGoCount != len(all)-len(recommended) {
		t.Fatalf("collection read offer: list=%d count=%d, want count only %d", len(row.Offer.RulesThatWouldGo), row.Offer.RulesThatWouldGoCount, len(all)-len(recommended))
	}
	if row.Offer.Current != "" || row.Offer.Recommended != "" || row.Offer.Preview != nil {
		t.Fatalf("collection read offer carries more than the counts: %+v", row.Offer)
	}
	if other := readCommunityNoticePolicy(t, owner, chosen); other.Offer != nil {
		t.Fatalf("a Recommended policy must not carry the offer: %+v", other.Offer)
	}
	var summary []struct {
		ID    int64                 `json:"id"`
		Offer *policyCommunityOffer `json:"community_selection_offer"`
	}
	if e := json.Unmarshal(owner.call("GET", "/api/policies?summary=true", nil, 200), &summary); e != nil {
		t.Fatal(e)
	}
	found := false
	for _, item := range summary {
		if item.ID == allPolicy {
			found = item.Offer != nil && len(item.Offer.RulesThatWouldGo) == 0 &&
				item.Offer.RulesThatWouldGoCount == len(all)-len(recommended) &&
				item.Offer.RecommendedCount == len(recommended)
		}
	}
	if !found {
		t.Fatal("summary read lost the compact Recommended offer count")
	}
	if body := string(owner.call("GET", "/api/policies?summary=true", nil, 200)); strings.Contains(body, `"entry_id"`) || strings.Contains(body, `"preview"`) {
		t.Fatal("summary read carries more than the offer counts")
	}
	var single struct {
		Offer *policyCommunityOffer `json:"community_selection_offer"`
	}
	if e := json.Unmarshal(owner.call("GET", fmt.Sprintf("/api/policies/%d", allPolicy), nil, 200), &single); e != nil || single.Offer == nil {
		t.Fatalf("get_policy offer=%v err=%v", single.Offer, e)
	}
	if len(single.Offer.RulesThatWouldGo) != len(all)-len(recommended) || single.Offer.RulesThatWouldGoCount != len(all)-len(recommended) {
		t.Fatalf("get_policy offer: list=%d count=%d, want %d", len(single.Offer.RulesThatWouldGo), single.Offer.RulesThatWouldGoCount, len(all)-len(recommended))
	}
	if single.Offer.Current != "all" || single.Offer.Recommended != "recommended" || single.Offer.Preview == nil || !single.Offer.Preview.Available || single.Offer.Preview.Query != "community_selection=recommended" {
		t.Fatalf("get_policy offer header/preview = %+v", single.Offer)
	}
	for _, rule := range single.Offer.RulesThatWouldGo {
		if rule.RuleID == 0 || rule.EntryID == "" || rule.Name == "" {
			t.Fatalf("get_policy offer rule entry incomplete: %+v", rule)
		}
	}

	// The offered selection change is previewed on the existing endpoint.
	var preview struct {
		CommunitySelection string                `json:"community_selection"`
		RecordedTraffic    *policyRuleSetTraffic `json:"recorded_traffic"`
	}
	if e := json.Unmarshal(owner.call("GET", fmt.Sprintf("/api/policies/%d/rule-set-update?community_selection=recommended", allPolicy), nil, 200), &preview); e != nil {
		t.Fatal(e)
	}
	if preview.CommunitySelection != "recommended" || preview.RecordedTraffic == nil {
		t.Fatalf("community preview = %+v", preview)
	}
	owner.call("GET", fmt.Sprintf("/api/policies/%d/rule-set-update?community_selection=all", allPolicy), nil, 400)

	// Accepting the offer is the normal policy save: it narrows to Recommended
	// and the offer disappears.
	var listed []struct {
		ID           int64              `json:"id"`
		Revision     int64              `json:"revision"`
		Spec         map[string]any     `json:"spec"`
		Applications []policyAssignment `json:"applications"`
	}
	if e := json.Unmarshal(owner.call("GET", "/api/policies", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	for _, item := range listed {
		if item.ID != allPolicy {
			continue
		}
		community, ok := item.Spec["community_mitigations"].(map[string]any)
		if !ok {
			t.Fatalf("policy %d carries no community_mitigations object", allPolicy)
		}
		community["selection"] = "recommended"
		owner.call("PUT", fmt.Sprintf("/api/policies/%d", allPolicy), map[string]any{"revision": item.Revision, "spec": item.Spec, "applications": item.Applications}, 200)
	}
	switched := readCommunityNoticePolicy(t, owner, allPolicy)
	if switched.Offer != nil || switched.Spec.Community.Selection != "recommended" || len(switched.Spec.Community.Rules) != len(recommended) {
		t.Fatalf("accepted offer: offer=%v selection=%q rules=%d", switched.Offer, switched.Spec.Community.Selection, len(switched.Spec.Community.Rules))
	}
}

// TestCommunityFollowRuleBudget pins the 100-rule policy limit on a follow
// sync: when the feed has more rules than the policy may hold, the rules the
// policy already has come first.
func TestCommunityFollowRuleBudget(t *testing.T) {
	feedRules := func(count int) []policyRule {
		out := []policyRule{}
		for i := 1; i <= count; i++ {
			entry := fmt.Sprintf("rule-%d", i)
			out = append(out, policyRule{RuleID: int64(i), Feed: &policyFeedRule{FeedID: 7, EntryID: entry}, Spec: RuleSpec{Name: entry}})
		}
		return out
	}
	idsOf := func(rules []policyRule) map[int64]bool {
		out := map[int64]bool{}
		for _, rule := range rules {
			out[rule.RuleID] = true
		}
		return out
	}
	feed := officialFeedState{FeedID: 7, Rules: feedRules(105)}
	t.Run("existing rules come first", func(t *testing.T) {
		kept := append([]policyRule{}, feedRules(105)[5:105]...)
		spec := &policySpec{Community: &policyCommunity{UpdateMode: "follow", Selection: "all", Enabled: true, Rules: kept}}
		applyCommunityFeed(spec, feed)
		got := idsOf(spec.Community.Rules)
		if len(spec.Community.Rules) != 100 {
			t.Fatalf("community rules = %d, want 100", len(spec.Community.Rules))
		}
		for i := 6; i <= 105; i++ {
			if !got[int64(i)] {
				t.Fatalf("existing rule %d was dropped for a new feed rule", i)
			}
		}
	})
	t.Run("group rules and new feed rules share the budget", func(t *testing.T) {
		native := []policyRule{{RuleID: 9001, Spec: RuleSpec{Name: "native"}}, {RuleID: 9002, Spec: RuleSpec{Name: "native"}}}
		kept := append([]policyRule{}, feedRules(105)[:3]...)
		spec := &policySpec{Community: &policyCommunity{UpdateMode: "follow", Selection: "all", Enabled: true, Rules: kept}, Groups: []policyGroup{{Name: "native", Rules: native}}}
		applyCommunityFeed(spec, feed)
		got := idsOf(spec.Community.Rules)
		if len(spec.Community.Rules) != 98 {
			t.Fatalf("community rules = %d, want 98 (100 minus 2 group rules)", len(spec.Community.Rules))
		}
		if !got[1] || !got[2] || !got[3] {
			t.Fatal("existing rules 1-3 must be kept first")
		}
	})
}

// TestCommunitySelectionStartupSkipsDeletedMigratedPolicy pins that a startup
// still completes after a policy a one-time migration audit row names was
// deleted. The audit row carries no foreign key to policies, so the durable
// marker may be written only for policies that still exist.
func TestCommunitySelectionStartupSkipsDeletedMigratedPolicy(t *testing.T) {
	_, a, _, owner := clientRiskNoticeFixture(t)
	moved := createCommunityFollowPolicy(t, owner, "Moved to recommended", "recommended")
	deleted := createCommunityFollowPolicy(t, owner, "Deleted after migration", "recommended")
	insertMigrationAudit(t, a, "policy.feed_selection_migrated", moved)
	insertMigrationAudit(t, a, "policy.feed_follow_migrated", deleted)
	owner.call("DELETE", fmt.Sprintf("/api/policies/%d", deleted), map[string]int64{"revision": 1}, 200)
	ctx := context.Background()
	if e := a.initialize(ctx); e != nil {
		t.Fatalf("startup failed with a migration audit row for a deleted policy: %v", e)
	}
	if row := readCommunityNoticePolicy(t, owner, moved); !row.CommunitySelectionNotice {
		t.Fatal("the moved policy lost its notice after the startup backfill")
	}
	var stale int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM policy_notice_decisions WHERE notice=$1 AND policy_id=$2", policyNoticeCommunitySelectionMoved, deleted).Scan(&stale); e != nil || stale != 0 {
		t.Fatalf("markers for the deleted policy = %d, err=%v", stale, e)
	}
}
