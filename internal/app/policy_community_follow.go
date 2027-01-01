package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5"
	community "github.com/nextgridit-team/Aegis-WAF/rules/community"
)

// officialFeedState is the official catalogue state a following policy adopts
// for one selection mode, plus the successor of each retired rule.
type officialFeedState struct {
	FeedID     int64
	Rules      []policyRule
	Successors map[int64]policyRule
}

// retirementRecord names one in-place substitution made to a follower.
type retirementRecord struct {
	Old, New string
}

// catalogueRow is one available official catalogue row.
type catalogueRow struct {
	id           int64
	entry        string
	deprecatedBy string
}

func normalizeCommunityUpdateMode(mode string) (string, error) {
	if mode == "" {
		mode = "pinned"
	}
	if mode != "pinned" && mode != "follow" {
		return "", refused("community update_mode must be pinned or follow", refusalProblem{Code: codeInvalidValue, Field: "spec.community_mitigations.update_mode", Received: mode, Allowed: []string{"pinned", "follow"}, Hint: "set update_mode to pinned or follow"})
	}
	return mode, nil
}

// normalizeCommunitySelection validates the following update set: the
// publisher-curated recommended default or the explicit all-available set.
func normalizeCommunitySelection(selection string) (string, error) {
	if selection != "" && selection != "recommended" && selection != "all" {
		return "", refused("community selection must be recommended or all", refusalProblem{Code: codeInvalidValue, Field: "spec.community_mitigations.selection", Received: selection, Allowed: []string{"recommended", "all"}, Hint: "set selection to recommended or all"})
	}
	return selection, nil
}

// loadOfficialCatalogueRows reads the official feed row, its stored selection
// and its available catalogue rows.
func loadOfficialCatalogueRows(ctx context.Context, tx pgx.Tx) (int64, []catalogueRow, []byte, error) {
	var feedID int64
	var selection []byte
	e := tx.QueryRow(ctx, "SELECT f.id,coalesce(f.selection,'{}'::jsonb) FROM rule_feeds f JOIN built_in_rule_feeds b ON b.feed_id=f.id WHERE b.key='aegis-community' AND f.url=$1", communityFeedURL).Scan(&feedID, &selection)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, nil, nil, nil
	}
	if e != nil {
		return 0, nil, nil, e
	}
	rows, e := tx.Query(ctx, "SELECT id,entry_id,coalesce(metadata->>'deprecated_by','') FROM rule_catalog WHERE feed_id=$1 AND available ORDER BY id LIMIT 2001", feedID)
	if e != nil {
		return 0, nil, nil, e
	}
	out := []catalogueRow{}
	for rows.Next() {
		var row catalogueRow
		if e = rows.Scan(&row.id, &row.entry, &row.deprecatedBy); e != nil {
			rows.Close()
			return 0, nil, nil, e
		}
		out = append(out, row)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, nil, nil, e
	}
	if len(out) > 2000 {
		return 0, nil, nil, invalid("official feed exceeds catalogue capacity")
	}
	return feedID, out, selection, nil
}

// officialFeedSelection decodes the stored descriptor selection.
func officialFeedSelection(raw []byte) (releaseSelection, error) {
	var sel releaseSelection
	if len(raw) == 0 {
		return sel, nil
	}
	if e := json.Unmarshal(raw, &sel); e != nil {
		return sel, invalid("official feed selection is unreadable")
	}
	return sel, nil
}

// selectedCatalogueRows picks the rows one selection mode adopts, preserving
// the curated order for a recommended selection. An unavailable or retired
// recommended entry is skipped rather than blocking catalogue adoption, so a
// withdrawal never stalls following policies; the publisher gate rejects such
// metadata before it ships.
func selectedCatalogueRows(rows []catalogueRow, mode string, sel releaseSelection) []catalogueRow {
	byEntry := map[string]catalogueRow{}
	active := []catalogueRow{}
	for _, row := range rows {
		byEntry[row.entry] = row
		if row.deprecatedBy == "" {
			active = append(active, row)
		}
	}
	if mode != "recommended" || len(sel.Recommended) == 0 {
		return active
	}
	chosen := make([]catalogueRow, 0, len(sel.Recommended))
	seen := map[string]bool{}
	for _, entry := range sel.Recommended {
		row, ok := byEntry[entry]
		if !ok || row.deprecatedBy != "" || seen[entry] {
			continue
		}
		seen[entry] = true
		chosen = append(chosen, row)
	}
	return chosen
}

// readCatalogueRule resolves one catalogue row into its policy snapshot,
// memoising reads for this selection resolution.
func readCatalogueRule(ctx context.Context, tx pgx.Tx, id int64, cache map[int64]policyRule) (policyRule, error) {
	if rule, ok := cache[id]; ok {
		return rule, nil
	}
	rule, e := (&App{}).readPolicyLibraryRule(ctx, tx, id)
	if e == nil {
		cache[id] = rule
	}
	return rule, e
}

// indexCatalogueRows maps entry IDs to their catalogue rows.
func indexCatalogueRows(rows []catalogueRow) map[string]catalogueRow {
	out := make(map[string]catalogueRow, len(rows))
	for _, row := range rows {
		out[row.entry] = row
	}
	return out
}

// loadSuccessorRules maps each retired catalogue row to its successor's
// current policy snapshot.
func loadSuccessorRules(ctx context.Context, tx pgx.Tx, rows []catalogueRow, byEntry map[string]catalogueRow, cache map[int64]policyRule) (map[int64]policyRule, error) {
	out := map[int64]policyRule{}
	for _, row := range rows {
		if row.deprecatedBy == "" {
			continue
		}
		next, ok := byEntry[row.deprecatedBy]
		if !ok || next.deprecatedBy != "" {
			continue
		}
		rule, e := readCatalogueRule(ctx, tx, next.id, cache)
		if e != nil {
			return nil, e
		}
		out[row.id] = rule
	}
	return out, nil
}

// loadOfficialFeedState resolves the official feed's selection into policy
// rules and maps each retired catalogue row to its successor's current rule.
func loadOfficialFeedState(ctx context.Context, tx pgx.Tx, mode string) (officialFeedState, error) {
	state := officialFeedState{Successors: map[int64]policyRule{}}
	feedID, rows, raw, e := loadOfficialCatalogueRows(ctx, tx)
	if e != nil || feedID == 0 {
		return state, e
	}
	state.FeedID = feedID
	sel, e := officialFeedSelection(raw)
	if e != nil {
		return state, e
	}
	chosen := selectedCatalogueRows(rows, mode, sel)
	cache := map[int64]policyRule{}
	for _, row := range chosen {
		rule, e := readCatalogueRule(ctx, tx, row.id, cache)
		if e != nil {
			return state, e
		}
		state.Rules = append(state.Rules, rule)
	}
	if state.Successors, e = loadSuccessorRules(ctx, tx, rows, indexCatalogueRows(rows), cache); e != nil {
		return state, e
	}
	return state, nil
}

// followedCommunityRules resolves the operator-submitted follow-mode rules:
// official rules are matched against the selected catalogue set, a retired
// rule is replaced by a successor in that set, and every selected rule the
// operator left out becomes deselected.
func followedCommunityRules(old []policyRule, feed officialFeedState) ([]policyRule, []int64) {
	byID := ruleIndex(feed.Rules)
	rules := []policyRule{}
	chosen := map[int64]bool{}
	for _, rule := range old {
		if rule.Feed == nil || rule.Feed.FeedID != feed.FeedID {
			rules = append(rules, rule)
			continue
		}
		if next, keep, _ := feedRuleReplacement(rule, feed, byID); keep {
			chosen[next.RuleID] = true
		}
	}
	deselected := []int64{}
	for _, rule := range feed.Rules {
		if chosen[rule.RuleID] {
			rules = append(rules, rule)
		} else {
			deselected = append(deselected, rule.RuleID)
		}
	}
	sort.Slice(deselected, func(i, j int) bool { return deselected[i] < deselected[j] })
	return rules, deselected
}

// ruleIndex maps catalogue rule IDs to their policy snapshots.
func ruleIndex(rules []policyRule) map[int64]policyRule {
	out := map[int64]policyRule{}
	for _, rule := range rules {
		out[rule.RuleID] = rule
	}
	return out
}

// feedRuleReplacement returns the snapshot to keep for one stored official
// rule: its current catalogue row, or its successor when retired and the
// successor is inside the selected set. A retired rule whose successor is
// outside that set, and a withdrawn rule with no successor, is dropped.
func feedRuleReplacement(rule policyRule, feed officialFeedState, byID map[int64]policyRule) (next policyRule, keep, substituted bool) {
	if current, found := byID[rule.RuleID]; found {
		return current, true, false
	}
	if successor, found := feed.Successors[rule.RuleID]; found {
		if current, ok := byID[successor.RuleID]; ok {
			return current, true, true
		}
	}
	return policyRule{}, false, false
}

// keepOfficialRule decides one stored official rule: whether it stays, and
// whether a retirement substituted it. It records kept IDs in seen.
func keepOfficialRule(rule policyRule, feed officialFeedState, byID map[int64]policyRule, deselected, seen map[int64]bool) (policyRule, bool, bool) {
	next, keep, substituted := feedRuleReplacement(rule, feed, byID)
	if !keep || deselected[next.RuleID] || seen[next.RuleID] {
		return policyRule{}, false, false
	}
	seen[next.RuleID] = true
	return next, true, substituted
}

// applyCommunityRules re-selects the community list in place, substituting
// retired rules and dropping duplicates and deselected rules.
func applyCommunityRules(rules []policyRule, feed officialFeedState, deselected map[int64]bool) ([]policyRule, []retirementRecord) {
	byID := ruleIndex(feed.Rules)
	kept := []policyRule{}
	seen := map[int64]bool{}
	retired := []retirementRecord{}
	for _, rule := range rules {
		if rule.Feed == nil || rule.Feed.FeedID != feed.FeedID {
			kept = append(kept, rule)
			continue
		}
		next, keep, substituted := keepOfficialRule(rule, feed, byID, deselected, seen)
		if !keep {
			continue
		}
		kept = append(kept, next)
		if substituted {
			retired = append(retired, retirementRecord{Old: rule.Feed.EntryID, New: next.Feed.EntryID})
		}
	}
	for _, next := range feed.Rules {
		if !deselected[next.RuleID] && !seen[next.RuleID] {
			seen[next.RuleID] = true
			kept = append(kept, next)
		}
	}
	return kept, retired
}

// applyCommunityFeed re-selects the official set into one follower in place,
// substituting a retired rule with its successor, dropping duplicates and
// keeping the policy within its 100-rule budget with the rules it already has
// first.
func applyCommunityFeed(s *policySpec, feed officialFeedState) []retirementRecord {
	if s.Community == nil {
		return nil
	}
	deselected := map[int64]bool{}
	for _, id := range s.Community.Deselected {
		deselected[id] = true
	}
	feed = boundedFeedState(s, feed, deselected)
	kept, retired := applyCommunityRules(s.Community.Rules, feed, deselected)
	s.Community.Rules = kept
	for i := range s.Groups {
		s.Groups[i].Rules, retired = applyGroupFeed(s.Groups[i].Rules, feed, deselected, retired)
	}
	return retired
}

// feedRuleBudget is how many rules a follow sync may adopt from the official
// feed: the 100-rule policy limit minus the rules outside that selection
// (group rules and rules from other sources).
func feedRuleBudget(s *policySpec, feedID int64) int {
	used := 0
	for _, group := range s.Groups {
		used += len(group.Rules)
	}
	for _, rule := range s.Community.Rules {
		if rule.Feed == nil || rule.Feed.FeedID != feedID {
			used++
		}
	}
	budget := maxRulesPerSite - used
	if budget < 0 {
		return 0
	}
	return budget
}

// existingOfficialCommunityRules resolves the official rules the policy
// already has to their current feed snapshots.
func existingOfficialCommunityRules(s *policySpec, feed officialFeedState, deselected map[int64]bool) map[int64]bool {
	byID := ruleIndex(feed.Rules)
	out := map[int64]bool{}
	for _, rule := range s.Community.Rules {
		if rule.Feed == nil || rule.Feed.FeedID != feed.FeedID {
			continue
		}
		if next, keep, _ := feedRuleReplacement(rule, feed, byID); keep && !deselected[next.RuleID] {
			out[next.RuleID] = true
		}
	}
	return out
}

// boundedFeedState limits the official selection to the policy's rule budget.
// Rules the policy already has come first; remaining room is filled in feed
// order.
func boundedFeedState(s *policySpec, feed officialFeedState, deselected map[int64]bool) officialFeedState {
	budget := feedRuleBudget(s, feed.FeedID)
	if len(feed.Rules) <= budget {
		return feed
	}
	feed.Rules = pickBoundedFeedRules(feed.Rules, existingOfficialCommunityRules(s, feed, deselected), deselected, budget)
	return feed
}

// pickBoundedFeedRules keeps the feed's order and marks up to budget rules,
// taking the existing ones first and filling the remaining room in order.
func pickBoundedFeedRules(rules []policyRule, existing, deselected map[int64]bool, budget int) []policyRule {
	ordered := make([]policyRule, 0, len(rules))
	for _, rule := range rules {
		if !deselected[rule.RuleID] {
			ordered = append(ordered, rule)
		}
	}
	picked := map[int64]bool{}
	for _, rule := range ordered {
		if len(picked) >= budget {
			break
		}
		if existing[rule.RuleID] {
			picked[rule.RuleID] = true
		}
	}
	for _, rule := range ordered {
		if len(picked) >= budget {
			break
		}
		picked[rule.RuleID] = true
	}
	chosen := make([]policyRule, 0, len(picked))
	for _, rule := range ordered {
		if picked[rule.RuleID] {
			chosen = append(chosen, rule)
		}
	}
	return chosen
}

// applyGroupFeed re-selects feed-derived rules inside a legacy group in place.
func applyGroupFeed(rules []policyRule, feed officialFeedState, deselected map[int64]bool, retired []retirementRecord) ([]policyRule, []retirementRecord) {
	byID := ruleIndex(feed.Rules)
	kept := []policyRule{}
	seen := map[int64]bool{}
	for _, rule := range rules {
		if rule.Feed == nil || rule.Feed.FeedID != feed.FeedID {
			kept = append(kept, rule)
			continue
		}
		if next, found := byID[rule.RuleID]; found {
			if !seen[next.RuleID] {
				seen[next.RuleID] = true
				kept = append(kept, next)
			}
			continue
		}
		if successor, ok := feed.Successors[rule.RuleID]; ok {
			next, found := byID[successor.RuleID]
			if found && !deselected[next.RuleID] && !seen[next.RuleID] {
				seen[next.RuleID] = true
				kept = append(kept, next)
				retired = append(retired, retirementRecord{Old: rule.Feed.EntryID, New: next.Feed.EntryID})
			}
		}
	}
	return kept, retired
}

func publishCommunityPolicy(ctx context.Context, tx pgx.Tx, id int64, spec policySpec, action string) error {
	if e := validatePolicySpec(spec); e != nil {
		return fmt.Errorf("automatic community policy %d: %w", id, e)
	}
	if e := checkAssignedRuleCapacity(ctx, tx, id, &spec); e != nil {
		return fmt.Errorf("automatic community policy %d: %w", id, e)
	}
	raw, e := json.Marshal(spec)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE policies SET spec=$2,revision=revision+1 WHERE id=$1", id, raw); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) SELECT id,revision,spec,'feed-worker' FROM policies WHERE id=$1", id); e != nil {
		return e
	}
	if e = audit(ctx, tx, "feed-worker", action, strconv.FormatInt(id, 10)); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id")
	return e
}

func pinCommunityFollowers(ctx context.Context, tx pgx.Tx, sourceID int64) error {
	rows, e := tx.Query(ctx, "SELECT id,spec FROM policies WHERE spec->'community_mitigations'->>'update_mode'='follow' AND EXISTS(SELECT 1 FROM built_in_rule_feeds WHERE key='aegis-community' AND feed_id=$1) ORDER BY id FOR UPDATE", sourceID)
	if e != nil {
		return e
	}
	type saved struct {
		id   int64
		spec policySpec
	}
	policies := []saved{}
	for rows.Next() {
		var p saved
		var raw []byte
		if e = rows.Scan(&p.id, &raw); e != nil {
			rows.Close()
			return e
		}
		if e = json.Unmarshal(raw, &p.spec); e != nil {
			rows.Close()
			return e
		}
		policies = append(policies, p)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	for _, p := range policies {
		p.spec.Community.UpdateMode = "pinned"
		if e = publishCommunityPolicy(ctx, tx, p.id, p.spec, "policy.feed_follow_stopped"); e != nil {
			return e
		}
	}
	return nil
}

// feedSyncSummary reports what an official catalogue sync changed in follower
// policies, including the rules follow-mode operators keep deselected.
type feedSyncSummary struct {
	PoliciesUpdated int     `json:"policies_updated"`
	RulesDeselected int     `json:"rules_deselected"`
	RulesAdded      []int64 `json:"rules_added"`
	RulesUpdated    []int64 `json:"rules_updated"`
	// Notice carries a calm informational sentence when the sync installed
	// nothing because the official channel still serves this build's own
	// unsigned release.
	Notice string `json:"notice,omitempty"`
}

// followedPolicy is one enabled follower policy loaded for a catalogue sync.
type followedPolicy struct {
	id   int64
	spec policySpec
}

// Called inside the catalogue transaction under the configuration lock. One bad
// policy aborts the entire release, preserving the previous catalogue and every
// published policy. A 304 still reconciles followers after an application upgrade.
func (a *App) followCommunityPolicies(ctx context.Context, tx pgx.Tx, sourceID int64) (feedSyncSummary, error) {
	summary := feedSyncSummary{}
	var follows bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM policies WHERE spec->'community_mitigations'->>'update_mode'='follow' AND spec->'community_mitigations'->>'enabled'='true')").Scan(&follows); e != nil {
		return summary, e
	}
	if !follows {
		return summary, nil
	}
	feedID, _, _, e := loadOfficialCatalogueRows(ctx, tx)
	if e != nil {
		return summary, e
	}
	if feedID == 0 || feedID != sourceID {
		return summary, nil
	}
	policies, e := loadFollowedPolicies(ctx, tx)
	if e != nil {
		return summary, e
	}
	return applyFollowedPolicies(ctx, tx, policies)
}

// loadFollowedPolicies reads every enabled follower policy, locked FOR UPDATE
// so the sync publishes against a stable set.
func loadFollowedPolicies(ctx context.Context, tx pgx.Tx) ([]followedPolicy, error) {
	rows, e := tx.Query(ctx, "SELECT id,spec FROM policies WHERE spec->'community_mitigations'->>'update_mode'='follow' AND spec->'community_mitigations'->>'enabled'='true' ORDER BY id FOR UPDATE")
	if e != nil {
		return nil, e
	}
	policies := []followedPolicy{}
	for rows.Next() {
		var p followedPolicy
		var raw []byte
		if e = rows.Scan(&p.id, &raw); e != nil {
			rows.Close()
			return nil, e
		}
		if e = json.Unmarshal(raw, &p.spec); e != nil {
			rows.Close()
			return nil, e
		}
		policies = append(policies, p)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	return policies, nil
}

// applyFollowedPolicies re-selects each follower's official set (the curated
// recommended default, or the explicit all-available set), preserving operator
// deselections, and publishes every policy that changed.
func applyFollowedPolicies(ctx context.Context, tx pgx.Tx, policies []followedPolicy) (feedSyncSummary, error) {
	summary := feedSyncSummary{}
	states := map[string]officialFeedState{}
	for _, p := range policies {
		summary.RulesDeselected += len(p.spec.Community.Deselected)
		mode := p.spec.Community.Selection
		if mode == "" {
			mode = "all"
		}
		feed, ok := states[mode]
		if !ok {
			var e error
			feed, e = loadOfficialFeedState(ctx, tx, mode)
			if e != nil {
				return summary, e
			}
			states[mode] = feed
		}
		if feed.FeedID == 0 {
			continue
		}
		before, e := json.Marshal(p.spec)
		if e != nil {
			return summary, e
		}
		retired := applyCommunityFeed(&p.spec, feed)
		after, e := json.Marshal(p.spec)
		if e != nil {
			return summary, e
		}
		if bytes.Equal(before, after) {
			continue
		}
		if e := publishCommunityPolicy(ctx, tx, p.id, p.spec, "policy.feed_updated"); e != nil {
			return summary, e
		}
		for _, record := range retired {
			resource := fmt.Sprintf("%d %s -> %s", p.id, record.Old, record.New)
			if e := audit(ctx, tx, "feed-worker", "policy.feed_rule_retired", resource); e != nil {
				return summary, e
			}
		}
		summary.PoliciesUpdated++
	}
	return summary, nil
}

// upgradeFollowSelection gives following policies created before the curated
// default existed the all-available selection once, so an update never takes
// rules away from an existing policy; the recommended set is only offered.
// Presence of the field is the marker, so a later administrator choice is
// never undone.
func upgradeFollowSelection(ctx context.Context, tx pgx.Tx) error {
	rows, e := tx.Query(ctx, "SELECT id,spec FROM policies WHERE spec->'community_mitigations'->>'update_mode'='follow' AND NOT (spec->'community_mitigations' ? 'selection') ORDER BY id FOR UPDATE")
	if e != nil {
		return e
	}
	policies := []followedPolicy{}
	for rows.Next() {
		var p followedPolicy
		var raw []byte
		if e = rows.Scan(&p.id, &raw); e != nil {
			rows.Close()
			return e
		}
		if e = json.Unmarshal(raw, &p.spec); e != nil {
			rows.Close()
			return e
		}
		policies = append(policies, p)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	for _, p := range policies {
		if p.spec.Community == nil {
			continue
		}
		p.spec.Community.Selection = "all"
		if e = publishCommunityPolicy(ctx, tx, p.id, p.spec, "policy.feed_selection_migrated"); e != nil {
			return e
		}
		if e = recordCommunitySelectionMoved(ctx, tx, p.id, "migration"); e != nil {
			return e
		}
	}
	if len(policies) > 0 {
		_, e = tx.Exec(ctx, "UPDATE rule_feeds SET next_sync=now() WHERE id=(SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community')")
	}
	return e
}

// Adopt only a provably complete official selection. The frozen v2 manifest is
// the last pre-follow full set, so upgrading after a download is also supported.
// Custom selections/scopes, disabled switches and enforcement modes survive,
// and every adopted policy keeps all available rules: an update never takes
// rules away from an existing policy.
func upgradeCommunityFollowing(ctx context.Context, tx pgx.Tx) error {
	feedID, catalogue, _, e := loadOfficialCatalogueRows(ctx, tx)
	if e != nil {
		return e
	}
	legacyRaw, e := community.Files.ReadFile("manifest.json")
	if e != nil {
		return e
	}
	var legacy ruleManifest
	if e = json.Unmarshal(legacyRaw, &legacy); e != nil {
		return e
	}
	legacyIDs, currentIDs := map[string]bool{}, map[string]bool{}
	for _, entry := range legacy.Rules {
		legacyIDs[entry.ID] = true
	}
	for _, row := range catalogue {
		if row.deprecatedBy == "" {
			currentIDs[row.entry] = true
		}
	}
	rows, e := tx.Query(ctx, "SELECT id,spec FROM policies WHERE spec->'community_mitigations' IS NOT NULL AND coalesce(spec->'community_mitigations'->>'update_mode','')='' ORDER BY id FOR UPDATE")
	if e != nil {
		return e
	}
	type saved struct {
		id   int64
		spec policySpec
	}
	policies := []saved{}
	for rows.Next() {
		var p saved
		var raw []byte
		if e = rows.Scan(&p.id, &raw); e != nil {
			rows.Close()
			return e
		}
		if e = json.Unmarshal(raw, &p.spec); e != nil {
			rows.Close()
			return e
		}
		policies = append(policies, p)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	queued := false
	for _, p := range policies {
		if p.spec.Community == nil {
			continue
		}
		full := func(want map[string]bool) bool {
			if feedID == 0 || len(want) == 0 || len(want) != len(p.spec.Community.Rules) {
				return false
			}
			seen := map[string]bool{}
			for _, rule := range p.spec.Community.Rules {
				if rule.Feed == nil || rule.Feed.FeedID != feedID || !want[rule.Feed.EntryID] || seen[rule.Feed.EntryID] {
					return false
				}
				seen[rule.Feed.EntryID] = true
			}
			for _, group := range p.spec.Groups {
				for _, rule := range group.Rules {
					if rule.Feed != nil {
						return false
					}
				}
			}
			return true
		}
		p.spec.Community.UpdateMode = "pinned"
		if full(currentIDs) || full(legacyIDs) {
			p.spec.Community.UpdateMode = "follow"
			p.spec.Community.Selection = "all"
			queued = true
		}
		if e = publishCommunityPolicy(ctx, tx, p.id, p.spec, "policy.feed_follow_migrated"); e != nil {
			return e
		}
		if e = recordCommunitySelectionMoved(ctx, tx, p.id, "migration"); e != nil {
			return e
		}
	}
	if queued {
		_, e = tx.Exec(ctx, "UPDATE rule_feeds SET next_sync=now() WHERE id=$1", feedID)
	}
	if e != nil {
		return e
	}
	return upgradeFollowSelection(ctx, tx)
}
