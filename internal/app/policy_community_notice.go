package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// The community-selection notice: an earlier build moved following policies
// without a stored selection to the Recommended set. Those policies keep the
// stored selection (nothing is changed again automatically) and carry a notice
// offering All available with one click through the normal policy save path.
// A durable marker row in policy_notice_decisions records the moved policy
// while the migration audit row still exists, so the notice survives audit log
// cleanup; the operator's choice is remembered under the notice key.
const policyNoticeCommunitySelectionMigrated = "community_selection_migrated"
const policyNoticeCommunitySelectionMoved = "community_selection_moved"

// communitySelectionNoticeExpr is the SQL boolean for the notice: true while a
// following policy was moved to Recommended by the one-time migration and no
// operator choice has been recorded for this notice.
func communitySelectionNoticeExpr() string {
	return "coalesce(p.spec->'community_mitigations'->>'update_mode'='follow' AND p.spec->'community_mitigations'->>'selection'='recommended' AND EXISTS(SELECT 1 FROM policy_notice_decisions m WHERE m.policy_id=p.id AND m.notice='" + policyNoticeCommunitySelectionMoved + "') AND NOT EXISTS(SELECT 1 FROM policy_notice_decisions d WHERE d.policy_id=p.id AND d.notice='" + policyNoticeCommunitySelectionMigrated + "'),false)"
}

// policyCommunityOfferRule is one rule a switch to Recommended would remove.
type policyCommunityOfferRule struct {
	RuleID  int64  `json:"rule_id"`
	EntryID string `json:"entry_id"`
	Name    string `json:"name"`
}

// policyCommunityOfferPreview names the existing preview that evaluates the
// offered selection change against recorded traffic.
type policyCommunityOfferPreview struct {
	Available bool   `json:"available"`
	Query     string `json:"query"`
}

// policyCommunityOffer is the policy-read offer made to a following policy
// that still carries All available. Collection reads carry only the two counts
// (recommended_count and rules_that_would_go_count); single-policy reads add
// the list of rules that would go, the mode names and the preview query.
type policyCommunityOffer struct {
	Current               string                       `json:"current,omitempty"`
	Recommended           string                       `json:"recommended,omitempty"`
	RecommendedCount      int                          `json:"recommended_count"`
	RulesThatWouldGoCount int                          `json:"rules_that_would_go_count"`
	RulesThatWouldGo      []policyCommunityOfferRule   `json:"rules_that_would_go,omitempty"`
	Preview               *policyCommunityOfferPreview `json:"preview,omitempty"`
}

// communitySelectionOffer builds the complete offer from one policy's
// community selection, its official rules and the feed's curated list.
func communitySelectionOffer(updateMode, selection string, official []policyCommunityOfferRule, sel releaseSelection) *policyCommunityOffer {
	if updateMode != "follow" {
		return nil
	}
	if selection == "" {
		selection = "all"
	}
	if selection != "all" || len(sel.Recommended) == 0 {
		return nil
	}
	recommended := map[string]bool{}
	for _, entry := range sel.Recommended {
		recommended[entry] = true
	}
	gone := []policyCommunityOfferRule{}
	for _, rule := range official {
		if !recommended[rule.EntryID] {
			gone = append(gone, rule)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	return &policyCommunityOffer{
		Current: "all", Recommended: "recommended", RecommendedCount: len(sel.Recommended),
		RulesThatWouldGoCount: len(gone), RulesThatWouldGo: gone,
		Preview: &policyCommunityOfferPreview{Available: true, Query: "community_selection=recommended"},
	}
}

// communitySummaryOffer builds the compact summary-list offer: only the
// number of rules that would go and the number recommended.
func communitySummaryOffer(updateMode, selection string, goneCount int, sel releaseSelection) *policyCommunityOffer {
	if updateMode != "follow" || (selection != "" && selection != "all") || goneCount <= 0 || len(sel.Recommended) == 0 {
		return nil
	}
	return &policyCommunityOffer{
		RecommendedCount:      len(sel.Recommended),
		RulesThatWouldGoCount: goneCount,
	}
}

// communitySelectionOfferFromSpec builds the offer for one stored policy spec.
func communitySelectionOfferFromSpec(spec policySpec, feedID int64, sel releaseSelection) *policyCommunityOffer {
	if spec.Community == nil {
		return nil
	}
	official := []policyCommunityOfferRule{}
	for _, rule := range spec.Community.Rules {
		if rule.Feed == nil || rule.Feed.FeedID != feedID {
			continue
		}
		official = append(official, policyCommunityOfferRule{RuleID: rule.RuleID, EntryID: rule.Feed.EntryID, Name: rule.Spec.Name})
	}
	return communitySelectionOffer(spec.Community.UpdateMode, spec.Community.Selection, official, sel)
}

// communityOfficialGoneCountExpr counts the official community rules a policy
// carries that are not in the feed's curated Recommended list, without
// projecting the rule list itself into the summary row.
func communityOfficialGoneCountExpr() string {
	rules := "CASE WHEN jsonb_typeof(p.spec->'community_mitigations'->'rules')='array' THEN p.spec->'community_mitigations'->'rules' ELSE '[]'::jsonb END"
	feedID := "(SELECT feed_id::text FROM built_in_rule_feeds WHERE key='aegis-community')"
	recommended := "coalesce((SELECT f.selection->'recommended' FROM rule_feeds f JOIN built_in_rule_feeds b ON b.feed_id=f.id WHERE b.key='aegis-community'),'[]'::jsonb)"
	return "coalesce((SELECT count(*)::int FROM jsonb_array_elements(" + rules + ") r WHERE coalesce(r->'feed'->>'feed_id','')=coalesce(" + feedID + ",'') AND coalesce(r->'feed'->>'entry_id','') NOT IN (SELECT jsonb_array_elements_text(" + recommended + "))),0)"
}

// officialFeedSelectionState reads the official feed's curated selection once
// per policy read.
func (a *App) officialFeedSelectionState(ctx context.Context) (int64, releaseSelection, error) {
	var feedID int64
	var raw []byte
	e := a.db.QueryRow(ctx, "SELECT f.id,coalesce(f.selection,'{}'::jsonb) FROM rule_feeds f JOIN built_in_rule_feeds b ON b.feed_id=f.id WHERE b.key='aegis-community'").Scan(&feedID, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, releaseSelection{}, nil
	}
	if e != nil {
		return 0, releaseSelection{}, e
	}
	sel, e := officialFeedSelection(raw)
	return feedID, sel, e
}

// communityOfferForItem builds the complete Recommended offer from one policy
// read object.
func communityOfferForItem(item map[string]json.RawMessage, feedID int64, sel releaseSelection) (*policyCommunityOffer, error) {
	var spec policySpec
	if e := json.Unmarshal(item["spec"], &spec); e != nil {
		return nil, e
	}
	return communitySelectionOfferFromSpec(spec, feedID, sel), nil
}

func setPolicyCommunityOffer(item map[string]json.RawMessage, offer *policyCommunityOffer) error {
	if offer == nil {
		return nil
	}
	raw, e := json.Marshal(offer)
	if e != nil {
		return e
	}
	item["community_selection_offer"] = raw
	return nil
}

// augmentPolicyCommunityFields adds the compact Recommended offer (the two
// counts only) to one policy read in a collection.
func augmentPolicyCommunityFields(item map[string]json.RawMessage, feedID int64, sel releaseSelection) error {
	offer, e := communityOfferForItem(item, feedID, sel)
	if e != nil || offer == nil {
		return e
	}
	offer.Current = ""
	offer.Recommended = ""
	offer.Preview = nil
	offer.RulesThatWouldGo = nil
	return setPolicyCommunityOffer(item, offer)
}

// augmentPolicyCommunityFieldsFull adds the Recommended offer with its rule
// list to one single-policy read.
func augmentPolicyCommunityFieldsFull(item map[string]json.RawMessage, feedID int64, sel releaseSelection) error {
	offer, e := communityOfferForItem(item, feedID, sel)
	if e != nil {
		return e
	}
	return setPolicyCommunityOffer(item, offer)
}

// communitySelectionMigrated reports whether the one-time selection migration
// recorded this policy durably.
func communitySelectionMigrated(ctx context.Context, tx pgx.Tx, policyID int64) (bool, error) {
	var migrated bool
	e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM policy_notice_decisions WHERE policy_id=$1 AND notice=$2)", policyID, policyNoticeCommunitySelectionMoved).Scan(&migrated)
	return migrated, e
}

// recordCommunitySelectionMoved stores the durable moved-policy marker and
// copies every policy named by the migration audit rows into it, so the notice
// does not depend on audit retention.
func recordCommunitySelectionMoved(ctx context.Context, tx pgx.Tx, policyID int64, actor string) error {
	_, e := tx.Exec(ctx, "INSERT INTO policy_notice_decisions(policy_id,notice,choice,decided_by) VALUES($1,$2,'keep_off',$3) ON CONFLICT(policy_id,notice) DO NOTHING", policyID, policyNoticeCommunitySelectionMoved, actor)
	return e
}

// backfillCommunitySelectionMoved records the moved marker for every policy an
// earlier build's one-time migration named in the audit trail and that still
// exists: an audit row outlives a deleted policy, and the marker row requires
// the policy.
func backfillCommunitySelectionMoved(ctx context.Context, tx pgx.Tx) error {
	_, e := tx.Exec(ctx, "INSERT INTO policy_notice_decisions(policy_id,notice,choice,decided_by) SELECT DISTINCT p.id,$1,'keep_off','migration' FROM audit_events a JOIN policies p ON p.id::text=a.resource WHERE a.action IN ('policy.feed_selection_migrated','policy.feed_follow_migrated') ON CONFLICT(policy_id,notice) DO NOTHING", policyNoticeCommunitySelectionMoved)
	return e
}

// recordCommunitySelectionSave remembers the operator's choice when a normal
// save touches a policy the one-time selection migration audited, so the
// notice never returns for a policy whose operator has already chosen:
// restoring All available is restore_defaults, saving a following policy on
// Recommended is keep_off.
func recordCommunitySelectionSave(ctx context.Context, tx pgx.Tx, record policySaveRecord) error {
	if !record.prior.hasPrior {
		return nil
	}
	if record.spec.Community == nil || record.spec.Community.UpdateMode != "follow" {
		return nil
	}
	migrated, e := communitySelectionMigrated(ctx, tx, record.id)
	if e != nil || !migrated {
		return e
	}
	choice := "keep_off"
	if record.spec.Community.Selection == "all" {
		choice = "restore_defaults"
	}
	return recordPolicyNoticeDecision(ctx, tx, record.id, policyNoticeChoice{Notice: policyNoticeCommunitySelectionMigrated, Choice: choice, Actor: record.actor})
}

// keepCommunitySelectionRecommended remembers that the operator saw the
// community-selection notice and kept the migrated Recommended selection. It
// changes neither the stored policy nor its revision.
func (a *App) keepCommunitySelectionRecommended(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var body struct {
		Revision int64 `json:"revision"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		return recordCommunitySelectionKept(ctx, tx, id, body.Revision, i.Username)
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"kept_recommended": true})
	return nil
}

// recommendedFollowSelection reports whether a policy follows the official
// feed with the Recommended selection.
func recommendedFollowSelection(spec policySpec) bool {
	return spec.Community != nil && spec.Community.UpdateMode == "follow" && spec.Community.Selection == "recommended"
}

// recordCommunitySelectionKept stores the operator's keep-recommended choice
// for one policy the one-time migration moved, without changing its spec.
func recordCommunitySelectionKept(ctx context.Context, tx pgx.Tx, id, revision int64, actor string) error {
	var stored int64
	var raw []byte
	e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&stored, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{404, "policy not found"}
	}
	if e != nil {
		return e
	}
	if stored != revision {
		return apiError{409, "policy changed; reload before saving"}
	}
	var spec policySpec
	if e = json.Unmarshal(raw, &spec); e != nil {
		return e
	}
	if !recommendedFollowSelection(spec) {
		return apiError{409, "community mitigations are not following the Recommended set"}
	}
	migrated, e := communitySelectionMigrated(ctx, tx, id)
	if e != nil {
		return e
	}
	if !migrated {
		return apiError{409, "this policy's Recommended selection was not moved by an update"}
	}
	if e = recordPolicyNoticeDecision(ctx, tx, id, policyNoticeChoice{Notice: policyNoticeCommunitySelectionMigrated, Choice: "keep_off", Actor: actor}); e != nil {
		return e
	}
	return audit(ctx, tx, actor, "policy.community_selection_kept", strconv.FormatInt(id, 10))
}
