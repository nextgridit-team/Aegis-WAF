package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/mod/semver"
)

// Policy rule set updates (#716): a policy keeps the signature set it was
// saved with, so an upgrade of the bundled OWASP CRS leaves existing policies
// on the older set. This file reports that notice on policy reads, previews a
// one-step switch (including its effect on recorded traffic), performs the
// switch with rollback state, and returns to the previous set and settings.

const curatedReviewReason = "Curated sets need a review of their selected detections against the new source before switching; create an updated curated set and select it in the policy."

// ruleSetPreviewWorkLimit bounds concurrent rule set preview computations, each
// of which compiles two complete configuration snapshots in the gateway process.
const ruleSetPreviewWorkLimit = 2

// snapshotOverrides carries in-memory replacements into buildSnapshot through
// the context, so a preview evaluates a candidate policy and signature set
// without storing either first. A zero value changes nothing.
type snapshotOverrides struct {
	PolicyID   int64
	PolicySpec *policySpec
	ManagedSet *signatureSet
}

type snapshotOverridesKey struct{}

type policyRuleSetRef struct {
	SetID         string
	Name          string
	Version       string
	SourceVersion string
	Curated       bool
}

type policyRuleSetUpdate struct {
	SetID            string `json:"set_id"`
	SetName          string `json:"set_name"`
	CurrentVersion   string `json:"current_version"`
	AvailableSetID   string `json:"available_set_id"`
	AvailableVersion string `json:"available_version"`
	SecurityFixes    bool   `json:"security_fixes"`
	Curated          bool   `json:"curated"`
	NeedsReview      bool   `json:"needs_review"`
	ReviewReason     string `json:"review_reason,omitempty"`
	SwitchAvailable  bool   `json:"switch_available"`
}

type policyRuleSetRollback struct {
	SwitchID    int64  `json:"switch_id"`
	FromSetID   string `json:"from_set_id"`
	FromVersion string `json:"from_version"`
	ToSetID     string `json:"to_set_id"`
	ToVersion   string `json:"to_version"`
}

type policyExclusionDrop struct {
	RuleID      int      `json:"rule_id,omitempty"`
	Category    string   `json:"category,omitempty"`
	PathPrefix  string   `json:"path_prefix,omitempty"`
	Parameters  []string `json:"parameters,omitempty"`
	ClientCIDRs []string `json:"client_cidrs,omitempty"`
}

type policyRuleSetPreview struct {
	PolicyID               int64                  `json:"policy_id"`
	Revision               int64                  `json:"revision"`
	Current                policyRuleSetRef       `json:"current"`
	Available              policyRuleSetRef       `json:"available"`
	Notice                 bool                   `json:"notice"`
	SecurityFixes          bool                   `json:"security_fixes"`
	SwitchAvailable        bool                   `json:"switch_available"`
	NeedsReview            bool                   `json:"needs_review"`
	ReviewReason           string                 `json:"review_reason,omitempty"`
	CommunitySelection     string                 `json:"community_selection,omitempty"`
	IncompatibleExclusions []policyExclusionDrop  `json:"incompatible_exclusions"`
	RecordedTraffic        *policyRuleSetTraffic  `json:"recorded_traffic,omitempty"`
	Rollback               *policyRuleSetRollback `json:"rollback,omitempty"`
}

// policyRuleSetVersionOlder compares two versions as semantic versions.
// Unparseable versions never claim an update is available.
func policyRuleSetVersionOlder(current, latest string) bool {
	c, l := policyRuleSetSemver(current), policyRuleSetSemver(latest)
	if c == "" || l == "" {
		return false
	}
	return semver.Compare(c, l) < 0
}

func policyRuleSetSemver(version string) string {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if version == "" {
		return ""
	}
	canonical := semver.Canonical("v" + version)
	if canonical == "" {
		return ""
	}
	return canonical
}

// policyRuleSetSecurityFixes reports whether any security release lies after
// current and not after latest.
func policyRuleSetSecurityFixes(current, latest string) bool {
	c, l := policyRuleSetSemver(current), policyRuleSetSemver(latest)
	if c == "" || l == "" {
		return false
	}
	for version, fixes := range crsReleaseSecurity {
		v := policyRuleSetSemver(version)
		if fixes && v != "" && semver.Compare(v, c) > 0 && semver.Compare(v, l) <= 0 {
			return true
		}
	}
	return false
}

// policyRuleSetNotice computes the notice a policy read carries when the
// policy references an older set than the bundled one.
func policyRuleSetNotice(ref policyRuleSetRef, bundled signatureSet) *policyRuleSetUpdate {
	if ref.SetID == "" {
		return nil
	}
	availableVersion := bundled.Version
	availableSetID := bundled.ID
	if ref.Curated {
		if !policyRuleSetVersionOlder(ref.SourceVersion, availableVersion) {
			return nil
		}
		return &policyRuleSetUpdate{
			SetID: ref.SetID, SetName: ref.Name, CurrentVersion: ref.SourceVersion,
			AvailableSetID: availableSetID, AvailableVersion: availableVersion,
			SecurityFixes: policyRuleSetSecurityFixes(ref.SourceVersion, availableVersion),
			Curated:       true, NeedsReview: true, ReviewReason: curatedReviewReason, SwitchAvailable: false,
		}
	}
	if ref.Name != bundled.Name || !policyRuleSetVersionOlder(ref.Version, availableVersion) {
		return nil
	}
	return &policyRuleSetUpdate{
		SetID: ref.SetID, SetName: ref.Name, CurrentVersion: ref.Version,
		AvailableSetID: availableSetID, AvailableVersion: availableVersion,
		SecurityFixes:   policyRuleSetSecurityFixes(ref.Version, availableVersion),
		SwitchAvailable: true,
	}
}

func policyRuleSetJoin() string {
	return " LEFT JOIN signature_sets s ON s.id=p.spec->'managed_signatures'->>'set_id'"
}

func policyRuleSetSelect() string {
	return "coalesce(p.spec->'managed_signatures'->>'set_id','') AS rule_set_id,coalesce(s.name,'') AS rule_set_name,coalesce(s.version,'') AS rule_set_version,coalesce(s.curation,'null'::jsonb) AS rule_set_curation," + policyRuleSetRollbackExpr() + " AS rule_set_rollback," + policyRuleSetWatchSettingsExpr() + " AS rule_set_watch_settings," + policyRuleSetWatchLatestExpr() + " AS rule_set_watch_latest"
}

func policyRuleSetRollbackExpr() string {
	return "coalesce((SELECT jsonb_build_object('switch_id',sw.id,'from_set_id',sw.from_set_id,'from_version',sw.from_version,'to_set_id',sw.to_set_id,'to_version',sw.to_version) FROM policy_rule_set_switches sw WHERE sw.policy_id=p.id AND sw.rolled_back_at IS NULL AND sw.superseded_at IS NULL ORDER BY sw.id DESC LIMIT 1),'{}'::jsonb)"
}

func decodeRuleSetRef(setID, name, version string, curationRaw []byte) policyRuleSetRef {
	ref := policyRuleSetRef{SetID: setID, Name: name, Version: version}
	if len(curationRaw) > 0 && string(curationRaw) != "null" {
		var curation signatureCuration
		if json.Unmarshal(curationRaw, &curation) == nil && curation.SourceID != "" {
			ref.Curated = true
			ref.SourceVersion = curation.SourceVersion
		}
	}
	return ref
}

func decodeRuleSetRollback(raw []byte) *policyRuleSetRollback {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var rollback policyRuleSetRollback
	if json.Unmarshal(raw, &rollback) != nil || rollback.SwitchID == 0 {
		return nil
	}
	return &rollback
}

// augmentPolicyRuleSetFields replaces the internal projection columns on one
// policy read map with the public notice and rollback objects.
func augmentPolicyRuleSetFields(item map[string]json.RawMessage, bundled signatureSet) error {
	text := func(key string) string {
		var value string
		if e := json.Unmarshal(item[key], &value); e != nil {
			return ""
		}
		return value
	}
	ref := decodeRuleSetRef(text("rule_set_id"), text("rule_set_name"), text("rule_set_version"), item["rule_set_curation"])
	notice := policyRuleSetNotice(ref, bundled)
	rollback := decodeRuleSetRollback(item["rule_set_rollback"])
	watch, e := buildRuleSetWatchView(item["rule_set_watch_settings"], item["rule_set_watch_latest"], item["spec"], bundled)
	if e != nil {
		return e
	}
	if watch == nil && notice != nil && notice.SwitchAvailable {
		watch = defaultPolicyRuleSetWatchView()
	}
	for _, key := range []string{"rule_set_id", "rule_set_name", "rule_set_version", "rule_set_curation", "rule_set_rollback", "rule_set_watch_settings", "rule_set_watch_latest"} {
		delete(item, key)
	}
	if notice != nil {
		raw, e := json.Marshal(notice)
		if e != nil {
			return e
		}
		item["rule_set_update"] = raw
	}
	if rollback != nil {
		raw, e := json.Marshal(rollback)
		if e != nil {
			return e
		}
		item["rule_set_rollback"] = raw
	}
	if watch != nil {
		raw, e := json.Marshal(watch)
		if e != nil {
			return e
		}
		item["rule_set_watch"] = raw
	}
	return nil
}

func (a *App) augmentPolicyRuleSetObject(data []byte, bundled signatureSet) ([]byte, error) {
	var item map[string]json.RawMessage
	if e := json.Unmarshal(data, &item); e != nil {
		return nil, e
	}
	if e := augmentPolicyRuleSetFields(item, bundled); e != nil {
		return nil, e
	}
	return json.Marshal(item)
}

func (a *App) listPoliciesFull(w http.ResponseWriter, r *http.Request, where string, args []any) error {
	bundled, e := bundledSignatureSet()
	if e != nil {
		return e
	}
	feedID, selection, e := a.officialFeedSelectionState(r.Context())
	if e != nil {
		return e
	}
	query := "SELECT coalesce(jsonb_agg(x),'[]'::jsonb) FROM (SELECT " + policyListColumns() + "," + policyListProjection + "," + policyRuleSetSelect() + " FROM policies p" + policyRuleSetJoin() + where + " ORDER BY p.id) x"
	var data []byte
	if e := a.db.QueryRow(r.Context(), query, args...).Scan(&data); e != nil {
		return e
	}
	var items []map[string]json.RawMessage
	if e := json.Unmarshal(data, &items); e != nil {
		return e
	}
	for _, item := range items {
		if e := augmentPolicyRuleSetFields(item, bundled); e != nil {
			return e
		}
		if e := augmentPolicyCommunityFields(item, feedID, selection); e != nil {
			return e
		}
	}
	out, e := json.Marshal(items)
	if e != nil {
		return e
	}
	respond(w, 200, json.RawMessage(out))
	return nil
}

// policyRuleSetPlan holds the candidate change computed for one policy.
type policyRuleSetPlan struct {
	Ref       policyRuleSetRef
	Target    signatureSet
	Notice    *policyRuleSetUpdate
	Candidate policySpec
	Dropped   []policyExclusionDrop
	Rollback  *policyRuleSetRollback
}

func policyRuleSetCandidate(spec policySpec, target signatureSet) (policySpec, []policyExclusionDrop) {
	known := signatureIDs(target.Files)
	categories := signatureRuleCategoryIndex(target.Files)
	next := spec
	next.ManagedSignatures = spec.ManagedSignatures
	next.ManagedSignatures.SetID = target.ID
	dropped := []policyExclusionDrop{}
	kept := []int{}
	for _, id := range spec.ManagedSignatures.Exclusions {
		if known[id] {
			kept = append(kept, id)
			continue
		}
		dropped = append(dropped, policyExclusionDrop{RuleID: id})
	}
	next.ManagedSignatures.Exclusions = kept
	keptScopes := []signatureException{}
	for _, exception := range spec.ManagedSignatures.ScopedExclusions {
		filtered := signatureException{PathPrefix: exception.PathPrefix, Parameters: exception.Parameters, ClientCIDRs: exception.ClientCIDRs, ExpiresAt: exception.ExpiresAt}
		for _, id := range exception.RuleIDs {
			if known[id] {
				filtered.RuleIDs = append(filtered.RuleIDs, id)
				continue
			}
			dropped = append(dropped, policyExclusionDrop{RuleID: id, PathPrefix: exception.PathPrefix, Parameters: exception.Parameters, ClientCIDRs: exception.ClientCIDRs})
		}
		for _, category := range exception.RuleCategories {
			if _, ok := categories.byCategory[normalizeRuleCategoryKey(category)]; ok {
				filtered.RuleCategories = append(filtered.RuleCategories, category)
				continue
			}
			dropped = append(dropped, policyExclusionDrop{Category: category, PathPrefix: exception.PathPrefix, Parameters: exception.Parameters, ClientCIDRs: exception.ClientCIDRs})
		}
		if len(filtered.RuleIDs) > 0 || len(filtered.RuleCategories) > 0 {
			keptScopes = append(keptScopes, filtered)
		}
	}
	next.ManagedSignatures.ScopedExclusions = keptScopes
	return next, dropped
}

// loadRuleSetPlan reads one policy and computes its rule set update plan.
func (a *App) loadRuleSetPlan(ctx context.Context, tx pgx.Tx, id int64) (policyRuleSetPlan, error) {
	plan := policyRuleSetPlan{}
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", id).Scan(&raw); errors.Is(e, pgx.ErrNoRows) {
		return plan, apiError{404, "policy not found"}
	} else if e != nil {
		return plan, e
	}
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		return plan, e
	}
	bundled, e := bundledSignatureSet()
	if e != nil {
		return plan, e
	}
	plan.Ref, e = a.readPolicyRuleSetRef(ctx, tx, spec.ManagedSignatures.SetID)
	if e != nil {
		return plan, e
	}
	plan.Target = bundled
	plan.Notice = policyRuleSetNotice(plan.Ref, bundled)
	plan.Candidate, plan.Dropped = policyRuleSetCandidate(spec, bundled)
	plan.Rollback, e = readOpenRuleSetRollback(ctx, tx, id)
	if e != nil {
		return plan, e
	}
	return plan, nil
}

func (a *App) readPolicyRuleSetRef(ctx context.Context, q rowQuerierAgent, id string) (policyRuleSetRef, error) {
	if id == "" {
		return policyRuleSetRef{}, nil
	}
	var name, version string
	var curationRaw []byte
	e := q.QueryRow(ctx, "SELECT name,version,curation FROM signature_sets WHERE id=$1", id).Scan(&name, &version, &curationRaw)
	if errors.Is(e, pgx.ErrNoRows) {
		return policyRuleSetRef{SetID: id}, nil
	}
	if e != nil {
		return policyRuleSetRef{}, e
	}
	return decodeRuleSetRef(id, name, version, curationRaw), nil
}

func readOpenRuleSetRollback(ctx context.Context, q rowQuerierAgent, policyID int64) (*policyRuleSetRollback, error) {
	var rollback policyRuleSetRollback
	e := q.QueryRow(ctx, "SELECT id,from_set_id,from_version,to_set_id,to_version FROM policy_rule_set_switches WHERE policy_id=$1 AND rolled_back_at IS NULL AND superseded_at IS NULL ORDER BY id DESC LIMIT 1", policyID).Scan(&rollback.SwitchID, &rollback.FromSetID, &rollback.FromVersion, &rollback.ToSetID, &rollback.ToVersion)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return &rollback, nil
}

func insertBundledSignatureSetRow(ctx context.Context, tx pgx.Tx) (signatureSet, bool, error) {
	set, e := bundledSignatureSet()
	if e != nil {
		return set, false, e
	}
	files, e := json.Marshal(set.Files)
	if e != nil {
		return set, false, e
	}
	tag, e := tx.Exec(ctx, "INSERT INTO signature_sets(id,name,version,digest,rule_count,files) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO NOTHING", set.ID, set.Name, set.Version, set.Digest, set.RuleCount, files)
	if e != nil {
		return set, false, e
	}
	return set, tag.RowsAffected() > 0, nil
}

// policyRuleSetPreviewHandler serves GET /api/policies/{id}/rule-set-update.
// With community_selection=recommended it evaluates the offered community
// selection change on the same recorded-traffic preview.
func (a *App) policyRuleSetPreviewHandler(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	lookback, maxEvents, e := policyRuleSetTrafficBounds(r)
	if e != nil {
		return e
	}
	selection := r.URL.Query().Get("community_selection")
	if selection != "" && selection != "recommended" {
		return invalid("community_selection must be recommended")
	}
	release, e := a.acquireRuleSetPreviewWork()
	if e != nil {
		return e
	}
	defer release()
	var preview policyRuleSetPreview
	if selection == "recommended" {
		preview, e = a.buildPolicyCommunityPreview(r.Context(), id, selection, lookback, maxEvents)
	} else {
		preview, e = a.buildPolicyRuleSetPreview(r.Context(), id, lookback, maxEvents)
	}
	if e != nil {
		return e
	}
	respond(w, 200, preview)
	return nil
}

// communitySelectionCandidate copies one stored spec and resolves the offered
// community selection into it, the candidate the effect preview evaluates.
func communitySelectionCandidate(ctx context.Context, tx pgx.Tx, raw []byte, selection string) (policySpec, error) {
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		return spec, e
	}
	if spec.Community == nil || spec.Community.UpdateMode != "follow" {
		return spec, nil
	}
	spec.Community.Selection = selection
	feed, e := loadOfficialFeedState(ctx, tx, selection)
	if e != nil {
		return spec, e
	}
	if feed.FeedID != 0 {
		applyCommunityFeed(&spec, feed)
	}
	return spec, nil
}

// buildPolicyCommunityPreview evaluates the recorded-traffic effect of the
// offered community selection change on one policy. It writes nothing.
func (a *App) buildPolicyCommunityPreview(ctx context.Context, id int64, selection string, lookback, maxEvents int) (policyRuleSetPreview, error) {
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.WarnContext(ctx, "policy community preview rollback failed", "error", err)
		}
	}()
	revision, e := policyStoredRevision(ctx, tx, id)
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	plan, e := a.loadRuleSetPlan(ctx, tx, id)
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", id).Scan(&raw); e != nil {
		return policyRuleSetPreview{}, e
	}
	candidate, e := communitySelectionCandidate(ctx, tx, raw, selection)
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	preview := policyRuleSetPreview{PolicyID: id, Revision: revision, Current: plan.Ref, CommunitySelection: selection, IncompatibleExclusions: []policyExclusionDrop{}}
	preview.Available = policyRuleSetRef{SetID: plan.Target.ID, Name: plan.Target.Name, Version: plan.Target.Version}
	traffic, e := a.previewRuleSetTraffic(ctx, tx, ruleSetTrafficPreviewInput{PolicyID: id, Plan: policyRuleSetPlan{Candidate: candidate, Target: plan.Target}, Lookback: lookback, MaxEvents: maxEvents})
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	preview.RecordedTraffic = &traffic
	return preview, nil
}

func policyRuleSetPreviewFromPlan(id, revision int64, plan policyRuleSetPlan) policyRuleSetPreview {
	preview := policyRuleSetPreview{PolicyID: id, Revision: revision, Current: plan.Ref, Notice: plan.Notice != nil, IncompatibleExclusions: plan.Dropped, Rollback: plan.Rollback}
	preview.Available = policyRuleSetRef{SetID: plan.Target.ID, Name: plan.Target.Name, Version: plan.Target.Version}
	if plan.Notice != nil {
		preview.SecurityFixes = plan.Notice.SecurityFixes
		preview.SwitchAvailable = plan.Notice.SwitchAvailable
		preview.NeedsReview = plan.Notice.NeedsReview
		preview.ReviewReason = plan.Notice.ReviewReason
	}
	if !preview.SwitchAvailable && preview.ReviewReason == "" && plan.Ref.SetID == "" {
		preview.ReviewReason = "The policy has no managed signature set to switch."
	}
	return preview
}

func (a *App) buildPolicyRuleSetPreview(ctx context.Context, id int64, lookback, maxEvents int) (policyRuleSetPreview, error) {
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.WarnContext(ctx, "rule set preview rollback failed", "error", err)
		}
	}()
	revision, e := policyStoredRevision(ctx, tx, id)
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	plan, e := a.loadRuleSetPlan(ctx, tx, id)
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	preview := policyRuleSetPreviewFromPlan(id, revision, plan)
	if !preview.SwitchAvailable {
		return preview, nil
	}
	traffic, e := a.previewRuleSetTraffic(ctx, tx, ruleSetTrafficPreviewInput{PolicyID: id, Plan: plan, Lookback: lookback, MaxEvents: maxEvents})
	if e != nil {
		return policyRuleSetPreview{}, e
	}
	preview.RecordedTraffic = &traffic
	return preview, nil
}

func policyStoredRevision(ctx context.Context, tx pgx.Tx, id int64) (int64, error) {
	var revision int64
	e := tx.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", id).Scan(&revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, apiError{404, "policy not found"}
	}
	return revision, e
}

type ruleSetTrafficPreviewInput struct {
	PolicyID  int64
	Plan      policyRuleSetPlan
	Lookback  int
	MaxEvents int
}

func (a *App) previewRuleSetTraffic(ctx context.Context, tx pgx.Tx, in ruleSetTrafficPreviewInput) (policyRuleSetTraffic, error) {
	siteIDs, e := policyAssignedSites(ctx, tx, in.PolicyID)
	if e != nil {
		return policyRuleSetTraffic{}, e
	}
	original, candidate, e := a.policyRuleSetSnapshots(ctx, tx, in.PolicyID, in.Plan.Candidate, in.Plan.Target)
	if e != nil {
		return policyRuleSetTraffic{}, e
	}
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		return policyRuleSetTraffic{}, e
	}
	return a.evaluatePolicyRuleSetTraffic(ctx, ruleSetTrafficSnapshots{Original: original, Candidate: candidate}, ruleSetTrafficQuery{SiteIDs: siteIDs, Lookback: in.Lookback, MaxEvents: in.MaxEvents})
}

func policyAssignedSites(ctx context.Context, tx pgx.Tx, id int64) ([]int64, error) {
	rows, e := tx.Query(ctx, "SELECT site_id FROM policy_assignments WHERE policy_id=$1 ORDER BY site_id", id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	sites := []int64{}
	for rows.Next() {
		var site int64
		if e = rows.Scan(&site); e != nil {
			return nil, e
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

// policyRuleSetSnapshots builds the current snapshot and a candidate snapshot
// for a policy carrying the proposed spec and the target signature set. Both
// come from the stored rows with in-memory replacements, so the preview
// writes nothing and takes no row lock.
func (a *App) policyRuleSetSnapshots(ctx context.Context, tx pgx.Tx, id int64, candidate policySpec, target signatureSet) (*snapshot, *snapshot, error) {
	var version int64
	if e := tx.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&version); e != nil {
		return nil, nil, e
	}
	original, e := a.buildSnapshot(ctx, tx, version)
	if e != nil {
		return nil, nil, e
	}
	overrides := snapshotOverrides{PolicyID: id, PolicySpec: &candidate, ManagedSet: &target}
	candidateCtx := context.WithValue(ctx, snapshotOverridesKey{}, overrides)
	next, e := a.buildSnapshot(candidateCtx, tx, version+1)
	if e != nil {
		return nil, nil, apiError{409, "the policy cannot switch to the bundled set: " + e.Error()}
	}
	return original, next, nil
}

func (a *App) acquireRuleSetPreviewWork() (func(), error) {
	if a.ruleSetPreviewWork == nil {
		return func() {}, nil
	}
	select {
	case a.ruleSetPreviewWork <- struct{}{}:
		return func() { <-a.ruleSetPreviewWork }, nil
	default:
		return nil, apiError{429, "rule set preview capacity busy; retry"}
	}
}

type ruleSetChangeRequest struct {
	ID       int64
	Revision int64
	Actor    identity
}

type ruleSetSwitchState struct {
	Base         policySpecInput
	Assignments  []policyAssignment
	Plan         policyRuleSetPlan
	Target       signatureSet
	PriorManaged []byte
}

func ruleSetSwitchError(plan policyRuleSetPlan) error {
	if plan.Notice != nil && plan.Notice.SwitchAvailable {
		return nil
	}
	if plan.Notice != nil && plan.Notice.NeedsReview {
		return apiError{409, plan.Notice.ReviewReason}
	}
	if plan.Ref.SetID == "" {
		return apiError{409, "the policy has no managed signature set to switch"}
	}
	return apiError{409, "the policy already uses the bundled signature set"}
}

func (a *App) loadRuleSetSwitchState(ctx context.Context, tx pgx.Tx, req ruleSetChangeRequest) (ruleSetSwitchState, error) {
	state := ruleSetSwitchState{}
	base, assignments, e := loadPolicyEditBase(ctx, tx, req.ID, req.Revision)
	if e != nil {
		return state, e
	}
	plan, e := a.loadRuleSetPlan(ctx, tx, req.ID)
	if e != nil {
		return state, e
	}
	if e := ruleSetSwitchError(plan); e != nil {
		return state, e
	}
	set, inserted, e := insertBundledSignatureSetRow(ctx, tx)
	if e != nil {
		return state, e
	}
	if inserted {
		if e := audit(ctx, tx, req.Actor.Username, "signature_set.loaded", set.ID); e != nil {
			return state, e
		}
	}
	prior, e := json.Marshal(base.ManagedSignatures)
	if e != nil {
		return state, e
	}
	state.Base, state.Assignments, state.Plan, state.Target, state.PriorManaged = base, assignments, plan, set, prior
	return state, nil
}

func (a *App) applyRuleSetSwitch(ctx context.Context, tx pgx.Tx, req ruleSetChangeRequest, state ruleSetSwitchState) (policySaveResult, error) {
	state.Base.ManagedSignatures = state.Plan.Candidate.ManagedSignatures
	result, e := a.savePolicyTx(ctx, tx, req.ID, policyInput{Spec: state.Base, Applications: state.Assignments, Revision: req.Revision}, req.Actor)
	if e != nil {
		return result, e
	}
	var raw []byte
	if e = tx.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", req.ID).Scan(&raw); e != nil {
		return result, e
	}
	var stored policySpec
	if e = json.Unmarshal(raw, &stored); e != nil {
		return result, e
	}
	toManaged, e := json.Marshal(stored.ManagedSignatures)
	if e != nil {
		return result, e
	}
	if _, e = tx.Exec(ctx, "UPDATE policy_rule_set_switches SET superseded_at=now() WHERE policy_id=$1 AND rolled_back_at IS NULL AND superseded_at IS NULL", req.ID); e != nil {
		return result, e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO policy_rule_set_switches(policy_id,from_set_id,to_set_id,from_version,to_version,from_managed,to_managed,from_revision,to_revision,actor) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", req.ID, state.Plan.Ref.SetID, state.Target.ID, state.Plan.Ref.Version, state.Target.Version, state.PriorManaged, toManaged, req.Revision, result.Revision, req.Actor.Username); e != nil {
		return result, e
	}
	if e = audit(ctx, tx, req.Actor.Username, "policy.rule_set_switched", fmt.Sprintf("%d from=%s to=%s", req.ID, state.Plan.Ref.SetID, state.Target.ID)); e != nil {
		return result, e
	}
	return result, nil
}

// policyRuleSetSwitchHandler serves POST /api/policies/{id}/rule-set/switch.
func (a *App) policyRuleSetSwitchHandler(w http.ResponseWriter, r *http.Request, i identity) error {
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
	req := ruleSetChangeRequest{ID: id, Revision: body.Revision, Actor: i}
	ctx := r.Context()
	var result policySaveResult
	var state ruleSetSwitchState
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		state, err = a.loadRuleSetSwitchState(ctx, tx, req)
		if err != nil {
			return err
		}
		if result, err = a.applyRuleSetSwitch(ctx, tx, req, state); err != nil {
			return err
		}
		if err = a.cancelRuleSetWatchOnManualSwitch(ctx, tx, req); err != nil {
			return err
		}
		return nil
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": result.ID, "revision": result.Revision, "switched": true, "set_id": state.Target.ID, "version": state.Target.Version, "dropped_exclusions": state.Plan.Dropped})
	return nil
}

type ruleSetRollbackRecord struct {
	SwitchID     int64
	FromRevision int64
	ToRevision   int64
	FromSetID    string
	FromVersion  string
	FromManaged  []byte
}

func loadRuleSetRollbackRecord(ctx context.Context, tx pgx.Tx, id, revision int64) (ruleSetRollbackRecord, error) {
	rec := ruleSetRollbackRecord{}
	e := tx.QueryRow(ctx, "SELECT id,from_set_id,from_version,from_managed,from_revision,to_revision FROM policy_rule_set_switches WHERE policy_id=$1 AND rolled_back_at IS NULL AND superseded_at IS NULL ORDER BY id DESC LIMIT 1 FOR UPDATE", id).Scan(&rec.SwitchID, &rec.FromSetID, &rec.FromVersion, &rec.FromManaged, &rec.FromRevision, &rec.ToRevision)
	if errors.Is(e, pgx.ErrNoRows) {
		return rec, apiError{409, "no rule set switch to return from"}
	}
	if e != nil {
		return rec, e
	}
	if rec.ToRevision != revision {
		return rec, apiError{409, "policy changed since the rule set switch; reload before returning"}
	}
	return rec, nil
}

func (a *App) rollbackRuleSetTx(ctx context.Context, tx pgx.Tx, req ruleSetChangeRequest) (policySaveResult, policyRuleSetRef, error) {
	restored := policyRuleSetRef{}
	rec, e := loadRuleSetRollbackRecord(ctx, tx, req.ID, req.Revision)
	if e != nil {
		return policySaveResult{}, restored, e
	}
	base, assignments, e := loadPolicyEditBase(ctx, tx, req.ID, req.Revision)
	if e != nil {
		return policySaveResult{}, restored, e
	}
	var prior managedSignatureOptions
	if e := json.Unmarshal(rec.FromManaged, &prior); e != nil {
		return policySaveResult{}, restored, apiError{409, "the previous rule set settings could not be read"}
	}
	base.ManagedSignatures = prior
	result, e := a.savePolicyTx(ctx, tx, req.ID, policyInput{Spec: base, Applications: assignments, Revision: req.Revision}, req.Actor)
	if e != nil {
		return result, restored, e
	}
	if _, e = tx.Exec(ctx, "UPDATE policy_rule_set_switches SET rolled_back_at=now(), rolled_back_by=$2 WHERE id=$1", rec.SwitchID, req.Actor.Username); e != nil {
		return result, restored, e
	}
	restored = policyRuleSetRef{SetID: rec.FromSetID, Version: rec.FromVersion}
	if e = audit(ctx, tx, req.Actor.Username, "policy.rule_set_rolled_back", fmt.Sprintf("%d set=%s revision=%d", req.ID, restored.SetID, rec.FromRevision)); e != nil {
		return result, restored, e
	}
	if e = policyRuleSetWatchAfterRollback(ctx, tx, req.ID, req.Actor.Username); e != nil {
		return result, restored, e
	}
	return result, restored, nil
}

// policyRuleSetRollbackHandler serves POST /api/policies/{id}/rule-set/rollback.
func (a *App) policyRuleSetRollbackHandler(w http.ResponseWriter, r *http.Request, i identity) error {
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
	req := ruleSetChangeRequest{ID: id, Revision: body.Revision, Actor: i}
	ctx := r.Context()
	var result policySaveResult
	var restored policyRuleSetRef
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		result, restored, err = a.rollbackRuleSetTx(ctx, tx, req)
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": result.ID, "revision": result.Revision, "rolled_back": true, "set_id": restored.SetID, "version": restored.Version})
	return nil
}

func policyRuleSetAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/policies/{id}/rule-set-update", a.wrap(true, a.policyRuleSetPreviewHandler))
	m.HandleFunc("POST /api/policies/{id}/rule-set/switch", a.wrap(true, a.policyRuleSetSwitchHandler))
	m.HandleFunc("POST /api/policies/{id}/rule-set/rollback", a.wrap(true, a.policyRuleSetRollbackHandler))
	m.HandleFunc("GET /api/policies/{id}/rule-set-watch", a.wrap(true, a.ruleSetWatchStateHandler))
	m.HandleFunc("PUT /api/policies/{id}/rule-set-watch", a.wrap(true, a.policyRuleSetWatchHandler))
}

// cancelRuleSetWatchOnManualSwitch stops an open watch when a person or agent
// switches the policy by hand: the watch result no longer describes the
// policy's state.
func (a *App) cancelRuleSetWatchOnManualSwitch(ctx context.Context, tx pgx.Tx, req ruleSetChangeRequest) error {
	tag, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET status='cancelled',decided_at=now(),decided_by=$2,decision_reason='Policy switched manually' WHERE policy_id=$1 AND status='watching'", req.ID, req.Actor.Username)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	return audit(ctx, tx, req.Actor.Username, "policy.rule_set_watch_stopped", strconv.FormatInt(req.ID, 10))
}

// policyRuleSetTrafficBounds reads the optional preview bounds from query.
func policyRuleSetTrafficBounds(r *http.Request) (int, int, error) {
	lookback, maxEvents := 60, 100
	if raw := r.URL.Query().Get("lookback_minutes"); raw != "" {
		value, e := strconv.Atoi(raw)
		if e != nil || value < 1 || value > 1440 {
			return 0, 0, invalid("lookback_minutes must be between 1 and 1440")
		}
		lookback = value
	}
	if raw := r.URL.Query().Get("max_events"); raw != "" {
		value, e := strconv.Atoi(raw)
		if e != nil || value < 1 || value > 500 {
			return 0, 0, invalid("max_events must be between 1 and 500")
		}
		maxEvents = value
	}
	return lookback, maxEvents, nil
}
