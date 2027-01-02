package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

type protectionFixRevision struct {
	ID       int64 `json:"id"`
	Revision int64 `json:"revision"`
}

type protectionFixRequest struct {
	Action    string                  `json:"action"`
	Addresses *[]string               `json:"addresses,omitempty"`
	Revisions []protectionFixRevision `json:"revisions,omitempty"`
}

type protectionFixer struct {
	ctx    context.Context
	tx     pgx.Tx
	site   statusSite
	input  protectionFixRequest
	inputs []protectionScopeInput
	status protectionStatus
	actor  string
}

// fixProtection applies one of the two one-click protection fixes: start
// watching (assign the Observe baseline to uninspected scopes) or start
// blocking (switch or move a watching scope to blocking). It runs inside the
// normal configuration transaction with policy revision checks and audits.
func (a *App) fixProtection(w http.ResponseWriter, r *http.Request, i identity) error {
	siteID, e := resourceID(r)
	if e != nil {
		return e
	}
	var input protectionFixRequest
	if e = decode(w, r, &input); e != nil {
		return e
	}
	if input.Action != "watch" && input.Action != "block" {
		return invalid("action must be watch or block")
	}
	e = a.change(r.Context(), a.fixProtectionChange(r.Context(), siteID, input, i.Username))
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"applied": true})
	return nil
}

// fixProtectionChange builds the transaction body separately so the change
// closure passes the request context explicitly.
func (a *App) fixProtectionChange(ctx context.Context, siteID int64, input protectionFixRequest, actor string) func(pgx.Tx) error {
	return func(tx pgx.Tx) error {
		site, e := statusSiteByID(ctx, tx, siteID)
		if e != nil {
			return e
		}
		if !site.enabled {
			return apiError{409, "Enable routing before changing protection."}
		}
		status, inputs, e := evaluateSiteProtectionTx(ctx, tx, site)
		if e != nil {
			return e
		}
		fixer := &protectionFixer{ctx: ctx, tx: tx, site: site, input: input, inputs: inputs[site.id], status: status, actor: actor}
		return fixer.apply()
	}
}

func (f *protectionFixer) apply() error {
	if f.input.Action == "watch" {
		return f.watch()
	}
	return f.block()
}

// statusSiteByID reads the site with the labels that decide its
// technology-scoped guards, so the fix flow judges the same scope the
// protection status read does.
func statusSiteByID(ctx context.Context, tx pgx.Tx, id int64) (statusSite, error) {
	var site statusSite
	e := tx.QueryRow(ctx, "SELECT id,name,enabled,technologies FROM sites WHERE id=$1", id).Scan(&site.id, &site.name, &site.enabled, &site.technologies)
	if errors.Is(e, pgx.ErrNoRows) {
		return site, apiError{404, "site not found"}
	}
	return site, e
}

func evaluateSiteProtectionTx(ctx context.Context, tx pgx.Tx, site statusSite) (protectionStatus, map[int64][]protectionScopeInput, error) {
	inputs, e := loadProtectionScopeInputs(ctx, tx, []int64{site.id})
	if e != nil {
		return protectionStatus{}, nil, e
	}
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return protectionStatus{}, nil, e
	}
	local, e := loadLocalProtectionActive(ctx, tx, []int64{site.id})
	if e != nil {
		return protectionStatus{}, nil, e
	}
	identities, e := loadProtectionClientIdentities(ctx, tx, []statusSite{site})
	if e != nil {
		return protectionStatus{}, nil, e
	}
	evaluator := protectionEvaluator{ctx: ctx, tx: tx, catalog: catalog, sets: map[string]managedSetLoad{}, compilePool: newRuleCompilePool()}
	status := evaluator.application(site, inputs[site.id], local[site.id])
	status.UntrustedProxy = identities[site.id]
	return status, inputs, nil
}

func (f *protectionFixer) watch() error {
	gaps := selectFixScopes(f.status.Scopes, f.input.Addresses, protectionStateUnprotected)
	if len(gaps) == 0 {
		return apiError{409, "No client scope needs request inspection."}
	}
	baselineID, e := observeBaselineID(f.ctx, f.tx)
	if e != nil {
		return e
	}
	for _, gap := range gaps {
		if gap.evalError {
			return apiError{409, gap.Reason}
		}
		if e = f.assignObservePolicy(gap, baselineID); e != nil {
			return e
		}
	}
	if e = checkPolicyAssignments(f.ctx, f.tx); e != nil {
		return e
	}
	return audit(f.ctx, f.tx, f.actor, "site.protection_started_watching", strconv.FormatInt(f.site.id, 10))
}

func selectFixScopes(scopes []protectionScopeStatus, addresses *[]string, level string) []protectionScopeStatus {
	out := []protectionScopeStatus{}
	want := ""
	filtered := addresses != nil
	if filtered {
		want = scopeKey(*addresses)
	}
	for _, scope := range scopes {
		if scope.Level != level {
			continue
		}
		if filtered && scopeKey(scope.Addresses) != want {
			continue
		}
		out = append(out, scope)
	}
	return out
}

func observeBaselineID(ctx context.Context, tx pgx.Tx) (int64, error) {
	var id *int64
	e := tx.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key=$1", baselineObservePolicyKey).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) || (e == nil && id == nil) {
		return 0, apiError{409, "The baseline Observe policy is unavailable; create or assign a policy manually."}
	}
	if e != nil {
		return 0, e
	}
	return *id, nil
}

func (f *protectionFixer) assignObservePolicy(gap protectionScopeStatus, baselineID int64) error {
	assigned, e := policyAssignedToSite(f.ctx, f.tx, baselineID, f.site.id)
	if e != nil {
		return e
	}
	policyID := baselineID
	if assigned {
		if policyID, e = f.cloneObserveBaseline(gap, baselineID); e != nil {
			return e
		}
	} else if e = verifyPolicyRevision(f.ctx, f.tx, baselineID, f.input.Revisions); e != nil {
		return e
	}
	priority := scopePriority(gap.Addresses, f.inputs)
	if e = insertAssignment(f.ctx, f.tx, policyAssignmentRow{PolicyID: policyID, SiteID: f.site.id, CIDRs: gap.Addresses, Priority: priority}); e != nil {
		return e
	}
	return bumpAssignmentPolicy(f.ctx, f.tx, policyID, f.actor, "policy.application_assigned")
}

func scopePriority(addresses []string, inputs []protectionScopeInput) int {
	if len(addresses) == 0 {
		return 10000
	}
	key := scopeKey(addresses)
	for _, input := range inputs {
		if scopeKey(input.cidrs) != key {
			continue
		}
		best := 10000
		for _, member := range input.members {
			if member.member.Priority < best {
				best = member.member.Priority
			}
		}
		return best
	}
	return 0
}

func policyAssignedToSite(ctx context.Context, tx pgx.Tx, policyID, siteID int64) (bool, error) {
	var exists bool
	e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM policy_assignments WHERE policy_id=$1 AND site_id=$2)", policyID, siteID).Scan(&exists)
	return exists, e
}

type policyAssignmentRow struct {
	PolicyID int64
	SiteID   int64
	CIDRs    []string
	Priority int
}

func insertAssignment(ctx context.Context, tx pgx.Tx, row policyAssignmentRow) error {
	_, e := tx.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,$3,$4)", row.PolicyID, row.SiteID, row.CIDRs, row.Priority)
	if e != nil {
		return e
	}
	return nil
}

func verifyPolicyRevision(ctx context.Context, tx pgx.Tx, policyID int64, revisions []protectionFixRevision) error {
	var revision int64
	e := tx.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", policyID).Scan(&revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{409, "The policy no longer exists; reload before applying the fix."}
	}
	if e != nil {
		return e
	}
	want, ok := int64(0), false
	for _, item := range revisions {
		if item.ID == policyID {
			want, ok = item.Revision, true
		}
	}
	if !ok || want != revision {
		return apiError{409, "Policy changed; reload before applying the fix."}
	}
	return nil
}

// bumpAssignmentPolicy records an assignment-only policy revision with a
// history row and audit entry.
func bumpAssignmentPolicy(ctx context.Context, tx pgx.Tx, policyID int64, actor, action string) error {
	var revision int64
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", policyID).Scan(&revision, &raw); errors.Is(e, pgx.ErrNoRows) {
		return apiError{409, "The policy no longer exists; reload before applying the fix."}
	} else if e != nil {
		return e
	}
	return savePolicyRevision(ctx, tx, policyRevisionRecord{ID: policyID, Revision: revision, Raw: raw, Actor: actor, Action: action})
}

type policyRevisionRecord struct {
	ID       int64
	Revision int64
	Raw      []byte
	Actor    string
	Action   string
}

func savePolicyRevision(ctx context.Context, tx pgx.Tx, rev policyRevisionRecord) error {
	if _, e := tx.Exec(ctx, "UPDATE policies SET revision=revision+1 WHERE id=$1", rev.ID); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,$2,$3,$4)", rev.ID, rev.Revision+1, rev.Raw, rev.Actor); e != nil {
		return e
	}
	return audit(ctx, tx, rev.Actor, rev.Action, strconv.FormatInt(rev.ID, 10))
}

func (f *protectionFixer) cloneObserveBaseline(gap protectionScopeStatus, baselineID int64) (int64, error) {
	var raw []byte
	e := f.tx.QueryRow(f.ctx, "SELECT spec FROM policies WHERE id=$1", baselineID).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, apiError{409, "The baseline Observe policy is unavailable; create or assign a policy manually."}
	}
	if e != nil {
		return 0, e
	}
	var spec policySpec
	if e = json.Unmarshal(raw, &spec); e != nil {
		return 0, e
	}
	suffix := " for " + f.site.name
	if len(gap.Addresses) > 0 {
		suffix += " · " + strings.Join(gap.Addresses, ",")
	}
	spec.Name = truncateName("Baseline protection (Observe)"+suffix, 120)
	raw, e = json.Marshal(spec)
	if e != nil {
		return 0, e
	}
	var id int64
	if e = f.tx.QueryRow(f.ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", raw).Scan(&id); e != nil {
		return 0, e
	}
	if _, e = f.tx.Exec(f.ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,1,$2,$3)", id, raw, f.actor); e != nil {
		return 0, e
	}
	if e = audit(f.ctx, f.tx, f.actor, "policy.created", strconv.FormatInt(id, 10)); e != nil {
		return 0, e
	}
	return id, nil
}

func truncateName(name string, limit int) string {
	runes := []rune(name)
	if len(runes) <= limit {
		return name
	}
	return string(runes[:limit])
}

func (f *protectionFixer) block() error {
	scopes := selectFixScopes(f.status.Scopes, f.input.Addresses, protectionStateWatching)
	if len(scopes) == 0 {
		return blockFixUnavailable(f.status.Scopes, f.input.Addresses)
	}
	for _, scope := range scopes {
		if e := f.blockWatchingScope(scope); e != nil {
			return e
		}
	}
	if e := checkPolicyAssignments(f.ctx, f.tx); e != nil {
		return e
	}
	return audit(f.ctx, f.tx, f.actor, "site.protection_started_blocking", strconv.FormatInt(f.site.id, 10))
}

func blockFixUnavailable(scopes []protectionScopeStatus, addresses *[]string) error {
	if len(selectFixScopes(scopes, addresses, protectionStateProtected)) > 0 {
		return apiError{409, "This client scope already blocks attacks."}
	}
	if len(selectFixScopes(scopes, addresses, protectionStateUnprotected)) > 0 {
		return apiError{409, "This client scope has no request inspection; start watching first."}
	}
	return apiError{409, "No watching client scope needs blocking."}
}

// watchingScopeMemberInput resolves one watching scope's single assigned
// policy and member, refusing a scope that is missing or stacks policies the
// one-click fix does not switch.
func watchingScopeMemberInput(inputs []protectionScopeInput, addresses []string) (*protectionScopeInput, error) {
	key := scopeKey(addresses)
	var input *protectionScopeInput
	for n := range inputs {
		if scopeKey(inputs[n].cidrs) == key {
			input = &inputs[n]
			break
		}
	}
	if input == nil || len(input.members) == 0 {
		return nil, apiError{409, "The watching scope no longer has a policy; reload before applying the fix."}
	}
	if len(input.members) > 1 {
		return nil, apiError{409, "This client scope stacks several policies; open the policy to switch them to Block."}
	}
	if input.members[0].err != nil {
		return nil, apiError{409, input.members[0].err.Error()}
	}
	return input, nil
}

func (f *protectionFixer) blockWatchingScope(scope protectionScopeStatus) error {
	input, e := watchingScopeMemberInput(f.inputs, scope.Addresses)
	if e != nil {
		return e
	}
	member := input.members[0].member
	shares, e := policyShareNames(f.ctx, f.tx, member.ID, f.site.id)
	if e != nil {
		return e
	}
	if len(shares) == 0 {
		return f.switchPolicyToBlock(member.ID)
	}
	return f.moveToBlockingPolicy(scope, member)
}

// policyShareNames lists up to five other applications assigned to a policy.
func policyShareNames(ctx context.Context, tx pgx.Tx, policyID, siteID int64) ([]string, error) {
	names := []string{}
	rows, e := tx.Query(ctx, "SELECT s.name FROM policy_assignments b JOIN sites s ON s.id=b.site_id WHERE b.policy_id=$1 AND b.site_id<>$2 ORDER BY s.name LIMIT 5", policyID, siteID)
	if e != nil {
		return names, e
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if e = rows.Scan(&name); e != nil {
			return names, e
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (f *protectionFixer) switchPolicyToBlock(policyID int64) error {
	if e := verifyPolicyRevision(f.ctx, f.tx, policyID, f.input.Revisions); e != nil {
		return e
	}
	var revision int64
	var raw []byte
	e := f.tx.QueryRow(f.ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", policyID).Scan(&revision, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{409, "The policy no longer exists; reload before applying the fix."}
	}
	if e != nil {
		return e
	}
	var spec policySpec
	if e = json.Unmarshal(raw, &spec); e != nil {
		return e
	}
	spec = blockingSpec(spec)
	if e = validatePolicySpec(spec); e != nil {
		return e
	}
	if raw, e = json.Marshal(spec); e != nil {
		return e
	}
	if _, e = f.tx.Exec(f.ctx, "UPDATE policies SET spec=$2,revision=revision+1 WHERE id=$1", policyID, raw); e != nil {
		return e
	}
	if _, e = f.tx.Exec(f.ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,$2,$3,$4)", policyID, revision+1, raw, f.actor); e != nil {
		return e
	}
	return audit(f.ctx, f.tx, f.actor, "policy.protection_blocked", strconv.FormatInt(policyID, 10))
}

// blockingSpec raises a watching policy to blocking: policy, signature and
// community modes move from Observe to Block, and native observe rules follow.
func blockingSpec(spec policySpec) policySpec {
	spec.Mode = "block"
	if spec.ManagedSignatures.Mode == "observe" {
		spec.ManagedSignatures.Mode = "block"
	}
	if spec.Community != nil && spec.Community.Mode == "observe" {
		spec.Community.Mode = "block"
	}
	for n := range spec.Groups {
		for m := range spec.Groups[n].Rules {
			if spec.Groups[n].Rules[m].Feed == nil && spec.Groups[n].Rules[m].Spec.Action == "observe" {
				spec.Groups[n].Rules[m].Spec.Action = "block"
			}
		}
	}
	return spec
}

func (f *protectionFixer) moveToBlockingPolicy(scope protectionScopeStatus, member scopeMember) error {
	spec, e := loadPolicySpecTx(f.ctx, f.tx, member.ID)
	if e != nil {
		return e
	}
	target, e := findBlockingMatch(f.ctx, f.tx, f.site, blockingSpec(spec), member.ID)
	if e != nil {
		return e
	}
	if target.id == 0 {
		return f.createBlockingCopy(scope, member, spec)
	}
	if e = f.verifyMoveRevisions(target.id, member.ID); e != nil {
		return e
	}
	return f.replaceAssignment(scope, member, target.id)
}

func (f *protectionFixer) verifyMoveRevisions(targetID, memberID int64) error {
	if e := verifyPolicyRevision(f.ctx, f.tx, targetID, f.input.Revisions); e != nil {
		return e
	}
	return verifyPolicyRevision(f.ctx, f.tx, memberID, f.input.Revisions)
}

func (f *protectionFixer) replaceAssignment(scope protectionScopeStatus, member scopeMember, targetID int64) error {
	priority := member.Priority
	if len(scope.Addresses) == 0 {
		priority = 10000
	}
	if e := insertAssignment(f.ctx, f.tx, policyAssignmentRow{PolicyID: targetID, SiteID: f.site.id, CIDRs: scope.Addresses, Priority: priority}); e != nil {
		return e
	}
	if e := bumpAssignmentPolicy(f.ctx, f.tx, targetID, f.actor, "policy.application_assigned"); e != nil {
		return e
	}
	if e := removeAssignment(f.ctx, f.tx, member.ID, f.site.id); e != nil {
		return e
	}
	return bumpAssignmentPolicy(f.ctx, f.tx, member.ID, f.actor, "policy.application_unassigned")
}

func removeAssignment(ctx context.Context, tx pgx.Tx, policyID, siteID int64) error {
	_, e := tx.Exec(ctx, "DELETE FROM policy_assignments WHERE policy_id=$1 AND site_id=$2", policyID, siteID)
	return e
}

// blockingTarget names an existing policy that matches the watching policy
// raised to blocking.
type blockingTarget struct {
	id   int64
	name string
}

// findBlockingMatch looks for an existing blocking policy that matches the
// watching policy raised to blocking, judged with the application's own
// technology labels.
func findBlockingMatch(ctx context.Context, tx pgx.Tx, site statusSite, target policySpec, excluding int64) (blockingTarget, error) {
	want, e := json.Marshal(comparablePolicySpec(target))
	if e != nil {
		return blockingTarget{}, e
	}
	preferred, e := builtInPolicyID(ctx, tx, baselinePolicyKey)
	if e != nil {
		return blockingTarget{}, e
	}
	candidates, e := blockingCandidates(ctx, tx, excluding, site.id, site.technologies)
	if e != nil {
		return blockingTarget{}, e
	}
	match := blockingTarget{}
	for _, candidate := range candidates {
		if !candidate.matches(string(want)) {
			continue
		}
		if preferred != nil && candidate.id == *preferred {
			return candidate.target(), nil
		}
		if match.id == 0 {
			match = candidate.target()
		}
	}
	return match, nil
}

func builtInPolicyID(ctx context.Context, tx pgx.Tx, key string) (*int64, error) {
	var id *int64
	e := tx.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key=$1", key).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	return id, e
}

type blockingCandidate struct {
	id   int64
	name string
	spec string
}

func (c blockingCandidate) matches(want string) bool {
	return c.spec == want
}

func (c blockingCandidate) target() blockingTarget {
	return blockingTarget{id: c.id, name: c.name}
}

func blockingCandidates(ctx context.Context, tx pgx.Tx, excluding, siteID int64, siteLabels []string) ([]blockingCandidate, error) {
	rows, e := tx.Query(ctx, `SELECT p.id,coalesce(p.spec->>'name',''),p.spec FROM policies p WHERE p.id<>$1 AND NOT EXISTS(SELECT 1 FROM policy_assignments b WHERE b.policy_id=p.id AND b.site_id=$2) ORDER BY p.id`, excluding, siteID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []blockingCandidate{}
	for rows.Next() {
		var candidate blockingCandidate
		var raw []byte
		if e = rows.Scan(&candidate.id, &candidate.name, &raw); e != nil {
			return nil, e
		}
		var spec policySpec
		if e = json.Unmarshal(raw, &spec); e != nil || !policyBlocksAttacks(spec, siteLabels) {
			continue
		}
		got, e := json.Marshal(comparablePolicySpec(blockingSpec(spec)))
		if e != nil {
			return nil, e
		}
		candidate.spec = string(got)
		out = append(out, candidate)
	}
	return out, rows.Err()
}

func comparablePolicySpec(spec policySpec) policySpec {
	spec.Name = ""
	spec.Description = ""
	return spec
}

func policyBlocksAttacks(spec policySpec, siteLabels []string) bool {
	if spec.Mode != "block" {
		return false
	}
	managed := effectiveManagedOptions(spec.ManagedSignatures, spec.Mode)
	if managed.Mode == "block" {
		return true
	}
	if managed.Mode != "off" && managed.Mode != "" {
		return false
	}
	for _, group := range effectivePolicyGroups(spec) {
		for _, rule := range group.Rules {
			action := effectivePolicyRuleActionForSite(spec, rule, siteLabels)
			if action == "block" || deceptionAction(action) {
				return true
			}
		}
	}
	return false
}
