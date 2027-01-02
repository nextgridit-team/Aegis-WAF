package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Agent-key boundaries (#224): application scope, tighten-only capability and
// hard caps, enforced on the key's own invocation path. The model reuses the
// per-application route classification from #142 (admin_scope.go), so an
// agent-key invocation and a scoped administrator resolve the same request
// to the same set of applications and fail closed the same way.
//
//   - application_scope: nil (or "all") keeps today's workspace-wide keys;
//     an explicit array restricts every tool and management_operation call
//     to those applications. Out-of-scope writes are refused and audited;
//     out-of-scope reads return nothing — filtered through the list tools
//     and site_id-filtered reads, and refused where the route can only
//     answer workspace-wide.
//   - tighten_only: a key that may only tighten. Writes are limited to the
//     tightening allowlist below plus per-handler checks (ownership for
//     removals, a TTL for blocks, a non-loosening policy delta for saves);
//     every other write is refused and audited.
//   - caps: a maximum number of concurrently active blocking rules and a
//     maximum exclusion lifetime, enforced transactionally.

// agentCaps bounds what one key may create. Zero values mean "no cap".
type agentCaps struct {
	MaxActiveBlocks     int `json:"max_active_blocks,omitempty"`
	MaxExclusionSeconds int `json:"max_exclusion_seconds,omitempty"`
}

// hasAnyCap reports whether any cap is set.
func (c agentCaps) hasAnyCap() bool {
	return c.MaxActiveBlocks > 0 || c.MaxExclusionSeconds > 0
}

// validateAgentCaps checks a caller-supplied caps object.
func validateAgentCaps(c agentCaps) error {
	if c.MaxActiveBlocks < 0 || c.MaxActiveBlocks > 1000 {
		return invalid("max_active_blocks must be between 0 and 1000")
	}
	if c.MaxExclusionSeconds < 0 || c.MaxExclusionSeconds > int(maxExclusionLifetime.Seconds()) {
		return invalid("max_exclusion_seconds must be between 0 and 2592000")
	}
	return nil
}

// agentTightenWriteRoutes is the complete allowlist of write routes a
// tighten-only key may reach; the handlers enforce the fine-grained rules
// (ownership, temporary blocks, non-loosening policy deltas). Reads are
// always permitted subject to the key's application scope. Everything not
// listed is refused before any handler runs.
var agentTightenWriteRoutes = map[string]bool{
	"POST /api/rules":                                      true, // propose a rule (always a disabled draft)
	"PUT /api/rules/{id}":                                  true, // edit own rule (ownership checked in the handler)
	"DELETE /api/rules/{id}":                               true, // remove own rule (ownership checked in the handler)
	"POST /api/rules/replay":                               true, // offline evaluation
	"POST /api/protection-check":                           true, // read-only check over maintained samples
	"POST /api/rules/{id}/activate":                        true, // activate protection (TTL and caps checked in the handler)
	"POST /api/rules/{id}/disable":                         true, // retire own rule (ownership checked in the handler)
	"POST /api/rules/{id}/rollback":                        true, // roll back own rule (ownership checked in the handler)
	"PUT /api/policies/{id}":                               true, // save policy (non-loosening delta checked in the handler)
	"POST /api/policies/{id}/edits":                        true, // named policy edit (non-loosening delta checked in the handler)
	"POST /api/temporary-blocks":                           true, // place a bounded block (caps checked in the handler)
	"POST /api/temporary-blocks/{id}/cancel":               true, // stop own block (ownership checked in the handler)
	"POST /api/attacker-group-actions/preview":             true, // read-only preview of a bounded group action
	"POST /api/attacker-group-actions":                     true, // place a bounded group action (caps checked in the handler)
	"POST /api/attacker-group-actions/{id}/extend":         true, // extend own group action (caps checked in the handler)
	"POST /api/attacker-group-actions/{id}/end":            true, // end own group action (ownership checked in the handler)
	"POST /api/attacker-group-actions/{id}/members":        true, // add addresses to own group action (caps checked in the handler)
	"POST /api/attacker-group-actions/{id}/members/remove": true, // take out an address (ownership checked in the handler)
	"POST /api/emergency-rules":                            true, // attach a bounded rule overlay (caps checked in the handler)
	"POST /api/emergency-rules/{id}/extend":                true, // extend own overlay (caps checked in the handler)
	"POST /api/emergency-rules/{id}/make-permanent":        true, // tighten-only keys are refused in the handler
	"POST /api/emergency-rules/{id}/cancel":                true, // stop own overlay (ownership checked in the handler)
}

// agentRefusedError marks a boundary refusal with the audit action to record.
type agentRefusedError struct {
	action  string
	message string
	field   string
}

func (e agentRefusedError) Error() string { return e.message }

// payload is the structured 403 answer for a boundary refusal: the audit
// action names the boundary, and the hint names how to proceed inside it.
func (e agentRefusedError) payload() refusalResponse {
	problem := refusalProblem{Code: codeOutOfScope, Field: "application_scope", Hint: "use an application inside this key's application_scope, or a key without that boundary"}
	if e.field != "" {
		problem.Field = e.field
	}
	if e.action == "agent.tighten_refused" {
		problem = refusalProblem{Code: codeTightenOnly, Field: "action", Hint: "tighten-only keys may only change their own rules, bounded blocks and protection that only strengthens; use a key without tighten_only"}
	}
	return refusalResponse{Error: e.message, refusalProblem: problem}
}

// agentActorName is the audit actor for one key.
func agentActorName(id int64) string { return fmt.Sprintf("agent-key:%d", id) }

// authorizeAgentInvocation enforces a key's boundary for one internal
// invocation. It runs in wrap() beside the existing scope check, before any
// handler, so no route registration can bypass it. A refusal is returned as
// an agentRefusedError carrying the audit action; the caller refuses,
// audits and answers 403.
func (a *App) authorizeAgentInvocation(ctx context.Context, r *http.Request, p agentPrincipal) error {
	if p.ApplicationScope != nil {
		targets, ok := a.scopeTargets(ctx, r, r.Pattern, p.ApplicationScope)
		if !ok || !scopeCovers(p.ApplicationScope, targets) {
			return agentRefusedError{action: "agent.scope_refused", message: "operation is outside this key's application scope", field: "application_scope"}
		}
	}
	if p.TightenOnly && r.Method != "GET" && r.Method != "HEAD" && !agentTightenWriteRoutes[r.Pattern] {
		return agentRefusedError{action: "agent.tighten_refused", message: "tighten-only keys cannot perform this operation", field: "action"}
	}
	return nil
}

// auditAgentRefusal records a boundary refusal. The refusal has already been
// decided; a failed audit write is logged but never turns a refusal into an
// allow.
// auditTightenRefusal records a handler-side tighten-only refusal. The
// handler already returns the refusal to the caller; this writes the
// audit row the key's recent-refusals list is built from.
func (a *App) auditTightenRefusal(ctx context.Context, actor, message string) {
	if _, err := a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.tighten_refused',$2)", actor, message); err != nil {
		slog.WarnContext(ctx, "agent refusal audit write failed", "action", "agent.tighten_refused", "error", err)
	}
}

func (a *App) auditAgentRefusal(ctx context.Context, p agentPrincipal, e agentRefusedError, resource string) {
	if _, err := a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,$2,$3)", agentActorName(p.ID), e.action, resource); err != nil {
		slog.WarnContext(ctx, "agent refusal audit write failed", "action", e.action, "error", err)
	}
}

// agentBoundaryJSON renders the key's effective boundary for
// list_management_operations and the key list.
func agentBoundaryJSON(p agentPrincipal) map[string]any {
	boundary := map[string]any{"applications": "all", "tighten_only": p.TightenOnly}
	if p.ApplicationScope != nil {
		boundary["applications"] = p.ApplicationScope
	}
	if p.Caps.hasAnyCap() {
		caps := map[string]any{}
		if p.Caps.MaxActiveBlocks > 0 {
			caps["max_active_blocks"] = p.Caps.MaxActiveBlocks
		}
		if p.Caps.MaxExclusionSeconds > 0 {
			caps["max_exclusion_seconds"] = p.Caps.MaxExclusionSeconds
		}
		boundary["caps"] = caps
	}
	return boundary
}

// rowQuerierAgent is the query surface shared by the pool and transactions.
type rowQuerierAgent interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// agentRuleSite resolves a rule's site; ok=false means the rule does not
// exist (the handler's own 404 answers that case).
func agentRuleSite(ctx context.Context, q rowQuerierAgent, id int64) (int64, bool, error) {
	var site int64
	e := q.QueryRow(ctx, "SELECT site_id FROM rules WHERE id=$1", id).Scan(&site)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if e != nil {
		return 0, false, e
	}
	return site, true, nil
}

// agentPolicySites resolves a policy's assigned applications.
func (a *App) agentPolicySites(ctx context.Context, id int64) ([]int64, error) {
	rows, e := a.db.Query(ctx, "SELECT site_id FROM policy_assignments WHERE policy_id=$1", id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var sites []int64
	for rows.Next() {
		var site int64
		if e = rows.Scan(&site); e != nil {
			return nil, e
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

// agentAccessLogSite resolves a logged request's site; ok=false means the
// request does not exist.
func agentAccessLogSite(ctx context.Context, q rowQuerierAgent, id int64) (int64, bool, error) {
	var site int64
	e := q.QueryRow(ctx, "SELECT site_id FROM access_logs WHERE id=$1", id).Scan(&site)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if e != nil {
		return 0, false, e
	}
	return site, true, nil
}

// ruleOwnedByActor reports whether a rule is an actor's own: the actor
// created it (rule.created audit event) and no one else has ever revised
// it (#224: a tighten-only key cannot retire or rewrite blocks it did
// not create). The creation record lives in the audit trail because the
// rules table predates authorship columns.
func ruleOwnedByActor(ctx context.Context, q rowQuerierAgent, ruleID int64, actor string) (bool, error) {
	var created bool
	var revisedByOthers int
	if e := q.QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM audit_events WHERE actor=$2 AND action='rule.created' AND resource=$3),
		(SELECT count(*) FROM rule_revisions WHERE rule_id=$1 AND actor<>$2)`,
		ruleID, actor, strconv.FormatInt(ruleID, 10)).Scan(&created, &revisedByOthers); e != nil {
		return false, e
	}
	return created && revisedByOthers == 0, nil
}

// agentActiveBlockCount counts the active blocking rules an actor owns
// inside a transaction, under the same ownership rule as ruleOwnedByActor.
func agentActiveBlockCount(ctx context.Context, q rowQuerierAgent, actor string) (int, error) {
	var count int
	e := q.QueryRow(ctx, `SELECT count(*) FROM rules r WHERE r.enabled AND r.expires_at>now() AND r.spec->>'action'='block'
		AND EXISTS(SELECT 1 FROM audit_events e WHERE e.actor=$1 AND e.action='rule.created' AND e.resource=r.id::text)
		AND NOT EXISTS(SELECT 1 FROM rule_revisions v WHERE v.rule_id=r.id AND v.actor<>$1)`, actor).Scan(&count)
	return count, e
}

// agentCheckActivationCaps enforces the active-block cap for one rule
// activation inside the caller's transaction. Re-activating the key's own
// already-active block replaces it rather than adding one.
func (a *App) agentCheckActivationCaps(ctx context.Context, q rowQuerierAgent, i identity, ruleID int64, action string) error {
	if i.AgentCaps.MaxActiveBlocks <= 0 || action != "block" {
		return nil
	}
	replaces, e := agentReplacesOwnActiveBlock(ctx, q, i.Username, ruleID)
	if e != nil {
		return e
	}
	if replaces {
		return nil
	}
	count, e := agentActiveBlockCount(ctx, q, i.Username)
	if e != nil {
		return e
	}
	if count+1 > i.AgentCaps.MaxActiveBlocks {
		message := fmt.Sprintf("this key may keep at most %d active blocking rules", i.AgentCaps.MaxActiveBlocks)
		a.auditTightenRefusal(ctx, i.Username, message)
		return refused(message, refusalProblem{Code: codeCapExceeded, Field: "action", Received: action, Limit: maxLimit(i.AgentCaps.MaxActiveBlocks, "active blocking rules"), Hint: "disable or let one of this key's blocking rules expire before activating another"})
	}
	return nil
}

// agentReplacesOwnActiveBlock reports whether ruleID is an enabled,
// unexpired blocking rule the actor owns: re-activating it replaces the
// key's own block rather than adding one.
func agentReplacesOwnActiveBlock(ctx context.Context, q rowQuerierAgent, actor string, ruleID int64) (bool, error) {
	var enabled bool
	var data []byte
	var expires *time.Time
	if e := q.QueryRow(ctx, "SELECT enabled,spec,expires_at FROM rules WHERE id=$1", ruleID).Scan(&enabled, &data, &expires); e != nil {
		return false, e
	}
	var prior struct {
		Action string `json:"action"`
	}
	if e := json.Unmarshal(data, &prior); e != nil {
		return false, e
	}
	if !enabled || expires == nil || !time.Now().Before(*expires) || prior.Action != "block" {
		return false, nil
	}
	return ruleOwnedByActor(ctx, q, ruleID, actor)
}

// tightenPolicyDelta refuses policy saves that loosen protection (#224).
// It compares the prior stored spec with the newly normalized one: managed
// thresholds and body limits may only tighten, scoped exclusions may only
// shrink or shorten, flood protection and rate budgets may only tighten
// within their floors, and every other field of the policy must be identical.
func tightenPolicyDelta(caps agentCaps, prior, next policySpec) error {
	if e := tightenFixedPolicyDelta(prior, next); e != nil {
		return e
	}
	if e := tightenRateDelta(prior, next); e != nil {
		return e
	}
	return tightenManagedDelta(caps, prior.ManagedSignatures, next.ManagedSignatures)
}

// tightenFixedPolicyDelta refuses any change to the policy outside its
// managed-signature settings and the flood and rate-limit fields
// tightenRateDelta classifies directionally. Both specs are marshaled with
// those blocks cleared and compared byte for byte, so every field of
// policySpec — including fields added later — is refused by default, and JSON
// encoding treats an omitted list and an empty list as the same thing. Both
// sides must already be normalized (see canonicalPolicySpec), so the encoding
// is the same on both sides of the comparison.
func tightenFixedPolicyDelta(prior, next policySpec) error {
	prior.ManagedSignatures, next.ManagedSignatures = managedSignatureOptions{}, managedSignatureOptions{}
	clearTightenRateFields(&prior)
	clearTightenRateFields(&next)
	priorJSON, e := json.Marshal(prior)
	if e != nil {
		return e
	}
	nextJSON, e := json.Marshal(next)
	if e != nil {
		return e
	}
	if !bytes.Equal(priorJSON, nextJSON) {
		return refused("tighten-only keys cannot change the policy outside its managed signature settings", refusalProblem{Code: codeTightenOnly, Field: "spec", Hint: "change only managed_signatures fields a tighten-only key may tighten"})
	}
	return nil
}

// tightenManagedDelta classifies the managed-signature change: the set
// may not switch, thresholds and limits may only tighten, policy-wide
// exclusions may only shrink, added scoped exclusions are bounded by
// tightenExclusionDelta, and every remaining field must be identical.
func tightenManagedDelta(caps agentCaps, oldMS, newMS managedSignatureOptions) error {
	if oldMS.SetID != newMS.SetID {
		return refused("tighten-only keys cannot switch the managed signature set", refusalProblem{Code: codeTightenOnly, Field: "spec.managed_signatures.set_id", Received: newMS.SetID, Hint: "keep the policy's stored set_id"})
	}
	for _, c := range []struct {
		name        string
		field       string
		old, new    int
		tightenMore bool
	}{
		// A higher paranoia level inspects more; lower anomaly-score
		// thresholds and smaller body limits block more. A tighten-only
		// key may move each only in the stricter direction.
		{"paranoia level", "paranoia_level", oldMS.Paranoia, newMS.Paranoia, true},
		{"inbound threshold", "inbound_threshold", oldMS.Threshold, newMS.Threshold, false},
		{"outbound threshold", "outbound_threshold", oldMS.OutboundThreshold, newMS.OutboundThreshold, false},
		{"body limit", "body_limit_bytes", oldMS.BodyLimit, newMS.BodyLimit, false},
		{"response body limit", "response_body_limit_bytes", oldMS.ResponseBodyLimit, newMS.ResponseBodyLimit, false},
	} {
		if c.new != c.old && (c.new < c.old) == c.tightenMore {
			hint := "lower or keep " + c.field
			if c.tightenMore {
				hint = "raise or keep " + c.field
			}
			return refused("tighten-only keys cannot loosen the "+c.name, refusalProblem{Code: codeTightenOnly, Field: "spec.managed_signatures." + c.field, Received: c.new, Limit: refusalLimitForField(c.field, c.old), Hint: hint})
		}
	}
	for n, id := range newMS.Exclusions {
		if !containsInt(oldMS.Exclusions, id) {
			return refused("tighten-only keys cannot exclude rules policy-wide; scope the exclusion to a path, parameter or client range instead", refusalProblem{Code: codeTightenOnly, Field: fmt.Sprintf("spec.managed_signatures.excluded_rule_ids[%d]", n), Received: id, Hint: "remove the policy-wide exclusion and add a scoped exclusion"})
		}
	}
	if err := tightenExclusionDelta(caps, oldMS.ScopedExclusions, newMS.ScopedExclusions); err != nil {
		return err
	}
	return tightenManagedRest(oldMS, newMS)
}

// tightenManagedRest requires every remaining managed-signature field
// (modes, allowlists, presets, inspection toggles, media types,
// rich-text fields, decode options) to be byte-identical.
func tightenManagedRest(oldMS, newMS managedSignatureOptions) error {
	oldRest, e := json.Marshal(managedOptionsExcept(oldMS))
	if e != nil {
		return e
	}
	newRest, e := json.Marshal(managedOptionsExcept(newMS))
	if e != nil {
		return e
	}
	if string(oldRest) != string(newRest) {
		return refused("tighten-only keys cannot change the managed signature modes, allowlists or inspection settings", refusalProblem{Code: codeTightenOnly, Field: "spec.managed_signatures", Hint: "keep the stored modes, allowlists and inspection settings unchanged"})
	}
	return nil
}

// managedOptionsExcept copies managed-signature options with the fields the
// classifier handles directionally removed, so the remainder can be compared
// for exact equality.
func managedOptionsExcept(o managedSignatureOptions) managedSignatureOptions {
	o.Paranoia, o.Threshold, o.OutboundThreshold = 0, 0, 0
	o.BodyLimit, o.ResponseBodyLimit = 0, 0
	o.Exclusions, o.ScopedExclusions = nil, nil
	return o
}

// tightenExclusionDelta checks a scoped-exclusion list change: removals are
// tightening, an exclusion the policy already carries may only be kept as
// is or shortened, and every scope the policy does not carry yet is a new
// exclusion that must carry an expiry inside the key's cap. Tighten-only
// keys always require one (#224: no standing exclusions).
func tightenExclusionDelta(caps agentCaps, old, new []signatureException) error {
	pool := exclusionPool{}
	for _, e := range old {
		key := exclusionKey(e)
		pool[key] = append(pool[key], e.ExpiresAt)
	}
	for n, e := range new {
		priorExpiry, carried := pool.takeLatest(exclusionKey(e))
		field := fmt.Sprintf("spec.managed_signatures.scoped_exclusions[%d].expires_at", n)
		if carried {
			if !exclusionShortened(priorExpiry, e.ExpiresAt) {
				return refused("tighten-only keys cannot extend a scoped exclusion; shorten it or add a new one", refusalProblem{Code: codeTightenOnly, Field: field, Hint: "keep the stored expiry or set an earlier one"})
			}
			continue
		}
		if e.ExpiresAt == nil {
			return refused("tighten-only keys must give every added scoped exclusion an expiry", refusalProblem{Code: codeTightenOnly, Field: field, Hint: "set expires_at inside this key's exclusion lifetime cap"})
		}
		if caps.MaxExclusionSeconds > 0 && time.Until(*e.ExpiresAt) > time.Duration(caps.MaxExclusionSeconds)*time.Second {
			return refused(fmt.Sprintf("this key may add exclusions of at most %d seconds", caps.MaxExclusionSeconds), refusalProblem{Code: codeCapExceeded, Field: field, Received: e.ExpiresAt, Limit: maxLimit(caps.MaxExclusionSeconds, "seconds"), Hint: "set expires_at no more than the cap from now"})
		}
	}
	return nil
}

// exclusionPool holds the expiries of the exclusions a policy already
// carries, keyed by scope.
type exclusionPool map[string][]*time.Time

// takeLatest removes and returns the latest remaining expiry for a scope:
// one without an expiry never ends, so it is later than any point in time.
// ok=false means the policy does not carry the scope.
func (p exclusionPool) takeLatest(key string) (expiry *time.Time, ok bool) {
	expiries := p[key]
	if len(expiries) == 0 {
		return nil, false
	}
	latest := 0
	for n := 1; n < len(expiries); n++ {
		switch {
		case expiries[latest] == nil: // the current pick never ends
		case expiries[n] == nil: // an unbounded expiry is later than any time
			latest = n
		case expiries[n].After(*expiries[latest]):
			latest = n
		}
	}
	chosen := expiries[latest]
	p[key] = append(expiries[:latest], expiries[latest+1:]...)
	return chosen, true
}

// exclusionShortened reports whether next ends no later than prior: a prior
// without an expiry never ends, so anything next does shortens it, while a
// next without an expiry outlives every bounded prior.
func exclusionShortened(prior, next *time.Time) bool {
	if prior == nil {
		return true
	}
	return next != nil && !next.After(*prior)
}

// exclusionKey identities an exclusion by its canonical scope, ignoring its
// expiry. A save normalizes the stored entry (sorting and canonicalizing its
// client CIDRs), so the key sorts every scope list and canonicalizes CIDRs to
// compare equal regardless of the order or spelling the caller used.
func exclusionKey(e signatureException) string {
	ruleIDs := append([]int{}, e.RuleIDs...)
	sort.Ints(ruleIDs)
	ruleText := make([]string, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		ruleText = append(ruleText, fmt.Sprintf("%d", id))
	}
	categoryText := uniqueSorted(exceptionRuleCategoryKeys(e))
	parameters := append([]string{}, e.Parameters...)
	sort.Strings(parameters)
	cidrs := make([]string, 0, len(e.ClientCIDRs))
	for _, cidr := range e.ClientCIDRs {
		cidrs = append(cidrs, canonicalExclusionCIDR(cidr))
	}
	cidrs = uniqueSorted(cidrs)
	return strings.Join(ruleText, ",") + "|" + strings.Join(categoryText, ",") + "|" + e.PathPrefix + "|" + strings.Join(parameters, ",") + "|" + strings.Join(cidrs, ",")
}

// canonicalExclusionCIDR returns the form a policy save stores for one client
// CIDR, so the key does not depend on the caller's spelling.
func canonicalExclusionCIDR(raw string) string {
	trimmed := strings.TrimSpace(raw)
	prefix, e := netip.ParsePrefix(trimmed)
	if e != nil {
		ip, err := netip.ParseAddr(trimmed)
		if err != nil || ip.Zone() != "" {
			return trimmed
		}
		ip = ip.Unmap()
		prefix = netip.PrefixFrom(ip, ip.BitLen())
	}
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked().String()
}

// uniqueSorted returns the distinct values in ascending order.
func uniqueSorted(values []string) []string {
	sorted := append([]string{}, values...)
	sort.Strings(sorted)
	kept := sorted[:0]
	for n, value := range sorted {
		if n == 0 || value != sorted[n-1] {
			kept = append(kept, value)
		}
	}
	return kept
}

// agentToolBoundary enforces a key's boundary for one named tool call
// before anything runs (#224). It returns the (possibly narrowed) request
// payload and a query string that scoped dashboard and evidence reads must
// carry. Reads that can only span the whole workspace are refused with
// guidance toward the per-application read that works, and targets outside
// the key's applications are refused.
func (a *App) agentToolBoundary(ctx context.Context, p agentPrincipal, tool string, id int64, payload json.RawMessage) (json.RawMessage, string, error) {
	if p.ApplicationScope == nil {
		return payload, "", nil
	}
	switch tool {
	case "list_signature_sets", "get_rule_schema", "list_applications", "list_policies", "list_rules":
		// Signature sets and the schema carry no application data. The
		// three list tools narrow every row themselves through the
		// caller's identity (listPoliciesForScope, listRulesForScope and
		// serveSiteList); this case only skips the payload checks.
		return payload, "", nil
	case "get_dashboard", "list_evidence":
		return a.agentSingleSite(ctx, p, tool, payload)
	case "list_access_logs", "get_api_contract_inventory", "get_api_contract_violations", "list_undeclared_endpoints":
		return a.agentNarrowAccessLogs(ctx, p, tool, payload)
	case "get_attack_summary", "get_attacker_view", "get_changes":
		return a.agentSummaryPayload(ctx, p, tool, payload)
	case "get_posture":
		return a.agentCheckPostureSite(ctx, p, tool, payload)
	case "get_action_report":
		return a.agentCheckActionReportSite(ctx, p, tool, payload)
	case "get_request_details":
		return a.agentCheckAccessLogSite(ctx, p, tool, id, payload)
	case "explain_request":
		return a.agentCheckExplainRequest(ctx, p, tool, payload)
	case "check_protection":
		return a.agentCheckProtectionCheckSite(ctx, p, tool, payload)
	case "replay_rule", "propose_rule":
		return a.agentCheckPayloadSite(ctx, p, tool, payload)
	case "activate_rule", "disable_rule":
		return a.agentCheckRuleSite(ctx, p, tool, id, payload)
	case "block_temporary":
		return a.agentCheckTemporaryBlockPayloadSite(ctx, p, tool, payload)
	case "cancel_temporary_block":
		return a.agentCheckTemporaryBlockSite(ctx, p, tool, id, payload)
	case "save_policy", "edit_policy":
		return a.agentCheckPolicySite(ctx, p, tool, id, payload)
	case "get_policy":
		return a.agentCheckPolicyRead(ctx, p, tool, id, payload)
	}
	return a.agentRefuseScope(ctx, p, tool, "tool", "tool is outside this key's application scope")
}

// agentCheckTemporaryBlockPayloadSite refuses a temporary block creation that
// names an application outside the key's scope. all_applications resolves to
// the key's own applications, so it never reaches another application.
func (a *App) agentCheckTemporaryBlockPayloadSite(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	var input temporaryBlockInput
	if e := json.Unmarshal(payload, &input); e != nil {
		return nil, "", refused("input must name an application", refusalProblem{Code: codeMissingField, Field: "input.site_id", Limit: rangeLimit(1, 1<<31-1), Hint: "set input.site_id, input.site_ids or input.all_applications"})
	}
	if input.AllApplications {
		return payload, "", nil
	}
	targets := []int64{}
	if input.SiteID >= 1 {
		targets = append(targets, input.SiteID)
	}
	for _, id := range input.SiteIDs {
		if id >= 1 {
			targets = append(targets, id)
		}
	}
	if len(targets) == 0 {
		return nil, "", refused("input must name an application", refusalProblem{Code: codeMissingField, Field: "input.site_id", Limit: rangeLimit(1, 1<<31-1), Hint: "set input.site_id, input.site_ids or input.all_applications"})
	}
	if !scopeCovers(p.ApplicationScope, targets) {
		field := "input.site_ids"
		if input.SiteID >= 1 && len(input.SiteIDs) == 0 {
			field = "input.site_id"
		}
		return a.agentRefuseScope(ctx, p, tool, field, "application is outside this key's application scope")
	}
	return payload, "", nil
}

// agentCheckTemporaryBlockSite refuses cancelling a temporary block that
// belongs to another application.
func (a *App) agentCheckTemporaryBlockSite(ctx context.Context, p agentPrincipal, tool string, id int64, payload json.RawMessage) (json.RawMessage, string, error) {
	var site int64
	e := a.db.QueryRow(ctx, "SELECT site_id FROM temporary_blocks WHERE id=$1", id).Scan(&site)
	if errors.Is(e, pgx.ErrNoRows) {
		return payload, "", nil // the handler answers 404
	}
	if e != nil {
		return nil, "", e
	}
	if !scopeCovers(p.ApplicationScope, []int64{site}) {
		return a.agentRefuseScope(ctx, p, tool, "id", "temporary block is outside this key's application scope")
	}
	return payload, "", nil
}

// agentRefuseScope records and returns a scope refusal for one tool call,
// naming the field the caller has to change.
func (a *App) agentRefuseScope(ctx context.Context, p agentPrincipal, tool, field, message string) (json.RawMessage, string, error) {
	refusal := agentRefusedError{action: "agent.scope_refused", message: message, field: field}
	a.auditAgentRefusal(ctx, p, refusal, tool)
	return nil, "", refusal
}

// agentSingleSite serves dashboard and evidence reads, which only answer
// for one application: a single-application key gets its query string and
// anything wider is refused with guidance toward what works.
func (a *App) agentSingleSite(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	if len(p.ApplicationScope) != 1 {
		return a.agentRefuseScope(ctx, p, tool, "site_id", "this key's dashboard and evidence reads need a single-application scope; read per-application traffic with list_access_logs and site_id, or management_read on /api/dashboard?site_id=N and /api/traffic-events?site_id=N")
	}
	return payload, "site_id=" + strconv.FormatInt(p.ApplicationScope[0], 10), nil
}

// agentSummaryPayload checks one get_attack_summary or get_changes input
// against the key's application scope. A named site_id must be inside the
// scope; an absent one is allowed because the handler narrows every entry to
// the scope.
func (a *App) agentSummaryPayload(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	var body map[string]json.RawMessage
	if e := json.Unmarshal(payload, &body); e != nil {
		return nil, "", refused("input must be an object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "pass an input JSON object"})
	}
	if raw, ok := body["site_id"]; ok && len(raw) > 0 {
		var site int64
		if e := json.Unmarshal(raw, &site); e != nil || !scopeCovers(p.ApplicationScope, []int64{site}) {
			return a.agentRefuseScope(ctx, p, tool, "input.site_id", "application is outside this key's application scope")
		}
	}
	return payload, "", nil
}

// agentNarrowAccessLogs narrows list_access_logs to one application: an
// explicit site_id is checked against the scope, and an absent one is
// filled in only when the key has exactly one application.
func (a *App) agentNarrowAccessLogs(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	var body map[string]json.RawMessage
	if e := json.Unmarshal(payload, &body); e != nil {
		return nil, "", refused("input must be an object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "pass an input JSON object"})
	}
	if raw, ok := body["site_id"]; ok && len(raw) > 0 {
		var site int64
		if e := json.Unmarshal(raw, &site); e != nil || !scopeCovers(p.ApplicationScope, []int64{site}) {
			return a.agentRefuseScope(ctx, p, tool, "input.site_id", "application is outside this key's application scope")
		}
		return payload, "", nil
	}
	if len(p.ApplicationScope) != 1 {
		return a.agentRefuseScope(ctx, p, tool, "input.site_id", "name one application with site_id; this key is scoped to several")
	}
	body["site_id"] = json.RawMessage(strconv.FormatInt(p.ApplicationScope[0], 10))
	narrowed, e := json.Marshal(body)
	if e != nil {
		return nil, "", e
	}
	return narrowed, "", nil
}

// agentCheckAccessLogSite refuses get_request_details for requests that
// belong to another application.
func (a *App) agentCheckAccessLogSite(ctx context.Context, p agentPrincipal, tool string, id int64, payload json.RawMessage) (json.RawMessage, string, error) {
	site, ok, e := agentAccessLogSite(ctx, a.db, id)
	if e != nil {
		return nil, "", e
	}
	if !ok {
		return payload, "", nil // the handler answers 404
	}
	if !scopeCovers(p.ApplicationScope, []int64{site}) {
		return a.agentRefuseScope(ctx, p, tool, "id", "request is outside this key's application scope")
	}
	return payload, "", nil
}

// agentCheckPayloadSite checks rule proposal and replay payloads, which
// name their application inside the request body (a replay wraps the rule
// under "rule"). An unparseable payload is refused rather than parsed as a
// zero application.
func (a *App) agentCheckPayloadSite(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	body := payload
	if tool == "replay_rule" {
		var wrapped struct {
			Rule json.RawMessage `json:"rule"`
		}
		if e := json.Unmarshal(payload, &wrapped); e != nil || len(wrapped.Rule) == 0 {
			return nil, "", refused("input must carry a rule", refusalProblem{Code: codeMissingField, Field: "input.rule", Hint: "wrap the RuleSpec under input.rule"})
		}
		body = wrapped.Rule
	}
	var spec struct {
		Scope struct {
			SiteID int64 `json:"site_id"`
		} `json:"scope"`
	}
	if e := json.Unmarshal(body, &spec); e != nil {
		return nil, "", refused("input must be an object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "pass an input JSON object"})
	}
	if !scopeCovers(p.ApplicationScope, []int64{spec.Scope.SiteID}) {
		return a.agentRefuseScope(ctx, p, tool, "input.scope.site_id", "rule is outside this key's application scope")
	}
	return payload, "", nil
}

// agentCheckProtectionCheckSite refuses a built-in protection check naming an
// application outside the key's application scope.
func (a *App) agentCheckProtectionCheckSite(ctx context.Context, p agentPrincipal, tool string, payload json.RawMessage) (json.RawMessage, string, error) {
	var input protectionCheckInput
	if e := json.Unmarshal(payload, &input); e != nil || input.SiteID < 1 {
		return nil, "", refused("input must name an application", refusalProblem{Code: codeMissingField, Field: "input.site_id", Received: input.SiteID, Hint: "pass {\"site_id\": <id>} with an application id from list_applications"})
	}
	if !scopeCovers(p.ApplicationScope, []int64{input.SiteID}) {
		return a.agentRefuseScope(ctx, p, tool, "input.site_id", "application is outside this key's application scope")
	}
	return payload, "", nil
}

// agentCheckRuleSite refuses activating or disabling a rule that belongs to
// another application.
func (a *App) agentCheckRuleSite(ctx context.Context, p agentPrincipal, tool string, id int64, payload json.RawMessage) (json.RawMessage, string, error) {
	site, ok, e := agentRuleSite(ctx, a.db, id)
	if e != nil {
		return nil, "", e
	}
	if !ok {
		return payload, "", nil // the handler answers 404
	}
	if !scopeCovers(p.ApplicationScope, []int64{site}) {
		return a.agentRefuseScope(ctx, p, tool, "id", "rule is outside this key's application scope")
	}
	return payload, "", nil
}

// agentCheckPolicySite refuses saving a policy whose assigned or newly
// assigned applications fall outside the key's scope.
func (a *App) agentCheckPolicySite(ctx context.Context, p agentPrincipal, tool string, id int64, payload json.RawMessage) (json.RawMessage, string, error) {
	sites, e := a.agentPolicySites(ctx, id)
	if e != nil {
		return nil, "", e
	}
	var body struct {
		Applications []struct {
			SiteID int64 `json:"site_id"`
		} `json:"applications"`
	}
	if e := json.Unmarshal(payload, &body); e != nil {
		return nil, "", refused("input must be an object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "pass an input JSON object"})
	}
	for _, assignment := range body.Applications {
		sites = append(sites, assignment.SiteID)
	}
	if !scopeCovers(p.ApplicationScope, sites) {
		return a.agentRefuseScope(ctx, p, tool, "input.applications", "policy is outside this key's application scope")
	}
	return payload, "", nil
}

// agentCheckPolicyRead refuses reading a policy by id when it is assigned to
// an application outside the key's scope. A policy with no assignments is not
// visible to a scoped key; the handler's scope filter answers it as missing.
func (a *App) agentCheckPolicyRead(ctx context.Context, p agentPrincipal, tool string, id int64, payload json.RawMessage) (json.RawMessage, string, error) {
	sites, e := a.agentPolicySites(ctx, id)
	if e != nil {
		return nil, "", e
	}
	if len(sites) > 0 && !scopeCovers(p.ApplicationScope, sites) {
		return a.agentRefuseScope(ctx, p, tool, "input.applications", "policy is outside this key's application scope")
	}
	return payload, "", nil
}

// agentOwnRule enforces rule ownership for tighten-only keys inside the
// caller's transaction (#224): only rules the key itself created and no one
// else has revised may be edited, retired or rolled back.
func (a *App) agentOwnRule(ctx context.Context, tx pgx.Tx, i identity, ruleID int64) error {
	if !i.TightenOnly {
		return nil
	}
	owned, e := ruleOwnedByActor(ctx, tx, ruleID, i.Username)
	if e != nil {
		return e
	}
	if !owned {
		a.auditTightenRefusal(ctx, i.Username, "tighten-only keys may only change their own rules")
		return refused("tighten-only keys may only change their own rules", refusalProblem{Code: codeTightenOnly, Field: "id", Received: ruleID, Hint: "edit a rule this key created, or use a key without tighten_only"})
	}
	return nil
}

// agentRefuseTightenOnly records and returns one tighten-only refusal
// (#224): the audit row the key's recent-refusals list is built from, and
// the structured refusal the caller hands back.
func (a *App) agentRefuseTightenOnly(ctx context.Context, i identity, message string, problem refusalProblem) error {
	a.auditTightenRefusal(ctx, i.Username, message)
	return refused(message, problem)
}

// agentRowOwnership names one row another actor created, for agentOwnsRow.
type agentRowOwnership struct {
	ID        int64
	CreatedBy string
	Message   string
	Hint      string
}

// agentOwnsRow refuses a tighten-only key changing a row another actor
// created (#224). The message and hint name the surface.
func (a *App) agentOwnsRow(ctx context.Context, i identity, row agentRowOwnership) error {
	if !i.TightenOnly || row.CreatedBy == i.Username {
		return nil
	}
	return a.agentRefuseTightenOnly(ctx, i, row.Message, refusalProblem{Code: codeTightenOnly, Field: "id", Received: row.ID, Hint: row.Hint})
}

// tightenPolicySave runs the tighten-only policy classifier for one save
// inside the save's own transaction (#224): the spec delta may not loosen,
// and the assignment set may not drop an application, because un-assigning
// un-protects it.
func (a *App) tightenPolicySave(ctx context.Context, tx pgx.Tx, check tightenPolicyCheck) error {
	if e := tightenPolicyDelta(check.caps, check.prior, check.next); e != nil {
		a.auditTightenRefusal(ctx, check.actor, e.Error())
		return e
	}
	rows, e := tx.Query(ctx, "SELECT site_id FROM policy_assignments WHERE policy_id=$1", check.policyID)
	if e != nil {
		return e
	}
	defer rows.Close()
	old := map[int64]bool{}
	for rows.Next() {
		var site int64
		if e = rows.Scan(&site); e != nil {
			return e
		}
		old[site] = true
	}
	if e = rows.Err(); e != nil {
		return e
	}
	nextSites := map[int64]bool{}
	for _, assignment := range check.assignments {
		nextSites[assignment.SiteID] = true
	}
	for site := range old {
		if !nextSites[site] {
			a.auditTightenRefusal(ctx, check.actor, "tighten-only keys cannot remove applications from a policy")
			return refused("tighten-only keys cannot remove applications from a policy", refusalProblem{Code: codeTightenOnly, Field: "applications", Received: site, Hint: "keep every currently assigned application in the policy's applications list"})
		}
	}
	return nil
}

// canonicalPolicySpec re-resolves a stored policy spec through the same
// normalization an incoming save passes, so the tighten-only delta compares
// like for like: whatever normalization materializes on one side it
// materializes on the other, and only a real difference in the saved spec
// remains. The stored snapshots in frozen keep rule resolution stable, and
// must come from the policy's own stored groups (see
// storedPolicyRuleSnapshots), never from a map refresh input has edited.
// Stored scoped exclusions the engine no longer honors are dropped first:
// they must not fail the comparison, and their scopes count as new
// exclusions for the next save instead of carried ones.
func (a *App) canonicalPolicySpec(ctx context.Context, tx pgx.Tx, raw []byte, frozen map[int64]policyRule) (policySpec, error) {
	var input policySpecInput
	if e := json.Unmarshal(raw, &input); e != nil {
		return policySpec{}, e
	}
	input.ManagedSignatures.ScopedExclusions = dropUnhonoredExclusions(input.ManagedSignatures.ScopedExclusions)
	return a.normalizePolicy(ctx, tx, input, frozen)
}

// storedPolicyRuleSnapshots indexes the rule snapshots a stored policy
// carries in its groups and community selections, enabled or not. The stored
// side of a tighten-only comparison resolves its rules only from here, so
// refresh input cannot change how the stored policy reads.
func storedPolicyRuleSnapshots(s policySpec) map[int64]policyRule {
	snapshots := map[int64]policyRule{}
	for _, group := range storedPolicyGroups(s) {
		for _, rule := range group.Rules {
			snapshots[rule.RuleID] = rule
		}
	}
	return snapshots
}

// dropUnhonoredExclusions removes scoped exclusions whose expiry has
// passed. The engine stops honoring an exclusion at that moment (see
// applySignatureExceptions), so the canonical prior treats its scope as
// unexcluded: a save may drop the entry freely, and a save that re-adds
// the scope is adding a new exclusion under the added-exclusion rules.
func dropUnhonoredExclusions(values []signatureException) []signatureException {
	now := time.Now()
	kept := make([]signatureException, 0, len(values))
	for _, v := range values {
		if v.ExpiresAt != nil && !now.Before(*v.ExpiresAt) {
			continue
		}
		kept = append(kept, v)
	}
	return kept
}

// tightenPolicyCheck carries one policy save through the tighten-only
// classifier: which policy, for whom, under which caps, and the prior and
// next state of the spec and assignments.
type tightenPolicyCheck struct {
	policyID    int64
	actor       string
	caps        agentCaps
	prior, next policySpec
	assignments []policyAssignment
}
