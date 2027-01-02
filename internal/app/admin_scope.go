package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
)

// Per-application administrator authority scoping (#142).
//
// An administrator record carries an application scope — the JSON value
// "all" (the default every existing administrator keeps) or an array of
// application ids. The scope is loaded with the session in wrap() and
// enforced there, beside the role check and before any handler runs, so no
// route registration can bypass it:
//
//   - requests that name applications (path ids, rule/policy/feed/log ids,
//     request bodies, site_id query filters) are allowed only when every
//     named application is inside the scope;
//   - workspace-wide authorities and unfiltered collection reads are denied,
//     because they cross every application boundary;
//   - self-service (password, MFA, sessions, status) stays available to
//     every administrator;
//   - anything unrecognized fails closed.
//
// Agent-key invocations are not administrator sessions; they carry no
// application scope and keep their own scope model in agentAccess.

// adminSelfRoutes carry no application data: an administrator can always
// manage their own credentials, sessions and see workspace health.
var adminSelfRoutes = map[string]bool{
	"GET /api/me": true, "GET /api/status": true, "GET /api/metrics": true,
	"POST /api/logout": true, "POST /api/password": true,
	"POST /api/mfa/enroll": true, "POST /api/mfa/confirm": true, "POST /api/mfa/disable": true,
	"GET /api/sessions": true, "DELETE /api/sessions": true, "DELETE /api/sessions/{id}": true,
}

// adminPathSiteRoutes take an application id directly in the path.
var adminPathSiteRoutes = map[string]bool{
	"PUT /api/sites/{id}": true, "DELETE /api/sites/{id}": true,
	"POST /api/sites/{id}/protection/fix": true,
	"GET /api/sites/{id}/protection/fix":  true,
	"POST /api/sites/{id}/recovery/waive": true,
	"PUT /api/protection-settings/{id}":   true, "PUT /api/traffic-settings/{id}": true,
	"GET /api/application-access/{id}": true, "PUT /api/application-access/{id}": true,
	"POST /api/application-access/{id}/revoke": true,
	"GET /api/application-declarations/{id}":   true, "PUT /api/application-declarations/{id}": true,
	"GET /api/sites/{id}/api-contract":            true,
	"POST /api/sites/{id}/api-contract":           true,
	"GET /api/sites/{id}/api-contract/endpoints":  true,
	"GET /api/sites/{id}/api-contract/summary":    true,
	"GET /api/sites/{id}/api-contract/violations": true,
	"GET /api/sites/{id}/api-contract/undeclared": true,
	"GET /api/live-traffic/applications/{id}":     true,

	"GET /api/sites/{id}/api-contract/enforcement": true,
	"PUT /api/sites/{id}/api-contract/enforcement": true,
}

// adminObjectSiteRoutes resolve their path id to the applications an object
// belongs to; the SQL takes one $1 id parameter and returns the owning site
// ids. A missing object yields no rows, which fails closed for a scoped
// administrator (and 404s for everyone else).
var adminObjectSiteRoutes = map[string]string{
	"PUT /api/rules/{id}":                                       "SELECT site_id FROM rules WHERE id=$1",
	"DELETE /api/rules/{id}":                                    "SELECT site_id FROM rules WHERE id=$1",
	"GET /api/rules/{id}/history":                               "SELECT site_id FROM rules WHERE id=$1",
	"POST /api/rules/{id}/activate":                             "SELECT site_id FROM rules WHERE id=$1",
	"POST /api/rules/{id}/disable":                              "SELECT site_id FROM rules WHERE id=$1",
	"POST /api/rules/{id}/rollback":                             "SELECT site_id FROM rules WHERE id=$1",
	"PUT /api/policies/{id}":                                    "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"GET /api/policies/{id}/canary":                             "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/canary":                            "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/canary/promote":                    "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/canary/cancel":                     "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/edits":                             "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/duplicate":                         "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"GET /api/policies/{id}/rule-set-update":                    "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/rule-set/switch":                   "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/rule-set/rollback":                 "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"GET /api/policies/{id}/rule-set-watch":                     "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"PUT /api/policies/{id}/rule-set-watch":                     "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/client-risk-zero-weights/keep-off": "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"DELETE /api/policies/{id}":                                 "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"GET /api/policies/{id}/history":                            "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"GET /api/policies/{id}":                                    "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"POST /api/policies/{id}/rollback":                          "SELECT site_id FROM policy_assignments WHERE policy_id=$1",
	"GET /api/rule-feeds/{id}/items":                            "SELECT site_id FROM rule_feeds WHERE id=$1",
	"POST /api/rule-feeds/{id}/import":                          "SELECT site_id FROM rule_feeds WHERE id=$1",
	"POST /api/rule-feeds/{id}/sync":                            "SELECT site_id FROM rule_feeds WHERE id=$1",
	"DELETE /api/rule-feeds/{id}":                               "SELECT site_id FROM rule_feeds WHERE id=$1",
	"GET /api/access-logs/{id}":                                 "SELECT site_id FROM access_logs WHERE id=$1",
	"POST /api/temporary-blocks/{id}/cancel":                    "SELECT site_id FROM temporary_blocks WHERE id=$1",
	"POST /api/attacker-group-actions/{id}/extend":              "SELECT site_id FROM attacker_group_action_sites WHERE action_id=$1",
	"POST /api/attacker-group-actions/{id}/end":                 "SELECT site_id FROM attacker_group_action_sites WHERE action_id=$1",
	"POST /api/attacker-group-actions/{id}/members":             "SELECT site_id FROM attacker_group_action_sites WHERE action_id=$1",
	"POST /api/attacker-group-actions/{id}/members/remove":      "SELECT site_id FROM attacker_group_action_sites WHERE action_id=$1",
	"POST /api/suggestions/{id}/dismiss":                        "SELECT site_id FROM suggestions WHERE id=$1",
	"POST /api/suggestions/{id}/done":                           "SELECT site_id FROM suggestions WHERE id=$1",
	"POST /api/emergency-rules/{id}/extend":                     "SELECT site_id FROM emergency_rules WHERE id=$1",
	"POST /api/emergency-rules/{id}/make-permanent":             "SELECT site_id FROM emergency_rules WHERE id=$1",
	"POST /api/emergency-rules/{id}/cancel":                     "SELECT site_id FROM emergency_rules WHERE id=$1",
	"DELETE /api/application-sessions/{id}":                     "SELECT site_id FROM application_sessions WHERE id=$1",
}

// adminBodySiteRoutes name applications in their JSON body. The body is
// decoded with the handler's own request type and the handler's own rules —
// one JSON object with unknown fields refused — under the same budget
// decode() enforces, and restored for the handler; a body that cannot be
// read or parsed fails closed. Policy updates resolve through their
// assignments in the object map above instead.
var adminBodySiteRoutes = map[string]bool{
	"POST /api/rules": true, "POST /api/rule-feeds": true, "POST /api/policies": true,
	"POST /api/protection-settings/batch":      true,
	"POST /api/temporary-blocks":               true,
	"POST /api/attacker-group-actions":         true,
	"POST /api/attacker-group-actions/preview": true,
	"POST /api/emergency-rules":                true,
	"POST /api/protection-check":               true,
	"POST /api/field-learning/drafts/accept":   true,
	"POST /api/field-learning/drafts/edit":     true,
	"POST /api/field-learning/drafts/reject":   true,
}

// adminQuerySiteRoutes filter a per-application collection by site_id; with
// the filter absent the read is workspace-wide, which a scoped
// administrator may not perform.
var adminQuerySiteRoutes = map[string]bool{
	"GET /api/access-logs": true, "GET /api/access-logs/export": true,
	"GET /api/traffic-events": true, "GET /api/dashboard": true, "GET /api/live-traffic": true,
	"GET /api/temporary-blocks": true, "GET /api/emergency-rules": true,
	"GET /api/field-learning": true, "GET /api/field-learning/drafts": true, "GET /api/field-learning/decisions": true, "GET /api/field-learning/drift": true,
}

// adminScopedReadRoutes are reads that apply the caller's application scope
// to every part themselves. A named site_id must still be inside the scope;
// an absent one reads the caller's own applications only.
var adminScopedReadRoutes = map[string]bool{
	"GET /api/attackers":              true,
	"GET /api/attacker-group-actions": true,
	"GET /api/live-traffic/summary":   true,
	"GET /api/changes":                true,
	"GET /api/posture":                true,
	"GET /api/suggestions":            true,
	"GET /api/protection-settings":    true,
}

// parseApplicationScope decodes an administrator's stored application scope.
// nil means "all applications". Any value that is not the string "all" or an
// array of positive ids yields an empty set, which denies everything except
// self-service: the column only ever holds validated values, so an
// unparseable one means the record was tampered with.
func parseApplicationScope(raw []byte) []int64 {
	var scope any
	if e := json.Unmarshal(raw, &scope); e != nil {
		return []int64{}
	}
	switch v := scope.(type) {
	case string:
		if v == "all" {
			return nil
		}
	case []any:
		out := make([]int64, 0, len(v))
		for _, item := range v {
			f, ok := item.(float64)
			if !ok || f < 1 || f != math.Trunc(f) {
				return []int64{}
			}
			out = append(out, int64(f))
		}
		return out
	}
	return []int64{}
}

// formatApplicationScope renders a parsed scope back to its stored JSON.
// A []int64 always marshals; the error is propagated rather than discarded
// so no caller can silently store a malformed scope.
func formatApplicationScope(scope []int64) (string, error) {
	if scope == nil {
		return `"all"`, nil
	}
	out, e := json.Marshal(scope)
	if e != nil {
		return "", fmt.Errorf("render application scope: %w", e)
	}
	return string(out), nil
}

// scopeCovers reports whether every target application is inside the scope.
func scopeCovers(scope, targets []int64) bool {
	for _, target := range targets {
		covered := false
		for _, s := range scope {
			if s == target {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// scopeSiteSet builds the membership set of an application scope for
// per-application reporting; nil means every application and yields nil.
func scopeSiteSet(scope []int64) map[int64]bool {
	if scope == nil {
		return nil
	}
	set := make(map[int64]bool, len(scope))
	for _, id := range scope {
		set[id] = true
	}
	return set
}

// adminScopeHooks are routes whose owning feature resolves the caller's
// application scope for a target it carries itself (for example a proposal's
// stored operation). The hook returns whether the request stays within the
// administrator's scope.
var adminScopeHooks = map[string]func(context.Context, *App, *http.Request, identity) bool{}

// authorizeAdminScope enforces an administrator's application scope for one
// request. Unscoped administrators (nil) always pass; agent invocations carry
// no scope. Every non-self route must resolve to in-scope applications.
func (a *App) authorizeAdminScope(ctx context.Context, r *http.Request, who identity) bool {
	if who.ApplicationScope == nil {
		return true
	}
	pattern := r.Pattern
	if adminSelfRoutes[pattern] {
		return true
	}
	if hook, ok := adminScopeHooks[pattern]; ok {
		return hook(ctx, a, r, who)
	}
	targets, ok := a.scopeTargets(ctx, r, pattern, who.ApplicationScope)
	return ok && scopeCovers(who.ApplicationScope, targets)
}

// scopeTargets resolves the applications a request touches. ok=false means
// the request is a workspace-wide authority, an unfiltered read, or one
// whose application targets cannot be resolved — all denied to a scoped
// administrator. scope is the caller's own application scope (nil means all
// applications) so all_applications resolves to what the caller may manage.
func (a *App) scopeTargets(ctx context.Context, r *http.Request, pattern string, scope []int64) ([]int64, bool) {
	if pattern == "POST /api/request-explanations" {
		return a.scopeExplainRequestTargets(ctx, r)
	}
	if pattern == "GET /api/action-report" {
		return a.actionReportScopeTargets(ctx, r)
	}
	if adminPathSiteRoutes[pattern] {
		return scopePathSiteTargets(r)
	}
	if query, isQuery := adminObjectSiteRoutes[pattern]; isQuery {
		return a.scopeObjectSiteTargets(ctx, r, pattern, query)
	}
	if adminBodySiteRoutes[pattern] {
		return scopeBodySiteTargets(r, pattern, scope)
	}
	if adminScopedReadRoutes[pattern] {
		if r.URL.Query().Get("site_id") == "" {
			return nil, true // the handler narrows every part to the caller's scope
		}
		return scopeQuerySiteTargets(r)
	}
	if adminQuerySiteRoutes[pattern] {
		return scopeQuerySiteTargets(r)
	}
	return nil, false // workspace-wide authority
}

// scopePathID parses a route's {id} path value; ids below 1 fail closed.
func scopePathID(r *http.Request) (int64, bool) {
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || id < 1 {
		return 0, false
	}
	return id, true
}

// scopePathSiteTargets resolves a route whose path id names the application
// directly.
func scopePathSiteTargets(r *http.Request) ([]int64, bool) {
	id, ok := scopePathID(r)
	if !ok {
		return nil, false
	}
	return []int64{id}, true
}

// scopeObjectSiteTargets resolves a route whose path id names an object
// owned by one or more applications.
func (a *App) scopeObjectSiteTargets(ctx context.Context, r *http.Request, pattern, query string) ([]int64, bool) {
	id, ok := scopePathID(r)
	if !ok {
		return nil, false
	}
	targets, ok := a.querySiteTargets(ctx, query, id)
	if !ok {
		return nil, false
	}
	switch pattern {
	case "PUT /api/policies/{id}":
		// A policy update replaces its assignments: the new set named in
		// the body is checked alongside the applications it touches.
		sites, ok := scopePolicyBodySites(r)
		if !ok {
			return nil, false
		}
		targets = append(targets, sites...)
	case "PUT /api/rules/{id}":
		// A rule update can move the rule: the application the body
		// names is checked alongside the one the rule belongs to.
		sites, ok := scopeRuleBodySite(r)
		if !ok {
			return nil, false
		}
		targets = append(targets, sites...)
	case "POST /api/rules/{id}/rollback":
		// A rollback restores the newest stored revision, which can name
		// another application: it is checked alongside the current one.
		sites, ok := a.querySiteTargets(ctx, "SELECT (spec->'scope'->>'site_id')::bigint FROM rule_revisions WHERE rule_id=$1 ORDER BY id DESC LIMIT 1", id)
		if !ok {
			return nil, false
		}
		targets = append(targets, sites...)
	}
	return targets, true
}

// querySiteTargets runs an ownership query and returns the site ids it
// lists. A missing object has no in-scope owner: fail closed for the
// scoped administrator (everyone else 404s in the handler).
func (a *App) querySiteTargets(ctx context.Context, query string, id int64) ([]int64, bool) {
	rows, e := a.db.Query(ctx, query, id)
	if e != nil {
		return nil, false
	}
	defer rows.Close()
	var targets []int64
	for rows.Next() {
		var site int64
		if e = rows.Scan(&site); e != nil {
			return nil, false
		}
		targets = append(targets, site)
	}
	if rows.Err() != nil || len(targets) == 0 {
		return nil, false
	}
	return targets, true
}

// scopeBodySiteTargets resolves the applications a creation body names. A
// body that cannot be read or parsed yields no site and fails closed.
func scopeBodySiteTargets(r *http.Request, pattern string, scope []int64) ([]int64, bool) {
	resolve, ok := scopeBodySiteResolvers[pattern]
	if !ok {
		return nil, false
	}
	return resolve(r, scope)
}

// scopeBodySiteResolvers maps each body-addressed creation route to the
// resolver that decodes its body with the handler's own request type and
// returns the applications it names.
var scopeBodySiteResolvers = map[string]func(*http.Request, []int64) ([]int64, bool){
	"POST /api/rules":                          func(r *http.Request, _ []int64) ([]int64, bool) { return scopeRuleBodySite(r) },
	"POST /api/rule-feeds":                     func(r *http.Request, _ []int64) ([]int64, bool) { return scopeFeedBodySite(r) },
	"POST /api/policies":                       func(r *http.Request, _ []int64) ([]int64, bool) { return scopePolicyBodyTargets(r) },
	"POST /api/protection-settings/batch":      scopeProtectionBatchBodySites,
	"POST /api/temporary-blocks":               scopeTemporaryBlockBodyTargets,
	"POST /api/attacker-group-actions":         scopeAttackerGroupCreateBodySites,
	"POST /api/attacker-group-actions/preview": scopeAttackerGroupPreviewBodySites,
	"POST /api/emergency-rules":                scopeEmergencyRuleBodySite,
	"POST /api/protection-check":               scopeProtectionCheckBodySite,
	"POST /api/field-learning/drafts/accept":   scopeFieldLearningAcceptBodySite,
	"POST /api/field-learning/drafts/edit":     scopeFieldLearningEditBodySite,
	"POST /api/field-learning/drafts/reject":   scopeFieldLearningRejectBodySite,
}

// scopePolicyBodyTargets requires a policy creation body to name at least one
// application.
func scopePolicyBodyTargets(r *http.Request) ([]int64, bool) {
	sites, ok := scopePolicyBodySites(r)
	if !ok || len(sites) == 0 {
		return nil, false
	}
	return sites, true
}

// scopeTemporaryBlockBodyTargets resolves a temporary-block creation body.
func scopeTemporaryBlockBodyTargets(r *http.Request, scope []int64) ([]int64, bool) {
	var input temporaryBlockInput
	if !scopeDecodeBody(r, &input) {
		return nil, false
	}
	return temporaryBlockScopeTargets(input, scope)
}

// scopeAttackerGroupCreateBodySites resolves the applications a group-action
// creation body names.
func scopeAttackerGroupCreateBodySites(r *http.Request, _ []int64) ([]int64, bool) {
	var input attackerGroupActionInput
	if !scopeDecodeBody(r, &input) || len(input.SiteIDs) == 0 {
		return nil, false
	}
	for _, id := range input.SiteIDs {
		if id < 1 {
			return nil, false
		}
	}
	return input.SiteIDs, true
}

// scopeAttackerGroupPreviewBodySites resolves the applications a group-action
// preview body names.
func scopeAttackerGroupPreviewBodySites(r *http.Request, _ []int64) ([]int64, bool) {
	var input attackerGroupPreviewInput
	if !scopeDecodeBody(r, &input) || len(input.SiteIDs) == 0 {
		return nil, false
	}
	for _, id := range input.SiteIDs {
		if id < 1 {
			return nil, false
		}
	}
	return input.SiteIDs, true
}

// scopeProtectionBatchBodySites resolves every application a batch protection
// settings change names; an empty or malformed list fails closed.
func scopeProtectionBatchBodySites(r *http.Request, _ []int64) ([]int64, bool) {
	var input protectionSettingsBatchRequest
	if !scopeDecodeBody(r, &input) || len(input.SiteIDs) == 0 {
		return nil, false
	}
	for _, id := range input.SiteIDs {
		if id < 1 {
			return nil, false
		}
	}
	return input.SiteIDs, true
}

// scopeEmergencyRuleBodySite resolves an emergency-rule creation body.
func scopeEmergencyRuleBodySite(r *http.Request, _ []int64) ([]int64, bool) {
	var input emergencyRuleInput
	if !scopeDecodeBody(r, &input) || input.SiteID < 1 {
		return nil, false
	}
	return []int64{input.SiteID}, true
}

// scopeProtectionCheckBodySite resolves the application a built-in protection
// check names; the check is read-only and evaluates that application only.
func scopeProtectionCheckBodySite(r *http.Request, _ []int64) ([]int64, bool) {
	var input protectionCheckInput
	if !scopeDecodeBody(r, &input) || input.SiteID < 1 {
		return nil, false
	}
	return []int64{input.SiteID}, true
}

// scopeFieldLearningAcceptBodySite resolves a field-learning draft acceptance.
func scopeFieldLearningAcceptBodySite(r *http.Request, _ []int64) ([]int64, bool) {
	var input fieldLearningAcceptInput
	if !scopeDecodeBody(r, &input) || input.SiteID < 1 {
		return nil, false
	}
	return []int64{input.SiteID}, true
}

// scopeFieldLearningEditBodySite resolves a field-learning draft edit.
func scopeFieldLearningEditBodySite(r *http.Request, _ []int64) ([]int64, bool) {
	var input fieldLearningEditInput
	if !scopeDecodeBody(r, &input) || input.SiteID < 1 {
		return nil, false
	}
	return []int64{input.SiteID}, true
}

// scopeFieldLearningRejectBodySite resolves a field-learning draft rejection.
func scopeFieldLearningRejectBodySite(r *http.Request, _ []int64) ([]int64, bool) {
	var input fieldLearningRejectInput
	if !scopeDecodeBody(r, &input) || input.SiteID < 1 {
		return nil, false
	}
	return []int64{input.SiteID}, true
}

// temporaryBlockScopeTargets resolves the applications a temporary-block body
// names for a scoped caller: an explicit site_id or site_ids list is returned
// for the scope check, and all_applications resolves to the caller's own
// application scope (never another application's). The per-block application
// cap is left to the handler so an over-long in-scope list gets its structured
// refusal.
func temporaryBlockScopeTargets(input temporaryBlockInput, scope []int64) ([]int64, bool) {
	if input.AllApplications {
		if len(scope) == 0 {
			return nil, false
		}
		return scope, true
	}
	if input.SiteID >= 1 && len(input.SiteIDs) == 0 {
		return []int64{input.SiteID}, true
	}
	if len(input.SiteIDs) > 0 && input.SiteID == 0 {
		for _, id := range input.SiteIDs {
			if id < 1 {
				return nil, false
			}
		}
		return input.SiteIDs, true
	}
	return nil, false
}

// scopeQuerySiteTargets resolves a collection read's site_id filter; with
// the filter absent the read is workspace-wide, which a scoped
// administrator may not perform.
func scopeQuerySiteTargets(r *http.Request) ([]int64, bool) {
	raw := r.URL.Query().Get("site_id")
	if raw == "" {
		return nil, false // unfiltered: workspace-wide read
	}
	id, e := strconv.ParseInt(raw, 10, 64)
	if e != nil || id < 1 {
		return nil, false
	}
	return []int64{id}, true
}

// scopeDecodeBody reads the request body under the same budget decode()
// enforces, decodes it with the handler's own rules — a single JSON object
// with unknown fields refused — into the handler's own request type, and
// restores the body for the handler. Reading the body exactly as the
// handler does keeps the authorized application and the stored one the
// same; a body that cannot be read or parsed fails closed.
func scopeDecodeBody(r *http.Request, v any) bool {
	body, ok := peekBody(r)
	if !ok {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return false
	}
	return d.Decode(new(any)) == io.EOF
}

// scopeRuleBodySite resolves the application a rule body names, decoding
// the handler's own request type so the check and the handler read the
// same application.
func scopeRuleBodySite(r *http.Request) ([]int64, bool) {
	var spec RuleSpec
	if !scopeDecodeBody(r, &spec) || spec.Scope.SiteID < 1 {
		return nil, false
	}
	return []int64{spec.Scope.SiteID}, true
}

// scopeFeedBodySite resolves the application a feed body names; an absent
// id names the whole workspace, which a scoped caller may not write.
func scopeFeedBodySite(r *http.Request) ([]int64, bool) {
	var body feedCreateInput
	if !scopeDecodeBody(r, &body) || body.SiteID < 1 {
		return nil, false
	}
	return []int64{body.SiteID}, true
}

// scopePolicyBodySites resolves the applications a policy body names,
// decoding the handler's own request type. ok=false means the body cannot
// be read as a policy request; an empty assignment set names none. An inline
// rule change (rule_updates) names the application its new specification
// carries: the handler refuses any other application, so the declared one is
// the only application the save can touch.
func scopePolicyBodySites(r *http.Request) ([]int64, bool) {
	var input policyInput
	if !scopeDecodeBody(r, &input) {
		return nil, false
	}
	var sites []int64
	for _, assignment := range input.Applications {
		if assignment.SiteID < 1 {
			return nil, false
		}
		sites = append(sites, assignment.SiteID)
	}
	for _, update := range input.RuleUpdates {
		if update.Spec.Scope.SiteID < 1 {
			return nil, false
		}
		sites = append(sites, update.Spec.Scope.SiteID)
	}
	return sites, true
}

// peekBody reads the request body up to the same budget decode() enforces
// and restores it for the handler. Bodies that cannot be read or exceed the
// budget yield ok=false so the caller fails closed.
func peekBody(r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.ContentLength == 0 {
		return nil, false
	}
	body, e := io.ReadAll(io.LimitReader(r.Body, (2<<20)+1))
	r.Body = io.NopCloser(bytes.NewReader(body))
	if e != nil || len(body) > 2<<20 {
		return nil, false
	}
	return body, true
}

// validateApplicationScope checks a caller-supplied scope against the
// applications that exist and returns it deduplicated, in input order. nil
// means "all"; absent and null both select it. Every other shape is a 400.
func (a *App) validateApplicationScope(ctx context.Context, raw json.RawMessage) ([]int64, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var scope any
	if e := json.Unmarshal(raw, &scope); e != nil {
		return nil, invalid(`application_scope must be "all" or an array of application ids`)
	}
	switch v := scope.(type) {
	case string:
		if v == "all" {
			return nil, nil
		}
	case []any:
		ids, e := parseScopeIDs(v)
		if e != nil {
			return nil, e
		}
		if e := a.requireExistingApplications(ctx, ids); e != nil {
			return nil, e
		}
		return ids, nil
	}
	return nil, invalid(`application_scope must be "all" or an array of application ids`)
}

// parseScopeIDs validates scope entries as application ids and returns
// them deduplicated, in input order.
func parseScopeIDs(v []any) ([]int64, error) {
	if len(v) == 0 || len(v) > 100 {
		return nil, invalid("application_scope must name between 1 and 100 applications")
	}
	out := make([]int64, 0, len(v))
	seen := map[int64]bool{}
	for _, item := range v {
		f, ok := item.(float64)
		if !ok || f < 1 || f != math.Trunc(f) {
			return nil, invalid("application_scope entries must be application ids")
		}
		id := int64(f)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

// requireExistingApplications rejects ids that name no application.
func (a *App) requireExistingApplications(ctx context.Context, ids []int64) error {
	for _, id := range ids {
		var exists bool
		if e := a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", id).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			return invalid("application_scope references an unknown application")
		}
	}
	return nil
}

// storedScope renders a validated scope for storage.
func storedScope(scope []int64) (string, error) {
	if scope == nil {
		return `"all"`, nil
	}
	return formatApplicationScope(scope)
}
