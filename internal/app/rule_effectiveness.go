package app

import (
	"context"
	"fmt"
	"strings"
)

// Rule effectiveness values. Scope says how much of the application's traffic a
// rule is applied to (all clients, some clients or none), and Source names the
// mechanism that applies it.
const (
	ruleScopeAll  = "all"
	ruleScopeSome = "some"
	ruleScopeNone = "none"

	ruleSourceStandalone = "standalone_rule"
	ruleSourcePolicy     = "assigned_policy"
	ruleSourceEmergency  = "emergency_rule"
	ruleSourceMixed      = "mixed"

	ruleReasonAssigned     = "assigned_policy"
	ruleReasonPolicyOff    = "policy_mode_off"
	ruleReasonScoped       = "scoped_policy"
	ruleReasonNotActivated = "not_activated"
)

// ruleEffectPolicy is one policy assigned to a rule's application, with the
// client scope the assignment covers (SourceCIDRs empty means the default
// scope, all other clients). UsesRule reports whether the policy's native
// groups select this rule.
type ruleEffectPolicy struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Mode        string   `json:"mode"`
	SourceCIDRs []string `json:"source_cidrs"`
	UsesRule    bool     `json:"uses_rule"`
}

// ruleEffectiveness is the server's verdict for one rule: whether it is
// applied to its application's traffic, for which clients, through which
// mechanism and, when a policy replaces it, why.
type ruleEffectiveness struct {
	Effective bool               `json:"effective"`
	Scope     string             `json:"effective_scope"`
	Source    string             `json:"effective_source"`
	Reason    string             `json:"effective_reason"`
	Policies  []ruleEffectPolicy `json:"effective_policies"`
}

// ruleEffectAssignment is one policy assignment of an application: its client
// scope, the policy's mode and the native rules its groups select.
type ruleEffectAssignment struct {
	policyID int64
	name     string
	mode     string
	cidrs    []string
	ruleIDs  map[int64]bool
}

type ruleEffectScope struct {
	cidrs   []string
	members []ruleEffectAssignment
}

// ruleEffectSite holds the policy assignments and active emergency rules one
// application contributes to the verdicts of all its rules.
type ruleEffectSite struct {
	scopes     []ruleEffectScope
	hasDefault bool
	emergency  map[int64]bool
}

// ruleEffectAssignmentsSQL reads every assignment with the native rule ids its
// policy groups select. Community catalogue entries carry feed provenance and
// are skipped: their ids are not native rule ids.
const ruleEffectAssignmentsSQL = `SELECT b.site_id,b.source_cidrs,p.id,coalesce(p.spec->>'name',''),coalesce(p.spec->>'mode',''),
	coalesce((SELECT array_agg(DISTINCT (r->>'rule_id')::bigint)
		FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p.spec->'groups')='array' THEN p.spec->'groups' ELSE '[]'::jsonb END) g
		CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(g->'rules')='array' THEN g->'rules' ELSE '[]'::jsonb END) r
		WHERE r->>'rule_id' IS NOT NULL AND (r->>'feed') IS NULL),'{}'::bigint[]) AS rule_ids
	FROM policy_assignments b JOIN policies p ON p.id=b.policy_id
	WHERE ($1::bigint[] IS NULL OR b.site_id=ANY($1))
	ORDER BY b.site_id,b.priority,p.id`

const ruleEffectEmergenciesSQL = `SELECT site_id,rule_id FROM emergency_rules
	WHERE cancelled_at IS NULL AND (permanent OR expires_at>now()) AND ($1::bigint[] IS NULL OR site_id=ANY($1))`

// loadRuleEffectiveness reads the policy assignments and active emergency
// attachments of the selected applications. A nil scope loads every
// application.
func loadRuleEffectiveness(ctx context.Context, q sqlQuerier, scope []int64) (map[int64]*ruleEffectSite, error) {
	sites := map[int64]*ruleEffectSite{}
	if e := readRuleEffectAssignments(ctx, q, scope, sites); e != nil {
		return nil, e
	}
	if e := readRuleEffectEmergencies(ctx, q, scope, sites); e != nil {
		return nil, e
	}
	return sites, nil
}

func readRuleEffectAssignments(ctx context.Context, q sqlQuerier, scope []int64, sites map[int64]*ruleEffectSite) error {
	rows, e := q.Query(ctx, ruleEffectAssignmentsSQL, scope)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var siteID int64
		var cidrs []string
		var assignment ruleEffectAssignment
		var ruleIDs []int64
		if e = rows.Scan(&siteID, &cidrs, &assignment.policyID, &assignment.name, &assignment.mode, &ruleIDs); e != nil {
			return e
		}
		assignment.cidrs = nonNilStrings(cidrs)
		assignment.ruleIDs = intSet(ruleIDs)
		addRuleEffectAssignment(sites, siteID, assignment)
	}
	return rows.Err()
}

func readRuleEffectEmergencies(ctx context.Context, q sqlQuerier, scope []int64, sites map[int64]*ruleEffectSite) error {
	rows, e := q.Query(ctx, ruleEffectEmergenciesSQL, scope)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var siteID, ruleID int64
		if e = rows.Scan(&siteID, &ruleID); e != nil {
			return e
		}
		site := ruleEffectSiteFor(sites, siteID)
		site.emergency[ruleID] = true
	}
	return rows.Err()
}

func ruleEffectSiteFor(sites map[int64]*ruleEffectSite, siteID int64) *ruleEffectSite {
	site := sites[siteID]
	if site == nil {
		site = &ruleEffectSite{emergency: map[int64]bool{}}
		sites[siteID] = site
	}
	return site
}

func addRuleEffectAssignment(sites map[int64]*ruleEffectSite, siteID int64, assignment ruleEffectAssignment) {
	site := ruleEffectSiteFor(sites, siteID)
	if len(assignment.cidrs) == 0 {
		site.hasDefault = true
	}
	key := scopeKey(assignment.cidrs)
	for n := range site.scopes {
		if scopeKey(site.scopes[n].cidrs) == key {
			site.scopes[n].members = append(site.scopes[n].members, assignment)
			return
		}
	}
	site.scopes = append(site.scopes, ruleEffectScope{cidrs: assignment.cidrs, members: []ruleEffectAssignment{assignment}})
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func intSet(values []int64) map[int64]bool {
	set := make(map[int64]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}

// verdict answers whether ruleID is applied to the application's traffic. A
// nil site means the application has no policy assignment.
func (s *ruleEffectSite) verdict(ruleID int64, status string) ruleEffectiveness {
	if s == nil {
		return standaloneEffect(status, []ruleEffectPolicy{})
	}
	policies := s.policyViews(ruleID)
	if s.emergency[ruleID] {
		return ruleEffectiveness{Effective: true, Scope: ruleScopeAll, Source: ruleSourceEmergency, Policies: policies}
	}
	if len(s.scopes) == 0 {
		return standaloneEffect(status, policies)
	}
	return s.policyEffect(ruleID, status, policies)
}

// ruleListActive reports whether a rule's own activation is live; draft,
// disabled and expired rules are not.
func ruleListActive(status string) bool {
	return status != "draft" && status != "disabled" && status != "expired"
}

// standaloneEffect is the verdict when no policy is assigned: activation is
// the only way the rule reaches traffic.
func standaloneEffect(status string, policies []ruleEffectPolicy) ruleEffectiveness {
	out := ruleEffectiveness{Effective: ruleListActive(status), Scope: ruleScopeAll, Source: ruleSourceStandalone, Policies: policies}
	if !out.Effective {
		out.Scope, out.Reason = ruleScopeNone, ruleReasonNotActivated
	}
	return out
}

// policyEffect combines the effect of the assigned policy scopes with an
// active standalone activation for clients no policy scope covers.
func (s *ruleEffectSite) policyEffect(ruleID int64, status string, policies []ruleEffectPolicy) ruleEffectiveness {
	active := ruleListActive(status)
	applied := s.appliedScopes(ruleID)
	if applied == len(s.scopes) && (s.hasDefault || active) {
		source := ruleSourcePolicy
		if !s.hasDefault {
			source = ruleSourceMixed
		}
		return ruleEffectiveness{Effective: true, Scope: ruleScopeAll, Source: source, Policies: policies}
	}
	if applied > 0 || (!s.hasDefault && active) {
		return ruleEffectiveness{Effective: true, Scope: ruleScopeSome, Source: s.partialSource(applied, status), Reason: ruleReasonScoped, Policies: policies}
	}
	reason := ruleReasonAssigned
	if s.selectsOff(ruleID) {
		reason = ruleReasonPolicyOff
	}
	return ruleEffectiveness{Effective: false, Scope: ruleScopeNone, Source: ruleSourcePolicy, Reason: reason, Policies: policies}
}

// partialSource names where the clients that do receive the rule get it from.
func (s *ruleEffectSite) partialSource(applied int, status string) string {
	switch {
	case applied == 0:
		return ruleSourceStandalone
	case s.hasDefault:
		return ruleSourcePolicy
	case ruleListActive(status):
		return ruleSourceMixed
	default:
		return ruleSourcePolicy
	}
}

// appliedScopes counts the client scopes whose assigned policies evaluate the
// rule. A policy in Off mode skips its rules; a policy that does not select
// the rule never applies it.
func (s *ruleEffectSite) appliedScopes(ruleID int64) int {
	count := 0
	for n := range s.scopes {
		if scopeAppliesRule(s.scopes[n], ruleID) {
			count++
		}
	}
	return count
}

func scopeAppliesRule(scope ruleEffectScope, ruleID int64) bool {
	for _, member := range scope.members {
		if member.mode != "off" && member.ruleIDs[ruleID] {
			return true
		}
	}
	return false
}

func (s *ruleEffectSite) selectsOff(ruleID int64) bool {
	for _, scope := range s.scopes {
		for _, member := range scope.members {
			if member.mode == "off" && member.ruleIDs[ruleID] {
				return true
			}
		}
	}
	return false
}

func (s *ruleEffectSite) policyViews(ruleID int64) []ruleEffectPolicy {
	out := []ruleEffectPolicy{}
	for _, scope := range s.scopes {
		for _, member := range scope.members {
			out = append(out, ruleEffectPolicy{ID: member.policyID, Name: member.name, Mode: member.mode, SourceCIDRs: append([]string{}, member.cidrs...), UsesRule: member.ruleIDs[ruleID]})
		}
	}
	return out
}

// ruleEffectMessage is the activation answer's explanation of the rule's
// effectiveness; it is empty when standalone activation applies to every
// client and no policy caveat exists.
func ruleEffectMessage(v ruleEffectiveness) string {
	names := rulePolicyNames(v.Policies)
	if v.Effective && v.Scope == ruleScopeAll {
		return ruleEffectInUseMessage(v.Source, names)
	}
	return ruleEffectUnusedMessage(v, names)
}

// ruleEffectInUseMessage explains a rule that is already in force for every
// client, so standalone activation cannot change it.
func ruleEffectInUseMessage(source, names string) string {
	switch source {
	case ruleSourcePolicy:
		return fmt.Sprintf("The rule is in use through the policy %s; activating it standalone does not change that policy's frozen copy. Edit the policy to change its action.", names)
	case ruleSourceMixed:
		return fmt.Sprintf("The rule is in use through the policy %s and standalone activation; edit the policy to change its frozen copy.", names)
	}
	return ""
}

// ruleEffectUnusedMessage explains why standalone activation does not reach
// every client and what the operator or agent can do instead.
func ruleEffectUnusedMessage(v ruleEffectiveness, names string) string {
	switch v.Reason {
	case ruleReasonPolicyOff:
		return fmt.Sprintf("Not in use: the policy %s selects this rule but is set to Off. Set the policy to Observe or Block, or attach the rule as an emergency rule.", names)
	case ruleReasonScoped:
		return fmt.Sprintf("Not in use for every client: the assigned policy %s replaces standalone rule activation for part of its traffic. Add the rule to the policy or attach it as an emergency rule to apply it to every client.", names)
	}
	if v.Effective {
		return ""
	}
	return fmt.Sprintf("Not in use: the application uses the policy %s, which replaces standalone rule activation, so this rule is not applied to its traffic. Add the rule to the policy or attach it as an emergency rule instead.", names)
}

// rulePolicyNames names the policies that do not apply the rule, falling back
// to every assigned policy when none is involved.
func rulePolicyNames(policies []ruleEffectPolicy) string {
	names := []string{}
	for _, policy := range policies {
		if !policy.UsesRule || policy.Mode == "off" {
			names = append(names, rulePolicyLabel(policy))
		}
	}
	if len(names) == 0 {
		for _, policy := range policies {
			names = append(names, rulePolicyLabel(policy))
		}
	}
	if len(names) == 0 {
		return "assigned"
	}
	return joinPolicyNames(names)
}

// rulePolicyLabel names a policy with its mode, unless its name already ends
// with that mode (the built-in Observe baseline is named that way).
func rulePolicyLabel(policy ruleEffectPolicy) string {
	suffix := " (" + policyModeName(policy.Mode) + ")"
	if strings.HasSuffix(policy.Name, suffix) {
		return policy.Name
	}
	return policy.Name + suffix
}

func policyModeName(mode string) string {
	switch mode {
	case "block":
		return "Block"
	case "observe":
		return "Observe"
	case "off":
		return "Off"
	}
	return mode
}

func joinPolicyNames(names []string) string {
	switch len(names) {
	case 1:
		return names[0]
	case 2:
		return names[0] + " and " + names[1]
	}
	return names[0] + ", " + names[1] + fmt.Sprintf(" and %d more", len(names)-2)
}
