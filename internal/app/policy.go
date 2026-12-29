package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type policyRule struct {
	Feed   *policyFeedRule `json:"feed,omitempty"`
	RuleID int64           `json:"rule_id"`
	Spec   RuleSpec        `json:"spec"`
}
type policyGroup struct {
	Name       string       `json:"name"`
	PathPrefix string       `json:"path_prefix"`
	Methods    []string     `json:"methods"`
	Rules      []policyRule `json:"rules"`
}
type policySpec struct {
	ConnectionLimits      *connectionLimitSettings `json:"connection_limits,omitempty"`
	Websocket             *websocketSettings       `json:"websocket,omitempty"`
	Community             *policyCommunity         `json:"community_mitigations,omitempty"`
	ClientRisk            *clientRiskSettings      `json:"client_risk,omitempty"`
	FieldLearning         *fieldLearningSettings   `json:"field_learning,omitempty"`
	BotIntelligence       *botIntelligenceSettings `json:"bot_intelligence,omitempty"`
	Deception             *deceptionSettings       `json:"deception,omitempty"`
	DeceptionActions      *deceptionActionSettings `json:"deception_actions,omitempty"`
	BotChallenge          botChallengeSettings     `json:"bot_challenge"`
	NetworkAccess         networkAccessSettings    `json:"network_access"`
	ManagedSignatures     managedSignatureOptions  `json:"managed_signatures"`
	EndpointRates         []endpointRateRule       `json:"endpoint_rates,omitempty"`
	Name                  string                   `json:"name"`
	Description           string                   `json:"description"`
	Mode                  string                   `json:"mode"`
	FloodEnabled          bool                     `json:"flood_enabled"`
	BotEnabled            bool                     `json:"bot_enabled"`
	BlockEmptyUA          bool                     `json:"block_empty_user_agent"`
	RequestsPerSecond     int                      `json:"requests_per_second"`
	Burst                 int                      `json:"burst"`
	SiteRequestsPerSecond int                      `json:"site_requests_per_second"`
	SiteBurst             int                      `json:"site_burst"`
	Groups                []policyGroup            `json:"groups"`
}
type policyGroupInput struct {
	Name       string   `json:"name"`
	PathPrefix string   `json:"path_prefix"`
	Methods    []string `json:"methods"`
	RuleIDs    []int64  `json:"rule_ids"`
	// Rules accepts the read view's expanded `rules` array verbatim so a
	// GET spec round-trips: rule_ids are derived from its rule_id entries
	// when rule_ids itself is not supplied. Entry contents beyond rule_id
	// are read-only echo; snapshots are re-resolved from the library.
	Rules []policyRule `json:"rules,omitempty"`
}
type policySpecInput struct {
	ConnectionLimits      *connectionLimitSettings `json:"connection_limits,omitempty"`
	Websocket             *websocketSettings       `json:"websocket,omitempty"`
	Community             *policyCommunityInput    `json:"community_mitigations,omitempty"`
	ClientRisk            *clientRiskSettings      `json:"client_risk,omitempty"`
	FieldLearning         *fieldLearningSettings   `json:"field_learning,omitempty"`
	BotIntelligence       *botIntelligenceSettings `json:"bot_intelligence,omitempty"`
	Deception             *deceptionSettingsInput  `json:"deception,omitempty"`
	DeceptionActions      *deceptionActionSettings `json:"deception_actions,omitempty"`
	BotChallenge          botChallengeSettings     `json:"bot_challenge"`
	NetworkAccess         networkAccessSettings    `json:"network_access"`
	ManagedSignatures     managedSignatureOptions  `json:"managed_signatures"`
	EndpointRates         []endpointRateRuleInput  `json:"endpoint_rates,omitempty"`
	Name                  string                   `json:"name"`
	Description           string                   `json:"description"`
	Mode                  string                   `json:"mode"`
	FloodEnabled          bool                     `json:"flood_enabled"`
	BotEnabled            bool                     `json:"bot_enabled"`
	BlockEmptyUA          bool                     `json:"block_empty_user_agent"`
	RequestsPerSecond     int                      `json:"requests_per_second"`
	Burst                 int                      `json:"burst"`
	SiteRequestsPerSecond int                      `json:"site_requests_per_second"`
	SiteBurst             int                      `json:"site_burst"`
	Groups                []policyGroupInput       `json:"groups"`
}
type policyAssignment struct {
	SiteID      int64    `json:"site_id"`
	SourceCIDRs []string `json:"source_cidrs"`
	Priority    int      `json:"priority"`
}
type policyInput struct {
	Spec           policySpecInput    `json:"spec"`
	Applications   []policyAssignment `json:"applications"`
	Revision       int64              `json:"revision"`
	RefreshRules   bool               `json:"refresh_rules"`
	RefreshRuleIDs []int64            `json:"refresh_rule_ids,omitempty"`
	RuleUpdates    []policyRuleUpdate `json:"rule_updates,omitempty"`
}

// policyRuleUpdate is one rule-library change carried inline in a policy save
// (#555). The save stores the new rule specification and refreshes the
// policy's snapshot of that rule in the same transaction, so editing a rule
// and publishing it into a policy is one candidate, one transaction and one
// simulation receipt. The save must also refresh the rule (refresh_rule_ids
// naming it or refresh_rules:true) and select it in a rule group.
type policyRuleUpdate struct {
	RuleID int64    `json:"rule_id"`
	Spec   RuleSpec `json:"spec"`
}
type policyView struct {
	ID           int64              `json:"id"`
	Revision     int64              `json:"revision"`
	Spec         policySpec         `json:"spec"`
	Applications []policyAssignment `json:"applications"`
}
type compiledPolicyBinding struct {
	ManagedOptions managedSignatureOptions
	// ManagedKey/ManagedSet name the shared engine this binding resolves at
	// request time (issue #236): the engine compiles on first use through the
	// replica's engine cache and is shared by every policy whose options
	// carry the same key. ManagedSet points into the snapshot's set map.
	ManagedKey string
	ManagedSet *signatureSet
	// DeceptionActions carries the policy's validated deception action
	// settings and, once wireDeceptionActions has run, the divert proxy
	// built from the site's forwarding machinery. Nil when the policy
	// configures no deception actions.
	DeceptionActions *compiledDeceptionActions
	// canaries is the binding's canary hash set: SHA-256 of each minted
	// canonical value to the credential it names. Nil when the scope's
	// policies carry none, which skips the stage entirely.
	canaries map[[32]byte]canaryRef
	// Contributors lists every policy stacked in this binding's scope, in
	// composition order; ID, Revision and Name mirror the lead (first)
	// contributor. Single-policy scopes carry one contributor.
	Contributors []composedPolicyRef
	ID, Revision int64
	Name         string
	Priority     int
	CIDRs        []netip.Prefix
	Rules        []compiledRule
	Protection   *protectionPolicy
}

func selectPolicy(bindings []compiledPolicyBinding, ip netip.Addr, reliable bool) *compiledPolicyBinding {
	for n := range bindings {
		b := &bindings[n]
		if len(b.CIDRs) == 0 || (reliable && matchesCIDRs(b.CIDRs, ip)) {
			return b
		}
	}
	return nil
}
func policyProtection(base *protectionPolicy, s policySpec, id int64) (*protectionPolicy, error) {
	p := defaultProtection()
	if base != nil {
		p = base.ProtectionSettings
	}
	p.Mode = "off"
	p.BotMode = "off"
	if s.FloodEnabled {
		p.Mode = s.Mode
	}
	if s.BotEnabled {
		p.BotMode = s.Mode
	}
	p.RequestsPerSecond = s.RequestsPerSecond
	p.Burst = s.Burst
	p.SiteRequestsPerSecond = s.SiteRequestsPerSecond
	p.SiteBurst = s.SiteBurst
	p.BlockEmptyUA = s.BlockEmptyUA
	p.BotChallenge = s.BotChallenge
	p.ClientRisk = s.ClientRisk
	// Field learning (#326, stage 1): the policy spec carries the option, so
	// it overrides the site-protection base like every other overlaid field.
	p.FieldLearning = s.FieldLearning
	p.BotIntelligence = s.BotIntelligence
	compiled, e := compileProtection(p)
	if e == nil {
		compiled.websocket, e = compileWebsocket(s.Websocket, s.Mode)
		if e != nil {
			return nil, e
		}
		compiled.connectionLimits, e = normalizeConnectionLimits(s.ConnectionLimits)
		if e != nil {
			return nil, e
		}
		compiled.connectionMode = s.Mode
		compiled.budgetScope = id
		compiled.network, e = compileNetworkAccess(s.NetworkAccess, s.Mode)
		if e != nil {
			return nil, e
		}
		compiled.endpoints, e = compileEndpointRates(s.EndpointRates)
		if e == nil {
			compiled.traps, compiled.decoy, compiled.robots, e = compileDeception(s.Deception)
		}
	}
	return compiled, e
}
func policyRuleCount(s policySpec) int {
	count := 0
	grouped := map[int64]bool{}
	for _, g := range s.Groups {
		count += len(g.Rules)
		for _, r := range g.Rules {
			if r.Feed != nil {
				grouped[r.RuleID] = true
			}
		}
	}
	if s.Community != nil {
		for _, r := range s.Community.Rules {
			if !grouped[r.RuleID] {
				count++
			}
		}
	}
	return count
}
func validatePolicySpec(s policySpec) error {
	if s.Community != nil {
		if _, e := normalizeCommunityUpdateMode(s.Community.UpdateMode); e != nil {
			return e
		}
		if _, e := normalizeCommunityMode(s.Community.Mode); e != nil {
			return e
		}
		if _, e := normalizeCommunitySelection(s.Community.Selection); e != nil {
			return e
		}
		if s.Community.Enabled && len(s.Community.Rules) == 0 {
			return refused("select at least one community mitigation", refusalProblem{Code: codeMissingField, Field: "spec.community_mitigations.rule_ids", Hint: "select at least one community mitigation id or disable community mitigations"})
		}
		for n, r := range s.Community.Rules {
			if r.Feed == nil {
				return refused("community selections require catalogue provenance", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("spec.community_mitigations.rule_ids[%d]", n), Received: r.RuleID, Hint: "select ids from the community rule catalogue instead of sending rule entries"})
			}
		}
	}
	if _, e := normalizeManagedSignatures(s.ManagedSignatures); e != nil {
		return e
	}
	if problems := policyIdentityProblems(s); len(problems) > 0 {
		return refused("provide a policy name of 1–120 bytes and description up to 2000 bytes", problems...)
	}
	if s.Mode != "off" && s.Mode != "observe" && s.Mode != "block" {
		return refused("policy mode must be off, observe or block", refusalProblem{Code: codeInvalidValue, Field: "spec.mode", Received: s.Mode, Allowed: []string{"off", "observe", "block"}, Hint: "set spec.mode to off, observe or block"})
	}
	if e := validateDeceptionActionPolicy(s.DeceptionActions, storedPolicyGroups(s)); e != nil {
		return e
	}
	if _, e := policyProtection(nil, s, 0); e != nil {
		return e
	}
	if problems := policyGroupBudgetProblems(s); len(problems) > 0 {
		return refused("at most 10 groups and 100 rules per policy", problems...)
	}
	names := map[string]bool{}
	for index, g := range storedPolicyGroups(s) {
		// Group names are copied into every matching RuleResult.Group inside the
		// traffic_evidence jsonb, so a saved NUL fails evidence writes at runtime
		// (SQLSTATE 22P05) rather than being rejected here.
		prefix := fmt.Sprintf("spec.groups[%d]", index)
		if containsNUL(g.Name) {
			return refused("policy group names must not contain NUL bytes", refusalProblem{Code: codeInvalidValue, Field: prefix + ".name", Hint: "remove NUL bytes from the group name"})
		}
		if strings.TrimSpace(g.Name) == "" || len(g.Name) > 120 || (index < len(s.Groups) && names[g.Name]) {
			return refused("policy groups require unique names of 1–120 bytes", refusalProblem{Code: codeInvalidValue, Field: prefix + ".name", Received: g.Name, Limit: rangeLimit(1, 120), Hint: "give every group its own name of 1–120 bytes"})
		}
		if index < len(s.Groups) {
			names[g.Name] = true
		}
		if len(g.PathPrefix) > 1024 || (g.PathPrefix != "" && !strings.HasPrefix(g.PathPrefix, "/")) {
			return refused("group path prefixes must start with / and fit 1024 bytes", refusalProblem{Code: codeInvalidValue, Field: prefix + ".path_prefix", Received: g.PathPrefix, Limit: maxLimit(1024, "bytes"), Hint: "start the group path prefix with / and fit 1024 bytes"})
		}
		if len(g.Methods) > 24 {
			return refused("at most 24 methods per group", refusalProblem{Code: codeTooMany, Field: prefix + ".methods", Received: len(g.Methods), Limit: maxLimit(24, "methods"), Hint: "keep at most 24 methods in one group"})
		}
		for j, method := range g.Methods {
			if !methodName.MatchString(method) {
				return refused("group methods must be uppercase HTTP method names", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("%s.methods[%d]", prefix, j), Received: method, Hint: "use uppercase HTTP method names"})
			}
		}
		seen := map[int64]bool{}
		for j, rule := range g.Rules {
			field := fmt.Sprintf("%s.rules[%d].rule_id", prefix, j)
			if rule.RuleID < 1 || seen[rule.RuleID] {
				return refused("select each rule only once within a group", refusalProblem{Code: codeDuplicate, Field: field, Received: rule.RuleID, Hint: "select each rule id once per group"})
			}
			seen[rule.RuleID] = true
			spec := rule.Spec
			spec.Scope.SiteID = 1
			if _, e := compileRule(spec); e != nil {
				return refused("invalid policy rule: "+e.Error(), refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("%s.rules[%d]", prefix, j), Received: rule.RuleID, Hint: "correct the rule spec: " + e.Error()})
			}
		}
	}
	return nil
}

// policyIdentityProblems lists the name and description bounds that fail in
// one save, so one refusal reports both (#873).
func policyIdentityProblems(s policySpec) []refusalProblem {
	problems := []refusalProblem{}
	if strings.TrimSpace(s.Name) == "" {
		problems = append(problems, refusalProblem{Code: codeMissingField, Field: "spec.name", Hint: "give the policy a name of 1–120 bytes"})
	} else if len(s.Name) > 120 {
		problems = append(problems, refusalProblem{Code: codeTooLarge, Field: "spec.name", Received: len(s.Name), Limit: maxLimit(120, "bytes"), Hint: "shorten the policy name to at most 120 bytes"})
	}
	if len(s.Description) > 2000 {
		problems = append(problems, refusalProblem{Code: codeTooLarge, Field: "spec.description", Received: len(s.Description), Limit: maxLimit(2000, "bytes"), Hint: "shorten the description to at most 2000 bytes"})
	}
	return problems
}

// policyGroupBudgetProblems lists the group and rule count caps one policy
// save breaks, so one refusal reports both (#873).
func policyGroupBudgetProblems(s policySpec) []refusalProblem {
	problems := []refusalProblem{}
	if len(s.Groups) > 10 {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: "spec.groups", Received: len(s.Groups), Limit: maxLimit(10, "groups"), Hint: "keep at most 10 groups per policy"})
	}
	if count := policyRuleCount(s); count > 100 {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: "spec.groups", Received: count, Limit: maxLimit(100, "rules"), Hint: "keep at most 100 rules per policy"})
	}
	return problems
}

// viewRuleIDs derives the write-native rule id list from the read view's
// expanded `rules` entries. Everything else in an entry (frozen spec, feed
// provenance) is read-only echo: the write path re-resolves every id.
func viewRuleIDs(rules []policyRule) []int64 {
	ids := make([]int64, 0, len(rules))
	for _, rule := range rules {
		ids = append(ids, rule.RuleID)
	}
	return ids
}

func (a *App) normalizePolicy(ctx context.Context, tx pgx.Tx, in policySpecInput, frozen map[int64]policyRule) (policySpec, error) {
	managed, e := normalizeManagedSignatures(in.ManagedSignatures)
	if e != nil {
		return policySpec{}, e
	}
	if managed.Mode != "off" {
		set, e := readSignatureSet(ctx, tx, managed.SetID)
		if e != nil {
			return policySpec{}, e
		}
		if e = a.validateManagedSignatures(set, managed); e != nil {
			return policySpec{}, e
		}
	}
	network, e := compileNetworkAccess(in.NetworkAccess, in.Mode)
	if e != nil {
		return policySpec{}, e
	}
	if network.Settings.GeoMode != "off" {
		var available bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM geo_database WHERE id)").Scan(&available); e != nil {
			return policySpec{}, e
		}
		if !available {
			return policySpec{}, refused("download a country database before enabling Geo blocking", refusalProblem{Code: codePrecondition, Field: "spec.network_access.geo_mode", Received: network.Settings.GeoMode, Hint: "download the country database with POST /api/geolocation/update or set geo_mode off"})
		}
	}
	challenge, e := normalizeBotChallenge(in.BotChallenge)
	if e != nil {
		return policySpec{}, e
	}
	limits, e := normalizeConnectionLimits(in.ConnectionLimits)
	if e != nil {
		return policySpec{}, e
	}
	websocket, e := normalizeWebsocket(in.Websocket)
	if e != nil {
		return policySpec{}, e
	}
	risk, e := normalizeClientRisk(in.ClientRisk)
	if e != nil {
		return policySpec{}, e
	}
	learning, e := normalizeFieldLearning(in.FieldLearning)
	if e != nil {
		return policySpec{}, e
	}
	intelligence, e := normalizeBotIntelligence(in.BotIntelligence)
	if e != nil {
		return policySpec{}, e
	}
	rates, e := normalizeEndpointRates(in.EndpointRates)
	if e != nil {
		return policySpec{}, e
	}
	deception, e := normalizeDeception(in.Deception)
	if e != nil {
		return policySpec{}, e
	}
	s := policySpec{Websocket: websocket, ConnectionLimits: limits, ClientRisk: risk, FieldLearning: learning, BotIntelligence: intelligence, BotChallenge: challenge, NetworkAccess: network.Settings, ManagedSignatures: managed, EndpointRates: rates, Deception: deception, Name: strings.TrimSpace(in.Name), Description: in.Description, Mode: in.Mode, FloodEnabled: in.FloodEnabled, BotEnabled: in.BotEnabled, BlockEmptyUA: in.BlockEmptyUA, RequestsPerSecond: in.RequestsPerSecond, Burst: in.Burst, SiteRequestsPerSecond: in.SiteRequestsPerSecond, SiteBurst: in.SiteBurst, Groups: []policyGroup{}}
	if in.DeceptionActions != nil {
		actions := *in.DeceptionActions
		s.DeceptionActions = &actions
	}
	if len(in.Groups) > 10 {
		return s, refused("at most 10 groups per policy", refusalProblem{Code: codeTooMany, Field: "spec.groups", Received: len(in.Groups), Limit: maxLimit(10, "groups"), Hint: "keep at most 10 groups per policy"})
	}
	count := 0
	for _, group := range in.Groups {
		ids := group.RuleIDs
		if len(ids) == 0 {
			ids = viewRuleIDs(group.Rules)
		}
		count += len(ids)
		if count > 100 {
			return s, refused("at most 100 rules per policy", refusalProblem{Code: codeTooMany, Field: "spec.groups", Received: count, Limit: maxLimit(100, "rules"), Hint: "keep at most 100 rules per policy"})
		}
		g := policyGroup{Name: strings.TrimSpace(group.Name), PathPrefix: group.PathPrefix, Methods: group.Methods, Rules: []policyRule{}}
		if g.Methods == nil {
			g.Methods = []string{}
		}
		for _, id := range ids {
			if prior, ok := frozen[id]; ok {
				g.Rules = append(g.Rules, prior)
				continue
			}
			record, e := a.readPolicyLibraryRule(ctx, tx, id)
			if e != nil {
				return s, e
			}
			record.Spec.EvidenceIDs = nil
			g.Rules = append(g.Rules, record)
		}
		s.Groups = append(s.Groups, g)
	}
	s.Community, e = a.normalizeCommunity(ctx, tx, in.Community, frozen)
	if e != nil {
		return s, e
	}
	if s.Community != nil && s.Community.UpdateMode == "follow" {
		feed, err := loadOfficialFeedState(ctx, tx, s.Community.Selection)
		if err != nil {
			return s, err
		}
		if feed.FeedID != 0 {
			applyCommunityFeed(&s, feed)
		}
	}
	return s, validatePolicySpec(s)
}
func normalizeAssignments(assignments []policyAssignment) ([]policyAssignment, error) {
	if len(assignments) > 100 {
		return nil, refused("at most 100 application assignments per policy", refusalProblem{Code: codeTooMany, Field: "applications", Received: len(assignments), Limit: maxLimit(100, "assignments"), Hint: "assign the policy to at most 100 applications"})
	}
	seen := map[int64]bool{}
	for n := range assignments {
		assignment := &assignments[n]
		if assignment.SiteID < 1 || seen[assignment.SiteID] {
			return nil, refused("select each application once per policy", refusalProblem{Code: codeDuplicate, Field: fmt.Sprintf("applications[%d].site_id", n), Received: assignment.SiteID, Hint: "name each application once per policy assignment list"})
		}
		seen[assignment.SiteID] = true
		settings := defaultProtection()
		settings.FloodExemptCIDRs = assignment.SourceCIDRs
		p, e := compileProtection(settings)
		if e != nil {
			return nil, e
		}
		assignment.SourceCIDRs = p.FloodExemptCIDRs
		if len(assignment.SourceCIDRs) == 0 {
			assignment.Priority = 10000
		} else if assignment.Priority < 0 || assignment.Priority >= 10000 {
			return nil, refused("CIDR assignment priority must be 0–9999; smaller values match first", refusalProblem{Code: codeOutOfRange, Field: fmt.Sprintf("applications[%d].priority", n), Received: assignment.Priority, Limit: rangeLimit(0, 9999), Hint: "use a priority 0–9999; smaller values match first"})
		}
	}
	return assignments, nil
}

// Count the same effective rule instances that snapshot loading compiles. An
// optional replacement lets bootstrap upgrades check their change before saving.
func checkAssignedRuleCapacity(ctx context.Context, tx pgx.Tx, replacementID int64, replacement *policySpec) error {
	var total int64
	assigned, e := tx.Query(ctx, "SELECT p.id,p.spec,count(*) FROM policy_assignments b JOIN policies p ON p.id=b.policy_id GROUP BY p.id")
	if e != nil {
		return e
	}
	for assigned.Next() {
		var id, instances int64
		var raw []byte
		if e = assigned.Scan(&id, &raw, &instances); e != nil {
			assigned.Close()
			return e
		}
		var spec policySpec
		if replacement != nil && id == replacementID {
			spec = *replacement
		} else if e = json.Unmarshal(raw, &spec); e != nil {
			assigned.Close()
			return e
		}
		for _, group := range effectivePolicyGroups(spec) {
			total += int64(len(group.Rules)) * instances
		}
	}
	e = assigned.Err()
	assigned.Close()
	if e != nil {
		return e
	}
	if total > 1000 {
		return refusedAt(409, "policy capacity exceeded: at most 1000 assigned rule instances", refusalProblem{Code: codeTooMany, Field: "applications", Limit: maxLimit(1000, "assigned rule instances"), Hint: "reduce assigned rules or scope so the workspace holds at most 1000 assigned rule instances"})
	}
	return nil
}
func checkPolicyAssignments(ctx context.Context, tx pgx.Tx) error {
	if e := checkAssignedRuleCapacity(ctx, tx, 0, nil); e != nil {
		return e
	}
	scopes, e := loadPolicyScopes(ctx, tx, 0, nil)
	if e != nil {
		return e
	}
	for site, siteScopes := range scopes {
		if e := checkPolicyComposition(site, siteScopes); e != nil {
			return e
		}
	}
	// No engine-count budget remains (issue #236): managed engines compile on
	// first use inside the replica's memory budget with LRU eviction, so the
	// number of distinct engine keys a policy set produces no longer fails a
	// save. The capacity endpoint reports the estimated memory and eviction
	// activity as guidance.
	return nil
}

// checkPolicyComposition enforces the per-application policy-composition
// rules: at most 10 policies per application, at most policyCompositionLimit
// per client scope, every application with scoped policies keeps a default
// policy, and stacked policies must compose into one valid protection.
func checkPolicyComposition(site int64, siteScopes []policyScope) error {
	assignments, defaults, scoped := 0, 0, 0
	for n := range siteScopes {
		scope := &siteScopes[n]
		assignments += len(scope.Members)
		if len(scope.CIDRs) == 0 {
			defaults++
		} else {
			scoped++
		}
		if len(scope.Members) > policyCompositionLimit {
			lead := scope.Members[0]
			return refusedAt(409, fmt.Sprintf("application %d already stacks %d policies in this client scope (led by %q); at most %d policies may compose per scope", site, len(scope.Members), lead.Name, policyCompositionLimit), refusalProblem{Code: codeTooMany, Field: "applications", Received: len(scope.Members), Limit: maxLimit(policyCompositionLimit, "policies"), Hint: "unassign a policy from this application's client scope before adding another"})
		}
		if len(scope.Members) > 1 {
			composed, e := composePolicySpecs(scope.Members)
			if e != nil {
				return refusedAt(409, "stacked policies do not compose: "+e.Error(), refusalProblem{Code: codeConflict, Field: "applications", Hint: "change the stacked policies so their options compose: " + e.Error()})
			}
			if _, e = policyProtection(nil, composed, 0); e != nil {
				return refusedAt(409, "stacked policies do not compose: "+e.Error(), refusalProblem{Code: codeConflict, Field: "applications", Hint: "change the stacked policies so their options compose: " + e.Error()})
			}
		}
	}
	if assignments > 10 {
		return refusedAt(409, "at most 10 policies per application", refusalProblem{Code: codeTooMany, Field: "applications", Received: assignments, Limit: maxLimit(10, "policies"), Hint: "assign at most 10 policies to one application"})
	}
	if scoped > 0 && defaults == 0 {
		return refusedAt(409, "each application with scoped policies needs one default policy", refusalProblem{Code: codeMissingField, Field: "applications", Hint: "keep one default (unscoped) policy assignment on this application"})
	}
	return nil
}

// rejectUnknownPolicyKeys runs every raw-body key check a policy edit accepts,
// in one place so a policy save and a canary submit reject the same unknown
// keys.
func rejectUnknownPolicyKeys(body []byte) error {
	for _, reject := range []func([]byte) error{rejectUnknownScopedExclusionKeys, rejectPolicyRichTextFieldKeys, rejectUnknownEndpointRateKeys, rejectUnknownDeceptionKeys} {
		if e := reject(body); e != nil {
			return e
		}
	}
	return nil
}

func (a *App) savePolicy(w http.ResponseWriter, r *http.Request, i identity) error {
	body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if readErr != nil {
		problem := refusalProblem{Code: codeInvalidValue, Field: "body", Hint: "send one JSON policy body"}
		var maxBytes *http.MaxBytesError
		if errors.As(readErr, &maxBytes) {
			problem = refusalProblem{Code: codeTooLarge, Field: "body", Limit: maxLimit(2<<20, "bytes"), Hint: "reduce the policy body to at most 2 MiB"}
		}
		return refused("the policy request body could not be read", problem)
	}
	if e := rejectUnknownPolicyKeys(body); e != nil {
		return e
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	var input policyInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	var id int64
	var e error
	if r.Method == "PUT" {
		id, e = resourceID(r)
		if e != nil {
			return e
		}
	}
	input.Applications, e = normalizeAssignments(input.Applications)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var result policySaveResult
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		result, err = a.savePolicyTx(ctx, tx, id, input, i)
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]int64{"id": result.ID})
	return nil
}

// policySaveResult is one policy write's outcome: the stored policy id, the
// revision this write produced and the top-level spec fields that differed
// from the previous revision (nil on create).
type policySaveResult struct {
	ID       int64
	Revision int64
	Changed  []string
}

// policySavePrior carries the stored state one policy save builds on: the
// prior spec and raw JSON, the stored frozen rule snapshots, and the snapshot
// map the incoming spec resolves through (which refresh input may narrow).
type policySavePrior struct {
	id                  int64
	spec                policySpec
	raw                 []byte
	frozen, priorFrozen map[int64]policyRule
	hasPrior            bool
}

// savePolicyTx validates and stores one complete policy write inside the
// caller's transaction. A full save and a named edit both enter here, so
// validation, revision checks, assignment composition, tighten-only
// classification, history and audit are one code path.
func (a *App) savePolicyTx(ctx context.Context, tx pgx.Tx, id int64, input policyInput, i identity) (policySaveResult, error) {
	result := policySaveResult{ID: id}
	prior, e := a.loadPolicySavePrior(ctx, tx, id, &input)
	if e != nil {
		return result, e
	}
	if !prior.hasPrior {
		applyNewPolicyWebsocketDefaults(&input.Spec)
	}
	if e := narrowRefreshRules(input.RefreshRuleIDs, prior.frozen); e != nil {
		return result, e
	}
	if e := a.applyPolicyRuleUpdates(ctx, tx, input, i); e != nil {
		return result, e
	}
	spec, e := a.normalizeSavePolicy(ctx, tx, &input, prior, i)
	if e != nil {
		return result, e
	}
	raw, e := json.Marshal(spec)
	if e != nil {
		return result, e
	}
	id, revision, e := storePolicyRow(ctx, tx, id, input.Revision, raw)
	if e != nil {
		return result, e
	}
	result.ID, result.Revision = id, revision
	if prior.hasPrior {
		result.Changed = revisionChanged(prior.raw, raw)
	}
	if e := replacePolicyAssignments(ctx, tx, id, input.Applications); e != nil {
		return result, e
	}
	if e := recordPolicySave(ctx, tx, policySaveRecord{id: id, spec: spec, prior: prior, actor: i.Username}); e != nil {
		return result, e
	}
	return result, nil
}

// loadPolicySavePrior locks the policy row, checks the caller's revision,
// inherits community defaults that older clients omit, and loads the stored
// frozen rule snapshots.
func (a *App) loadPolicySavePrior(ctx context.Context, tx pgx.Tx, id int64, input *policyInput) (policySavePrior, error) {
	prior := policySavePrior{id: id, frozen: map[int64]policyRule{}}
	if id == 0 {
		return prior, nil
	}
	var version int64
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&version, &raw); errors.Is(e, pgx.ErrNoRows) {
		return prior, refusedAt(404, "policy not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list policies to find a current policy id"})
	} else if e != nil {
		return prior, e
	}
	if version != input.Revision {
		return prior, refusedAt(409, "policy changed; reload before saving", refusalProblem{Code: codeConflict, Field: "revision", Received: input.Revision, Hint: fmt.Sprintf("the policy is at revision %d; reload it and retry with that revision", version)})
	}
	var stored policySpec
	if e := json.Unmarshal(raw, &stored); e != nil {
		return prior, e
	}
	prior.spec, prior.raw, prior.hasPrior = stored, raw, true
	inheritSaveWebsocket(&input.Spec, &stored)
	inheritSaveCommunityDefaults(&input.Spec, &stored)
	// The stored side always resolves from the policy's own snapshots; the
	// incoming side may drop entries from its map through refresh input, so
	// the two maps stay separate.
	prior.priorFrozen = storedPolicyRuleSnapshots(stored)
	if !input.RefreshRules {
		prior.frozen = storedPolicyRuleSnapshots(stored)
	}
	return prior, nil
}

// applyNewPolicyWebsocketDefaults starts a newly created policy in Observe
// with WebSocket control on; existing policies keep today's behavior (#900).
func applyNewPolicyWebsocketDefaults(spec *policySpecInput) {
	if spec.Websocket == nil {
		spec.Websocket = defaultWebsocketSettings()
	}
}

// inheritSaveWebsocket keeps an update that omits the WebSocket block from
// clearing a stored one; send an explicit mode (for example "off") to change
// or disable it. Existing policies without a block stay without one.
func inheritSaveWebsocket(input *policySpecInput, prior *policySpec) {
	if input.Websocket != nil || prior.Websocket == nil {
		return
	}
	v := *prior.Websocket
	if prior.Websocket.AllowedOrigins != nil {
		v.AllowedOrigins = append([]string{}, prior.Websocket.AllowedOrigins...)
	}
	input.Websocket = &v
}

// inheritSaveCommunityDefaults keeps a save that omits the community
// selection's mode, update mode, update set or technology list from clearing
// the stored values; an explicit empty technology list still clears it. A
// legacy follower without a stored set keeps its historical all-available
// behaviour explicitly, so an upgrade never narrows it silently.
func inheritSaveCommunityDefaults(input *policySpecInput, prior *policySpec) {
	if input.Community == nil && prior.Community != nil {
		input.Community = &policyCommunityInput{Enabled: prior.Community.Enabled, Mode: prior.Community.Mode, RuleIDs: []int64{}}
		for _, rule := range prior.Community.Rules {
			input.Community.RuleIDs = append(input.Community.RuleIDs, rule.RuleID)
		}
	}
	if input.Community == nil || prior.Community == nil {
		return
	}
	if input.Community.Mode == "" {
		input.Community.Mode = prior.Community.Mode
	}
	if input.Community.UpdateMode == "" {
		input.Community.UpdateMode = prior.Community.UpdateMode
	}
	if input.Community.Selection == "" {
		if prior.Community.Selection != "" {
			input.Community.Selection = prior.Community.Selection
		} else if prior.Community.UpdateMode == "follow" {
			input.Community.Selection = "all"
		}
	}
	if input.Community.Technologies == nil {
		input.Community.Technologies = prior.Community.Technologies
	}
}

// narrowRefreshRules removes the targeted rule refreshes from the frozen
// snapshot map after checking the request bounds.
func narrowRefreshRules(ids []int64, frozen map[int64]policyRule) error {
	if len(ids) > 100 {
		return refused("at most 100 targeted rule refreshes", refusalProblem{Code: codeTooMany, Field: "refresh_rule_ids", Received: len(ids), Limit: maxLimit(100, "rule ids"), Hint: "refresh at most 100 rules per save"})
	}
	for n, ruleID := range ids {
		if ruleID < 1 {
			return refused("invalid targeted rule ID", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("refresh_rule_ids[%d]", n), Received: ruleID, Limit: rangeLimit(1, 1<<62), Hint: "use positive rule ids"})
		}
		delete(frozen, ruleID)
	}
	return nil
}

// normalizeSavePolicy normalizes the incoming spec and runs the tighten-only
// classifier against the canonical stored spec inside the save's transaction.
func (a *App) normalizeSavePolicy(ctx context.Context, tx pgx.Tx, input *policyInput, prior policySavePrior, i identity) (policySpec, error) {
	spec, e := a.normalizePolicy(ctx, tx, input.Spec, prior.frozen)
	if e != nil {
		return policySpec{}, e
	}
	if e := requireFutureExclusions(prior.spec.ManagedSignatures.ScopedExclusions, spec.ManagedSignatures.ScopedExclusions); e != nil {
		return policySpec{}, e
	}
	if !i.TightenOnly || !prior.hasPrior {
		return spec, nil
	}
	// #224: a tighten-only key's policy save must not loosen protection — the
	// delta classifier runs inside this transaction, against the spec and
	// assignments the key actually sees. The stored spec is re-resolved
	// through the same normalization the incoming spec passes, from the
	// policy's own stored rule snapshots, so the comparison sees the policy's
	// settings, not the shape either spec was stored in.
	priorCanon, e := a.canonicalPolicySpec(ctx, tx, prior.raw, prior.priorFrozen)
	if e != nil {
		return policySpec{}, e
	}
	check := tightenPolicyCheck{policyID: prior.id, actor: i.Username, caps: i.AgentCaps, prior: priorCanon, next: spec, assignments: input.Applications}
	if e := a.tightenPolicySave(ctx, tx, check); e != nil {
		return policySpec{}, e
	}
	return spec, nil
}

// storePolicyRow inserts or updates the stored policy spec and returns the
// policy id and stored revision this write produced.
func storePolicyRow(ctx context.Context, tx pgx.Tx, id, expectedRevision int64, raw []byte) (int64, int64, error) {
	var revision int64
	if id == 0 {
		// No policy-count cap: scale is bounded by hardware, not by the
		// number of policies (#236 — shared engines mean each policy no
		// longer mints its own Coraza engine).
		if e := tx.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id,revision", raw).Scan(&id, &revision); e != nil {
			return 0, 0, e
		}
		return id, revision, nil
	}
	var version int64
	if e := tx.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&version); errors.Is(e, pgx.ErrNoRows) {
		return 0, 0, refusedAt(404, "policy not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list policies to find a current policy id"})
	} else if e != nil {
		return 0, 0, e
	}
	if version != expectedRevision {
		return 0, 0, refusedAt(409, "policy changed; reload before saving", refusalProblem{Code: codeConflict, Field: "revision", Received: expectedRevision, Hint: fmt.Sprintf("the policy is at revision %d; reload it and retry with that revision", version)})
	}
	if e := tx.QueryRow(ctx, "UPDATE policies SET spec=$2,revision=revision+1 WHERE id=$1 RETURNING revision", id, raw).Scan(&revision); e != nil {
		return 0, 0, e
	}
	return id, revision, nil
}

// replacePolicyAssignments stores the complete intended assignment set and
// re-checks composition.
func replacePolicyAssignments(ctx context.Context, tx pgx.Tx, id int64, assignments []policyAssignment) error {
	if _, e := tx.Exec(ctx, "DELETE FROM policy_assignments WHERE policy_id=$1", id); e != nil {
		return e
	}
	for _, assignment := range assignments {
		var exists bool
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", assignment.SiteID).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			return refused("an assigned application no longer exists", refusalProblem{Code: codeNotFound, Field: "applications", Received: assignment.SiteID, Hint: "read GET /api/sites and assign a current application id"})
		}
		// Stacked scopes: assignments with the same client scope compose at
		// compile time, so a second default or same-scope CIDR policy joins
		// the scope instead of displacing it. Priority orders scopes and the
		// members inside a scope (ties break by policy id); the uniqueness
		// constraint is gone; composition caps apply in checkPolicyAssignments.
		if _, e := tx.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,$3,$4)", id, assignment.SiteID, assignment.SourceCIDRs, assignment.Priority); e != nil {
			return e
		}
	}
	return checkPolicyAssignments(ctx, tx)
}

// policySaveRecord carries the values recordPolicySave persists after a
// policy row and its assignments are stored.
type policySaveRecord struct {
	id    int64
	spec  policySpec
	prior policySavePrior
	actor string
}

// recordPolicySave writes the revision-history row, the client-risk notice
// decision when a save restores defaults, addresses-consumer validation and
// the policy.saved audit row.
func recordPolicySave(ctx context.Context, tx pgx.Tx, record policySaveRecord) error {
	id, actor := record.id, record.actor
	if _, e := tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) SELECT id,revision,spec,$2 FROM policies WHERE id=$1", id, actor); e != nil {
		return e
	}
	if record.prior.hasPrior && clientRiskZeroWeights(record.prior.spec) && !clientRiskZeroWeights(record.spec) {
		if e := recordPolicyNoticeDecision(ctx, tx, id, "restore_defaults", actor); e != nil {
			return e
		}
	}
	if e := validateAddressConsumers(ctx, tx); e != nil {
		return e
	}
	return audit(ctx, tx, actor, "policy.saved", strconv.FormatInt(id, 10))
}
func (a *App) loadPolicyBindings(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	overrides := snapshotOverrides{}
	if value, ok := ctx.Value(snapshotOverridesKey{}).(snapshotOverrides); ok {
		overrides = value
	}
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return e
	}
	scopes, e := loadPolicyScopes(ctx, tx, overrides.PolicyID, overrides.PolicySpec)
	if e != nil {
		return e
	}
	next.policyBindings = map[int64][]compiledPolicyBinding{}
	total := 0
	for site, siteScopes := range scopes {
		assignments := 0
		defaults := 0
		bindings := []compiledPolicyBinding{}
		for n := range siteScopes {
			scope := &siteScopes[n]
			assignments += len(scope.Members)
			if len(scope.CIDRs) == 0 {
				defaults++
			}
			if len(scope.Members) > policyCompositionLimit {
				return fmt.Errorf("application %d stacks at most %d policies in one client scope", site, policyCompositionLimit)
			}
			binding, e := compileScopeBinding(site, scope, catalog, next.protection[site], &total)
			if e != nil {
				return e
			}
			attachScopeCanaries(binding, scope, next.canaryCredentials)
			bindings = append(bindings, *binding)
		}
		if assignments > 10 || (defaults == 0 && assignments > 0) {
			return errors.New("invalid stored policy assignments")
		}
		next.policyBindings[site] = bindings
	}
	return nil
}

// compileScopeBinding builds the ONE compiled binding a scope serves — for a
// stacked scope, the union-at-compile merge of its members. Rules keep their
// contributing policy's identity (compiled.PolicyID) and mode context; a rule
// selected by several members composes once, first member wins.
func compileScopeBinding(site int64, scope *policyScope, catalog addressCatalog, base *protectionPolicy, total *int) (*compiledPolicyBinding, error) {
	lead := &scope.Members[0]
	binding := &compiledPolicyBinding{ID: lead.ID, Revision: lead.Revision, Name: lead.Name, Priority: lead.Priority, Contributors: make([]composedPolicyRef, 0, len(scope.Members))}
	for _, member := range scope.Members {
		binding.Contributors = append(binding.Contributors, composedPolicyRef{ID: member.ID, Revision: member.Revision, Name: member.Name, Priority: member.Priority})
	}
	for _, cidr := range scope.CIDRs {
		prefix, e := netip.ParsePrefix(cidr)
		if e != nil {
			return nil, e
		}
		binding.CIDRs = append(binding.CIDRs, prefix)
	}
	spec := lead.Spec
	var e error
	if len(scope.Members) == 1 {
		if e = validatePolicySpec(spec); e != nil {
			return nil, e
		}
		spec.NetworkAccess, e = catalog.network(spec.NetworkAccess)
		if e != nil {
			return nil, e
		}
	} else {
		if e := expandScopeNetworks(scope, catalog); e != nil {
			return nil, e
		}
		composed, e := composePolicySpecs(scope.Members)
		if e != nil {
			return nil, e
		}
		spec = composed
	}
	binding.ManagedOptions, e = normalizeManagedSignatures(spec.ManagedSignatures)
	if e != nil {
		return nil, e
	}
	binding.ManagedOptions = effectiveManagedOptions(binding.ManagedOptions, spec.Mode)
	if settings := normalizeDeceptionActions(spec.DeceptionActions); settings != nil {
		target, e := divertTargetFor(settings.DivertUpstream)
		if e != nil {
			return nil, e
		}
		binding.DeceptionActions = &compiledDeceptionActions{Settings: *settings, DivertTarget: target}
	}
	binding.Protection, e = policyProtection(base, spec, binding.ID)
	if e != nil {
		return nil, e
	}
	seen := map[int64]bool{}
	for _, member := range scope.Members {
		for _, group := range effectivePolicyGroups(member.Spec) {
			for _, rule := range group.Rules {
				*total++
				if *total > 1000 {
					return nil, errors.New("stored policy rule capacity exceeded")
				}
				if member.Spec.Mode == "off" {
					continue
				}
				if seen[rule.RuleID] {
					continue
				}
				seen[rule.RuleID] = true
				rule.Spec.Scope.SiteID = site
				rule.Spec.Action = effectivePolicyRuleActionForSite(member.Spec, rule, scope.Technologies)
				// A deception action that lost its settings — the rule
				// was edited after the policy was saved — degrades to a
				// plain block rather than failing the snapshot: the
				// client still never reaches the real upstream.
				if deceptionAction(rule.Spec.Action) && !binding.deceptionReadyFor(rule.Spec.Action) {
					rule.Spec.Action = "block"
				}
				compiled, e := compileRule(rule.Spec)
				if e != nil {
					return nil, e
				}
				compiled.ID = rule.RuleID
				compiled.PolicyID = member.ID
				compiled.PolicyRevision = member.Revision
				compiled.GroupName = group.Name
				compiled.GroupPrefix = group.PathPrefix
				compiled.GroupMethods = group.Methods
				binding.Rules = append(binding.Rules, compiled)
			}
		}
	}
	return binding, nil
}
func policyAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/policy-capacity", a.wrap(true, a.policyCapacityReport))
	m.HandleFunc("POST /api/policy-capacity/check", a.wrap(true, a.policyCapacityCheck))
	m.HandleFunc("GET /api/policies", a.wrap(true, a.listPolicies))
	m.HandleFunc("GET /api/policies/{id}", a.wrap(true, a.getPolicy))
	m.HandleFunc("POST /api/policies/{id}/client-risk-zero-weights/keep-off", a.wrap(true, a.keepClientRiskZeroWeightsOff))
	m.HandleFunc("POST /api/policies", a.wrap(true, a.savePolicy))
	m.HandleFunc("PUT /api/policies/{id}", a.wrap(true, a.savePolicy))
	m.HandleFunc("POST /api/policies/{id}/edits", a.wrap(true, a.editPolicy))
	policyRuleSetAPI(a, m)
	m.HandleFunc("POST /api/policies/{id}/canary", a.wrap(true, a.submitCanary))
	m.HandleFunc("GET /api/policies/{id}/canary", a.wrap(true, a.canaryStateEndpoint))
	m.HandleFunc("POST /api/policies/{id}/canary/promote", a.wrap(true, a.promoteCanaryEndpoint))
	m.HandleFunc("POST /api/policies/{id}/canary/cancel", a.wrap(true, a.cancelCanary))
	m.HandleFunc("GET /api/policies/{id}/history", a.wrap(true, a.listPolicyHistory))
	m.HandleFunc("POST /api/policies/{id}/rollback", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		id, e := resourceID(r)
		if e != nil {
			return e
		}
		var body struct {
			Revision int64 `json:"revision"`
			Target   int64 `json:"target_revision"`
		}
		if e = decode(w, r, &body); e != nil {
			return e
		}
		e = a.change(r.Context(), func(tx pgx.Tx) error {
			ctx := r.Context()
			var raw []byte
			if e := tx.QueryRow(ctx, "SELECT spec FROM policy_revisions WHERE policy_id=$1 AND revision=$2", id, body.Target).Scan(&raw); errors.Is(e, pgx.ErrNoRows) {
				return refusedAt(404, "policy version not found", refusalProblem{Code: codeNotFound, Field: "target_revision", Received: body.Target, Hint: "read GET /api/policies/{id}/history and use a stored revision number"})
			} else if e != nil {
				return e
			}
			var spec policySpec
			if e := json.Unmarshal(raw, &spec); e != nil {
				return e
			}
			// Rollback is a deliberate frozen revision; a later sync must not undo it.
			if spec.Community != nil {
				spec.Community.UpdateMode = "pinned"
				raw, e = json.Marshal(spec)
				if e != nil {
					return e
				}
			}
			if e := validatePolicySpec(spec); e != nil {
				return e
			}
			tag, e := tx.Exec(ctx, "UPDATE policies SET spec=$3,revision=revision+1 WHERE id=$1 AND revision=$2", id, body.Revision, raw)
			if e != nil {
				return e
			}
			if tag.RowsAffected() != 1 {
				return refusedAt(409, "policy changed; reload before rollback", refusalProblem{Code: codeConflict, Field: "revision", Received: body.Revision, Hint: "reload the policy and retry the rollback with its current revision"})
			}
			if e = checkPolicyAssignments(ctx, tx); e != nil {
				return e
			}
			if _, e = tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) SELECT id,revision,spec,$2 FROM policies WHERE id=$1", id, i.Username); e != nil {
				return e
			}
			if e := validateAddressConsumers(ctx, tx); e != nil {
				return e
			}
			return audit(ctx, tx, i.Username, "policy.rolled_back", strconv.FormatInt(id, 10))
		})
		if e != nil {
			return e
		}
		respond(w, 200, map[string]bool{"rolled_back": true})
		return nil
	}))
	m.HandleFunc("DELETE /api/policies/{id}", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		id, e := resourceID(r)
		if e != nil {
			return e
		}
		var body struct {
			Revision int64 `json:"revision"`
		}
		if e = decode(w, r, &body); e != nil {
			return e
		}
		e = a.change(r.Context(), func(tx pgx.Tx) error {
			tag, e := tx.Exec(r.Context(), "DELETE FROM policies WHERE id=$1 AND revision=$2", id, body.Revision)
			if e != nil {
				return e
			}
			if tag.RowsAffected() != 1 {
				return refusedAt(409, "policy changed or was removed; reload before deleting", refusalProblem{Code: codeConflict, Field: "revision", Received: body.Revision, Hint: "reload the policy and retry the delete with its current revision"})
			}
			if e = checkPolicyAssignments(r.Context(), tx); e != nil {
				return e
			}
			return audit(r.Context(), tx, i.Username, "policy.deleted", strconv.FormatInt(id, 10))
		})
		if e != nil {
			return e
		}
		respond(w, 200, map[string]bool{"deleted": true})
		return nil
	}))
}

func init() { registerRoutes(policyAPI) }

// historyLimit reads the shared revision-history paging parameter: 1..100,
// defaulting to 20. Malformed or out-of-range values return 400.
func historyLimit(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return 20, nil
	}
	limit, e := strconv.Atoi(raw)
	if e != nil || limit < 1 || limit > 100 {
		return 0, refusedAt(400, "history limit must be between 1 and 100", refusalProblem{Code: codeOutOfRange, Field: "limit", Received: limit, Limit: rangeLimit(1, 100), Hint: "use a whole-number limit from 1 to 100"})
	}
	return limit, nil
}

// revisionChanged lists the top-level payload fields that differ between a
// revision and the previous one. Values are compared in canonical JSON form,
// so PostgreSQL jsonb formatting and Go's compact encoding agree. It returns
// nil when there is no previous revision to compare against or when either
// payload is unreadable.
func revisionChanged(previous, current []byte) []string {
	var before, after map[string]json.RawMessage
	if e := json.Unmarshal(previous, &before); e != nil {
		return nil
	}
	if e := json.Unmarshal(current, &after); e != nil {
		return nil
	}
	changed := []string{}
	for key, value := range after {
		prior, ok := before[key]
		if !ok || !sameJSONValue(prior, value) {
			changed = append(changed, key)
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	return changed
}

// sameJSONValue reports whether two JSON values are equal regardless of key
// order or whitespace.
func sameJSONValue(left, right json.RawMessage) bool {
	canonicalLeft, e := canonicalJSONValue(left)
	if e != nil {
		return false
	}
	canonicalRight, e := canonicalJSONValue(right)
	if e != nil {
		return false
	}
	return bytes.Equal(canonicalLeft, canonicalRight)
}

// canonicalJSONValue decodes one JSON value with number text preserved and
// re-encodes it with sorted object keys and no extra whitespace.
func canonicalJSONValue(raw json.RawMessage) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if e := decoder.Decode(&value); e != nil {
		return nil, e
	}
	return json.Marshal(value)
}

// listPolicyHistory returns a policy's recorded revisions. The default form
// returns each revision's full spec; ?summary=true omits specs and reports the
// top-level spec fields that changed relative to the previous revision. The
// page size follows ?limit= (1..100, default 20).
func (a *App) listPolicyHistory(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	limit, e := historyLimit(r)
	if e != nil {
		return e
	}
	if r.URL.Query().Get("summary") != "true" {
		return a.list(w, r, fmt.Sprintf("SELECT revision,spec,actor,at FROM policy_revisions WHERE policy_id=%d ORDER BY revision DESC LIMIT %d", id, limit))
	}
	rows, e := a.db.Query(r.Context(), "SELECT revision,spec,actor,at FROM policy_revisions WHERE policy_id=$1 ORDER BY revision DESC LIMIT $2", id, limit+1)
	if e != nil {
		return e
	}
	defer rows.Close()
	summary, e := policyHistorySummaries(rows, limit)
	if e != nil {
		return e
	}
	respond(w, 200, summary)
	return nil
}

// policyHistorySummaries reads one row beyond the limit so the newest returned
// revision still has a previous revision to diff against, and reduces each
// recorded row to its revision, actor, time and changed-field list.
func policyHistorySummaries(rows pgx.Rows, limit int) ([]map[string]any, error) {
	type recordedRevision struct {
		Revision int64
		Spec     []byte
		Actor    string
		At       time.Time
	}
	var recorded []recordedRevision
	for rows.Next() {
		var row recordedRevision
		if e := rows.Scan(&row.Revision, &row.Spec, &row.Actor, &row.At); e != nil {
			return nil, e
		}
		recorded = append(recorded, row)
	}
	if e := rows.Err(); e != nil {
		return nil, e
	}
	summary := make([]map[string]any, 0, len(recorded))
	for n, row := range recorded {
		if n == limit {
			break
		}
		var changed []string
		if n+1 < len(recorded) {
			changed = revisionChanged(recorded[n+1].Spec, row.Spec)
		}
		summary = append(summary, map[string]any{"revision": row.Revision, "actor": row.Actor, "at": row.At, "changed": changed})
	}
	return summary, nil
}
