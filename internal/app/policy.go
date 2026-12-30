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
	var statuses []protectionApplication
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		result, err = a.savePolicyTx(ctx, tx, id, input, i)
		if err != nil {
			return err
		}
		statuses, _, err = protectionStatusesTx(ctx, tx, assignmentSiteIDs(input.Applications), "")
		return err
	})
	if e != nil {
		return e
	}
	result.ProtectionStatus = statuses
	respond(w, 200, policySaveAnswer(result))
	return nil
}

// policySaveAnswer builds the create/update policy response: the stored id and
// revision, the assignments covered, their resulting protection status and the
// revision to roll back to (null on create).
func policySaveAnswer(result policySaveResult) map[string]any {
	applications := result.Applications
	if applications == nil {
		applications = []policyAssignment{}
	}
	statuses := result.ProtectionStatus
	if statuses == nil {
		statuses = []protectionApplication{}
	}
	return map[string]any{
		"id":                result.ID,
		"revision":          result.Revision,
		"applications":      applications,
		"protection_status": statuses,
		"rollback_revision": result.PriorRevision,
	}
}

// assignmentSiteIDs lists the distinct application ids one policy assignment
// set covers, in ascending order; an empty list matches no application.
func assignmentSiteIDs(assignments []policyAssignment) []int64 {
	seen := map[int64]bool{}
	ids := []int64{}
	for _, assignment := range assignments {
		if seen[assignment.SiteID] {
			continue
		}
		seen[assignment.SiteID] = true
		ids = append(ids, assignment.SiteID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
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
	if prior.hasPrior {
		rollbackRevision := input.Revision
		result.PriorRevision = &rollbackRevision
	}
	result.Applications = input.Applications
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
	// The workspace bound counts distinct rule snapshots before anything
	// compiles, so an over-limit configuration is refused without doing the
	// compile work.
	capacity := newAssignedRuleCapacity(maxDistinctAssignedRules)
	for _, siteScopes := range scopes {
		for n := range siteScopes {
			for _, member := range siteScopes[n].Members {
				for _, group := range effectivePolicyGroups(member.Spec) {
					for _, rule := range group.Rules {
						if e := capacity.add(rule.Spec); e != nil {
							return e
						}
					}
				}
			}
		}
	}
	pool := next.compilePool()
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
			binding, e := compileScopeBinding(site, scope, catalog, next.protection[site], pool)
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
// selected by several members composes once, first member wins. Distinct rule
// snapshots are compiled once through the build's pool and shared; each
// application carries only its own small entry (application, policy, action,
// group) pointing at the shared compiled body.
func compileScopeBinding(site int64, scope *policyScope, catalog addressCatalog, base *protectionPolicy, pool *ruleCompilePool) (*compiledPolicyBinding, error) {
	binding := newScopeBinding(scope)
	if e := fillScopeBindingCIDRs(binding, scope.CIDRs); e != nil {
		return nil, e
	}
	spec, e := scopeBindingSpec(scope, catalog)
	if e != nil {
		return nil, e
	}
	if e := fillScopeBindingOptions(binding, spec, base); e != nil {
		return nil, e
	}
	compile := &scopeRuleCompile{binding: binding, scope: scope, pool: pool, site: site}
	for _, member := range scope.Members {
		if e := compile.appendMember(member); e != nil {
			return nil, e
		}
	}
	return binding, nil
}

// newScopeBinding fills the binding fields every assignment takes from its
// scope members before options and rules compile.
func newScopeBinding(scope *policyScope) *compiledPolicyBinding {
	lead := &scope.Members[0]
	binding := &compiledPolicyBinding{ID: lead.ID, Revision: lead.Revision, Name: lead.Name, Priority: lead.Priority, Contributors: make([]composedPolicyRef, 0, len(scope.Members))}
	for _, member := range scope.Members {
		binding.Contributors = append(binding.Contributors, composedPolicyRef{ID: member.ID, Revision: member.Revision, Name: member.Name, Priority: member.Priority})
	}
	return binding
}

func fillScopeBindingCIDRs(binding *compiledPolicyBinding, cidrs []string) error {
	for _, cidr := range cidrs {
		prefix, e := netip.ParsePrefix(cidr)
		if e != nil {
			return e
		}
		binding.CIDRs = append(binding.CIDRs, prefix)
	}
	return nil
}

// scopeBindingSpec returns the policy spec the scope serves: the single
// member's validated spec with resolved networks, or the composition of its
// stacked members.
func scopeBindingSpec(scope *policyScope, catalog addressCatalog) (policySpec, error) {
	if len(scope.Members) > 1 {
		if e := expandScopeNetworks(scope, catalog); e != nil {
			return policySpec{}, e
		}
		return composePolicySpecs(scope.Members)
	}
	spec := scope.Members[0].Spec
	if e := validatePolicySpec(spec); e != nil {
		return policySpec{}, e
	}
	network, e := catalog.network(spec.NetworkAccess)
	if e != nil {
		return policySpec{}, e
	}
	spec.NetworkAccess = network
	return spec, nil
}

func fillScopeBindingOptions(binding *compiledPolicyBinding, spec policySpec, base *protectionPolicy) error {
	managed, e := normalizeManagedSignatures(spec.ManagedSignatures)
	if e != nil {
		return e
	}
	binding.ManagedOptions = effectiveManagedOptions(managed, spec.Mode)
	if settings := normalizeDeceptionActions(spec.DeceptionActions); settings != nil {
		target, e := divertTargetFor(settings.DivertUpstream)
		if e != nil {
			return e
		}
		binding.DeceptionActions = &compiledDeceptionActions{Settings: *settings, DivertTarget: target}
	}
	protection, e := policyProtection(base, spec, binding.ID)
	if e != nil {
		return e
	}
	binding.Protection = protection
	return nil
}

// scopeRuleCompile carries the per-application inputs of one scope's rule
// entries. Each entry points at a compiled body shared through the build pool.
type scopeRuleCompile struct {
	binding *compiledPolicyBinding
	scope   *policyScope
	pool    *ruleCompilePool
	site    int64
	seen    map[int64]bool
}

func (c *scopeRuleCompile) appendMember(member scopeMember) error {
	if member.Spec.Mode == "off" {
		return nil
	}
	if c.seen == nil {
		c.seen = map[int64]bool{}
	}
	for _, group := range effectivePolicyGroups(member.Spec) {
		for _, rule := range group.Rules {
			if c.seen[rule.RuleID] {
				continue
			}
			c.seen[rule.RuleID] = true
			if e := c.appendRule(member, group, rule); e != nil {
				return e
			}
		}
	}
	return nil
}

func (c *scopeRuleCompile) appendRule(member scopeMember, group policyGroup, rule policyRule) error {
	action := effectivePolicyRuleActionForSite(member.Spec, rule, c.scope.Technologies)
	// A deception action that lost its settings — the rule was edited after
	// the policy was saved — degrades to a plain block rather than failing
	// the snapshot: the client still never reaches the real upstream.
	if deceptionAction(action) && !c.binding.deceptionReadyFor(action) {
		action = "block"
	}
	body, e := c.pool.intern(rule.Spec, action)
	if e != nil {
		return e
	}
	c.binding.Rules = append(c.binding.Rules, compiledRule{compiledRuleBody: body, ID: rule.RuleID, SiteID: c.site, PolicyID: member.ID, PolicyRevision: member.Revision, GroupName: group.Name, GroupPrefix: group.PathPrefix, GroupMethods: group.Methods, Action: action})
	return nil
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

func init() { registerSnapshotSection(70, "policy bindings", (*App).loadPolicyBindings) }
