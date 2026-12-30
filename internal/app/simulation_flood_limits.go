package app

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Stable values the simulation reports for an application's own flood limits
// when a candidate assigns a policy to it (#873, item 15).
const (
	floodLimitEffectStay         = "stay"
	floodLimitEffectChange       = "change"
	floodLimitEffectStopBlocking = "stop_blocking"
)

// simulationFloodLimitEffect reports how one candidate policy assignment
// changes the flood limits an application configured on its own protection
// settings. The compiled candidate bindings decide the effective limits, so
// stacked policies composing a scope and higher-priority overlapping scopes
// are reported where they win clients the assignment's scope covers.
type simulationFloodLimitEffect struct {
	SiteID      int64                 `json:"site_id"`
	Name        string                `json:"name,omitempty"`
	PolicyID    int64                 `json:"policy_id"`
	PolicyName  string                `json:"policy_name,omitempty"`
	SourceCIDRs []string              `json:"source_cidrs,omitempty"`
	Effect      string                `json:"effect"`
	Application simulationFloodLimits `json:"application_limits"`
	Effective   simulationFloodLimits `json:"effective_limits"`
	// EffectivePolicies names the policy or stacked policies whose compiled
	// binding supplies Effective when that is not the assigned policy alone.
	EffectivePolicies []composedPolicySummary `json:"effective_policies,omitempty"`
	Message           string                  `json:"message"`
}

// simulationFloodLimits is the flood-protection mode and budgets compared
// between an application's own settings and the effective compiled binding.
type simulationFloodLimits struct {
	Mode                  string `json:"mode"`
	RequestsPerSecond     int    `json:"requests_per_second"`
	Burst                 int    `json:"burst"`
	SiteRequestsPerSecond int    `json:"site_requests_per_second"`
	SiteBurst             int    `json:"site_burst"`
}

// simulationFloodSource names the compiled binding the effective limits were
// read from, so the message explains stacked or higher-priority selection.
type simulationFloodSource struct {
	contributors   []composedPolicyRef
	scope          []string
	sameAsAssigned bool
}

// simulationClientScope is one client coverage surface: all clients, or a
// list of prefixes.
type simulationClientScope struct {
	all      bool
	prefixes []netip.Prefix
}

// simulationFloodLimitEffects lists every policy assignment the candidate
// adds that replaces an application's own active flood limits, sorted by
// application and policy, together with the warning sentence for each one.
func simulationFloodLimitEffects(before, after simulationConfigState, candidate *snapshot) ([]simulationFloodLimitEffect, []string, error) {
	prior := map[string]bool{}
	for _, assignment := range before.Assignments {
		prior[simulationAssignmentKey(assignment.PolicyID, assignment.SiteID, assignment.SourceCIDRs)] = true
	}
	effects := []simulationFloodLimitEffect{}
	for _, assignment := range after.Assignments {
		key := simulationAssignmentKey(assignment.PolicyID, assignment.SiteID, assignment.SourceCIDRs)
		if prior[key] {
			continue
		}
		effect, ok, e := simulationFloodEffectForAssignment(before, after, candidate, assignment)
		if e != nil {
			return nil, nil, e
		}
		if ok {
			effects = append(effects, effect)
		}
	}
	sort.Slice(effects, func(i, j int) bool {
		if effects[i].SiteID != effects[j].SiteID {
			return effects[i].SiteID < effects[j].SiteID
		}
		if effects[i].PolicyID != effects[j].PolicyID {
			return effects[i].PolicyID < effects[j].PolicyID
		}
		return strings.Join(effects[i].SourceCIDRs, ",") < strings.Join(effects[j].SourceCIDRs, ",")
	})
	warnings := make([]string, 0, len(effects))
	for _, effect := range effects {
		warnings = append(warnings, effect.Message)
	}
	return effects, warnings, nil
}

// simulationFloodEffectForAssignment builds the report for one assignment
// the candidate adds, skipping applications without saved active flood limits
// (their own protection mode is off or no settings were ever stored).
func simulationFloodEffectForAssignment(before, after simulationConfigState, candidate *snapshot, assignment simulationAssignmentRow) (simulationFloodLimitEffect, bool, error) {
	app, ok, e := simulationApplicationFloodLimits(before.Protection[assignment.SiteID])
	if e != nil || !ok {
		return simulationFloodLimitEffect{}, false, e
	}
	rawPolicy, ok := after.Policies[assignment.PolicyID]
	if !ok {
		return simulationFloodLimitEffect{}, false, nil
	}
	var spec policySpec
	if e = json.Unmarshal(rawPolicy, &spec); e != nil {
		return simulationFloodLimitEffect{}, false, fmt.Errorf("read assigned policy spec: %w", e)
	}
	effective, source, ok := simulationFloodEffectiveBinding(candidate, assignment)
	if !ok {
		effective = simulationPolicyFloodLimits(spec)
	}
	name := after.Sites[assignment.SiteID].Name
	if name == "" {
		name = before.Sites[assignment.SiteID].Name
	}
	cidrs := append([]string{}, assignment.SourceCIDRs...)
	sort.Strings(cidrs)
	effect := simulationFloodLimitEffect{
		SiteID:      assignment.SiteID,
		Name:        name,
		PolicyID:    assignment.PolicyID,
		PolicyName:  spec.Name,
		SourceCIDRs: cidrs,
		Effect:      simulationFloodEffectKind(app, effective),
		Application: app,
		Effective:   effective,
	}
	if len(source.contributors) > 0 && !source.sameAsAssigned {
		effect.EffectivePolicies = simulationFloodContributorSummaries(source.contributors)
	}
	effect.Message = simulationFloodEffectMessage(effect, source)
	return effect, true, nil
}

// simulationFloodEffectiveBinding resolves the compiled candidate binding
// that supplies flood limits for clients the assignment's scope covers. It
// returns false when no compiled binding is available so the caller falls
// back to the assigned policy's own spec.
func simulationFloodEffectiveBinding(candidate *snapshot, assignment simulationAssignmentRow) (simulationFloodLimits, simulationFloodSource, bool) {
	if candidate == nil {
		return simulationFloodLimits{}, simulationFloodSource{}, false
	}
	assignmentScope, ok := simulationScopeOf(assignment.SourceCIDRs)
	if !ok {
		return simulationFloodLimits{}, simulationFloodSource{}, false
	}
	serving := []compiledPolicyBinding{}
	earlier := []compiledPolicyBinding{}
	for _, binding := range candidate.policyBindings[assignment.SiteID] {
		if binding.Protection != nil && simulationBindingServesScope(binding, assignmentScope, earlier) {
			serving = append(serving, binding)
		}
		earlier = append(earlier, binding)
	}
	if len(serving) == 0 {
		return simulationFloodLimits{}, simulationFloodSource{}, false
	}
	chosen := serving[0]
	for _, binding := range serving[1:] {
		if simulationFloodLessProtective(simulationFloodBindingLimits(binding), simulationFloodBindingLimits(chosen)) {
			chosen = binding
		}
	}
	source := simulationFloodSourceForBinding(chosen, assignment.PolicyID, assignmentScope)
	return simulationFloodBindingLimits(chosen), source, true
}

// simulationScopeOf parses an assignment's source CIDRs into a client scope.
// An empty list means the default scope covering all clients.
func simulationScopeOf(cidrs []string) (simulationClientScope, bool) {
	if len(cidrs) == 0 {
		return simulationClientScope{all: true}, true
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		prefix, e := netip.ParsePrefix(strings.TrimSpace(raw))
		if e != nil {
			return simulationClientScope{}, false
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return simulationClientScope{prefixes: prefixes}, true
}

// simulationBindingServesScope reports whether selectPolicy can choose this
// binding for at least one client inside the assignment scope, considering
// the bindings that precede it in priority order.
func simulationBindingServesScope(binding compiledPolicyBinding, assignment simulationClientScope, earlier []compiledPolicyBinding) bool {
	intersect := simulationScopeIntersect(assignment, simulationScopeOfPrefixes(binding.CIDRs))
	if simulationScopeEmpty(intersect) {
		return false
	}
	coveredAll, earlierPrefixes := simulationEarlierCoverage(earlier)
	if coveredAll {
		return false
	}
	return !simulationScopeCovered(intersect, simulationClientScope{prefixes: earlierPrefixes})
}

// simulationEarlierCoverage unions the scopes of bindings that precede one.
func simulationEarlierCoverage(earlier []compiledPolicyBinding) (bool, []netip.Prefix) {
	prefixes := []netip.Prefix{}
	for _, binding := range earlier {
		if len(binding.CIDRs) == 0 {
			return true, nil
		}
		prefixes = append(prefixes, binding.CIDRs...)
	}
	return false, prefixes
}

func simulationScopeOfPrefixes(prefixes []netip.Prefix) simulationClientScope {
	if len(prefixes) == 0 {
		return simulationClientScope{all: true}
	}
	return simulationClientScope{prefixes: prefixes}
}

func simulationScopeEmpty(scope simulationClientScope) bool {
	return !scope.all && len(scope.prefixes) == 0
}

// simulationScopeIntersect returns the clients contained in both scopes.
func simulationScopeIntersect(left, right simulationClientScope) simulationClientScope {
	if left.all {
		return right
	}
	if right.all {
		return left
	}
	seen := map[string]bool{}
	out := []netip.Prefix{}
	for _, a := range left.prefixes {
		for _, b := range right.prefixes {
			narrower, ok := simulationNarrowerPrefix(a, b)
			if ok && !seen[narrower.String()] {
				seen[narrower.String()] = true
				out = append(out, narrower)
			}
		}
	}
	return simulationClientScope{prefixes: out}
}

func simulationNarrowerPrefix(left, right netip.Prefix) (netip.Prefix, bool) {
	if left.Addr().Is4() != right.Addr().Is4() {
		return netip.Prefix{}, false
	}
	if left.Bits() <= right.Bits() && left.Contains(right.Addr()) {
		return right.Masked(), true
	}
	if right.Bits() < left.Bits() && right.Contains(left.Addr()) {
		return left.Masked(), true
	}
	return netip.Prefix{}, false
}

// simulationScopeCovered reports whether covers contains every client in
// scope.
func simulationScopeCovered(scope, covers simulationClientScope) bool {
	if covers.all {
		return true
	}
	if scope.all {
		v4 := netip.MustParsePrefix("0.0.0.0/0")
		v6 := netip.MustParsePrefix("::/0")
		return simulationPrefixCovered(v4, covers.prefixes) && simulationPrefixCovered(v6, covers.prefixes)
	}
	for _, prefix := range scope.prefixes {
		if !simulationPrefixCovered(prefix, covers.prefixes) {
			return false
		}
	}
	return true
}

// simulationPrefixCovered reports whether the union of covers contains the
// whole prefix. Recursion is bounded by the address width: each step narrows
// the prefix by one bit and stops at full width.
func simulationPrefixCovered(prefix netip.Prefix, covers []netip.Prefix) bool {
	prefix = prefix.Masked()
	relevant := []netip.Prefix{}
	for _, cover := range covers {
		cover = cover.Masked()
		if cover.Addr().Is4() != prefix.Addr().Is4() {
			continue
		}
		if cover.Bits() <= prefix.Bits() && cover.Contains(prefix.Addr()) {
			return true
		}
		if prefix.Bits() < cover.Bits() && prefix.Contains(cover.Addr()) {
			relevant = append(relevant, cover)
		}
	}
	if len(relevant) == 0 || prefix.Bits() == prefix.Addr().BitLen() {
		return false
	}
	low, high := simulationSplitPrefix(prefix)
	return simulationPrefixCovered(low, relevant) && simulationPrefixCovered(high, relevant)
}

// simulationSplitPrefix splits one prefix into its two immediately narrower
// halves.
func simulationSplitPrefix(prefix netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := prefix.Bits() + 1
	addr := prefix.Masked().Addr()
	raw := addr.As16()
	if addr.Is4() {
		v4 := addr.As4()
		raw = [16]byte{v4[0], v4[1], v4[2], v4[3]}
	}
	raw[prefix.Bits()/8] |= 1 << (7 - prefix.Bits()%8)
	var highAddr netip.Addr
	if addr.Is4() {
		highAddr = netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]})
	} else {
		highAddr = netip.AddrFrom16(raw)
	}
	low := netip.PrefixFrom(addr, bits).Masked()
	high := netip.PrefixFrom(highAddr, bits).Masked()
	return low, high
}

// simulationFloodBindingLimits reads the flood mode and budgets a compiled
// binding serves.
func simulationFloodBindingLimits(binding compiledPolicyBinding) simulationFloodLimits {
	if binding.Protection == nil {
		return simulationFloodLimits{}
	}
	p := binding.Protection
	return simulationFloodLimits{
		Mode:                  p.Mode,
		RequestsPerSecond:     p.RequestsPerSecond,
		Burst:                 p.Burst,
		SiteRequestsPerSecond: p.SiteRequestsPerSecond,
		SiteBurst:             p.SiteBurst,
	}
}

// simulationFloodLessProtective orders two limit sets from stricter to looser
// so a split client scope reports its weakest outcome.
func simulationFloodLessProtective(a, b simulationFloodLimits) bool {
	rankA, rankB := simulationFloodModeRank(a.Mode), simulationFloodModeRank(b.Mode)
	if rankA != rankB {
		return rankA < rankB
	}
	if a.RequestsPerSecond != b.RequestsPerSecond {
		return a.RequestsPerSecond > b.RequestsPerSecond
	}
	if a.Burst != b.Burst {
		return a.Burst > b.Burst
	}
	if a.SiteRequestsPerSecond != b.SiteRequestsPerSecond {
		return a.SiteRequestsPerSecond > b.SiteRequestsPerSecond
	}
	return a.SiteBurst > b.SiteBurst
}

func simulationFloodModeRank(mode string) int {
	if mode == "block" {
		return 2
	}
	if mode == "observe" {
		return 1
	}
	return 0
}

// simulationFloodSourceForBinding names the binding and its client scope.
func simulationFloodSourceForBinding(binding compiledPolicyBinding, policyID int64, assignment simulationClientScope) simulationFloodSource {
	contributors := binding.Contributors
	if len(contributors) == 0 {
		contributors = []composedPolicyRef{{ID: binding.ID, Name: binding.Name, Priority: binding.Priority}}
	}
	scope := make([]string, 0, len(binding.CIDRs))
	for _, prefix := range binding.CIDRs {
		scope = append(scope, prefix.String())
	}
	sort.Strings(scope)
	assignmentCIDRs := make([]string, 0, len(assignment.prefixes))
	for _, prefix := range assignment.prefixes {
		assignmentCIDRs = append(assignmentCIDRs, prefix.String())
	}
	sort.Strings(assignmentCIDRs)
	return simulationFloodSource{
		contributors:   contributors,
		scope:          scope,
		sameAsAssigned: len(contributors) == 1 && contributors[0].ID == policyID && scopeKey(scope) == scopeKey(assignmentCIDRs),
	}
}

func simulationFloodContributorSummaries(contributors []composedPolicyRef) []composedPolicySummary {
	out := make([]composedPolicySummary, 0, len(contributors))
	for _, contributor := range contributors {
		out = append(out, composedPolicySummary{ID: contributor.ID, Name: contributor.Name, Priority: contributor.Priority})
	}
	return out
}

// simulationApplicationFloodLimits reads an application's stored protection
// settings. Applications that never saved settings, or whose own flood
// component is off, have no local flood limits a policy can change.
func simulationApplicationFloodLimits(raw json.RawMessage) (simulationFloodLimits, bool, error) {
	if len(raw) == 0 {
		return simulationFloodLimits{}, false, nil
	}
	var settings ProtectionSettings
	if e := json.Unmarshal(raw, &settings); e != nil {
		return simulationFloodLimits{}, false, fmt.Errorf("read application protection settings: %w", e)
	}
	if settings.Mode == "off" {
		return simulationFloodLimits{}, false, nil
	}
	return simulationFloodLimits{
		Mode:                  settings.Mode,
		RequestsPerSecond:     settings.RequestsPerSecond,
		Burst:                 settings.Burst,
		SiteRequestsPerSecond: settings.SiteRequestsPerSecond,
		SiteBurst:             settings.SiteBurst,
	}, true, nil
}

// simulationPolicyFloodLimits is the flood behaviour an assigned policy
// compiles to on its own: policyProtection replaces the application's local
// mode and budgets with the policy's, and turns them off when flood is not
// enabled.
func simulationPolicyFloodLimits(spec policySpec) simulationFloodLimits {
	mode := "off"
	if spec.FloodEnabled {
		mode = spec.Mode
	}
	return simulationFloodLimits{
		Mode:                  mode,
		RequestsPerSecond:     spec.RequestsPerSecond,
		Burst:                 spec.Burst,
		SiteRequestsPerSecond: spec.SiteRequestsPerSecond,
		SiteBurst:             spec.SiteBurst,
	}
}

// simulationFloodEffectKind classifies how the assignment changes the
// application's own flood limits.
func simulationFloodEffectKind(app, effective simulationFloodLimits) string {
	if app == effective {
		return floodLimitEffectStay
	}
	if app.Mode == "block" && effective.Mode != "block" {
		return floodLimitEffectStopBlocking
	}
	return floodLimitEffectChange
}

// simulationFloodEffectMessage renders the warning sentence an operator and
// an agent read without parsing the structured fields.
func simulationFloodEffectMessage(effect simulationFloodLimitEffect, source simulationFloodSource) string {
	scope := ""
	if len(effect.SourceCIDRs) > 0 {
		scope = " for clients " + strings.Join(effect.SourceCIDRs, ", ")
	}
	policy := fmt.Sprintf("policy %q", effect.PolicyName)
	if effect.PolicyName == "" {
		policy = fmt.Sprintf("policy %d", effect.PolicyID)
	}
	from := ""
	if !source.sameAsAssigned && len(source.contributors) > 0 {
		from = "; the effective limits come from " + simulationFloodSourceText(source)
	}
	switch effect.Effect {
	case floodLimitEffectStay:
		return fmt.Sprintf("Application %q keeps its own flood limits (%s) when %s is assigned%s%s.", effect.Name, simulationFloodLimitsText(effect.Application), policy, scope, from)
	case floodLimitEffectStopBlocking:
		return fmt.Sprintf("Application %q flood limits stop blocking when %s is assigned%s: application flood mode is %s and the effective policy mode is %s%s.", effect.Name, policy, scope, effect.Application.Mode, effect.Effective.Mode, from)
	default:
		return fmt.Sprintf("Application %q flood limits change from %s to %s when %s is assigned%s%s.", effect.Name, simulationFloodLimitsText(effect.Application), simulationFloodLimitsText(effect.Effective), policy, scope, from)
	}
}

// simulationFloodSourceText renders the effective binding's policies and
// client scope.
func simulationFloodSourceText(source simulationFloodSource) string {
	names := make([]string, 0, len(source.contributors))
	for _, contributor := range source.contributors {
		if contributor.Name != "" {
			names = append(names, fmt.Sprintf("%q", contributor.Name))
		} else {
			names = append(names, fmt.Sprintf("%d", contributor.ID))
		}
	}
	label := "the policy stack " + strings.Join(names, ", ")
	if len(names) == 1 {
		label = "policy " + names[0]
	}
	scope := " for all clients"
	if len(source.scope) > 0 {
		scope = " for clients " + strings.Join(source.scope, ", ")
	}
	return label + scope
}

// simulationFloodLimitsText renders one mode and budget set.
func simulationFloodLimitsText(l simulationFloodLimits) string {
	return fmt.Sprintf("mode %s, %d requests/s with burst %d per client, %d requests/s with burst %d per application", l.Mode, l.RequestsPerSecond, l.Burst, l.SiteRequestsPerSecond, l.SiteBurst)
}

// simulationAssignmentKey identifies one policy assignment scope so an
// assignment already stored before the candidate is not reported as new.
func simulationAssignmentKey(policyID, siteID int64, cidrs []string) string {
	copied := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		copied = append(copied, strings.TrimSpace(cidr))
	}
	sort.Strings(copied)
	return fmt.Sprintf("%d|%d|%s", policyID, siteID, strings.Join(copied, ","))
}
