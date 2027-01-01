package app

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// maxStackedExceptionWarnings bounds how many application/policy collisions
// one policy save reports; the rest are summarized in a final warning.
const maxStackedExceptionWarnings = 20

// stackedExceptionWarning groups the rules one saved exception leaves
// unexcluded in another client scope's composed binding that policy selection
// can choose on the same application. policyID and policyName are the scope's
// lead policy, the identity the composed binding carries.
type stackedExceptionWarning struct {
	siteID      int64
	siteName    string
	policyID    int64
	policyName  string
	ruleIDs     []int
	clientScope string
}

// stackedExceptionCheck carries the saved policy state one collision check
// reads.
type stackedExceptionCheck struct {
	ctx         context.Context
	tx          pgx.Tx
	policyID    int64
	spec        policySpec
	prior       policySavePrior
	assignments []policyAssignment
}

// siteScopeCheck carries the per-application inputs the stacked warning walk
// reads.
type siteScopeCheck struct {
	policyID   int64
	siteID     int64
	siteName   string
	added      []signatureException
	now        time.Time
	categories *ruleCategoryIndex
}

// stackedExceptionWarnings reports rules named by scoped exceptions this save
// added or changed while another policy in a different client scope that
// policy selection can choose on the same application still leaves those
// rules unexcluded under its managed signatures (#873, item 5). Policies in
// the saved policy's own client scope compose into one binding whose scoped
// exclusions union, so they are not named.
func stackedExceptionWarnings(check stackedExceptionCheck) ([]string, error) {
	ctx, tx := check.ctx, check.tx
	added := addedScopedExclusions(check.spec.ManagedSignatures.ScopedExclusions, check.prior)
	if len(added) == 0 {
		return nil, nil
	}
	sites := assignmentSiteIDs(check.assignments)
	if len(sites) == 0 {
		return nil, nil
	}
	index := policyExceptionCategoryIndex(ctx, tx, check.spec.ManagedSignatures)
	scopes, e := loadPolicyScopes(ctx, tx, check.policyID, &check.spec)
	if e != nil {
		return nil, e
	}
	names, e := loadPolicySiteNames(ctx, tx, sites)
	if e != nil {
		return nil, e
	}
	now := time.Now()
	var warnings []stackedExceptionWarning
	for _, site := range sites {
		scope := siteScopeCheck{policyID: check.policyID, siteID: site, siteName: names[site], added: added, now: now, categories: index}
		warnings = append(warnings, siteStackedWarnings(scopes[site], scope)...)
	}
	sort.Slice(warnings, func(i, j int) bool {
		if warnings[i].siteID != warnings[j].siteID {
			return warnings[i].siteID < warnings[j].siteID
		}
		return warnings[i].policyID < warnings[j].policyID
	})
	return formatStackedExceptionWarnings(warnings), nil
}

// siteStackedWarnings reports the other client scopes on one application whose
// binding policy selection can still choose leaves a saved exception's rules
// unexcluded. Every scope composes into one binding the way the snapshot
// compiles it — the saved policy's own scope includes the saved exception, and
// another scope's enforcing members union their exclusions — so a scope is
// named only when its composed options leave the rule unexcluded, once per
// scope under the lead policy's name.
func siteStackedWarnings(siteScopes []policyScope, check siteScopeCheck) []stackedExceptionWarning {
	saved := savedScopeIndex(siteScopes, check.policyID)
	if saved < 0 {
		return nil
	}
	reachable := scopeReachability(siteScopes)
	out := []stackedExceptionWarning{}
	for n := range siteScopes {
		if n == saved || !reachable[n] {
			continue
		}
		ruleIDs := composedScopeCollisionRules(siteScopes[n].Members, check.added, check.now, check.categories)
		if len(ruleIDs) == 0 {
			continue
		}
		lead := siteScopes[n].Members[0]
		out = append(out, stackedExceptionWarning{
			siteID:      check.siteID,
			siteName:    check.siteName,
			policyID:    lead.ID,
			policyName:  lead.Name,
			ruleIDs:     ruleIDs,
			clientScope: scopeClientText(siteScopes[n].CIDRs),
		})
	}
	return out
}

// composedScopeCollisionRules composes one other client scope's enforcing
// members the way the snapshot compiles them (composeManagedOptions unions
// every enforcing member's exclusions and scoped exclusions) and lists the
// saved rules that composed binding leaves unexcluded. A scope that cannot
// compose produces no composed binding, so it reports nothing.
func composedScopeCollisionRules(members []scopeMember, added []signatureException, now time.Time, index *ruleCategoryIndex) []int {
	if len(members) == 0 {
		return nil
	}
	options, e := composeManagedOptions(members)
	if e != nil {
		return nil
	}
	return optionsCollisionRules(options, added, now, index)
}

// savedScopeIndex finds the client scope a policy's assignment occupies.
func savedScopeIndex(siteScopes []policyScope, policyID int64) int {
	for n := range siteScopes {
		for _, member := range siteScopes[n].Members {
			if member.ID == policyID {
				return n
			}
		}
	}
	return -1
}

// addedScopedExclusions returns the entries the stored policy does not carry
// unchanged, comparing both scope key and expiry end (all entries on create).
func addedScopedExclusions(next []signatureException, prior policySavePrior) []signatureException {
	stored := []signatureException{}
	if prior.hasPrior {
		stored = prior.spec.ManagedSignatures.ScopedExclusions
	}
	out := []signatureException{}
	for _, entry := range next {
		if len(entry.RuleIDs) == 0 && len(entry.RuleCategories) == 0 {
			continue
		}
		if carriedExclusion(stored, entry) || carriedExclusion(out, entry) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// loadPolicySiteNames reads the application names for the warning text.
func loadPolicySiteNames(ctx context.Context, tx pgx.Tx, sites []int64) (map[int64]string, error) {
	rows, e := tx.Query(ctx, "SELECT id,name FROM sites WHERE id = ANY($1)", sites)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	names := map[int64]string{}
	for rows.Next() {
		var id int64
		var name string
		if e = rows.Scan(&id, &name); e != nil {
			return nil, e
		}
		names[id] = name
	}
	return names, rows.Err()
}

// optionsCollisionRules lists the rules the saved exceptions name that one
// composed binding's managed signature options leave unexcluded for the same
// scope.
func optionsCollisionRules(options managedSignatureOptions, added []signatureException, now time.Time, index *ruleCategoryIndex) []int {
	if options.Mode == "off" {
		return nil
	}
	found := map[int]bool{}
	for _, exception := range added {
		for id := range exceptionRuleIDSet(exception, index) {
			if !otherPolicyExemptsRule(options, id, exception, now, index) {
				found[id] = true
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	ids := make([]int, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}

// otherPolicyExemptsRule reports whether one other policy's options exempt a
// rule for the saved exception's scope through a policy-wide exclusion or an
// active scoped exclusion covering the same path, parameters and clients.
func otherPolicyExemptsRule(options managedSignatureOptions, ruleID int, saved signatureException, now time.Time, categoryIndex ...*ruleCategoryIndex) bool {
	var index *ruleCategoryIndex
	if len(categoryIndex) > 0 {
		index = categoryIndex[0]
	}
	if containsInt(options.Exclusions, ruleID) {
		return true
	}
	for _, candidate := range options.ScopedExclusions {
		if candidate.ExpiresAt != nil && !now.Before(*candidate.ExpiresAt) {
			continue
		}
		if !containsInt(candidate.RuleIDs, ruleID) && !exceptionCarriesCategory(candidate, ruleID, index) {
			continue
		}
		if exclusionScopeCovers(candidate, saved) {
			return true
		}
	}
	return false
}

// exclusionScopeCovers reports whether another scoped exclusion covers the
// whole scope of a saved exception: at least its path prefix, every saved
// parameter, and every saved client CIDR inside another client CIDR.
func exclusionScopeCovers(other, saved signatureException) bool {
	if !pathScopeCovers(other.PathPrefix, saved.PathPrefix) {
		return false
	}
	if !parametersCover(other.Parameters, saved.Parameters) {
		return false
	}
	return cidrScopeCovers(other.ClientCIDRs, saved.ClientCIDRs)
}

func pathScopeCovers(other, saved string) bool {
	if other == "" {
		return true
	}
	if saved == "" {
		return false
	}
	return strings.HasPrefix(matchPath(saved), matchPath(other))
}

func parametersCover(other, saved []string) bool {
	if len(other) == 0 {
		return true
	}
	if len(saved) == 0 {
		return false
	}
	have := map[string]bool{}
	for _, name := range other {
		have[name] = true
	}
	for _, name := range saved {
		if !have[name] {
			return false
		}
	}
	return true
}

func cidrScopeCovers(other, saved []string) bool {
	if len(other) == 0 {
		return true
	}
	if len(saved) == 0 {
		return false
	}
	others := canonicalExclusionPrefixes(other)
	for _, raw := range canonicalExclusionCIDRs(saved) {
		prefix, e := netip.ParsePrefix(raw)
		if e != nil || !containedInAnyPrefix(prefix, others) {
			return false
		}
	}
	return true
}

func canonicalExclusionPrefixes(values []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, raw := range canonicalExclusionCIDRs(values) {
		if prefix, e := netip.ParsePrefix(raw); e == nil {
			out = append(out, prefix)
		}
	}
	return out
}

func containedInAnyPrefix(target netip.Prefix, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Bits() <= target.Bits() && prefix.Contains(target.Addr()) {
			return true
		}
	}
	return false
}

func canonicalExclusionCIDRs(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, canonicalExclusionCIDR(value))
	}
	return uniqueSorted(out)
}

// scopeClientText names the clients an assignment scope covers for a warning
// sentence.
func scopeClientText(cidrs []string) string {
	if len(cidrs) == 0 {
		return "all clients"
	}
	return "clients in " + strings.Join(canonicalExclusionCIDRs(cidrs), ", ")
}

// scopeReachability reports, in binding precedence order, whether policy
// selection can choose each scope for at least one client address. A scope
// whose client ranges are fully covered by earlier scopes is never selected.
func scopeReachability(siteScopes []policyScope) []bool {
	reachable := make([]bool, len(siteScopes))
	covered := []netip.Prefix{}
	for n := range siteScopes {
		prefixes, ok := scopeClientPrefixes(siteScopes[n].CIDRs)
		if !ok {
			reachable[n] = true
			continue
		}
		reachable[n] = len(subtractPrefixes(prefixes, covered)) > 0
		covered = append(covered, prefixes...)
	}
	return reachable
}

// scopeClientPrefixes turns one scope's client ranges into prefixes; a scope
// with no CIDRs matches every IPv4 and IPv6 client.
func scopeClientPrefixes(cidrs []string) ([]netip.Prefix, bool) {
	if len(cidrs) == 0 {
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, true
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		prefix, e := netip.ParsePrefix(raw)
		if e != nil {
			return nil, false
		}
		out = append(out, prefix.Masked())
	}
	return out, true
}

// subtractPrefixes returns the prefixes covering bases minus every remove.
func subtractPrefixes(bases, removes []netip.Prefix) []netip.Prefix {
	current := append([]netip.Prefix{}, bases...)
	for _, remove := range removes {
		if len(current) == 0 {
			break
		}
		next := make([]netip.Prefix, 0, len(current))
		for _, base := range current {
			next = append(next, subtractPrefix(base, remove)...)
		}
		current = next
	}
	return current
}

// subtractPrefix returns the prefixes covering base minus remove.
func subtractPrefix(base, remove netip.Prefix) []netip.Prefix {
	base = base.Masked()
	remove = remove.Masked()
	if base.Addr().Is4() != remove.Addr().Is4() {
		return []netip.Prefix{base}
	}
	if remove.Bits() <= base.Bits() {
		if remove.Contains(base.Addr()) {
			return nil
		}
		return []netip.Prefix{base}
	}
	if !base.Contains(remove.Addr()) {
		return []netip.Prefix{base}
	}
	leftovers := []netip.Prefix{}
	current := base
	for bits := base.Bits(); bits < remove.Bits(); bits++ {
		left, right := splitPrefix(current)
		if right.Contains(remove.Addr()) {
			leftovers = append(leftovers, left)
			current = right
		} else {
			leftovers = append(leftovers, right)
			current = left
		}
	}
	return leftovers
}

// splitPrefix divides a prefix into its two halves.
func splitPrefix(prefix netip.Prefix) (netip.Prefix, netip.Prefix) {
	prefix = prefix.Masked()
	bits := prefix.Bits() + 1
	addr := prefix.Addr()
	if addr.Is4() {
		b := addr.As4()
		b[(bits-1)/8] |= byte(1 << (7 - uint((bits-1)%8)))
		left := netip.PrefixFrom(addr, bits).Masked()
		right := netip.PrefixFrom(netip.AddrFrom4(b), bits).Masked()
		return left, right
	}
	b := addr.As16()
	b[(bits-1)/8] |= byte(1 << (7 - uint((bits-1)%8)))
	left := netip.PrefixFrom(addr, bits).Masked()
	right := netip.PrefixFrom(netip.AddrFrom16(b), bits).Masked()
	return left, right
}

func formatStackedExceptionWarnings(warnings []stackedExceptionWarning) []string {
	if len(warnings) == 0 {
		return nil
	}
	extra := 0
	if len(warnings) > maxStackedExceptionWarnings {
		extra = len(warnings) - maxStackedExceptionWarnings
		warnings = warnings[:maxStackedExceptionWarnings]
	}
	out := make([]string, 0, len(warnings)+1)
	for _, warning := range warnings {
		out = append(out, formatStackedExceptionWarning(warning))
	}
	if extra > 0 {
		out = append(out, fmt.Sprintf("%d more policy and application pairs also leave the saved exception's rules unexcluded.", extra))
	}
	return out
}

func formatStackedExceptionWarning(warning stackedExceptionWarning) string {
	ids := make([]string, 0, len(warning.ruleIDs))
	for _, id := range warning.ruleIDs {
		ids = append(ids, strconv.Itoa(id))
	}
	noun := "rules"
	if len(ids) == 1 {
		noun = "rule"
	}
	policyName := warning.policyName
	if policyName == "" {
		policyName = fmt.Sprintf("#%d", warning.policyID)
	}
	siteName := warning.siteName
	if siteName == "" {
		siteName = fmt.Sprintf("#%d", warning.siteID)
	}
	clients := warning.clientScope
	if clients == "" {
		clients = "all clients"
	}
	return fmt.Sprintf("Policy %q also covers application %q for %s and does not exclude %s %s from its managed signatures; an exception saved in this policy does not stop that policy.", policyName, siteName, clients, noun, strings.Join(ids, ", "))
}
