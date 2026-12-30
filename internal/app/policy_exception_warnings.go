package app

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// maxStackedExceptionWarnings bounds how many application/policy collisions
// one policy save reports; the rest are summarized in a final warning.
const maxStackedExceptionWarnings = 20

// otherSitePolicy is one other policy assigned to an application this save
// assigned too.
type otherSitePolicy struct {
	id   int64
	name string
	spec []byte
}

// stackedExceptionWarning groups the rules one saved exception leaves
// unexcluded in another policy covering the same application.
type stackedExceptionWarning struct {
	siteID     int64
	siteName   string
	policyID   int64
	policyName string
	ruleIDs    []int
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

// stackedExceptionWarnings reports rules named by scoped exceptions this save
// added or changed while another policy covering the same application still
// leaves those rules unexcluded under its managed signatures (#873, item 5).
// An exception in one policy does not stop another policy on the same
// application from applying the same rule, so the save names the collisions.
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
	names, e := loadPolicySiteNames(ctx, tx, sites)
	if e != nil {
		return nil, e
	}
	others, e := loadOtherSitePolicies(ctx, tx, sites, check.policyID)
	if e != nil {
		return nil, e
	}
	now := time.Now()
	var warnings []stackedExceptionWarning
	for _, site := range sites {
		for _, other := range others[site] {
			ruleIDs, e := otherPolicyUnexcludedRules(other, added, now)
			if e != nil {
				return nil, e
			}
			if len(ruleIDs) == 0 {
				continue
			}
			warnings = append(warnings, stackedExceptionWarning{
				siteID:     site,
				siteName:   names[site],
				policyID:   other.id,
				policyName: other.name,
				ruleIDs:    ruleIDs,
			})
		}
	}
	sort.Slice(warnings, func(i, j int) bool {
		if warnings[i].siteID != warnings[j].siteID {
			return warnings[i].siteID < warnings[j].siteID
		}
		return warnings[i].policyID < warnings[j].policyID
	})
	return formatStackedExceptionWarnings(warnings), nil
}

// addedScopedExclusions returns the entries whose scope key is absent from
// the stored policy (all entries on create).
func addedScopedExclusions(next []signatureException, prior policySavePrior) []signatureException {
	seen := map[string]bool{}
	if prior.hasPrior {
		for _, entry := range prior.spec.ManagedSignatures.ScopedExclusions {
			seen[exclusionKey(entry)] = true
		}
	}
	out := []signatureException{}
	for _, entry := range next {
		if len(entry.RuleIDs) == 0 {
			continue
		}
		key := exclusionKey(entry)
		if seen[key] {
			continue
		}
		seen[key] = true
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

// loadOtherSitePolicies loads every other policy assigned to one of the
// applications this save covers.
func loadOtherSitePolicies(ctx context.Context, tx pgx.Tx, sites []int64, policyID int64) (map[int64][]otherSitePolicy, error) {
	rows, e := tx.Query(ctx, "SELECT b.site_id,p.id,coalesce(p.spec->>'name',''),p.spec FROM policy_assignments b JOIN policies p ON p.id=b.policy_id WHERE b.site_id = ANY($1) AND p.id<>$2 ORDER BY b.site_id,p.id", sites, policyID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[int64][]otherSitePolicy{}
	for rows.Next() {
		var siteID int64
		var entry otherSitePolicy
		if e = rows.Scan(&siteID, &entry.id, &entry.name, &entry.spec); e != nil {
			return nil, e
		}
		out[siteID] = append(out[siteID], entry)
	}
	return out, rows.Err()
}

// otherPolicyUnexcludedRules lists the rules the saved exceptions name that
// one other policy's managed signatures still leave unexcluded for the same
// scope.
func otherPolicyUnexcludedRules(other otherSitePolicy, added []signatureException, now time.Time) ([]int, error) {
	var spec policySpec
	if e := json.Unmarshal(other.spec, &spec); e != nil {
		return nil, fmt.Errorf("policy %d spec could not be read for exception warnings: %w", other.id, e)
	}
	options, e := normalizeManagedSignatures(spec.ManagedSignatures)
	if e != nil {
		return nil, fmt.Errorf("policy %d managed signatures could not be normalized: %w", other.id, e)
	}
	options = effectiveManagedOptions(options, spec.Mode)
	if options.Mode == "off" {
		return nil, nil
	}
	found := map[int]bool{}
	for _, exception := range added {
		for _, id := range exception.RuleIDs {
			if !otherPolicyExemptsRule(options, id, exception, now) {
				found[id] = true
			}
		}
	}
	ids := make([]int, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids, nil
}

// otherPolicyExemptsRule reports whether one other policy's options exempt a
// rule for the saved exception's scope through a policy-wide exclusion or an
// active scoped exclusion covering the same path, parameters and clients.
func otherPolicyExemptsRule(options managedSignatureOptions, ruleID int, saved signatureException, now time.Time) bool {
	if containsInt(options.Exclusions, ruleID) {
		return true
	}
	for _, candidate := range options.ScopedExclusions {
		if candidate.ExpiresAt != nil && !now.Before(*candidate.ExpiresAt) {
			continue
		}
		if !containsInt(candidate.RuleIDs, ruleID) {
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
// parameter, and the same client range when both restrict clients.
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
	left := canonicalExclusionCIDRs(other)
	right := canonicalExclusionCIDRs(saved)
	return strings.Join(left, ",") == strings.Join(right, ",")
}

func canonicalExclusionCIDRs(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, canonicalExclusionCIDR(value))
	}
	return uniqueSorted(out)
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
	return fmt.Sprintf("Policy %q also covers application %q and does not exclude %s %s from its managed signatures; an exception saved in this policy does not stop that policy.", policyName, siteName, noun, strings.Join(ids, ", "))
}
