package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"

	"github.com/jackc/pgx/v5"
)

// managedEngineMemoryBudget resolves the replica's engine memory budget in
// bytes: the configured MANAGED_ENGINE_MEMORY when it is in range, otherwise
// the default. Configs built directly (tests, bare App literals) carry the
// zero value and get the default. The budget orders LRU eviction and feeds
// the capacity guidance; it is not a save-time rejection (issue #236).
func (a *App) managedEngineMemoryBudget() int64 {
	if a.cfg.ManagedEngineMemory >= minManagedEngineMemory && a.cfg.ManagedEngineMemory <= maxManagedEngineMemory {
		return a.cfg.ManagedEngineMemory
	}
	return defaultManagedEngineMemory
}

type managedConfigurationPolicy struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Mode string `json:"mode"`
}
type managedConfiguration struct {
	ID       string                       `json:"id"`
	Options  managedSignatureOptions      `json:"options"`
	Policies []managedConfigurationPolicy `json:"policies"`
}
type managedCapacity struct {
	MemoryBudget int64 `json:"memory_budget"`
	// EstimatedBytes approximates the resident cost of every distinct engine
	// the current policy set can compile (engineEstimate per key). Guidance,
	// not a bill: the budget orders eviction.
	EstimatedBytes int64 `json:"estimated_bytes"`
	Distinct       int   `json:"distinct"`
	// Engines, Evictions and Recompiles are the replica's live engine-pool
	// counters: resident engines now, cumulative LRU evictions and evicted
	// keys that had to compile again.
	Engines    int64 `json:"engines"`
	Evictions  int64 `json:"evictions"`
	Recompiles int64 `json:"recompiles"`
	// Configurations enumerates the distinct engine keys, Sites the
	// per-application stacking that produces them.
	Configurations []managedConfiguration `json:"configurations"`
	Sites          []siteComposition      `json:"sites"`
	// CommunityRules reports the stored-catalogue growth budget alongside the
	// engine budget so operators see both capacity surfaces in one place.
	CommunityRules communityRuleCapacity `json:"community_rules"`
}
type siteComposition struct {
	Site   int64                  `json:"site_id"`
	Scopes []siteCompositionScope `json:"scopes"`
}
type siteCompositionScope struct {
	SourceCIDRs     []string                     `json:"source_cidrs"`
	Policies        []managedConfigurationPolicy `json:"policies"`
	ConfigurationID string                       `json:"configuration_id,omitempty"`
}
type communityRuleCapacity struct {
	Limit          int `json:"limit"`
	Stored         int `json:"stored"`
	Remaining      int `json:"remaining"`
	PerSourceLimit int `json:"per_source_limit"`
	Sources        int `json:"sources"`
}
type policyCapacityCheckInput struct {
	PolicyID int64                   `json:"policy_id"`
	Mode     string                  `json:"mode"`
	Options  managedSignatureOptions `json:"options"`
}
type policyCapacityCheckOutput struct {
	MemoryBudget    int64    `json:"memory_budget"`
	EstimatedBytes  int64    `json:"estimated_bytes"`
	CandidateBytes  int64    `json:"candidate_bytes"`
	Distinct        int      `json:"distinct"`
	DistinctAfter   int      `json:"distinct_after"`
	WouldCreateNew  bool     `json:"would_create_new"`
	Blocked         bool     `json:"blocked"`
	NearestPolicyID int64    `json:"nearest_policy_id"`
	NearestPolicy   string   `json:"nearest_policy"`
	DifferingFields []string `json:"differing_fields"`
}

type sqlQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// activeManagedConfigurations computes the same distinct engine set that
// checkPolicyAssignments enforces at save time — assignments on enabled
// sites grouped into scopes, stacked scopes merged, off excluded — while
// keeping the policy references editors need. The optional replacement
// mirrors checkAssignedRuleCapacity so a preflight check can preview an edit.
func activeManagedConfigurations(ctx context.Context, db sqlQuerier, replacementID int64, replacement *policySpec) (map[string]*managedConfiguration, error) {
	scopes, e := loadPolicyScopes(ctx, db, replacementID, replacement)
	if e != nil {
		return nil, e
	}
	configurations, _, e := managedScopeConfigurations(scopes)
	return configurations, e
}

// managedScopeConfigurations composes every scope's merged managed options
// and returns the distinct engine set plus the per-site composition surface.
func managedScopeConfigurations(scopes map[int64][]policyScope) (map[string]*managedConfiguration, []siteComposition, error) {
	configurations := map[string]*managedConfiguration{}
	sites := []siteComposition{}
	for site, siteScopes := range scopes {
		composition := siteComposition{Site: site, Scopes: []siteCompositionScope{}}
		for n := range siteScopes {
			scope := &siteScopes[n]
			options := scope.Members[0].managed
			if len(scope.Members) > 1 {
				composed, e := composePolicySpecs(scope.Members)
				if e != nil {
					return nil, nil, e
				}
				options = composed.ManagedSignatures
			}
			entry := &siteCompositionScope{SourceCIDRs: scope.CIDRs, Policies: []managedConfigurationPolicy{}}
			for _, member := range scope.Members {
				entry.Policies = append(entry.Policies, managedConfigurationPolicy{ID: member.ID, Name: member.Name, Mode: member.Spec.Mode})
			}
			if options.Mode != "off" {
				// Normalize before keying so the engine set counted here is
				// the one the snapshot would resolve: defaults filled,
				// composition applied. The runtime struct does this at
				// load; the estimate only needs the same key discipline.
				normalized, e := normalizeManagedSignatures(options)
				if e != nil {
					return nil, nil, e
				}
				normalized = effectiveManagedOptions(normalized, normalized.Mode)
				key := managedEngineKey(normalized)
				existing := configurations[key]
				if existing == nil {
					digest := sha256.Sum256([]byte(key))
					existing = &managedConfiguration{ID: hex.EncodeToString(digest[:8]), Options: options, Policies: []managedConfigurationPolicy{}}
					configurations[key] = existing
				}
				seen := map[int64]bool{}
				for _, policy := range existing.Policies {
					seen[policy.ID] = true
				}
				for _, member := range scope.Members {
					if !seen[member.ID] {
						existing.Policies = append(existing.Policies, managedConfigurationPolicy{ID: member.ID, Name: member.Name, Mode: member.Spec.Mode})
						seen[member.ID] = true
					}
				}
				entry.ConfigurationID = existing.ID
			}
			composition.Scopes = append(composition.Scopes, *entry)
		}
		sites = append(sites, composition)
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].Site < sites[j].Site })
	return configurations, sites, nil
}

// hasEnabledAssignment reports whether a policy is bound to at least one
// enabled site — the only condition under which saving it compiles an engine.
func hasEnabledAssignment(ctx context.Context, db sqlQuerier, policyID int64) (bool, error) {
	rows, e := db.Query(ctx, "SELECT EXISTS(SELECT 1 FROM policy_assignments b JOIN sites s ON s.id=b.site_id WHERE s.enabled AND b.policy_id=$1)", policyID)
	if e != nil {
		return false, e
	}
	defer rows.Close()
	if !rows.Next() {
		return false, errors.New("assignment existence check returned no rows")
	}
	var exists bool
	if e = rows.Scan(&exists); e != nil {
		return false, e
	}
	return exists, rows.Err()
}

func (a *App) policyCapacityReport(w http.ResponseWriter, r *http.Request, _ identity) error {
	scopes, e := loadPolicyScopes(r.Context(), a.db, 0, nil)
	if e != nil {
		return e
	}
	configurations, sites, e := managedScopeConfigurations(scopes)
	if e != nil {
		return e
	}
	stats := a.engines.stats()
	report := managedCapacity{MemoryBudget: a.managedEngineMemoryBudget(), EstimatedBytes: a.estimatedEngineBytes(r.Context(), configurations), Distinct: len(configurations), Engines: int64(stats.Engines), Evictions: stats.Evictions, Recompiles: stats.Recompiles, Configurations: []managedConfiguration{}, Sites: sites}
	for _, entry := range configurations {
		report.Configurations = append(report.Configurations, *entry)
	}
	sort.Slice(report.Configurations, func(i, j int) bool { return report.Configurations[i].ID < report.Configurations[j].ID })
	report.CommunityRules = communityRuleCapacity{Limit: a.communityRuleBudget(), PerSourceLimit: a.feedSourceRuleLimit()}
	if e := a.db.QueryRow(r.Context(), "SELECT count(*),count(DISTINCT feed_id) FROM rule_catalog").Scan(&report.CommunityRules.Stored, &report.CommunityRules.Sources); e != nil {
		return e
	}
	report.CommunityRules.Remaining = max(0, report.CommunityRules.Limit-report.CommunityRules.Stored)
	respond(w, 200, report)
	return nil
}

// estimatedEngineBytes sums the per-key engine estimates for a configuration
// set. Rule counts come from the stored signature sets; an unknown set (a
// policy mid-curation, a fresh replica before load) counts only the base
// cost so guidance never overstates a set it cannot see.
func (a *App) estimatedEngineBytes(ctx context.Context, configurations map[string]*managedConfiguration) int64 {
	if len(configurations) == 0 {
		return 0
	}
	ruleCounts := map[string]int{}
	rows, e := a.db.Query(ctx, "SELECT id,rule_count FROM signature_sets")
	if e == nil {
		for rows.Next() {
			var id string
			var count int
			if rows.Scan(&id, &count) == nil {
				ruleCounts[id] = count
			}
		}
		rows.Close()
	}
	var total int64
	for _, entry := range configurations {
		total += engineBaseBytes + int64(ruleCounts[entry.Options.SetID])*engineBytesPerRule
	}
	return total
}

func (a *App) policyCapacityCheck(w http.ResponseWriter, r *http.Request, _ identity) error {
	var in policyCapacityCheckInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	switch in.Mode {
	case "", "off", "observe", "block":
	default:
		return invalid("policy mode must be off, observe or block")
	}
	options, e := normalizeManagedSignatures(in.Options)
	if e != nil {
		return e
	}
	options = effectiveManagedOptions(options, in.Mode)
	// Mirror save-time validation so bad candidates surface before the
	// save attempt, not after the capacity math.
	if options.Mode != "off" {
		tx, e := a.db.Begin(r.Context())
		if e != nil {
			return e
		}
		set, e := readSignatureSet(r.Context(), tx, options.SetID)
		rollbackTx(r.Context(), tx, "policy capacity check")
		if e != nil {
			return e
		}
		runtime, _, e := compileManagedSignatures(set, options)
		if e != nil {
			return e
		}
		closeManagedRuntime(runtime)
	}
	before, e := activeManagedConfigurations(r.Context(), a.db, 0, nil)
	if e != nil {
		return e
	}
	result := policyCapacityCheckOutput{MemoryBudget: a.managedEngineMemoryBudget(), EstimatedBytes: a.estimatedEngineBytes(r.Context(), before), CandidateBytes: engineBaseBytes, Distinct: len(before), DifferingFields: []string{}}
	if options.Mode == "off" {
		result.DistinctAfter = result.Distinct
		respond(w, 200, result)
		return nil
	}
	if set, e := a.signatureRuleCount(r.Context(), options.SetID); e == nil {
		result.CandidateBytes += int64(set) * engineBytesPerRule
	}
	// Model the policy's actual assignments: an existing policy only mints an
	// engine when it is bound to at least one enabled site, so an unassigned
	// edit that saves fine must not be counted against the budget. A new
	// policy (id 0) stays conservative because its save typically carries the
	// assignments that mint the engine.
	occupiesEngine := in.PolicyID == 0
	if !occupiesEngine {
		assigned, e := hasEnabledAssignment(r.Context(), a.db, in.PolicyID)
		if e != nil {
			return e
		}
		occupiesEngine = assigned
	}
	// Preview the save with composition: scopes stack, so the engines this
	// save would mint are the MERGED configurations its scopes compile, not
	// the candidate's own options. A policy composing with partners never
	// compiles alone, so its solo configuration is only counted when no scope
	// stacks it (a brand-new policy has no rows and always counts).
	scopes, e := loadPolicyScopes(r.Context(), a.db, in.PolicyID, &policySpec{Mode: in.Mode, ManagedSignatures: in.Options})
	if e != nil {
		return e
	}
	stacked := false
	for _, siteScopes := range scopes {
		for n := range siteScopes {
			if len(siteScopes[n].Members) > 1 {
				for _, member := range siteScopes[n].Members {
					if member.ID == in.PolicyID {
						stacked = true
					}
				}
			}
		}
	}
	after, _, e := managedScopeConfigurations(scopes)
	if e != nil {
		return e
	}
	if !stacked && occupiesEngine && after[managedEngineKey(options)] == nil {
		after[managedEngineKey(options)] = &managedConfiguration{}
	}
	result.DistinctAfter = len(after)
	// Blocked is guidance now, not a save gate: the memory budget orders LRU
	// eviction at runtime, so an over-budget policy set still saves and still
	// inspects — under-provisioned replicas evict and recompile under load.
	result.Blocked = a.estimatedEngineBytes(r.Context(), after) > result.MemoryBudget
	result.WouldCreateNew = occupiesEngine && !stacked && before[managedEngineKey(options)] == nil
	if stacked {
		for key := range after {
			if before[key] == nil {
				result.WouldCreateNew = true
				break
			}
		}
	}
	if result.WouldCreateNew {
		entry, err := nearestManagedConfiguration(before, options)
		if err != nil {
			return err
		}
		if entry != nil {
			result.NearestPolicyID = entry.Policies[0].ID
			result.NearestPolicy = entry.Policies[0].Name
			diff, err := managedOptionDiff(entry.Options, options)
			if err != nil {
				return err
			}
			result.DifferingFields = diff
		}
	}
	respond(w, 200, result)
	return nil
}

// signatureRuleCount returns one signature set's stored rule count for the
// capacity estimate; an unreadable set leaves the base estimate.
func (a *App) signatureRuleCount(ctx context.Context, setID string) (int, error) {
	var count int
	if e := a.db.QueryRow(ctx, "SELECT rule_count FROM signature_sets WHERE id=$1", setID).Scan(&count); e != nil {
		return 0, e
	}
	return count, nil
}

// The closest reusable posture by number of differing option fields.
func nearestManagedConfiguration(configurations map[string]*managedConfiguration, candidate managedSignatureOptions) (*managedConfiguration, error) {
	var best *managedConfiguration
	bestCount := -1
	for _, entry := range configurations {
		diff, err := managedOptionDiff(entry.Options, candidate)
		if err != nil {
			return nil, err
		}
		count := len(diff)
		if bestCount < 0 || count < bestCount {
			best, bestCount = entry, count
		}
	}
	return best, nil
}

// Differing JSON fields between two option sets; omitempty absences on both
// sides compare equal, so an inert field only counts when it is actually set.
func managedOptionDiff(existing, candidate managedSignatureOptions) ([]string, error) {
	left, right := map[string]any{}, map[string]any{}
	raw, err := json.Marshal(existing)
	if err != nil {
		return nil, fmt.Errorf("encode existing managed signature options: %w", err)
	}
	if err = json.Unmarshal(raw, &left); err != nil {
		return nil, fmt.Errorf("decode existing managed signature options: %w", err)
	}
	raw, err = json.Marshal(candidate)
	if err != nil {
		return nil, fmt.Errorf("encode candidate managed signature options: %w", err)
	}
	if err = json.Unmarshal(raw, &right); err != nil {
		return nil, fmt.Errorf("decode candidate managed signature options: %w", err)
	}
	seen := map[string]bool{}
	diffs := []string{}
	for field, value := range left {
		seen[field] = true
		if !reflect.DeepEqual(value, right[field]) {
			diffs = append(diffs, field)
		}
	}
	for field := range right {
		if !seen[field] {
			diffs = append(diffs, field)
		}
	}
	sort.Strings(diffs)
	return diffs, nil
}
