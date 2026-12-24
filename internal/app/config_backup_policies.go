package app

import (
	"encoding/json"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// importPolicies imports policies after rules: specs reference rule and
// address IDs, which are remapped to the IDs this import created.
func (s *importScope) importPolicies() error {
	for _, item := range s.bundle.Policies {
		if e := s.importPolicy(item); e != nil {
			return e
		}
	}
	return nil
}

// importPolicy imports one policy: remap the spec's exported references,
// validate it, locate the target row, write it, then rewrite its
// assignments and revision history.
func (s *importScope) importPolicy(item exportPolicy) error {
	raw, _, e := remapPolicySpec(item.Spec, s.rules, s.objects, s.groups)
	if e != nil {
		return e
	}
	var spec policySpec
	if e = json.Unmarshal(raw, &spec); e != nil {
		return e
	}
	// The validation below mirrors the load path and savePolicy: an
	// imported spec must satisfy every check a dashboard-saved policy
	// satisfies, or the import is rejected whole.
	if e = s.validateImportedPolicy(spec); e != nil {
		return e
	}
	id, action, e := s.locateImportedPolicy(item, spec)
	if e != nil {
		return e
	}
	if id, e = s.storeImportedPolicy(item, raw, id, action); e != nil {
		return e
	}
	s.report.record("policies", action, spec.Name, "")
	if e = s.storePolicyAssignments(id, item); e != nil {
		return e
	}
	return s.storePolicyRevisions(id, item, spec.Name)
}

// validateImportedPolicy applies the checks savePolicy applies: spec shape,
// managed signature set availability, network access compilation (including
// the geo database requirement) and protection settings.
func (s *importScope) validateImportedPolicy(spec policySpec) error {
	if e := validatePolicySpec(spec); e != nil {
		return e
	}
	managed, e := normalizeManagedSignatures(spec.ManagedSignatures)
	if e != nil {
		return e
	}
	if managed.Mode != "off" {
		if _, e = readSignatureSet(s.ctx, s.tx, managed.SetID); e != nil {
			return e
		}
	}
	network, e := compileNetworkAccess(spec.NetworkAccess, spec.Mode)
	if e != nil {
		return e
	}
	if network.Settings.GeoMode != "off" {
		var available bool
		if e = s.tx.QueryRow(s.ctx, "SELECT EXISTS(SELECT 1 FROM geo_database WHERE id)").Scan(&available); e != nil {
			return e
		}
		if !available {
			return invalid("download a country database before enabling Geo blocking")
		}
	}
	if _, e = policyProtection(nil, spec, 0); e != nil {
		return e
	}
	return nil
}

// locateImportedPolicy resolves the target policy: built-in keys take
// precedence (the baseline policy updates in place), then the spec name.
func (s *importScope) locateImportedPolicy(item exportPolicy, spec policySpec) (int64, string, error) {
	var id int64
	if item.BuiltIn != "" {
		e := s.tx.QueryRow(s.ctx, "SELECT policy_id FROM built_in_policies WHERE key=$1", item.BuiltIn).Scan(&id)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return 0, "", e
		}
	}
	action := "create"
	if id == 0 {
		if e := s.tx.QueryRow(s.ctx, "SELECT id FROM policies WHERE spec->>'name'=$1 ORDER BY id LIMIT 1", spec.Name).Scan(&id); e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return 0, "", e
		}
		if id != 0 {
			action = "update"
		}
	} else {
		action = "update"
	}
	return id, action, nil
}

// storeImportedPolicy creates or updates the policy row and links built-in
// keys. Like savePolicy, a create is capped and an update never moves the
// stored revision backwards.
func (s *importScope) storeImportedPolicy(item exportPolicy, raw json.RawMessage, id int64, action string) (int64, error) {
	if action != "create" {
		var revision int64
		if e := s.tx.QueryRow(s.ctx, "SELECT revision FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&revision); e != nil {
			return 0, e
		}
		next := item.Revision
		if revision > next {
			next = revision
		}
		if _, e := s.tx.Exec(s.ctx, "UPDATE policies SET spec=$2,revision=$3 WHERE id=$1", id, raw, next); e != nil {
			return 0, e
		}
		return id, nil
	}
	var count int
	if e := s.tx.QueryRow(s.ctx, "SELECT count(*) FROM policies p WHERE NOT EXISTS(SELECT 1 FROM built_in_policies b WHERE b.policy_id=p.id)").Scan(&count); e != nil {
		return 0, e
	}
	if count >= 50 {
		return 0, apiError{409, "at most 50 custom policies are supported"}
	}
	if e := s.tx.QueryRow(s.ctx, "INSERT INTO policies(spec,revision) VALUES($1,$2) RETURNING id", raw, item.Revision).Scan(&id); e != nil {
		return 0, e
	}
	if item.BuiltIn != "" {
		if _, e := s.tx.Exec(s.ctx, "INSERT INTO built_in_policies(key,policy_id) VALUES($1,$2) ON CONFLICT(key) DO NOTHING", item.BuiltIn, id); e != nil {
			return 0, e
		}
	}
	return id, nil
}

// storePolicyAssignments rewrites the policy's site assignments following
// savePolicy's semantics: stacked scopes compose at compile time, so a
// default assignment joins the site's default scope instead of displacing
// the previous default, and same-scope priorities no longer conflict (order
// is priority then policy id). The final checkPolicyAssignments enforces the
// composition caps.
func (s *importScope) storePolicyAssignments(id int64, item exportPolicy) error {
	if _, e := s.tx.Exec(s.ctx, "DELETE FROM policy_assignments WHERE policy_id=$1", id); e != nil {
		return e
	}
	for _, assignment := range item.Assignments {
		site, ok := s.sites[assignment.Site]
		if !ok {
			return invalid("policy assignment references application '" + assignment.Site + "' that the bundle does not contain")
		}
		if _, e := s.tx.Exec(s.ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,$3,$4)", id, site, assignment.SourceCIDRs, assignment.Priority); e != nil {
			return e
		}
	}
	return nil
}

// storePolicyRevisions imports the policy's revision history. Revisions
// whose references no longer resolve are skipped with a warning so a
// restore never ships a rollback target that cannot load.
func (s *importScope) storePolicyRevisions(id int64, item exportPolicy, name string) error {
	for _, revision := range item.Revisions {
		historyRaw, ok, e := remapPolicySpec(revision.Spec, s.rules, s.objects, s.groups)
		if e != nil {
			return e
		}
		if !ok {
			s.report.warn("policy '" + name + "': revision " + strconv.FormatInt(revision.Revision, 10) + " references removed configuration and was not imported")
			continue
		}
		if _, e := s.tx.Exec(s.ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor,at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(policy_id,revision) DO UPDATE SET spec=excluded.spec,actor=excluded.actor,at=excluded.at", id, revision.Revision, historyRaw, revision.Actor, revision.At); e != nil {
			return e
		}
	}
	return nil
}

// remapPolicySpec rewrites exported rule and address references inside a
// policy spec to the IDs this import created. Feed-derived rules keep their
// embedded snapshots and catalogue provenance; their IDs re-link on the next
// feed sync. Historical revisions whose references no longer resolve are
// skipped by the caller with a warning; the current spec must resolve fully.
func remapPolicySpec(raw []byte, rules, objects, groups map[int64]int64) (json.RawMessage, bool, error) {
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		return nil, false, invalid("policy spec is not valid")
	}
	for g := range spec.Groups {
		for index := range spec.Groups[g].Rules {
			rule := &spec.Groups[g].Rules[index]
			if rule.Feed != nil {
				continue
			}
			mapped, ok := rules[rule.RuleID]
			if !ok {
				return nil, false, invalid("policy group references rule " + strconv.FormatInt(rule.RuleID, 10) + " which the bundle does not contain")
			}
			rule.RuleID = mapped
		}
	}
	for _, selection := range []*addressSelection{&spec.NetworkAccess.BlockAddresses, &spec.NetworkAccess.AllowAddresses} {
		if e := remapSelectionIDs(selection, objects, groups); e != nil {
			return nil, false, e
		}
	}
	out, e := json.Marshal(spec)
	if e != nil {
		return nil, false, e
	}
	return out, true, nil
}
