package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// Named policy edits (issue #613). A caller names only what changes plus the
// revision it is based on, instead of sending the whole policy back. The
// stored policy is rebuilt from its own spec and assignments, the edit is
// applied to that copy, and the result is saved through savePolicyTx — the
// same code as PUT /api/policies/{id} — so validation, permission checks,
// simulation receipts, tighten-only classification and audit are identical to
// a full save, and every untouched field keeps its stored value.

// policyEditRequest is the body of POST /api/policies/{id}/edits.
type policyEditRequest struct {
	Revision int64      `json:"revision"`
	Edit     policyEdit `json:"edit"`
}

// policyEdit names one small change. Only the fields its kind uses may be
// set; the others must be omitted.
type policyEdit struct {
	Kind            string              `json:"kind"`
	Mode            string              `json:"mode,omitempty"`
	Threshold       string              `json:"threshold,omitempty"`
	Value           *int                `json:"value,omitempty"`
	ScopedExclusion *signatureException `json:"scoped_exclusion,omitempty"`
	Group           string              `json:"group,omitempty"`
	RuleID          int64               `json:"rule_id,omitempty"`
}

// editPolicy applies one named edit to a stored policy and saves it through
// the ordinary policy save code path. It answers with the new revision and
// the changed top-level spec fields, never the whole policy.
func (a *App) editPolicy(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var body policyEditRequest
	if e := decode(w, r, &body); e != nil {
		return e
	}
	ctx := r.Context()
	var result policySaveResult
	e = a.change(ctx, func(tx pgx.Tx) error {
		base, applications, e := loadPolicyEditBase(ctx, tx, id, body.Revision)
		if e != nil {
			return e
		}
		if e := applyPolicyEdit(&base, body.Edit); e != nil {
			return e
		}
		result, e = a.savePolicyTx(ctx, tx, id, policyInput{Spec: base, Applications: applications, Revision: body.Revision}, i)
		return e
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": result.ID, "revision": result.Revision, "changed": result.Changed})
	return nil
}

// loadPolicyEditBase locks the policy row, checks the caller's revision and
// returns the stored spec as a write input plus its stored assignments. The
// spec is decoded into the write shape exactly as a GET view round-trips.
func loadPolicyEditBase(ctx context.Context, tx pgx.Tx, id, revision int64) (policySpecInput, []policyAssignment, error) {
	var storedRevision int64
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&storedRevision, &raw); errors.Is(e, pgx.ErrNoRows) {
		return policySpecInput{}, nil, apiError{404, "policy not found"}
	} else if e != nil {
		return policySpecInput{}, nil, e
	}
	if storedRevision != revision {
		return policySpecInput{}, nil, apiError{409, "policy changed; reload before saving"}
	}
	var base policySpecInput
	if e := json.Unmarshal(raw, &base); e != nil {
		return policySpecInput{}, nil, e
	}
	assignments, e := readPolicyAssignmentsForEdit(ctx, tx, id)
	if e != nil {
		return policySpecInput{}, nil, e
	}
	return base, assignments, nil
}

// readPolicyAssignmentsForEdit loads a policy's stored assignments in their
// stable order.
func readPolicyAssignmentsForEdit(ctx context.Context, tx pgx.Tx, id int64) ([]policyAssignment, error) {
	rows, e := tx.Query(ctx, "SELECT site_id,source_cidrs,priority FROM policy_assignments WHERE policy_id=$1 ORDER BY priority,site_id", id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	assignments := []policyAssignment{}
	for rows.Next() {
		var assignment policyAssignment
		if e := rows.Scan(&assignment.SiteID, &assignment.SourceCIDRs, &assignment.Priority); e != nil {
			return nil, e
		}
		assignments = append(assignments, assignment)
	}
	if e := rows.Err(); e != nil {
		return nil, e
	}
	return assignments, nil
}

// applyPolicyEdit changes only the field the named edit targets and rejects
// an edit kind that carries fields it does not use.
func applyPolicyEdit(spec *policySpecInput, edit policyEdit) error {
	switch edit.Kind {
	case "add_scoped_exclusion":
		return applyAddScopedExclusion(spec, edit)
	case "remove_scoped_exclusion":
		return applyRemoveScopedExclusion(spec, edit)
	case "set_mode":
		return applySetMode(spec, edit)
	case "set_threshold":
		return applySetThreshold(spec, edit)
	case "add_rule":
		return applyAddGroupRule(spec, edit)
	case "remove_rule":
		return applyRemoveGroupRule(spec, edit)
	default:
		return invalid("unknown policy edit kind; use add_scoped_exclusion, remove_scoped_exclusion, set_mode, set_threshold, add_rule or remove_rule")
	}
}

// onlyEditFields rejects edit fields a kind does not use, so a misspelled or
// misplaced field cannot be silently ignored.
func onlyEditFields(edit policyEdit, allowed ...string) error {
	used := map[string]bool{
		"mode":             edit.Mode != "",
		"threshold":        edit.Threshold != "",
		"value":            edit.Value != nil,
		"scoped_exclusion": edit.ScopedExclusion != nil,
		"group":            edit.Group != "",
		"rule_id":          edit.RuleID != 0,
	}
	allowedSet := map[string]bool{}
	for _, field := range allowed {
		allowedSet[field] = true
	}
	for _, field := range []string{"mode", "threshold", "value", "scoped_exclusion", "group", "rule_id"} {
		if used[field] && !allowedSet[field] {
			return invalid(edit.Kind + " does not accept " + field)
		}
	}
	return nil
}

func applyAddScopedExclusion(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "scoped_exclusion"); e != nil {
		return e
	}
	if edit.ScopedExclusion == nil {
		return invalid("add_scoped_exclusion requires scoped_exclusion")
	}
	spec.ManagedSignatures.ScopedExclusions = append(spec.ManagedSignatures.ScopedExclusions, *edit.ScopedExclusion)
	return nil
}

func applyRemoveScopedExclusion(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "scoped_exclusion"); e != nil {
		return e
	}
	if edit.ScopedExclusion == nil {
		return invalid("remove_scoped_exclusion requires scoped_exclusion")
	}
	want := exclusionKey(*edit.ScopedExclusion)
	exclusions := spec.ManagedSignatures.ScopedExclusions
	for n, existing := range exclusions {
		if exclusionKey(existing) != want {
			continue
		}
		spec.ManagedSignatures.ScopedExclusions = append(exclusions[:n], exclusions[n+1:]...)
		return nil
	}
	return invalid("scoped exclusion was not found in the policy")
}

func applySetMode(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "mode"); e != nil {
		return e
	}
	if edit.Mode == "" {
		return invalid("set_mode requires mode")
	}
	spec.Mode = edit.Mode
	return nil
}

func applySetThreshold(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "threshold", "value"); e != nil {
		return e
	}
	if edit.Threshold != "inbound_threshold" && edit.Threshold != "outbound_threshold" {
		return invalid("set_threshold threshold must be inbound_threshold or outbound_threshold")
	}
	if edit.Value == nil {
		return invalid("set_threshold requires value")
	}
	if *edit.Value < 1 || *edit.Value > 100 {
		return invalid("set_threshold value must be 1-100")
	}
	if edit.Threshold == "inbound_threshold" {
		spec.ManagedSignatures.Threshold = *edit.Value
	} else {
		spec.ManagedSignatures.OutboundThreshold = *edit.Value
	}
	return nil
}

func applyAddGroupRule(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "group", "rule_id"); e != nil {
		return e
	}
	if edit.Group == "" || edit.RuleID < 1 {
		return invalid("add_rule requires group and rule_id")
	}
	group, ids, e := policyGroupForEdit(spec, edit.Group)
	if e != nil {
		return e
	}
	for _, id := range ids {
		if id == edit.RuleID {
			return invalid("rule is already in the policy group")
		}
	}
	group.RuleIDs = append(ids, edit.RuleID)
	return nil
}

func applyRemoveGroupRule(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "group", "rule_id"); e != nil {
		return e
	}
	if edit.Group == "" || edit.RuleID < 1 {
		return invalid("remove_rule requires group and rule_id")
	}
	group, ids, e := policyGroupForEdit(spec, edit.Group)
	if e != nil {
		return e
	}
	kept := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id != edit.RuleID {
			kept = append(kept, id)
		}
	}
	if len(kept) == len(ids) {
		return invalid("rule is not in the policy group")
	}
	group.RuleIDs = kept
	return nil
}

// policyGroupForEdit finds one policy group by its stored name and returns
// its rule ids. The stored spec echoes groups as expanded rules; the edit
// switches that group to an explicit rule_ids list and clears the echo so
// removing the last rule cannot resurrect it from the read-only echo.
func policyGroupForEdit(spec *policySpecInput, name string) (*policyGroupInput, []int64, error) {
	for n := range spec.Groups {
		group := &spec.Groups[n]
		if group.Name != name {
			continue
		}
		ids := group.RuleIDs
		if len(ids) == 0 {
			ids = viewRuleIDs(group.Rules)
		}
		ids = append([]int64{}, ids...)
		group.Rules = nil
		return group, ids, nil
	}
	return nil, nil, invalid("policy group was not found: " + name)
}
