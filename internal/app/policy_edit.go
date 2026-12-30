package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Named policy edits (issue #613). A caller names only what changes plus the
// revision it is based on, instead of sending the whole policy back. The
// stored policy is rebuilt from its own spec and assignments, the edit is
// applied to that copy, and the result is saved through savePolicyTx — the
// same code as PUT /api/policies/{id} — so validation, permission checks,
// simulation receipts, tighten-only classification and audit are identical to
// a full save, and every untouched field keeps its stored value.

// maxPolicyEdits bounds one batched POST /api/policies/{id}/edits request.
const maxPolicyEdits = 20

// policyEditRequest is the body of POST /api/policies/{id}/edits. A caller
// sends one edit in edit or a short list in edits, never both; every edit in
// the list applies to the same base revision and is stored by one save.
type policyEditRequest struct {
	Revision int64        `json:"revision"`
	Edit     *policyEdit  `json:"edit,omitempty"`
	Edits    []policyEdit `json:"edits,omitempty"`
}

// requestEdits returns the edits the request names after checking that it
// named one form and a bounded number of entries.
func (r policyEditRequest) requestEdits() ([]policyEdit, error) {
	if r.Edit != nil && r.Edits != nil {
		return nil, refused("provide either edit or edits, not both", refusalProblem{Code: codeInvalidValue, Field: "edits", Hint: "send one edit in edit or a list in edits"})
	}
	if r.Edit != nil {
		return []policyEdit{*r.Edit}, nil
	}
	if r.Edits == nil {
		return nil, refused("an edit is required", refusalProblem{Code: codeMissingField, Field: "edit", Hint: "send one edit in edit or a list in edits"})
	}
	if len(r.Edits) == 0 {
		return nil, refused("edits must contain at least one edit", refusalProblem{Code: codeInvalidValue, Field: "edits", Hint: "include one or more edits in edits"})
	}
	if len(r.Edits) > maxPolicyEdits {
		return nil, refused("at most 20 edits per request", refusalProblem{Code: codeTooMany, Field: "edits", Received: len(r.Edits), Limit: maxLimit(maxPolicyEdits, "edits"), Hint: "send at most 20 edits in one request"})
	}
	return r.Edits, nil
}

// policyEdit names one small change. Only the fields its kind uses may be
// set; the others must be omitted.
type policyEdit struct {
	Kind                  string              `json:"kind"`
	Mode                  string              `json:"mode,omitempty"`
	Threshold             string              `json:"threshold,omitempty"`
	Value                 *int                `json:"value,omitempty"`
	ScopedExclusion       *signatureException `json:"scoped_exclusion,omitempty"`
	Group                 string              `json:"group,omitempty"`
	RuleID                int64               `json:"rule_id,omitempty"`
	Action                string              `json:"action,omitempty"`
	Enabled               *bool               `json:"enabled,omitempty"`
	RequestsPerSecond     *int                `json:"requests_per_second,omitempty"`
	Burst                 *int                `json:"burst,omitempty"`
	SiteRequestsPerSecond *int                `json:"site_requests_per_second,omitempty"`
	SiteBurst             *int                `json:"site_burst,omitempty"`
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
	edits, e := body.requestEdits()
	if e != nil {
		return e
	}
	listed := body.Edits != nil
	ctx := r.Context()
	var result policySaveResult
	e = a.change(ctx, func(tx pgx.Tx) error {
		base, applications, e := loadPolicyEditBase(ctx, tx, id, body.Revision)
		if e != nil {
			return e
		}
		for n, edit := range edits {
			if e := applyPolicyEdit(&base, edit); e != nil {
				if listed {
					return reframePolicyEditRefusal(e, fmt.Sprintf("edits[%d]", n))
				}
				return e
			}
		}
		result, e = a.savePolicyTx(ctx, tx, id, policyInput{Spec: base, Applications: applications, Revision: body.Revision}, i)
		return e
	})
	if e != nil {
		return e
	}
	answer := map[string]any{"id": result.ID, "revision": result.Revision, "changed": result.Changed}
	if len(result.Warnings) > 0 {
		answer["warnings"] = result.Warnings
	}
	respond(w, 200, answer)
	return nil
}

// loadPolicyEditBase locks the policy row, checks the caller's revision and
// returns the stored spec as a write input plus its stored assignments. The
// spec is decoded into the write shape exactly as a GET view round-trips.
func loadPolicyEditBase(ctx context.Context, tx pgx.Tx, id, revision int64) (policySpecInput, []policyAssignment, error) {
	var storedRevision int64
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&storedRevision, &raw); errors.Is(e, pgx.ErrNoRows) {
		return policySpecInput{}, nil, refusedAt(404, "policy not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list policies to find a current policy id"})
	} else if e != nil {
		return policySpecInput{}, nil, e
	}
	if storedRevision != revision {
		return policySpecInput{}, nil, refusedAt(409, "policy changed; reload before saving", refusalProblem{Code: codeConflict, Field: "revision", Received: revision, Hint: fmt.Sprintf("the policy is at revision %d; reload it and retry with that revision", storedRevision)})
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

// policyEditAppliers holds one handler per edit kind. Each feature registers
// its own kinds from an init function, so adding a kind does not grow a
// central switch (G18).
var policyEditAppliers = map[string]func(*policySpecInput, policyEdit) error{}

func registerPolicyEdit(kind string, apply func(*policySpecInput, policyEdit) error) {
	policyEditAppliers[kind] = apply
}

func init() {
	registerPolicyEdit("add_scoped_exclusion", applyAddScopedExclusion)
	registerPolicyEdit("remove_scoped_exclusion", applyRemoveScopedExclusion)
	registerPolicyEdit("set_mode", applySetMode)
	registerPolicyEdit("set_threshold", applySetThreshold)
	registerPolicyEdit("add_rule", applyAddGroupRule)
	registerPolicyEdit("remove_rule", applyRemoveGroupRule)
}

// policyEditKindNames lists the registered kinds in stable order.
func policyEditKindNames() []string {
	names := make([]string, 0, len(policyEditAppliers))
	for name := range policyEditAppliers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// reframePolicyEditRefusal names the batch position of an edit's own field in
// its refusal; a single edit keeps the edit.<field> path unchanged.
func reframePolicyEditRefusal(e error, prefix string) error {
	var re *refusalError
	if !errors.As(e, &re) {
		return e
	}
	updated := *re
	updated.refusal.refusalProblem = reframeEditProblem(re.refusal.refusalProblem, prefix)
	if len(re.refusal.Problems) > 0 {
		updated.refusal.Problems = make([]refusalProblem, len(re.refusal.Problems))
		for n, problem := range re.refusal.Problems {
			updated.refusal.Problems[n] = reframeEditProblem(problem, prefix)
		}
	}
	return &updated
}

// reframeEditProblem replaces the edit field prefix with the list position.
func reframeEditProblem(problem refusalProblem, prefix string) refusalProblem {
	switch {
	case problem.Field == "edit":
		problem.Field = prefix
	case strings.HasPrefix(problem.Field, "edit."):
		problem.Field = prefix + strings.TrimPrefix(problem.Field, "edit")
	}
	problem.Hint = strings.ReplaceAll(problem.Hint, "edit.", prefix+".")
	return problem
}

// applyPolicyEdit changes only the field the named edit targets and rejects
// an edit kind that carries fields it does not use.
func applyPolicyEdit(spec *policySpecInput, edit policyEdit) error {
	apply, ok := policyEditAppliers[edit.Kind]
	if !ok {
		allowed := policyEditKindNames()
		return refused("unknown policy edit kind; use one of "+strings.Join(allowed, ", "), refusalProblem{Code: codeInvalidValue, Field: "edit.kind", Received: edit.Kind, Allowed: allowed, Hint: "set edit.kind to one of the supported edit kinds"})
	}
	return apply(spec, edit)
}

// onlyEditFields rejects edit fields a kind does not use, so a misspelled or
// misplaced field cannot be silently ignored. It derives every set field from
// the struct's JSON tags, so a new edit field needs no change here.
func onlyEditFields(edit policyEdit, allowed ...string) error {
	allowedSet := map[string]bool{}
	for _, field := range allowed {
		allowedSet[field] = true
	}
	for _, field := range editSetFields(edit) {
		if !allowedSet[field] {
			return refused(edit.Kind+" does not accept "+field, refusalProblem{Code: codeInvalidValue, Field: "edit." + field, Hint: "remove edit." + field + " or use an edit kind that accepts it"})
		}
	}
	return nil
}

// editSetFields lists the JSON names of the edit's set fields, excluding kind.
func editSetFields(edit policyEdit) []string {
	value := reflect.ValueOf(edit)
	kind := value.Type()
	fields := []string{}
	for n := 0; n < value.NumField(); n++ {
		name := editFieldName(kind.Field(n))
		if name == "kind" || value.Field(n).IsZero() {
			continue
		}
		fields = append(fields, name)
	}
	return fields
}

// editFieldName reads one struct field's JSON name.
func editFieldName(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	if name == "" {
		return strings.ToLower(field.Name)
	}
	return name
}

func applyAddScopedExclusion(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "scoped_exclusion"); e != nil {
		return e
	}
	if edit.ScopedExclusion == nil {
		return refused("add_scoped_exclusion requires scoped_exclusion", refusalProblem{Code: codeMissingField, Field: "edit.scoped_exclusion", Hint: "include the scoped_exclusion object to add"})
	}
	spec.ManagedSignatures.ScopedExclusions = append(spec.ManagedSignatures.ScopedExclusions, *edit.ScopedExclusion)
	return nil
}

func applyRemoveScopedExclusion(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "scoped_exclusion"); e != nil {
		return e
	}
	if edit.ScopedExclusion == nil {
		return refused("remove_scoped_exclusion requires scoped_exclusion", refusalProblem{Code: codeMissingField, Field: "edit.scoped_exclusion", Hint: "include the scoped_exclusion object to remove, with its exact scope and rule_ids"})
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
	return refused("scoped exclusion was not found in the policy", refusalProblem{Code: codeNotFound, Field: "edit.scoped_exclusion", Hint: "read the policy with get_policy and copy one stored scoped_exclusions entry exactly"})
}

func applySetMode(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "mode"); e != nil {
		return e
	}
	if edit.Mode == "" {
		return refused("set_mode requires mode", refusalProblem{Code: codeMissingField, Field: "edit.mode", Allowed: []string{"off", "observe", "block"}, Hint: "set edit.mode to off, observe or block"})
	}
	spec.Mode = edit.Mode
	return nil
}

func applySetThreshold(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "threshold", "value"); e != nil {
		return e
	}
	if edit.Threshold != "inbound_threshold" && edit.Threshold != "outbound_threshold" {
		return refused("set_threshold threshold must be inbound_threshold or outbound_threshold", refusalProblem{Code: codeInvalidValue, Field: "edit.threshold", Received: edit.Threshold, Allowed: []string{"inbound_threshold", "outbound_threshold"}, Hint: "set edit.threshold to inbound_threshold or outbound_threshold"})
	}
	if edit.Value == nil {
		return refused("set_threshold requires value", refusalProblem{Code: codeMissingField, Field: "edit.value", Hint: "set edit.value to the new threshold between 1 and 100"})
	}
	if *edit.Value < 1 || *edit.Value > 100 {
		return refused("set_threshold value must be 1-100", refusalProblem{Code: codeOutOfRange, Field: "edit.value", Received: *edit.Value, Limit: rangeLimit(1, 100), Hint: "set edit.value between 1 and 100"})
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
	if problems := missingRuleEditFields(edit); len(problems) > 0 {
		return refused("add_rule requires group and rule_id", problems...)
	}
	group, ids, e := policyGroupForEdit(spec, edit.Group)
	if e != nil {
		return e
	}
	for _, id := range ids {
		if id == edit.RuleID {
			return refused("rule is already in the policy group", refusalProblem{Code: codeConflict, Field: "edit.rule_id", Received: edit.RuleID, Hint: "remove one of the duplicate rule ids from the group"})
		}
	}
	group.RuleIDs = append(ids, edit.RuleID)
	return nil
}

func applyRemoveGroupRule(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "group", "rule_id"); e != nil {
		return e
	}
	if problems := missingRuleEditFields(edit); len(problems) > 0 {
		return refused("remove_rule requires group and rule_id", problems...)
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
		return refused("rule is not in the policy group", refusalProblem{Code: codeNotFound, Field: "edit.rule_id", Received: edit.RuleID, Hint: "read the policy with get_policy and use a rule_id the group contains"})
	}
	group.RuleIDs = kept
	return nil
}

// missingRuleEditFields lists the edit fields add_rule and remove_rule require
// so one refusal names every missing one (#873).
func missingRuleEditFields(edit policyEdit) []refusalProblem {
	problems := []refusalProblem{}
	if edit.Group == "" {
		problems = append(problems, refusalProblem{Code: codeMissingField, Field: "edit.group", Hint: "set edit.group to a policy group name"})
	}
	if edit.RuleID < 1 {
		problems = append(problems, refusalProblem{Code: codeMissingField, Field: "edit.rule_id", Received: edit.RuleID, Limit: rangeLimit(1, 1<<62), Hint: "set edit.rule_id to a positive rule id"})
	}
	return problems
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
	return nil, nil, refused("policy group was not found: "+name, refusalProblem{Code: codeNotFound, Field: "edit.group", Received: name, Hint: "read the policy with get_policy and use a stored group name"})
}
