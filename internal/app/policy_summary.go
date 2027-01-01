package app

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// Policy list reads (#610): list_policies and GET /api/policies return one
// compact summary row per policy that carries no rule snapshots, so an agent
// can learn what exists without reading every stored spec. The complete
// definition stays readable on request: GET /api/policies (default form) and
// MCP list_policies with detail "full" return the complete list, and
// GET /api/policies/{id} / MCP get_policy read one policy by id.
//
// A summary row carries id, name, mode, revision, built_in, built_in_key,
// applications, client_risk_zero_weights_notice and counts of rules,
// exclusions and groups. "rules" counts stored community mitigation and group
// rule entries; "exclusions" counts excluded_rule_ids plus scoped_exclusions;
// "groups" counts native policy groups.

type policyCounts struct {
	Rules      int `json:"rules"`
	Exclusions int `json:"exclusions"`
	Groups     int `json:"groups"`
}

type policySummaryView struct {
	ID                          int64                   `json:"id"`
	Name                        string                  `json:"name"`
	Mode                        string                  `json:"mode"`
	Revision                    int64                   `json:"revision"`
	BuiltInKey                  *string                 `json:"built_in_key"`
	BuiltIn                     bool                    `json:"built_in"`
	Applications                json.RawMessage         `json:"applications"`
	Counts                      policyCounts            `json:"counts"`
	ClientRiskZeroWeightsNotice bool                    `json:"client_risk_zero_weights_notice"`
	CommunitySelectionNotice    bool                    `json:"community_selection_notice"`
	CommunitySelectionOffer     *policyCommunityOffer   `json:"community_selection_offer,omitempty"`
	CreatedBy                   string                  `json:"created_by"`
	UpdatedBy                   string                  `json:"updated_by"`
	RuleSetUpdate               *policyRuleSetUpdate    `json:"rule_set_update,omitempty"`
	RuleSetRollback             *policyRuleSetRollback  `json:"rule_set_rollback,omitempty"`
	RuleSetWatch                *policyRuleSetWatchView `json:"rule_set_watch,omitempty"`
}

// policyListProjection is the shared policy list projection for complete
// reads: built-in provenance and application assignments beside the spec.
const policyListProjection = "(SELECT key FROM built_in_policies builtin WHERE builtin.policy_id=p.id) AS built_in_key,EXISTS(SELECT 1 FROM built_in_policies builtin WHERE builtin.policy_id=p.id) AS built_in,coalesce((SELECT jsonb_agg(jsonb_build_object('site_id',b.site_id,'source_cidrs',b.source_cidrs,'priority',b.priority) ORDER BY b.priority,b.site_id) FROM policy_assignments b WHERE b.policy_id=p.id),'[]'::jsonb) AS applications," + policyProvenanceColumns

// policyProvenanceColumns names the actor that created a policy and the actor
// of its current revision (#557): created_by comes from the earliest recorded
// revision and updated_by from the revision matching the stored revision, with
// the audit trail as a fallback when history is unavailable. The revision
// field already names the revision updated_by introduced.
const policyProvenanceColumns = "coalesce((SELECT pr.actor FROM policy_revisions pr WHERE pr.policy_id=p.id ORDER BY pr.revision LIMIT 1),(SELECT a.actor FROM audit_events a WHERE a.resource=p.id::text AND a.action LIKE 'policy.%' ORDER BY a.id LIMIT 1),'') AS created_by,coalesce((SELECT pr.actor FROM policy_revisions pr WHERE pr.policy_id=p.id AND pr.revision=p.revision),(SELECT a.actor FROM audit_events a WHERE a.resource=p.id::text AND a.action LIKE 'policy.%' ORDER BY a.id DESC LIMIT 1),'') AS updated_by"

// policyListScopeClause restricts a policy read to policies assigned to one
// of the caller's applications. A nil scope keeps the workspace-wide read.
func policyListScopeClause(scope []int64) (string, []any) {
	if scope == nil {
		return "", nil
	}
	return " WHERE p.id IN (SELECT policy_id FROM policy_assignments WHERE site_id=ANY($1))", []any{scope}
}

// listPolicies serves GET /api/policies and the MCP list_policies tool. The
// default keeps the complete list for existing clients; ?summary=true returns
// the compact summaries.
func (a *App) listPolicies(w http.ResponseWriter, r *http.Request, i identity) error {
	return a.listPoliciesForScope(w, r, i.ApplicationScope)
}

func (a *App) listPoliciesForScope(w http.ResponseWriter, r *http.Request, scope []int64) error {
	where, args := policyListScopeClause(scope)
	if r.URL.Query().Get("summary") == "true" {
		return a.listPolicySummaries(w, r, where, args)
	}
	return a.listPoliciesFull(w, r, where, args)
}

// listRuleCountExpr counts stored community mitigation rules plus group rules.
func listRuleCountExpr() string {
	groups := "CASE WHEN jsonb_typeof(p.spec->'groups')='array' THEN p.spec->'groups' ELSE '[]'::jsonb END"
	return "coalesce(CASE WHEN jsonb_typeof(p.spec->'community_mitigations'->'rules')='array' THEN jsonb_array_length(p.spec->'community_mitigations'->'rules') ELSE 0 END,0)+coalesce((SELECT sum(CASE WHEN jsonb_typeof(g->'rules')='array' THEN jsonb_array_length(g->'rules') ELSE 0 END)::int FROM jsonb_array_elements(" + groups + ") g),0)"
}

// listExclusionCountExpr counts global rule exclusions plus scoped exclusions.
func listExclusionCountExpr() string {
	return "coalesce(CASE WHEN jsonb_typeof(p.spec->'managed_signatures'->'excluded_rule_ids')='array' THEN jsonb_array_length(p.spec->'managed_signatures'->'excluded_rule_ids') ELSE 0 END,0)+coalesce(CASE WHEN jsonb_typeof(p.spec->'managed_signatures'->'scoped_exclusions')='array' THEN jsonb_array_length(p.spec->'managed_signatures'->'scoped_exclusions') ELSE 0 END,0)"
}

// policySummaryQuery projects one summary row per policy without loading its
// rule snapshots.
func policySummaryQuery(where string) string {
	return "SELECT p.id,coalesce(p.spec->>'name','') AS name,coalesce(p.spec->>'mode','') AS mode,p.revision," +
		"(SELECT key FROM built_in_policies builtin WHERE builtin.policy_id=p.id) AS built_in_key," +
		"EXISTS(SELECT 1 FROM built_in_policies builtin WHERE builtin.policy_id=p.id) AS built_in," +
		"coalesce((SELECT jsonb_agg(jsonb_build_object('site_id',b.site_id,'source_cidrs',b.source_cidrs,'priority',b.priority) ORDER BY b.priority,b.site_id) FROM policy_assignments b WHERE b.policy_id=p.id),'[]'::jsonb) AS applications," +
		policyProvenanceColumns + "," +
		listRuleCountExpr() + " AS rules," + listExclusionCountExpr() + " AS exclusions," +
		"CASE WHEN jsonb_typeof(p.spec->'groups')='array' THEN jsonb_array_length(p.spec->'groups') ELSE 0 END AS groups," +
		policyZeroWeightsNoticeExpr() + " AS client_risk_zero_weights_notice," +
		communitySelectionNoticeExpr() + " AS community_selection_notice," +
		"coalesce(p.spec->'community_mitigations'->>'update_mode','') AS community_update_mode," +
		"coalesce(p.spec->'community_mitigations'->>'selection','') AS community_selection," +
		communityOfficialRulesExpr() + " AS community_official_rules," +
		policyRuleSetSelect() + " FROM policies p" + policyRuleSetJoin() + where + " ORDER BY p.id"
}

func (a *App) listPolicySummaries(w http.ResponseWriter, r *http.Request, where string, args []any) error {
	bundled, e := bundledSignatureSet()
	if e != nil {
		return e
	}
	_, selection, e := a.officialFeedSelectionState(r.Context())
	if e != nil {
		return e
	}
	rows, e := a.db.Query(r.Context(), policySummaryQuery(where), args...)
	if e != nil {
		return e
	}
	defer rows.Close()
	out := []policySummaryView{}
	for rows.Next() {
		var view policySummaryView
		var applications, curationRaw, rollbackRaw, watchSettingsRaw, watchLatestRaw, communityOfficialRaw []byte
		var setID, setName, setVersion, communityUpdateMode, communitySelection string
		if e = rows.Scan(&view.ID, &view.Name, &view.Mode, &view.Revision, &view.BuiltInKey, &view.BuiltIn, &applications, &view.CreatedBy, &view.UpdatedBy, &view.Counts.Rules, &view.Counts.Exclusions, &view.Counts.Groups, &view.ClientRiskZeroWeightsNotice, &view.CommunitySelectionNotice, &communityUpdateMode, &communitySelection, &communityOfficialRaw, &setID, &setName, &setVersion, &curationRaw, &rollbackRaw, &watchSettingsRaw, &watchLatestRaw); e != nil {
			return e
		}
		view.Applications = json.RawMessage(applications)
		ref := decodeRuleSetRef(setID, setName, setVersion, curationRaw)
		view.RuleSetUpdate = policyRuleSetNotice(ref, bundled)
		view.RuleSetRollback = decodeRuleSetRollback(rollbackRaw)
		if view.RuleSetWatch, e = buildRuleSetWatchView(watchSettingsRaw, watchLatestRaw, nil, bundled); e != nil {
			return e
		}
		if view.RuleSetWatch == nil && view.RuleSetUpdate != nil && view.RuleSetUpdate.SwitchAvailable {
			view.RuleSetWatch = defaultPolicyRuleSetWatchView()
		}
		if view.CommunitySelectionOffer, e = communityOfferFromJSON(communityUpdateMode, communitySelection, communityOfficialRaw, selection); e != nil {
			return e
		}
		out = append(out, view)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	respond(w, 200, out)
	return nil
}

// getPolicy serves GET /api/policies/{id} and the MCP get_policy tool: one
// complete policy definition and its applications. A scoped caller only sees
// policies assigned to its own applications.
func (a *App) getPolicy(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	return a.getPolicyForScope(w, r, id, i.ApplicationScope)
}

func (a *App) getPolicyForScope(w http.ResponseWriter, r *http.Request, id int64, scope []int64) error {
	bundled, e := bundledSignatureSet()
	if e != nil {
		return e
	}
	feedID, selection, e := a.officialFeedSelectionState(r.Context())
	if e != nil {
		return e
	}
	query := "SELECT to_jsonb(x) FROM (SELECT " + policyListColumns() + "," + policyListProjection + "," + policyRuleSetSelect() + " FROM policies p" + policyRuleSetJoin() + " WHERE p.id=$1"
	args := []any{id}
	if scope != nil {
		args = append(args, scope)
		query += " AND EXISTS(SELECT 1 FROM policy_assignments b WHERE b.policy_id=p.id AND b.site_id=ANY($2))"
	}
	query += ") x"
	var data []byte
	e = a.db.QueryRow(r.Context(), query, args...).Scan(&data)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{404, "policy not found"}
	}
	if e != nil {
		return e
	}
	out, e := a.augmentPolicyRuleSetObject(data, bundled)
	if e != nil {
		return e
	}
	if out, e = a.augmentPolicyCommunityObject(out, feedID, selection); e != nil {
		return e
	}
	respond(w, 200, json.RawMessage(out))
	return nil
}

// augmentPolicyCommunityObject adds the Recommended offer to one complete
// policy read object by id.
func (a *App) augmentPolicyCommunityObject(data []byte, feedID int64, sel releaseSelection) ([]byte, error) {
	var item map[string]json.RawMessage
	if e := json.Unmarshal(data, &item); e != nil {
		return nil, e
	}
	if e := augmentPolicyCommunityFields(item, feedID, sel); e != nil {
		return nil, e
	}
	return json.Marshal(item)
}
