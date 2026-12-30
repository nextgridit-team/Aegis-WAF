package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// proposalChange is one readable line of a proposal's difference from the
// present configuration.
type proposalChange struct {
	Field  string `json:"field"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

const (
	maxProposalDiffChanges    = 40
	maxProposalDiffValueBytes = 200
	maxProposalDiffDepth      = 8
)

type proposalDiffBuilder func(context.Context, string, string, json.RawMessage) (map[string]any, map[string]any, error)

// proposalDiff builds a readable difference between the present configuration
// and the candidate operation. Unlisted operations (the proposal route set is
// fixed and reviewed) fall back to the candidate payload.
func (a *App) proposalDiff(ctx context.Context, pattern, path string, input json.RawMessage) ([]proposalChange, error) {
	builders := a.proposalDiffBuilders()
	builder, known := builders[pattern]
	var before, after map[string]any
	var e error
	if known {
		before, after, e = builder(ctx, pattern, path, input)
	} else {
		before = map[string]any{}
		after, e = proposalJSONObject(input)
	}
	if e != nil {
		return nil, e
	}
	changes := flattenProposalChanges(before, after)
	if len(changes) == 0 {
		changes = []proposalChange{{Field: "change", After: "(no visible difference from the present configuration)"}}
	}
	return changes, nil
}

// proposalDiffContributors lets a feature register the readable-difference
// builders for its own routes in its own file, so adding a proposable route
// does not edit this list. Each contributor is called once per builder map.
var proposalDiffContributors []func(*App, map[string]proposalDiffBuilder)

func registerProposalDiffContributor(install func(*App, map[string]proposalDiffBuilder)) {
	proposalDiffContributors = append(proposalDiffContributors, install)
}

func (a *App) proposalDiffBuilders() map[string]proposalDiffBuilder {
	builders := map[string]proposalDiffBuilder{
		"PUT /api/rules/{id}":                    a.proposalRuleUpdateDiff,
		"DELETE /api/rules/{id}":                 a.proposalRuleDeleteDiff,
		"POST /api/rules/{id}/activate":          a.proposalRuleStateDiff,
		"POST /api/rules/{id}/disable":           a.proposalRuleStateDiff,
		"POST /api/rules/{id}/rollback":          a.proposalRuleRollbackDiff,
		"POST /api/policies":                     proposalCreateDiff,
		"PUT /api/policies/{id}":                 a.proposalPolicyUpdateDiff,
		"POST /api/policies/{id}/edits":          a.proposalPolicyEditDiff,
		"POST /api/policies/{id}/rollback":       a.proposalPolicyRollbackDiff,
		"DELETE /api/policies/{id}":              a.proposalPolicyDeleteDiff,
		"POST /api/sites":                        proposalCreateDiff,
		"PUT /api/sites/{id}":                    a.proposalSiteUpdateDiff,
		"DELETE /api/sites/{id}":                 a.proposalSiteDeleteDiff,
		"PUT /api/protection-settings/{id}":      a.proposalProtectionDiff,
		"PUT /api/application-access/{id}":       a.proposalApplicationAccessDiff,
		"PUT /api/application-declarations/{id}": a.proposalDeclarationsDiff,
		"PUT /api/address-objects/{id}":          a.proposalAddressDiff,
		"DELETE /api/address-objects/{id}":       a.proposalAddressDiff,
		"PUT /api/address-groups/{id}":           a.proposalAddressDiff,
		"DELETE /api/address-groups/{id}":        a.proposalAddressDiff,
		"POST /api/rule-feeds/{id}/import":       a.proposalFeedImportDiff,
		"POST /api/temporary-blocks":             proposalCreateDiff,
		"POST /api/temporary-blocks/{id}/cancel": a.proposalTemporaryBlockCancelDiff,
	}
	for _, install := range proposalDiffContributors {
		install(a, builders)
	}
	return builders
}

// proposalCreateDiff shows a creation as the submitted payload, since the
// entry does not exist in the present configuration.
func proposalCreateDiff(_ context.Context, _, _ string, input json.RawMessage) (map[string]any, map[string]any, error) {
	after, e := proposalJSONObject(input)
	return map[string]any{}, after, e
}

// proposalPathParam extracts one {name} path value from a concrete path.
func proposalPathParam(ctx context.Context, pattern, path, name string) string {
	r, e := http.NewRequestWithContext(ctx, "GET", "http://internal"+path, nil)
	if e != nil {
		return ""
	}
	setPatternPathValues(r, pattern, path)
	return r.PathValue(name)
}

// proposalPathID extracts the {id} path value.
func proposalPathID(ctx context.Context, pattern, path string) (int64, error) {
	id, e := strconv.ParseInt(proposalPathParam(ctx, pattern, path, "id"), 10, 64)
	if e != nil || id < 1 {
		return 0, invalid("invalid proposal target")
	}
	return id, nil
}

// proposalIDParam extracts a numeric named path value.
func proposalIDParam(ctx context.Context, pattern, path, name string) (int64, error) {
	id, e := strconv.ParseInt(proposalPathParam(ctx, pattern, path, name), 10, 64)
	if e != nil || id < 1 {
		return 0, invalid("invalid proposal target")
	}
	return id, nil
}

// proposalJSONObject parses one JSON object without losing number spelling.
func proposalJSONObject(raw []byte) (map[string]any, error) {
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var m map[string]any
	if e := d.Decode(&m); e != nil {
		return nil, e
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

// proposalNormalizeJSON converts a stored raw JSON fragment or a decoded Go
// value to the same generic representation with numbers preserved.
func proposalNormalizeJSON(v any) any {
	raw, e := json.Marshal(v)
	if e != nil {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var out any
	if e := d.Decode(&out); e != nil {
		return nil
	}
	return out
}

// proposalSortedArray returns a sorted copy of an array so order alone never
// reads as a change.
func proposalSortedArray(items []any) []any {
	out := make([]any, len(items))
	copy(out, items)
	sort.SliceStable(out, func(i, j int) bool {
		return proposalSortKey(out[i]) < proposalSortKey(out[j])
	})
	return out
}

func proposalSortKey(v any) string {
	raw, e := json.Marshal(v)
	if e != nil {
		return ""
	}
	return string(raw)
}

// proposalValueText renders one value for a difference line, bounded in size.
func proposalValueText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return truncateProposalText(x)
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case []any:
		return marshalProposalValue(proposalSortedArray(x))
	default:
		return marshalProposalValue(x)
	}
}

func marshalProposalValue(v any) string {
	raw, e := json.Marshal(v)
	if e != nil {
		return ""
	}
	return truncateProposalText(string(raw))
}

func truncateProposalText(s string) string {
	if len(s) <= maxProposalDiffValueBytes {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxProposalDiffValueBytes {
		return s
	}
	return string(runes[:maxProposalDiffValueBytes]) + "…"
}

// flattenProposalChanges compares two object maps into readable lines.
func flattenProposalChanges(before, after map[string]any) []proposalChange {
	out := []proposalChange{}
	collectProposalChanges("", before, after, &out, 0)
	return out
}

// collectProposalChanges walks the union of keys in sorted order, bounded by
// count and nesting depth.
func collectProposalChanges(prefix string, before, after map[string]any, out *[]proposalChange, depth int) {
	if depth > maxProposalDiffDepth || len(*out) >= maxProposalDiffChanges {
		return
	}
	for _, key := range proposalKeyUnion(before, after) {
		if len(*out) >= maxProposalDiffChanges {
			return
		}
		name := key
		if prefix != "" {
			name = prefix + "." + key
		}
		bv := before[key]
		av := after[key]
		bm, bIsMap := bv.(map[string]any)
		am, aIsMap := av.(map[string]any)
		if bIsMap && aIsMap {
			collectProposalChanges(name, bm, am, out, depth+1)
			continue
		}
		appendProposalChange(name, before, after, key, out)
	}
}

func appendProposalChange(name string, before, after map[string]any, key string, out *[]proposalChange) {
	oldText, newText := "", ""
	if value, ok := before[key]; ok {
		oldText = proposalValueText(value)
	}
	if value, ok := after[key]; ok {
		newText = proposalValueText(value)
	}
	if oldText != newText {
		*out = append(*out, proposalChange{Field: name, Before: oldText, After: newText})
	}
}

func proposalKeyUnion(before, after map[string]any) []string {
	seen := map[string]bool{}
	keys := make([]string, 0, len(before)+len(after))
	for k := range before {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range after {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (a *App) proposalRuleSpec(ctx context.Context, pattern, path string) (map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, e
	}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT spec FROM rules WHERE id=$1", id).Scan(&raw)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return nil, e
	}
	spec, e := proposalJSONObject(raw)
	if e != nil {
		return nil, e
	}
	return spec, nil
}

func (a *App) proposalRuleUpdateDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	before, e := a.proposalRuleSpec(ctx, "PUT /api/rules/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	after, e := proposalJSONObject(input)
	return before, after, e
}

func (a *App) proposalRuleDeleteDiff(ctx context.Context, _ string, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	spec, e := a.proposalRuleSpec(ctx, "DELETE /api/rules/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	name := proposalValueText(spec["name"])
	return map[string]any{"rule": name}, map[string]any{"rule": "(deleted)"}, nil
}

func (a *App) proposalRuleStateDiff(ctx context.Context, pattern, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	var enabled bool
	var expires *time.Time
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT enabled,expires_at,spec FROM rules WHERE id=$1", id).Scan(&enabled, &expires, &raw)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return nil, nil, e
	}
	spec, e := proposalJSONObject(raw)
	if e != nil {
		return nil, nil, e
	}
	before := map[string]any{"enabled": strconv.FormatBool(enabled), "action": proposalValueText(spec["action"])}
	if expires != nil && expires.After(time.Now()) {
		before["expires_at"] = expires.UTC().Format(time.RFC3339)
	} else {
		before["expires_at"] = "none"
	}
	after := map[string]any{"enabled": "true"}
	if strings.HasSuffix(pattern, "/disable") {
		after = map[string]any{"enabled": "false", "action": "(disabled)", "expires_at": "none"}
	} else {
		body, e := proposalJSONObject(input)
		if e != nil {
			return nil, nil, e
		}
		after["action"] = proposalValueText(body["action"])
		after["expires_at"] = proposalExpiryText(body["ttl_seconds"])
	}
	return before, after, nil
}

func proposalExpiryText(v any) string {
	seconds, e := strconv.Atoi(proposalValueText(v))
	if e != nil || seconds <= 0 {
		return "none"
	}
	return "now + " + strconv.Itoa(seconds) + " seconds"
}

func (a *App) proposalRuleRollbackDiff(ctx context.Context, _ string, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	current, e := a.proposalRuleSpec(ctx, "POST /api/rules/{id}/rollback", path)
	if e != nil {
		return nil, nil, e
	}
	id, e := proposalPathID(ctx, "POST /api/rules/{id}/rollback", path)
	if e != nil {
		return nil, nil, e
	}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT spec FROM rule_revisions WHERE rule_id=$1 ORDER BY id DESC LIMIT 1", id).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return map[string]any{"rule": proposalValueText(current["name"])}, map[string]any{"rule": "(no previous revision)"}, nil
	}
	if e != nil {
		return nil, nil, e
	}
	previous, e := proposalJSONObject(raw)
	if e != nil {
		return nil, nil, e
	}
	return map[string]any{"name": current["name"], "action": current["action"], "all": current["all"]}, map[string]any{"name": previous["name"], "action": previous["action"], "all": previous["all"]}, nil
}

type proposalPolicyState struct {
	Spec     map[string]any
	Apps     []any
	Revision int64
}

func (a *App) proposalPolicyFetch(ctx context.Context, id int64) (proposalPolicyState, error) {
	state := proposalPolicyState{Spec: map[string]any{}, Apps: []any{}}
	var raw []byte
	e := a.db.QueryRow(ctx, "SELECT spec,revision FROM policies WHERE id=$1", id).Scan(&raw, &state.Revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return state, nil
	}
	if e != nil {
		return state, e
	}
	state.Spec, e = proposalJSONObject(raw)
	if e != nil {
		return state, e
	}
	rows, e := a.db.Query(ctx, "SELECT site_id,source_cidrs,priority FROM policy_assignments WHERE policy_id=$1 ORDER BY priority,site_id", id)
	if e != nil {
		return state, e
	}
	defer rows.Close()
	for rows.Next() {
		var site int64
		var cidrs []string
		var priority int
		if e = rows.Scan(&site, &cidrs, &priority); e != nil {
			return state, e
		}
		state.Apps = append(state.Apps, map[string]any{"site_id": site, "source_cidrs": cidrs, "priority": priority})
	}
	return state, rows.Err()
}

func (a *App) proposalPolicyUpdateDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "PUT /api/policies/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	state, e := a.proposalPolicyFetch(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	body, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	before := map[string]any{"spec": state.Spec, "applications": state.Apps}
	after := proposalPolicyRefreshChanges(body)
	for field, value := range proposalPolicyRuleUpdateChanges(body) {
		after[field] = value
	}
	if spec, ok := body["spec"]; ok {
		after["spec"] = spec
	}
	if apps, ok := body["applications"]; ok {
		after["applications"] = apps
	}
	return before, after, nil
}

// proposalPolicyEditDiff applies a named policy edit to the stored policy in
// memory through the same edit code the handler runs, so the difference shows
// the fields that change while every untouched field reads equal.
func (a *App) proposalPolicyEditDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "POST /api/policies/{id}/edits", path)
	if e != nil {
		return nil, nil, e
	}
	state, e := a.proposalPolicyFetch(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	afterSpec, e := a.proposalPolicyEditedSpec(ctx, id, input)
	if e != nil {
		return nil, nil, e
	}
	return map[string]any{"spec": state.Spec, "applications": state.Apps}, map[string]any{"spec": afterSpec, "applications": state.Apps}, nil
}

// proposalPolicyEditedSpec returns the stored policy spec after one named edit.
func (a *App) proposalPolicyEditedSpec(ctx context.Context, id int64, input json.RawMessage) (map[string]any, error) {
	var raw []byte
	e := a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", id).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, apiError{404, "policy not found"}
	}
	if e != nil {
		return nil, e
	}
	edit, e := proposalPolicyEditOf(input)
	if e != nil {
		return nil, e
	}
	var spec policySpecInput
	if e := json.Unmarshal(raw, &spec); e != nil {
		return nil, e
	}
	if e := applyPolicyEdit(&spec, edit); e != nil {
		return nil, e
	}
	edited, e := json.Marshal(spec)
	if e != nil {
		return nil, e
	}
	return proposalJSONObject(edited)
}

// proposalPolicyEditOf decodes the named edit from a policy edit request body.
func proposalPolicyEditOf(input json.RawMessage) (policyEdit, error) {
	body, e := proposalJSONObject(input)
	if e != nil {
		return policyEdit{}, e
	}
	raw, e := json.Marshal(body["edit"])
	if e != nil {
		return policyEdit{}, e
	}
	var edit policyEdit
	if e := json.Unmarshal(raw, &edit); e != nil {
		return policyEdit{}, invalid("invalid policy edit")
	}
	return edit, nil
}

// proposalPolicyRefreshChanges renders the rule-snapshot refresh directives of
// a policy update as change lines. A refresh unfreezes the policy's stored
// catalogue rule snapshots and re-resolves them from the current library, so
// it changes what the policy enforces even when the spec itself is unchanged.
func proposalPolicyRefreshChanges(body map[string]any) map[string]any {
	out := map[string]any{}
	if refresh, ok := body["refresh_rules"].(bool); ok && refresh {
		out["refresh_rules"] = true
	}
	ids, ok := body["refresh_rule_ids"].([]any)
	if !ok || len(ids) == 0 {
		return out
	}
	out["refresh_rule_ids"] = proposalRefreshIDsText(ids)
	return out
}

// proposalRefreshIDsText lists targeted catalogue rule IDs in ascending order.
func proposalRefreshIDsText(ids []any) string {
	numbers := make([]int64, 0, len(ids))
	for _, id := range ids {
		n, e := strconv.ParseInt(proposalValueText(id), 10, 64)
		if e != nil {
			return proposalValueText(ids)
		}
		numbers = append(numbers, n)
	}
	sort.Slice(numbers, func(i, j int) bool { return numbers[i] < numbers[j] })
	parts := make([]string, 0, len(numbers))
	for _, n := range numbers {
		parts = append(parts, strconv.FormatInt(n, 10))
	}
	return strings.Join(parts, ", ")
}

func (a *App) proposalPolicyRollbackDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "POST /api/policies/{id}/rollback", path)
	if e != nil {
		return nil, nil, e
	}
	current, e := a.proposalPolicyFetch(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	body, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	target, e := strconv.ParseInt(proposalValueText(body["target_revision"]), 10, 64)
	if e != nil {
		return nil, nil, invalid("target_revision must be a number")
	}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT spec FROM policy_revisions WHERE policy_id=$1 AND revision=$2", id, target).Scan(&raw)
	afterSpec := map[string]any{}
	if e == nil {
		afterSpec, e = proposalJSONObject(raw)
		if e != nil {
			return nil, nil, e
		}
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return nil, nil, e
	}
	return map[string]any{"revision": strconv.FormatInt(current.Revision, 10), "spec": current.Spec}, map[string]any{"revision": strconv.FormatInt(target, 10), "spec": afterSpec}, nil
}

func (a *App) proposalPolicyDeleteDiff(ctx context.Context, _ string, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "DELETE /api/policies/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	state, e := a.proposalPolicyFetch(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	return map[string]any{"policy": proposalValueText(state.Spec["name"])}, map[string]any{"policy": "(deleted)"}, nil
}

func (a *App) proposalSiteRow(ctx context.Context, id int64) (map[string]any, error) {
	var name, upstream string
	var hostnames []string
	var certID *int64
	var redirect, preserve, enabled bool
	e := a.db.QueryRow(ctx, "SELECT name,hostnames,upstream,certificate_id,redirect_https,preserve_host,enabled FROM sites WHERE id=$1", id).Scan(&name, &hostnames, &upstream, &certID, &redirect, &preserve, &enabled)
	if errors.Is(e, pgx.ErrNoRows) {
		return map[string]any{}, nil
	}
	if e != nil {
		return nil, e
	}
	return map[string]any{"name": name, "hostnames": hostnames, "upstream": upstream, "certificate_id": certID, "redirect_https": redirect, "preserve_host": preserve, "enabled": enabled}, nil
}

func (a *App) proposalSiteUpdateDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "PUT /api/sites/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	before, e := a.proposalSiteRow(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	after, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	delete(after, "initial_policy_id")
	return before, after, nil
}

func (a *App) proposalSiteDeleteDiff(ctx context.Context, _ string, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "DELETE /api/sites/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	before, e := a.proposalSiteRow(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	hosts := proposalValueText(before["hostnames"])
	return map[string]any{"site": before["name"], "hostnames": hosts}, map[string]any{"site": "(deleted)", "hostnames": ""}, nil
}

func (a *App) proposalProtectionDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "PUT /api/protection-settings/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	before := map[string]any{}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT settings FROM protection_settings WHERE site_id=$1", id).Scan(&raw)
	if e == nil {
		before, e = proposalJSONObject(raw)
		if e != nil {
			return nil, nil, e
		}
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return nil, nil, e
	}
	after, e := proposalJSONObject(input)
	return before, after, e
}

func (a *App) proposalApplicationAccessDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "PUT /api/application-access/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	before := map[string]any{}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT settings FROM application_access WHERE site_id=$1", id).Scan(&raw)
	if e == nil {
		before, e = proposalJSONObject(raw)
		if e != nil {
			return nil, nil, e
		}
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return nil, nil, e
	}
	after, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	delete(after, "revision")
	if block, ok := after["identity_token"]; !ok || block == nil {
		if stored, ok := before["identity_token"]; ok {
			after["identity_token"] = stored
		}
	}
	return before, after, nil
}

func (a *App) proposalDeclarationsDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "PUT /api/application-declarations/{id}", path)
	if e != nil {
		return nil, nil, e
	}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT declarations FROM application_declarations WHERE site_id=$1", id).Scan(&raw)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return nil, nil, e
	}
	var stored any = []any{}
	if len(raw) > 0 {
		stored = proposalNormalizeJSON(json.RawMessage(raw))
	}
	body, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	return map[string]any{"declarations": stored}, map[string]any{"declarations": proposalNormalizeJSON(body["declarations"])}, nil
}

func (a *App) proposalAddressDiff(ctx context.Context, pattern, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	table, columns := "address_objects", "name,description,value"
	if strings.Contains(pattern, "address-groups") {
		table, columns = "address_groups", "name,description,object_ids"
	}
	var name, description string
	var value string
	var objectIDs []int64
	if table == "address_objects" {
		e = a.db.QueryRow(ctx, "SELECT "+columns+" FROM "+table+" WHERE id=$1", id).Scan(&name, &description, &value)
	} else {
		e = a.db.QueryRow(ctx, "SELECT "+columns+" FROM "+table+" WHERE id=$1", id).Scan(&name, &description, &objectIDs)
	}
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return nil, nil, e
	}
	before := map[string]any{}
	if e == nil {
		if table == "address_objects" {
			before = map[string]any{"name": name, "description": description, "value": value}
		} else {
			before = map[string]any{"name": name, "description": description, "object_ids": objectIDs}
		}
	}
	if strings.HasPrefix(pattern, "DELETE ") {
		return map[string]any{"entry": before["name"]}, map[string]any{"entry": "(deleted)"}, nil
	}
	after, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	return before, after, nil
}

func (a *App) proposalFeedImportDiff(ctx context.Context, _ string, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalIDParam(ctx, "POST /api/rule-feeds/{id}/import", path, "id")
	if e != nil {
		return nil, nil, e
	}
	var pending int
	e = a.db.QueryRow(ctx, "SELECT count(*) FROM rule_feed_items WHERE feed_id=$1 AND available AND imported_spec IS NULL", id).Scan(&pending)
	if errors.Is(e, pgx.ErrNoRows) {
		pending = 0
	} else if e != nil {
		return nil, nil, e
	}
	return map[string]any{"rule feed": strconv.Itoa(pending) + " pending rule(s)"}, map[string]any{"rule feed": "imported"}, nil
}

// proposalTemporaryBlockCancelDiff shows the block being stopped: its site,
// source and path conditions, and the status moving from active to cancelled.
func (a *App) proposalTemporaryBlockCancelDiff(ctx context.Context, pattern, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	before := map[string]any{}
	var site int64
	var cidrs []string
	var prefix string
	var cancelledAt *time.Time
	var expires time.Time
	e = a.db.QueryRow(ctx, "SELECT site_id,source_cidrs,path_prefix,cancelled_at,expires_at FROM temporary_blocks WHERE id=$1", id).Scan(&site, &cidrs, &prefix, &cancelledAt, &expires)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return nil, nil, e
	}
	if e == nil {
		status := "active"
		if cancelledAt != nil || !time.Now().Before(expires) {
			status = "ended"
		}
		before = map[string]any{"site_id": site, "source_cidrs": cidrs, "path_prefix": prefix, "status": status}
	}
	return before, map[string]any{"status": "cancelled"}, nil
}

// proposalPolicyRuleUpdateChanges renders the inline rule changes a policy
// update carries (rule_updates) as readable fields, one per rule, so a person
// approving the proposal sees which rule's definition changes and to what.
func proposalPolicyRuleUpdateChanges(body map[string]any) map[string]any {
	out := map[string]any{}
	updates, ok := body["rule_updates"].([]any)
	if !ok || len(updates) == 0 {
		return out
	}
	for _, raw := range updates {
		entry, ok := raw.(map[string]any)
		if !ok {
			out["rule_updates"] = updates
			return out
		}
		spec, ok := entry["spec"].(map[string]any)
		if !ok {
			out["rule_updates"] = updates
			return out
		}
		text := "action " + proposalValueText(spec["action"])
		if name := proposalValueText(spec["name"]); name != "" {
			text += ", name " + name
		}
		out["rule_updates.rule_"+proposalValueText(entry["rule_id"])] = text
	}
	return out
}
