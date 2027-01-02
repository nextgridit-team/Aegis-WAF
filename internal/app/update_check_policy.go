package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type storedPolicyRow struct {
	ID       int64
	Revision int64
	Raw      []byte
	Spec     policySpec
}

func readStoredPolicyRows(ctx context.Context, q updateCheckQuerier) ([]storedPolicyRow, error) {
	var present bool
	if e := q.QueryRow(ctx, "SELECT to_regclass('policies') IS NOT NULL").Scan(&present); e != nil || !present {
		return nil, e
	}
	rows, e := q.Query(ctx, "SELECT id,revision,spec FROM policies ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []storedPolicyRow{}
	for rows.Next() {
		var row storedPolicyRow
		var raw []byte
		if e = rows.Scan(&row.ID, &row.Revision, &raw); e != nil {
			return nil, e
		}
		row.Raw = append([]byte(nil), raw...)
		if e = json.Unmarshal(row.Raw, &row.Spec); e != nil {
			return nil, fmt.Errorf("policy %d: %w", row.ID, e)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func diffStoredPolicies(before, after []storedPolicyRow) []PolicyChange {
	beforeByID := map[int64]*storedPolicyRow{}
	afterByID := map[int64]*storedPolicyRow{}
	ids := []int64{}
	for i := range before {
		beforeByID[before[i].ID] = &before[i]
		ids = append(ids, before[i].ID)
	}
	for i := range after {
		afterByID[after[i].ID] = &after[i]
		if _, ok := beforeByID[after[i].ID]; !ok {
			ids = append(ids, after[i].ID)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	changes := []PolicyChange{}
	for _, id := range ids {
		change, changed, e := policyChangeFor(id, beforeByID[id], afterByID[id])
		if e != nil {
			continue
		}
		if changed {
			changes = append(changes, change)
		}
	}
	return changes
}

func policyChangeFor(id int64, before, after *storedPolicyRow) (PolicyChange, bool, error) {
	change := PolicyChange{ID: id}
	change.Name = policyRowName(before, after)
	if before == nil {
		change.AddedPolicy = true
		change.Name = policyRowName(nil, after)
		fillPolicyRules(&change, policySpec{}, after.Spec)
		change.Settings = []SettingChange{{Path: "policy", Before: "(not present)", After: "added"}}
		return change, true, nil
	}
	if after == nil {
		change.RemovedPolicy = true
		change.Name = policyRowName(before, nil)
		fillPolicyRules(&change, before.Spec, policySpec{})
		change.Settings = []SettingChange{{Path: "policy", Before: "present", After: "(removed)"}}
		return change, true, nil
	}
	if sameJSONValue(before.Raw, after.Raw) {
		return change, false, nil
	}
	fillPolicyRules(&change, before.Spec, after.Spec)
	settings, e := diffPolicySettings(before.Raw, after.Raw)
	if e != nil {
		return change, false, e
	}
	change.Settings = settings
	changed := change.RulesBefore != change.RulesAfter || len(change.AddedRuleIDs) > 0 || len(change.RemovedRuleIDs) > 0 || len(settings) > 0 || !sameJSONValue(before.Raw, after.Raw)
	return change, changed, nil
}

func policyRowName(before, after *storedPolicyRow) string {
	if after != nil && strings.TrimSpace(after.Spec.Name) != "" {
		return after.Spec.Name
	}
	if before != nil && strings.TrimSpace(before.Spec.Name) != "" {
		return before.Spec.Name
	}
	return ""
}

func fillPolicyRules(change *PolicyChange, before, after policySpec) {
	beforeIDs := policyRuleIDs(before)
	afterIDs := policyRuleIDs(after)
	change.RulesBefore = len(beforeIDs)
	change.RulesAfter = len(afterIDs)
	change.AddedRuleIDs, change.RemovedRuleIDs = diffRuleIDs(beforeIDs, afterIDs)
}

func policyRuleIDs(spec policySpec) []int64 {
	ids := []int64{}
	for _, group := range storedPolicyGroups(spec) {
		for _, rule := range group.Rules {
			ids = append(ids, rule.RuleID)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func diffRuleIDs(before, after []int64) (added, removed []int64) {
	beforeCount := countRuleIDs(before)
	afterCount := countRuleIDs(after)
	for id, count := range afterCount {
		for n := beforeCount[id]; n < count; n++ {
			added = append(added, id)
		}
	}
	for id, count := range beforeCount {
		for n := afterCount[id]; n < count; n++ {
			removed = append(removed, id)
		}
	}
	sort.Slice(added, func(i, j int) bool { return added[i] < added[j] })
	sort.Slice(removed, func(i, j int) bool { return removed[i] < removed[j] })
	return added, removed
}

func countRuleIDs(ids []int64) map[int64]int {
	counts := map[int64]int{}
	for _, id := range ids {
		counts[id]++
	}
	return counts
}

func diffPolicySettings(beforeRaw, afterRaw []byte) ([]SettingChange, error) {
	before, e := settingsView(beforeRaw)
	if e != nil {
		return nil, e
	}
	after, e := settingsView(afterRaw)
	if e != nil {
		return nil, e
	}
	walker := settingWalker{}
	walker.walk("", settingValue{Value: before, Present: true}, settingValue{Value: after, Present: true})
	return walker.out, nil
}

func settingsView(raw []byte) (map[string]any, error) {
	out := map[string]any{}
	if len(raw) == 0 {
		return out, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if e := decoder.Decode(&out); e != nil {
		return nil, e
	}
	if groups, ok := out["groups"].([]any); ok {
		for _, item := range groups {
			if group, ok := item.(map[string]any); ok {
				delete(group, "rules")
			}
		}
	}
	if community, ok := out["community_mitigations"].(map[string]any); ok {
		delete(community, "rules")
	}
	return out, nil
}

type settingValue struct {
	Value   any
	Present bool
}

func settingFromMap(values map[string]any, key string) settingValue {
	value, ok := values[key]
	if !ok {
		return settingValue{}
	}
	return settingValue{Value: value, Present: true}
}

type settingWalker struct {
	out []SettingChange
}

func (w *settingWalker) walk(path string, before, after settingValue) {
	if before.Present && after.Present {
		if reflect.DeepEqual(before.Value, after.Value) {
			return
		}
		beforeMap, beforeIsMap := before.Value.(map[string]any)
		afterMap, afterIsMap := after.Value.(map[string]any)
		if beforeIsMap && afterIsMap {
			w.walkMaps(path, beforeMap, afterMap)
			return
		}
		w.add(path, before, after)
		return
	}
	if before.Present {
		w.walkBefore(path, before.Value)
		return
	}
	if after.Present {
		w.walkAfter(path, after.Value)
	}
}

func (w *settingWalker) walkMaps(path string, before, after map[string]any) {
	keys := map[string]bool{}
	for key := range before {
		keys[key] = true
	}
	for key := range after {
		keys[key] = true
	}
	for _, key := range sortedMapKeys(keys) {
		w.walk(joinSettingPath(path, key), settingFromMap(before, key), settingFromMap(after, key))
	}
}

func sortedMapKeys(keys map[string]bool) []string {
	sorted := make([]string, 0, len(keys))
	for key := range keys {
		sorted = append(sorted, key)
	}
	sort.Strings(sorted)
	return sorted
}

func (w *settingWalker) walkBefore(path string, value any) {
	if childMap, ok := value.(map[string]any); ok && len(childMap) > 0 {
		for _, key := range sortedSettingKeys(childMap) {
			w.walkBefore(joinSettingPath(path, key), childMap[key])
		}
		return
	}
	w.add(path, settingValue{Value: value, Present: true}, settingValue{})
}

func (w *settingWalker) walkAfter(path string, value any) {
	if childMap, ok := value.(map[string]any); ok && len(childMap) > 0 {
		for _, key := range sortedSettingKeys(childMap) {
			w.walkAfter(joinSettingPath(path, key), childMap[key])
		}
		return
	}
	w.add(path, settingValue{}, settingValue{Value: value, Present: true})
}

func sortedSettingKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (w *settingWalker) add(path string, before, after settingValue) {
	if path == "" {
		path = "settings"
	}
	w.out = append(w.out, SettingChange{Path: path, Before: describeSetting(before), After: describeSetting(after)})
}

func joinSettingPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func describeSetting(item settingValue) string {
	if !item.Present || item.Value == nil {
		return "(not set)"
	}
	switch v := item.Value.(type) {
	case string:
		return describeSettingString(v)
	case bool:
		return strconv.FormatBool(v)
	case json.Number:
		return v.String()
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case []any:
		return describeSettingList(v)
	case map[string]any:
		return fmt.Sprintf("%d settings", len(v))
	default:
		return "(value not shown)"
	}
}

func describeSettingString(value string) string {
	if value == "" {
		return "(empty)"
	}
	if safeSettingToken(value) {
		return value
	}
	return "(value not shown)"
}

func describeSettingList(items []any) string {
	if len(items) == 0 {
		return "[none]"
	}
	if len(items) > 8 {
		return fmt.Sprintf("%d items", len(items))
	}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		rendered := describeSetting(settingValue{Value: item, Present: true})
		if rendered == "(value not shown)" || rendered == "(not set)" {
			return fmt.Sprintf("%d items", len(items))
		}
		parts = append(parts, rendered)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func safeSettingToken(value string) bool {
	if len(value) > 60 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}
