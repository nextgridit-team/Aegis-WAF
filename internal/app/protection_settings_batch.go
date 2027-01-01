package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// One protection-settings change for several applications (#873, item 11).
// The body names the applications and the settings fields to change; every
// listed application's stored settings (or the built-in defaults when it never
// saved any) receive the same overlay, are validated together, and are stored
// in one transaction. Any refusal stores nothing.

const maxBatchProtectionApplications = 50

// protectionSettingsBatchRequest is the POST /api/protection-settings/batch
// body. Settings carries only the fields to change; omitted fields keep each
// application's stored value.
type protectionSettingsBatchRequest struct {
	SiteIDs  []int64         `json:"site_ids"`
	Settings json.RawMessage `json:"settings"`
}

// protectionSettingsBatchRow is one application's saved result.
type protectionSettingsBatchRow struct {
	SiteID   int64              `json:"site_id"`
	Name     string             `json:"name"`
	Settings ProtectionSettings `json:"settings"`
}

// protectionSettingsBatchAnswer reports the all-or-nothing save.
type protectionSettingsBatchAnswer struct {
	Saved   bool                         `json:"saved"`
	Results []protectionSettingsBatchRow `json:"results"`
}

// protectionSettingsBatchAPI registers the multi-application settings change.
func protectionSettingsBatchAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("POST /api/protection-settings/batch", a.wrap(true, a.saveProtectionBatch))
}

func init() { registerRoutes(protectionSettingsBatchAPI) }

// protectionSettingsFieldNames lists the JSON field names ProtectionSettings
// accepts, so an overlay can reject unknown keys by name.
func protectionSettingsFieldNames() []string {
	kind := reflect.TypeOf(ProtectionSettings{})
	names := make([]string, 0, kind.NumField())
	for n := 0; n < kind.NumField(); n++ {
		names = append(names, editFieldName(kind.Field(n)))
	}
	sort.Strings(names)
	return names
}

// validateProtectionBatchSiteIDs checks the bounded, distinct, positive list
// and reports every problem at once.
func validateProtectionBatchSiteIDs(ids []int64) error {
	if len(ids) == 0 {
		return refused("site_ids is required", refusalProblem{Code: codeMissingField, Field: "site_ids", Hint: fmt.Sprintf("list 1–%d application ids from GET /api/sites", maxBatchProtectionApplications)})
	}
	if len(ids) > maxBatchProtectionApplications {
		return refused(fmt.Sprintf("at most %d applications per batch change", maxBatchProtectionApplications), refusalProblem{Code: codeTooMany, Field: "site_ids", Received: len(ids), Limit: maxLimit(maxBatchProtectionApplications, "applications"), Hint: fmt.Sprintf("list at most %d application ids", maxBatchProtectionApplications)})
	}
	problems := []refusalProblem{}
	seen := map[int64]bool{}
	for n, id := range ids {
		field := fmt.Sprintf("site_ids[%d]", n)
		if id < 1 {
			problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: field, Received: id, Limit: rangeLimit(1, 1<<62), Hint: "use a positive application id from GET /api/sites"})
			continue
		}
		if seen[id] {
			problems = append(problems, refusalProblem{Code: codeDuplicate, Field: field, Received: id, Hint: "name each application once"})
			continue
		}
		seen[id] = true
	}
	if len(problems) > 0 {
		return refused("site_ids must name distinct application ids", problems...)
	}
	return nil
}

// protectionSettingsOverlay decodes the settings overlay object, rejecting
// unknown top-level keys, an empty object and non-object values.
func protectionSettingsOverlay(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil, refused("settings is required", refusalProblem{Code: codeMissingField, Field: "settings", Hint: "provide an object with the settings fields to change"})
	}
	var overlay map[string]json.RawMessage
	if e := json.Unmarshal(raw, &overlay); e != nil {
		return nil, refused("settings must be an object", refusalProblem{Code: codeInvalidType, Field: "settings", Received: firstJSONByte(raw), Hint: "provide an object with the settings fields to change"})
	}
	if len(overlay) == 0 {
		return nil, refused("settings must name at least one field to change", refusalProblem{Code: codeMissingField, Field: "settings", Hint: "provide at least one protection settings field"})
	}
	allowed := protectionSettingsFieldNames()
	allowedSet := map[string]bool{}
	for _, name := range allowed {
		allowedSet[name] = true
	}
	keys := make([]string, 0, len(overlay))
	for key := range overlay {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	problems := []refusalProblem{}
	for _, key := range keys {
		if !allowedSet[key] {
			problems = append(problems, refusalProblem{Code: codeUnknownField, Field: "settings." + key, Received: key, Allowed: allowed, Hint: "remove the unknown settings field"})
		}
	}
	if len(problems) > 0 {
		return nil, refused("settings carries unknown fields", problems...)
	}
	return overlay, nil
}

// firstJSONByte renders the first non-space byte of a JSON value for the
// wrong-type refusal without echoing the value.
func firstJSONByte(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	return string(trimmed[0])
}

// mergeProtectionSettings applies one overlay over an application's base
// settings and strictly decodes the merged object.
func mergeProtectionSettings(base ProtectionSettings, overlay map[string]json.RawMessage) (ProtectionSettings, error) {
	baseRaw, e := json.Marshal(base)
	if e != nil {
		return ProtectionSettings{}, e
	}
	merged := map[string]json.RawMessage{}
	if e = json.Unmarshal(baseRaw, &merged); e != nil {
		return ProtectionSettings{}, e
	}
	for key, value := range overlay {
		merged[key] = value
	}
	raw, e := json.Marshal(merged)
	if e != nil {
		return ProtectionSettings{}, e
	}
	var out ProtectionSettings
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&out); e != nil {
		problem := decodeProblem(e)
		if problem.Field == "" || problem.Field == "body" {
			problem.Field = "settings"
		} else if !strings.HasPrefix(problem.Field, "settings.") {
			problem.Field = "settings." + problem.Field
		}
		if problem.Hint == "" {
			problem.Hint = "use the documented protection settings field names and types"
		}
		return ProtectionSettings{}, refused("invalid settings: "+decodeFailure(e), problem)
	}
	return out, nil
}

// reframeBatchSettingsRefusal names the application whose merged settings
// failed validation and moves the problem field under the request's settings
// path.
func reframeBatchSettingsRefusal(e error, label string) error {
	var re *refusalError
	if !errors.As(e, &re) {
		return e
	}
	updated := *re
	updated.message = fmt.Sprintf("settings for application %s were refused: %s", label, re.message)
	updated.refusal.refusalProblem = prefixSettingsProblem(re.refusal.refusalProblem)
	if len(re.refusal.Problems) > 0 {
		updated.refusal.Problems = make([]refusalProblem, len(re.refusal.Problems))
		for n, problem := range re.refusal.Problems {
			updated.refusal.Problems[n] = prefixSettingsProblem(problem)
		}
	}
	return &updated
}

func prefixSettingsProblem(problem refusalProblem) refusalProblem {
	if problem.Field != "" && !strings.HasPrefix(problem.Field, "settings") {
		problem.Field = "settings." + problem.Field
	}
	if problem.Field == "" {
		problem.Field = "settings"
	}
	return problem
}

// batchProtectionBase is one application's stored settings a batch save merges
// over.
type batchProtectionBase struct {
	name  string
	saved []byte
}

// batchProtectionSave groups the inputs one all-or-nothing batch save shares.
type batchProtectionSave struct {
	ids     []int64
	overlay map[string]json.RawMessage
	actor   identity
	answer  *protectionSettingsBatchAnswer
}

// loadBatchProtectionBases reads every named application and its saved
// settings, so a missing application is found before any write.
func loadBatchProtectionBases(ctx context.Context, tx pgx.Tx, ids []int64) (map[int64]batchProtectionBase, error) {
	rows, e := tx.Query(ctx, "SELECT s.id,s.name,p.settings FROM sites s LEFT JOIN protection_settings p ON p.site_id=s.id WHERE s.id = ANY($1)", ids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[int64]batchProtectionBase{}
	for rows.Next() {
		var id int64
		var base batchProtectionBase
		if e = rows.Scan(&id, &base.name, &base.saved); e != nil {
			return nil, e
		}
		out[id] = base
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return out, nil
}

// saveProtectionBatch applies one partial settings change to each listed
// application inside one transaction. Every row is stored or none is.
func (a *App) saveProtectionBatch(w http.ResponseWriter, r *http.Request, i identity) error {
	var body protectionSettingsBatchRequest
	if e := decode(w, r, &body); e != nil {
		return e
	}
	if e := validateProtectionBatchSiteIDs(body.SiteIDs); e != nil {
		return e
	}
	overlay, e := protectionSettingsOverlay(body.Settings)
	if e != nil {
		return e
	}
	ctx := r.Context()
	answer := protectionSettingsBatchAnswer{Saved: true, Results: []protectionSettingsBatchRow{}}
	save := batchProtectionSave{ids: body.SiteIDs, overlay: overlay, actor: i, answer: &answer}
	e = a.change(ctx, func(tx pgx.Tx) error {
		return a.saveBatchProtectionRows(ctx, tx, save)
	})
	if e != nil {
		return e
	}
	respond(w, 200, answer)
	return nil
}

// saveBatchProtectionRows stores one normalized overlay for every listed
// application inside the caller's transaction, auditing each row.
func (a *App) saveBatchProtectionRows(ctx context.Context, tx pgx.Tx, save batchProtectionSave) error {
	bases, e := loadBatchProtectionBases(ctx, tx, save.ids)
	if e != nil {
		return e
	}
	for n, id := range save.ids {
		base, ok := bases[id]
		if !ok {
			return refusedAt(404, "application not found", refusalProblem{Code: codeNotFound, Field: fmt.Sprintf("site_ids[%d]", n), Received: id, Hint: "list applications to find a current application id"})
		}
		row, e := saveBatchProtectionRow(ctx, tx, batchProtectionRowInput{id: id, base: base, overlay: save.overlay, actor: save.actor})
		if e != nil {
			return e
		}
		save.answer.Results = append(save.answer.Results, row)
	}
	return validateAddressConsumers(ctx, tx)
}

// batchProtectionRowInput carries the values one row save needs.
type batchProtectionRowInput struct {
	id      int64
	base    batchProtectionBase
	overlay map[string]json.RawMessage
	actor   identity
}

// saveBatchProtectionRow merges the overlay into one application's settings,
// validates them and writes the row with its audit entry.
func saveBatchProtectionRow(ctx context.Context, tx pgx.Tx, item batchProtectionRowInput) (protectionSettingsBatchRow, error) {
	applied, e := applyBatchProtectionOverlay(item.base, item.overlay)
	if e != nil {
		return protectionSettingsBatchRow{}, reframeBatchSettingsRefusal(e, fmt.Sprintf("%d (%s)", item.id, item.base.name))
	}
	raw, e := json.Marshal(applied)
	if e != nil {
		return protectionSettingsBatchRow{}, e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO protection_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", item.id, raw); e != nil {
		return protectionSettingsBatchRow{}, e
	}
	if e = audit(ctx, tx, item.actor.Username, "protection.saved", strconv.FormatInt(item.id, 10)); e != nil {
		return protectionSettingsBatchRow{}, e
	}
	return protectionSettingsBatchRow{SiteID: item.id, Name: item.base.name, Settings: applied}, nil
}

// addProtectionSettingsBatchProposalDiff registers the readable before/after
// difference for a proposed multi-application settings change.
func addProtectionSettingsBatchProposalDiff(a *App, builders map[string]proposalDiffBuilder) {
	builders["POST /api/protection-settings/batch"] = a.proposalProtectionBatchDiff
}

func init() { registerProposalDiffContributor(addProtectionSettingsBatchProposalDiff) }

// proposalProtectionBatchDiff shows each named application's stored settings
// beside the settings the merged overlay would store.
func (a *App) proposalProtectionBatchDiff(ctx context.Context, _ string, _ string, input json.RawMessage) (map[string]any, map[string]any, error) {
	var body protectionSettingsBatchRequest
	if e := json.Unmarshal(input, &body); e != nil {
		return nil, nil, e
	}
	overlay, e := protectionSettingsOverlay(body.Settings)
	if e != nil {
		return nil, nil, e
	}
	before := map[string]any{}
	after := map[string]any{}
	for _, id := range body.SiteIDs {
		base, e := loadOneBatchProtectionBase(ctx, a, id)
		if e != nil {
			return nil, nil, e
		}
		label := "application " + strconv.FormatInt(id, 10)
		beforeMap, e := proposalJSONObject(base.saved)
		if e != nil {
			return nil, nil, e
		}
		before[label] = beforeMap
		applied, e := applyBatchProtectionOverlay(base, overlay)
		if e != nil {
			return nil, nil, e
		}
		after[label] = proposalProtectionMap(applied)
	}
	return before, after, nil
}

// loadOneBatchProtectionBase reads one application's stored settings (or the
// defaults when it has none) for the proposal difference.
func loadOneBatchProtectionBase(ctx context.Context, a *App, id int64) (batchProtectionBase, error) {
	base := batchProtectionBase{}
	row := a.db.QueryRow(ctx, "SELECT s.name,p.settings FROM sites s LEFT JOIN protection_settings p ON p.site_id=s.id WHERE s.id=$1", id)
	if e := row.Scan(&base.name, &base.saved); e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return base, e
	}
	if len(base.saved) == 0 {
		raw, e := json.Marshal(defaultProtection())
		if e != nil {
			return base, e
		}
		base.saved = raw
	}
	return base, nil
}

// proposalProtectionMap renders one settings value as a generic object.
func proposalProtectionMap(settings ProtectionSettings) map[string]any {
	raw, e := json.Marshal(settings)
	if e != nil {
		return map[string]any{}
	}
	out, e := proposalJSONObject(raw)
	if e != nil {
		return map[string]any{}
	}
	return out
}

// applyBatchProtectionOverlay merges one overlay over an application's stored
// settings (or the defaults) and normalizes the result through compileProtection.
func applyBatchProtectionOverlay(base batchProtectionBase, overlay map[string]json.RawMessage) (ProtectionSettings, error) {
	current := defaultProtection()
	if len(base.saved) > 0 {
		if e := json.Unmarshal(base.saved, &current); e != nil {
			return ProtectionSettings{}, e
		}
	}
	merged, e := mergeProtectionSettings(current, overlay)
	if e != nil {
		return ProtectionSettings{}, e
	}
	compiled, e := compileProtection(merged)
	if e != nil {
		return ProtectionSettings{}, e
	}
	return compiled.ProtectionSettings, nil
}
