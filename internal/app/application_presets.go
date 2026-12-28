package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"sync"

	applicationpresets "github.com/nextgridit-team/Aegis-WAF/rules/application-presets"
)

// Application exclusion presets are opt-in, per-policy selections that expand
// to scoped exclusions at engine-compile time. The catalogue is data under
// rules/application-presets (one JSON file per application), so presets for
// further applications ship as files, not code. Preset entries pass the same
// validation as operator scoped exclusions; rule ids outside the selected
// signature set are skipped so a preset stays applicable to curated sets.

type applicationPreset struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Description string               `json:"description"`
	Exclusions  []signatureException `json:"exclusions"`
}

var (
	applicationPresetList      []applicationPreset
	applicationPresetIndex     map[string]applicationPreset
	applicationPresetLoadError error
	applicationPresetOnce      sync.Once
)

// applicationPresetCatalogue parses and validates the embedded preset
// catalogue once. A malformed preset file is a shipped-data defect, so the
// error surfaces on every use instead of being swallowed.
func applicationPresetCatalogue() ([]applicationPreset, map[string]applicationPreset, error) {
	applicationPresetOnce.Do(func() {
		applicationPresetIndex = map[string]applicationPreset{}
		entries, e := fs.ReadDir(applicationpresets.Files, ".")
		if e != nil {
			applicationPresetLoadError = e
			return
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			raw, e := applicationpresets.Files.ReadFile(entry.Name())
			if e != nil {
				applicationPresetLoadError = e
				return
			}
			var preset applicationPreset
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if e := decoder.Decode(&preset); e != nil {
				applicationPresetLoadError = fmt.Errorf("application preset file %s: %w", entry.Name(), e)
				return
			}
			if preset.ID == "" || preset.Name == "" || preset.Description == "" {
				applicationPresetLoadError = fmt.Errorf("application preset file %s: id, name and description are required", entry.Name())
				return
			}
			if preset.ID != strings.TrimSuffix(entry.Name(), ".json") {
				applicationPresetLoadError = fmt.Errorf("application preset file %s: file name must match preset id %q", entry.Name(), preset.ID)
				return
			}
			exclusions, e := normalizeSignatureExceptions(preset.Exclusions)
			if e != nil {
				applicationPresetLoadError = fmt.Errorf("application preset %s: %w", preset.ID, e)
				return
			}
			if len(exclusions) == 0 {
				applicationPresetLoadError = fmt.Errorf("application preset %s: at least one exclusion is required", preset.ID)
				return
			}
			preset.Exclusions = exclusions
			if _, exists := applicationPresetIndex[preset.ID]; exists {
				applicationPresetLoadError = fmt.Errorf("duplicate application preset %q", preset.ID)
				return
			}
			applicationPresetIndex[preset.ID] = preset
			applicationPresetList = append(applicationPresetList, preset)
		}
		sort.Slice(applicationPresetList, func(i, j int) bool { return applicationPresetList[i].ID < applicationPresetList[j].ID })
	})
	return applicationPresetList, applicationPresetIndex, applicationPresetLoadError
}

// normalizeApplicationPresets validates the per-policy selection: preset ids
// must exist in the catalogue; the list is trimmed, deduplicated and sorted.
func normalizeApplicationPresets(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	_, index, e := applicationPresetCatalogue()
	if e != nil {
		return nil, e
	}
	if len(ids) > 4 {
		return nil, refused("at most 4 application presets", refusalProblem{Code: codeTooMany, Field: "spec.managed_signatures.application_presets", Received: len(ids), Limit: maxLimit(4, "presets"), Hint: "choose at most 4 application presets"})
	}
	seen := map[string]bool{}
	out := []string{}
	for _, id := range ids {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		if _, ok := index[id]; !ok {
			available := make([]string, 0, len(index))
			for key := range index {
				available = append(available, key)
			}
			sort.Strings(available)
			return nil, refused(fmt.Sprintf("unknown application preset %q; available presets: %s", id, strings.Join(available, ", ")), refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.application_presets", Received: id, Allowed: available, Hint: "use a preset name from the available presets list"})
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	sort.Strings(out)
	return out, nil
}

// presetScopedExclusions expands the selected presets into scoped exclusions,
// keeping only rules present in the selected signature set: a curated set
// that drops the rule never sees the exclusion at all.
func presetScopedExclusions(ids []string, known map[int]bool) []signatureException {
	if len(ids) == 0 {
		return nil
	}
	_, index, e := applicationPresetCatalogue()
	if e != nil {
		return nil
	}
	var out []signatureException
	for _, id := range ids {
		for _, exception := range index[id].Exclusions {
			filtered := signatureException{PathPrefix: exception.PathPrefix, ClientCIDRs: exception.ClientCIDRs, Parameters: exception.Parameters}
			for _, rule := range exception.RuleIDs {
				if known[rule] {
					filtered.RuleIDs = append(filtered.RuleIDs, rule)
				}
			}
			if len(filtered.RuleIDs) == 0 {
				continue
			}
			out = append(out, filtered)
		}
	}
	return out
}

// listApplicationPresets serves the opt-in preset catalogue for the dashboard
// and agent surfaces.
func (a *App) listApplicationPresets(w http.ResponseWriter, r *http.Request, _ identity) error {
	presets, _, e := applicationPresetCatalogue()
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"presets": presets})
	return nil
}

// application preset options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeApplicationPresetOptions(o *managedSignatureOptions) error {
	v, e := normalizeApplicationPresets(o.ApplicationPresets)
	if e != nil {
		return e
	}
	o.ApplicationPresets = v
	return nil
}

func init() { registerOptionNormaliser(normalizeApplicationPresetOptions) }
