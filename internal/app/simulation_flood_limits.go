package app

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Stable values the simulation reports for an application's own flood limits
// when a candidate assigns a policy to it (#873, item 15).
const (
	floodLimitEffectStay         = "stay"
	floodLimitEffectChange       = "change"
	floodLimitEffectStopBlocking = "stop_blocking"
)

// simulationFloodLimitEffect reports how one candidate policy assignment
// changes the flood limits an application configured on its own protection
// settings. An assigned policy replaces the application's local flood mode and
// budgets for the clients its scope covers, so the simulation states whether
// those limits stay, change or stop blocking.
type simulationFloodLimitEffect struct {
	SiteID      int64                 `json:"site_id"`
	Name        string                `json:"name,omitempty"`
	PolicyID    int64                 `json:"policy_id"`
	PolicyName  string                `json:"policy_name,omitempty"`
	SourceCIDRs []string              `json:"source_cidrs,omitempty"`
	Effect      string                `json:"effect"`
	Application simulationFloodLimits `json:"application_limits"`
	Effective   simulationFloodLimits `json:"effective_limits"`
	Message     string                `json:"message"`
}

// simulationFloodLimits is the flood-protection mode and budgets compared
// between an application's own settings and the assigned policy.
type simulationFloodLimits struct {
	Mode                  string `json:"mode"`
	RequestsPerSecond     int    `json:"requests_per_second"`
	Burst                 int    `json:"burst"`
	SiteRequestsPerSecond int    `json:"site_requests_per_second"`
	SiteBurst             int    `json:"site_burst"`
}

// simulationFloodLimitEffects lists every policy assignment the candidate
// adds that replaces an application's own active flood limits, sorted by
// application and policy, together with the warning sentence for each one.
func simulationFloodLimitEffects(before, after simulationConfigState) ([]simulationFloodLimitEffect, []string, error) {
	prior := map[string]bool{}
	for _, assignment := range before.Assignments {
		prior[simulationAssignmentKey(assignment.PolicyID, assignment.SiteID, assignment.SourceCIDRs)] = true
	}
	effects := []simulationFloodLimitEffect{}
	for _, assignment := range after.Assignments {
		key := simulationAssignmentKey(assignment.PolicyID, assignment.SiteID, assignment.SourceCIDRs)
		if prior[key] {
			continue
		}
		effect, ok, e := simulationFloodEffectForAssignment(before, after, assignment)
		if e != nil {
			return nil, nil, e
		}
		if ok {
			effects = append(effects, effect)
		}
	}
	sort.Slice(effects, func(i, j int) bool {
		if effects[i].SiteID != effects[j].SiteID {
			return effects[i].SiteID < effects[j].SiteID
		}
		if effects[i].PolicyID != effects[j].PolicyID {
			return effects[i].PolicyID < effects[j].PolicyID
		}
		return strings.Join(effects[i].SourceCIDRs, ",") < strings.Join(effects[j].SourceCIDRs, ",")
	})
	warnings := make([]string, 0, len(effects))
	for _, effect := range effects {
		warnings = append(warnings, effect.Message)
	}
	return effects, warnings, nil
}

// simulationFloodEffectForAssignment builds the report for one assignment
// the candidate adds, skipping applications without saved active flood limits
// (their own protection mode is off or no settings were ever stored).
func simulationFloodEffectForAssignment(before, after simulationConfigState, assignment simulationAssignmentRow) (simulationFloodLimitEffect, bool, error) {
	app, ok, e := simulationApplicationFloodLimits(before.Protection[assignment.SiteID])
	if e != nil || !ok {
		return simulationFloodLimitEffect{}, false, e
	}
	rawPolicy, ok := after.Policies[assignment.PolicyID]
	if !ok {
		return simulationFloodLimitEffect{}, false, nil
	}
	var spec policySpec
	if e = json.Unmarshal(rawPolicy, &spec); e != nil {
		return simulationFloodLimitEffect{}, false, fmt.Errorf("read assigned policy spec: %w", e)
	}
	effective := simulationPolicyFloodLimits(spec)
	name := after.Sites[assignment.SiteID].Name
	if name == "" {
		name = before.Sites[assignment.SiteID].Name
	}
	cidrs := append([]string{}, assignment.SourceCIDRs...)
	sort.Strings(cidrs)
	effect := simulationFloodLimitEffect{
		SiteID:      assignment.SiteID,
		Name:        name,
		PolicyID:    assignment.PolicyID,
		PolicyName:  spec.Name,
		SourceCIDRs: cidrs,
		Effect:      simulationFloodEffectKind(app, effective),
		Application: app,
		Effective:   effective,
	}
	effect.Message = simulationFloodEffectMessage(effect)
	return effect, true, nil
}

// simulationApplicationFloodLimits reads an application's stored protection
// settings. Applications that never saved settings, or whose own flood
// component is off, have no local flood limits a policy can change.
func simulationApplicationFloodLimits(raw json.RawMessage) (simulationFloodLimits, bool, error) {
	if len(raw) == 0 {
		return simulationFloodLimits{}, false, nil
	}
	var settings ProtectionSettings
	if e := json.Unmarshal(raw, &settings); e != nil {
		return simulationFloodLimits{}, false, fmt.Errorf("read application protection settings: %w", e)
	}
	if settings.Mode == "off" {
		return simulationFloodLimits{}, false, nil
	}
	return simulationFloodLimits{
		Mode:                  settings.Mode,
		RequestsPerSecond:     settings.RequestsPerSecond,
		Burst:                 settings.Burst,
		SiteRequestsPerSecond: settings.SiteRequestsPerSecond,
		SiteBurst:             settings.SiteBurst,
	}, true, nil
}

// simulationPolicyFloodLimits is the flood behaviour an assigned policy
// compiles to: policyProtection replaces the application's local mode and
// budgets with the policy's, and turns them off when flood is not enabled.
func simulationPolicyFloodLimits(spec policySpec) simulationFloodLimits {
	mode := "off"
	if spec.FloodEnabled {
		mode = spec.Mode
	}
	return simulationFloodLimits{
		Mode:                  mode,
		RequestsPerSecond:     spec.RequestsPerSecond,
		Burst:                 spec.Burst,
		SiteRequestsPerSecond: spec.SiteRequestsPerSecond,
		SiteBurst:             spec.SiteBurst,
	}
}

// simulationFloodEffectKind classifies how the assignment changes the
// application's own flood limits.
func simulationFloodEffectKind(app, effective simulationFloodLimits) string {
	if app == effective {
		return floodLimitEffectStay
	}
	if app.Mode == "block" && effective.Mode != "block" {
		return floodLimitEffectStopBlocking
	}
	return floodLimitEffectChange
}

// simulationFloodEffectMessage renders the warning sentence an operator and
// an agent read without parsing the structured fields.
func simulationFloodEffectMessage(effect simulationFloodLimitEffect) string {
	scope := ""
	if len(effect.SourceCIDRs) > 0 {
		scope = " for clients " + strings.Join(effect.SourceCIDRs, ", ")
	}
	policy := fmt.Sprintf("policy %q", effect.PolicyName)
	if effect.PolicyName == "" {
		policy = fmt.Sprintf("policy %d", effect.PolicyID)
	}
	switch effect.Effect {
	case floodLimitEffectStay:
		return fmt.Sprintf("Application %q keeps its own flood limits (%s) when %s is assigned%s.", effect.Name, simulationFloodLimitsText(effect.Application), policy, scope)
	case floodLimitEffectStopBlocking:
		return fmt.Sprintf("Application %q flood limits stop blocking when %s is assigned%s: application flood mode is %s and the assigned policy mode is %s.", effect.Name, policy, scope, effect.Application.Mode, effect.Effective.Mode)
	default:
		return fmt.Sprintf("Application %q flood limits change from %s to %s when %s is assigned%s.", effect.Name, simulationFloodLimitsText(effect.Application), simulationFloodLimitsText(effect.Effective), policy, scope)
	}
}

// simulationFloodLimitsText renders one mode and budget set.
func simulationFloodLimitsText(l simulationFloodLimits) string {
	return fmt.Sprintf("mode %s, %d requests/s with burst %d per client, %d requests/s with burst %d per application", l.Mode, l.RequestsPerSecond, l.Burst, l.SiteRequestsPerSecond, l.SiteBurst)
}

// simulationAssignmentKey identifies one policy assignment scope so an
// assignment already stored before the candidate is not reported as new.
func simulationAssignmentKey(policyID, siteID int64, cidrs []string) string {
	copied := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		copied = append(copied, strings.TrimSpace(cidr))
	}
	sort.Strings(copied)
	return fmt.Sprintf("%d|%d|%s", policyID, siteID, strings.Join(copied, ","))
}
