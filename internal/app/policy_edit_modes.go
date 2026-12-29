package app

import "fmt"

// Named policy edits for the protection and managed-signature settings an
// agent changes most often when moving an application between modes (#873,
// item 8). Each edit changes only the settings it names and saves through the
// ordinary policy save path, so validation, simulation receipts, tighten-only
// rules and audit apply unchanged.

const (
	editBodyLimitMinBytes = 4096
	editBodyLimitMaxBytes = 1 << 20
)

func init() {
	registerPolicyEdit("set_enforcement_mode", applySetEnforcementMode)
	registerPolicyEdit("set_signature_mode", applySetSignatureMode)
	registerPolicyEdit("set_paranoia_level", applySetParanoiaLevel)
	registerPolicyEdit("set_body_limit", applySetBodyLimit)
	registerPolicyEdit("set_flood_limits", applySetFloodLimits)
	registerPolicyEdit("set_detection_pack", applySetDetectionPack)
}

// applySetEnforcementMode moves the policy mode and, when the policy carries
// a managed signature set, its signature mode together: one edit takes an
// application from Observe to Block for both policies and signatures.
func applySetEnforcementMode(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "mode"); e != nil {
		return e
	}
	if e := requireEditMode(edit, "set_enforcement_mode"); e != nil {
		return e
	}
	spec.Mode = edit.Mode
	if spec.ManagedSignatures.SetID != "" {
		spec.ManagedSignatures.Mode = edit.Mode
	}
	return nil
}

// applySetSignatureMode changes only the managed-signature mode.
func applySetSignatureMode(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "mode"); e != nil {
		return e
	}
	if e := requireEditMode(edit, "set_signature_mode"); e != nil {
		return e
	}
	spec.ManagedSignatures.Mode = edit.Mode
	return nil
}

// requireEditMode checks the mode value one edit names.
func requireEditMode(edit policyEdit, kind string) error {
	if edit.Mode == "" {
		return refused(kind+" requires mode", refusalProblem{Code: codeMissingField, Field: "edit.mode", Allowed: []string{"off", "observe", "block"}, Hint: "set edit.mode to off, observe or block"})
	}
	if edit.Mode != "off" && edit.Mode != "observe" && edit.Mode != "block" {
		return refused(kind+" mode must be off, observe or block", refusalProblem{Code: codeInvalidValue, Field: "edit.mode", Received: edit.Mode, Allowed: []string{"off", "observe", "block"}, Hint: "set edit.mode to off, observe or block"})
	}
	return nil
}

// applySetParanoiaLevel changes the managed-signature paranoia level.
func applySetParanoiaLevel(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "value"); e != nil {
		return e
	}
	if edit.Value == nil {
		return refused("set_paranoia_level requires value", refusalProblem{Code: codeMissingField, Field: "edit.value", Hint: "set edit.value to the paranoia level 1–4"})
	}
	if *edit.Value < 1 || *edit.Value > 4 {
		return refused("set_paranoia_level value must be 1-4", refusalProblem{Code: codeOutOfRange, Field: "edit.value", Received: *edit.Value, Limit: rangeLimit(1, 4), Hint: "set edit.value between 1 and 4"})
	}
	spec.ManagedSignatures.Paranoia = *edit.Value
	return nil
}

// applySetBodyLimit changes the inspected request body limit and optionally
// its action (reject or process_partial).
func applySetBodyLimit(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "value", "action"); e != nil {
		return e
	}
	if edit.Value == nil && edit.Action == "" {
		return refused("set_body_limit requires value or action", refusalProblem{Code: codeMissingField, Field: "edit", Hint: "set edit.value (4096–1048576 bytes) and/or edit.action (reject or process_partial)"})
	}
	if edit.Value != nil {
		if *edit.Value < editBodyLimitMinBytes || *edit.Value > editBodyLimitMaxBytes {
			return refused("set_body_limit value must be 4096-1048576 bytes", refusalProblem{Code: codeOutOfRange, Field: "edit.value", Received: *edit.Value, Limit: rangeLimit(editBodyLimitMinBytes, editBodyLimitMaxBytes), Hint: "set edit.value between 4096 and 1048576 bytes"})
		}
		spec.ManagedSignatures.BodyLimit = *edit.Value
	}
	if edit.Action != "" {
		if edit.Action != "reject" && edit.Action != "process_partial" {
			return refused("body limit action must be reject or process_partial", refusalProblem{Code: codeInvalidValue, Field: "edit.action", Received: edit.Action, Allowed: []string{"reject", "process_partial"}, Hint: "set edit.action to reject or process_partial"})
		}
		spec.ManagedSignatures.BodyLimitAction = edit.Action
	}
	return nil
}

// applySetFloodLimits changes one or more flood limiter settings. The values
// are validated together against the resulting policy so a burst stays at
// least its sustained rate.
func applySetFloodLimits(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "requests_per_second", "burst", "site_requests_per_second", "site_burst"); e != nil {
		return e
	}
	if !floodLimitEditPresent(edit) {
		return refused("set_flood_limits requires at least one limit", refusalProblem{Code: codeMissingField, Field: "edit", Hint: "set one or more of requests_per_second, burst, site_requests_per_second or site_burst"})
	}
	requests, burst, e := resolveFloodPair(floodPair{
		rate: edit.RequestsPerSecond, burst: edit.Burst,
		storedRate: spec.RequestsPerSecond, storedBurst: spec.Burst,
		maxRate: 100000, maxBurst: 1000000, rateName: "requests_per_second", burstName: "burst",
	})
	if e != nil {
		return e
	}
	siteRequests, siteBurst, e := resolveFloodPair(floodPair{
		rate: edit.SiteRequestsPerSecond, burst: edit.SiteBurst,
		storedRate: spec.SiteRequestsPerSecond, storedBurst: spec.SiteBurst,
		maxRate: 1000000, maxBurst: 2000000, rateName: "site_requests_per_second", burstName: "site_burst",
	})
	if e != nil {
		return e
	}
	spec.RequestsPerSecond, spec.Burst, spec.SiteRequestsPerSecond, spec.SiteBurst = requests, burst, siteRequests, siteBurst
	return nil
}

// floodPair carries one sustained-rate and burst edit pair for validation.
type floodPair struct {
	rate, burst             *int
	storedRate, storedBurst int
	maxRate, maxBurst       int
	rateName, burstName     string
}

// floodLimitEditPresent reports whether the edit names any flood limit.
func floodLimitEditPresent(edit policyEdit) bool {
	return edit.RequestsPerSecond != nil || edit.Burst != nil || edit.SiteRequestsPerSecond != nil || edit.SiteBurst != nil
}

// resolveFloodPair validates one rate and burst pair together so a burst stays
// at least its sustained rate.
func resolveFloodPair(p floodPair) (int, int, error) {
	rate, e := editFloodLimit(p.rate, p.storedRate, 1, p.maxRate, p.rateName)
	if e != nil {
		return 0, 0, e
	}
	burst, e := editFloodLimit(p.burst, p.storedBurst, 1, p.maxBurst, p.burstName)
	if e != nil {
		return 0, 0, e
	}
	if burst < rate {
		return 0, 0, refused(p.burstName+" must be at least its sustained rate and at most "+fmt.Sprint(p.maxBurst), refusalProblem{Code: codeOutOfRange, Field: "edit." + p.burstName, Received: burst, Limit: rangeLimit(rate, p.maxBurst), Hint: fmt.Sprintf("set edit.%s between %d and %d", p.burstName, rate, p.maxBurst)})
	}
	return rate, burst, nil
}

// editFloodLimit validates one optional flood limiter value and returns the
// stored value when the edit omits it.
func editFloodLimit(provided *int, stored, minValue, maxValue int, field string) (int, error) {
	if provided == nil {
		return stored, nil
	}
	if *provided < minValue || *provided > maxValue {
		return 0, refused(field+" is outside its range", refusalProblem{Code: codeOutOfRange, Field: "edit." + field, Received: *provided, Limit: rangeLimit(minValue, maxValue), Hint: fmt.Sprintf("set edit.%s between %d and %d", field, minValue, maxValue)})
	}
	return *provided, nil
}

// applySetDetectionPack turns the detection pack on or off for the policy.
func applySetDetectionPack(spec *policySpecInput, edit policyEdit) error {
	if e := onlyEditFields(edit, "enabled"); e != nil {
		return e
	}
	if edit.Enabled == nil {
		return refused("set_detection_pack requires enabled", refusalProblem{Code: codeMissingField, Field: "edit.enabled", Hint: "set edit.enabled to true or false"})
	}
	spec.ManagedSignatures.DetectionPack = *edit.Enabled
	return nil
}
