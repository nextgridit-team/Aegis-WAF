package app

import (
	"errors"
	"testing"
)

func editInt(value int) *int    { return &value }
func editBool(value bool) *bool { return &value }

func editRefusal(t *testing.T, err error) refusalResponse {
	t.Helper()
	if err == nil {
		t.Fatal("edit was accepted")
	}
	var re *refusalError
	if !errors.As(err, &re) {
		t.Fatalf("not a structured refusal: %v", err)
	}
	return re.payload()
}

// TestPolicyEditModesApplyAndValidate covers the protection and managed
// signature edits (#873, item 8) without a database: each changes only its
// named fields, and invalid values refuse with the edit field path.
func TestPolicyEditModesApplyAndValidate(t *testing.T) {
	spec := policySpecInput{
		Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		ManagedSignatures: managedSignatureOptions{SetID: "crs-set", Mode: "observe", Paranoia: 2, BodyLimit: 65536, BodyLimitAction: "reject"},
	}
	if e := applyPolicyEdit(&spec, policyEdit{Kind: "set_enforcement_mode", Mode: "block"}); e != nil {
		t.Fatalf("set_enforcement_mode: %v", e)
	}
	if spec.Mode != "block" || spec.ManagedSignatures.Mode != "block" {
		t.Fatalf("modes after set_enforcement_mode = %q/%q", spec.Mode, spec.ManagedSignatures.Mode)
	}
	bare := policySpecInput{Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000}
	if e := applyPolicyEdit(&bare, policyEdit{Kind: "set_enforcement_mode", Mode: "block"}); e != nil {
		t.Fatalf("set_enforcement_mode without a signature set: %v", e)
	}
	if bare.Mode != "block" || bare.ManagedSignatures.Mode != "" {
		t.Fatalf("bare policy modes = %q/%q", bare.Mode, bare.ManagedSignatures.Mode)
	}
	if e := applyPolicyEdit(&spec, policyEdit{Kind: "set_signature_mode", Mode: "observe"}); e != nil || spec.ManagedSignatures.Mode != "observe" || spec.Mode != "block" {
		t.Fatalf("set_signature_mode = %v %+v", e, spec)
	}
	if e := applyPolicyEdit(&spec, policyEdit{Kind: "set_paranoia_level", Value: editInt(4)}); e != nil || spec.ManagedSignatures.Paranoia != 4 {
		t.Fatalf("set_paranoia_level = %v paranoia=%d", e, spec.ManagedSignatures.Paranoia)
	}
	if e := applyPolicyEdit(&spec, policyEdit{Kind: "set_body_limit", Value: editInt(131072), Action: "process_partial"}); e != nil || spec.ManagedSignatures.BodyLimit != 131072 || spec.ManagedSignatures.BodyLimitAction != "process_partial" {
		t.Fatalf("set_body_limit = %v %+v", e, spec.ManagedSignatures)
	}
	if e := applyPolicyEdit(&spec, policyEdit{Kind: "set_body_limit", Action: "reject"}); e != nil || spec.ManagedSignatures.BodyLimit != 131072 || spec.ManagedSignatures.BodyLimitAction != "reject" {
		t.Fatalf("set_body_limit action only = %v %+v", e, spec.ManagedSignatures)
	}
	if e := applyPolicyEdit(&spec, policyEdit{Kind: "set_flood_limits", RequestsPerSecond: editInt(30), Burst: editInt(90)}); e != nil || spec.RequestsPerSecond != 30 || spec.Burst != 90 || spec.SiteRequestsPerSecond != 1000 {
		t.Fatalf("set_flood_limits = %v %d/%d/%d/%d", e, spec.RequestsPerSecond, spec.Burst, spec.SiteRequestsPerSecond, spec.SiteBurst)
	}
	if e := applyPolicyEdit(&spec, policyEdit{Kind: "set_detection_pack", Enabled: editBool(true)}); e != nil || !spec.ManagedSignatures.DetectionPack {
		t.Fatalf("set_detection_pack = %v", e)
	}

	for _, tc := range []struct {
		name  string
		edit  policyEdit
		code  string
		field string
	}{
		{"enforcement mode value", policyEdit{Kind: "set_enforcement_mode", Mode: "on"}, codeInvalidValue, "edit.mode"},
		{"enforcement mode missing", policyEdit{Kind: "set_enforcement_mode"}, codeMissingField, "edit.mode"},
		{"signature mode value", policyEdit{Kind: "set_signature_mode", Mode: "on"}, codeInvalidValue, "edit.mode"},
		{"paranoia range", policyEdit{Kind: "set_paranoia_level", Value: editInt(0)}, codeOutOfRange, "edit.value"},
		{"body limit range", policyEdit{Kind: "set_body_limit", Value: editInt(1024)}, codeOutOfRange, "edit.value"},
		{"body limit action", policyEdit{Kind: "set_body_limit", Action: "trim"}, codeInvalidValue, "edit.action"},
		{"body limit neither", policyEdit{Kind: "set_body_limit"}, codeMissingField, "edit"},
		{"flood rate", policyEdit{Kind: "set_flood_limits", RequestsPerSecond: editInt(1000001)}, codeOutOfRange, "edit.requests_per_second"},
		{"flood burst", policyEdit{Kind: "set_flood_limits", RequestsPerSecond: editInt(100)}, codeOutOfRange, "edit.burst"},
		{"site burst", policyEdit{Kind: "set_flood_limits", SiteRequestsPerSecond: editInt(3000)}, codeOutOfRange, "edit.site_burst"},
		{"flood empty", policyEdit{Kind: "set_flood_limits"}, codeMissingField, "edit"},
		{"detection missing", policyEdit{Kind: "set_detection_pack"}, codeMissingField, "edit.enabled"},
		{"extra field", policyEdit{Kind: "set_signature_mode", Mode: "block", Value: editInt(2)}, codeInvalidValue, "edit.value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			valid := policySpecInput{Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, ManagedSignatures: managedSignatureOptions{SetID: "crs-set", Mode: "observe", Paranoia: 2, BodyLimit: 65536}}
			body := editRefusal(t, applyPolicyEdit(&valid, tc.edit))
			if body.Code != tc.code || body.Field != tc.field || body.Hint == "" {
				t.Fatalf("refusal = %+v, want code %s field %s", body, tc.code, tc.field)
			}
		})
	}
}
