package app

import (
	"errors"
	"testing"
)

// protectionCheckTestSnapshot builds a one-application snapshot whose managed
// signatures run the bundled set in the given mode with the baseline policy's
// defaults (paranoia level 1, threshold 5, 1 MiB body limit).
func protectionCheckTestSnapshot(t *testing.T, mode string) (*App, *snapshot) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: set.ID, Mode: mode, BodyLimit: 1 << 20})
	if e != nil {
		t.Fatal(e)
	}
	runtime, options, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	return &App{}, &snapshot{
		routes:     map[string]*route{"check.test": {site: Site{ID: 1, Name: "Check"}}},
		protection: map[int64]*protectionPolicy{1: policy},
		policyBindings: map[int64][]compiledPolicyBinding{1: {{
			ID: 1, Name: "Baseline check", Priority: 10000, Protection: policy,
			ManagedOptions: options, ManagedKey: runtime.Key, ManagedSet: &set,
		}}},
	}
}

// The maintained sample set behaves against the bundled managed signatures as
// it claims: every attack sample is blocked and every ordinary request is
// allowed by the baseline policy.
func TestProtectionCheckSamplesAgainstBundledSet(t *testing.T) {
	app, snap := protectionCheckTestSnapshot(t, "block")
	harness, release := app.newSimulationHarness()
	defer release()
	for _, sample := range protectionCheckSamples() {
		explanation, e := evaluateProtectionCheckSample(t.Context(), harness, snap, "check.test", sample)
		if e != nil {
			t.Fatalf("sample %s: %v", sample.Name, e)
		}
		if sample.Category == categoryOrdinary {
			if explanation.Decision != "allow" {
				t.Errorf("ordinary sample %s decided %s (layer %s, rules %v)", sample.Name, explanation.Decision, explanation.Layer, explanation.RuleIDs)
			}
			continue
		}
		if explanation.Decision != "block" {
			t.Errorf("attack sample %s decided %s, want block", sample.Name, explanation.Decision)
		}
	}
}

// The same sample set run under an observing managed-signature policy misses
// every attack while every ordinary request still passes, so the check shows
// the difference between Observe and Block.
func TestProtectionCheckObserveMissesAttacks(t *testing.T) {
	app, snap := protectionCheckTestSnapshot(t, "observe")
	harness, release := app.newSimulationHarness()
	defer release()
	samples := protectionCheckSamples()
	explanations := make([]requestExplanation, 0, len(samples))
	for _, sample := range samples {
		explanation, e := evaluateProtectionCheckSample(t.Context(), harness, snap, "check.test", sample)
		if e != nil {
			t.Fatalf("sample %s: %v", sample.Name, e)
		}
		explanations = append(explanations, explanation)
	}
	result := protectionCheckReport(7, "Check", "check.test", samples, explanations)
	if result.Samples.Caught != 0 {
		t.Fatalf("observe policy reported %d caught attacks: %+v", result.Samples.Caught, result.Caught)
	}
	if result.Samples.Missed == 0 || result.Samples.Missed+result.Samples.Caught != result.Samples.Attacks {
		t.Fatalf("observe report did not list every attack as missed: %+v", result.Samples)
	}
	if result.Samples.FalseAlarms != 0 {
		t.Fatalf("observe policy reported false alarms: %+v", result.FalseAlarms)
	}
}

func TestProtectionCheckSampleSetIsWellFormed(t *testing.T) {
	t.Parallel()
	samples := protectionCheckSamples()
	names := map[string]bool{}
	attacks, ordinary := 0, 0
	for _, sample := range samples {
		if sample.Name == "" || sample.Category == "" || sample.Path == "" || sample.Path[0] != '/' {
			t.Fatalf("sample %+v is incomplete", sample)
		}
		if names[sample.Name] {
			t.Fatalf("sample name %q is repeated", sample.Name)
		}
		names[sample.Name] = true
		if sample.Method != "GET" && sample.Method != "POST" {
			t.Fatalf("sample %s method %q", sample.Name, sample.Method)
		}
		if sample.Category == categoryOrdinary {
			ordinary++
			if sample.Expect() != "allow" {
				t.Fatalf("ordinary sample %s expects %q", sample.Name, sample.Expect())
			}
			continue
		}
		attacks++
		if sample.Expect() != "block" {
			t.Fatalf("attack sample %s expects %q", sample.Name, sample.Expect())
		}
	}
	if attacks < 5 || ordinary < 3 {
		t.Fatalf("sample set too small: %d attacks, %d ordinary", attacks, ordinary)
	}
}

func TestProtectionCheckReportClassifies(t *testing.T) {
	t.Parallel()
	samples := []protectionCheckSample{
		{Name: "attack_blocked", Category: "sql_injection", Method: "GET", Path: "/a"},
		{Name: "attack_missed", Category: "sql_injection", Method: "GET", Path: "/b"},
		{Name: "attack_challenged", Category: "sql_injection", Method: "GET", Path: "/c"},
		{Name: "ordinary_allowed", Category: categoryOrdinary, Method: "GET", Path: "/d"},
		{Name: "ordinary_blocked", Category: categoryOrdinary, Method: "GET", Path: "/e"},
		{Name: "ordinary_challenged", Category: categoryOrdinary, Method: "GET", Path: "/f"},
	}
	explanations := []requestExplanation{
		{Decision: "block", Layer: "managed_signatures", RuleIDs: []int64{942100}},
		{Decision: "allow", Layer: "managed_signatures", RuleIDs: []int64{}},
		{Decision: "challenge", Layer: "bot", RuleIDs: []int64{}},
		{Decision: "allow", RuleIDs: []int64{}},
		{Decision: "block", Layer: "custom_rule", RuleIDs: []int64{1}},
		{Decision: "challenge", Layer: "bot", RuleIDs: []int64{}},
	}
	result := protectionCheckReport(3, "App", "app.test", samples, explanations)
	if result.SiteID != 3 || result.Application != "App" || result.Host != "app.test" {
		t.Fatalf("report identity = %+v", result)
	}
	want := protectionCheckCounts{Attacks: 3, Ordinary: 3, Caught: 1, Missed: 2, FalseAlarms: 2}
	if result.Samples != want {
		t.Fatalf("counts = %+v, want %+v", result.Samples, want)
	}
	if len(result.Caught) != 1 || result.Caught[0].Name != "attack_blocked" || len(result.Caught[0].RuleIDs) != 1 || result.Caught[0].RuleIDs[0] != 942100 || result.Caught[0].Layer != "managed_signatures" {
		t.Fatalf("caught = %+v", result.Caught)
	}
	if len(result.Missed) != 2 || result.Missed[0].Name != "attack_missed" || result.Missed[1].Name != "attack_challenged" {
		t.Fatalf("missed = %+v", result.Missed)
	}
	if len(result.FalseAlarms) != 2 || result.FalseAlarms[0].Name != "ordinary_blocked" || result.FalseAlarms[1].Name != "ordinary_challenged" {
		t.Fatalf("false alarms = %+v", result.FalseAlarms)
	}
}

func TestProtectionCheckRegistration(t *testing.T) {
	t.Parallel()
	found := false
	for _, tool := range (&App{}).agentTools() {
		if tool.name != "check_protection" {
			continue
		}
		found = true
		if tool.scope != "read" || tool.method != "POST" || !tool.body {
			t.Fatalf("check_protection tool = %+v", tool)
		}
	}
	if !found {
		t.Fatal("check_protection is not registered")
	}
	spec := agentToolInput("check_protection")
	required, ok := spec.schema["required"].([]string)
	if !ok || len(required) != 1 || required[0] != "site_id" || spec.optional {
		t.Fatalf("check_protection input schema = %+v", spec)
	}
	if agentOperationCatalog()["POST /api/protection-check"] != "read" {
		t.Fatalf("operation catalog scope = %q", agentOperationCatalog()["POST /api/protection-check"])
	}
	if adminRouteRole("POST /api/protection-check") != adminRouteReadOnly {
		t.Fatalf("route role = %q", adminRouteRole("POST /api/protection-check"))
	}
	if requiresRuleSimulation("POST /api/protection-check") {
		t.Fatal("the read-only protection check must not require a simulation receipt")
	}
}

func TestValidateProtectionCheckInput(t *testing.T) {
	t.Parallel()
	var re *refusalError
	e := validateProtectionCheckInput(protectionCheckInput{SiteID: 0})
	matched := errors.As(e, &re)
	if e == nil || !matched || re.payload().Code != codeMissingField || re.payload().Field != "site_id" {
		t.Fatalf("missing site_id refusal = %v", e)
	}
	if e := validateProtectionCheckInput(protectionCheckInput{SiteID: 5}); e != nil {
		t.Fatalf("valid input refused: %v", e)
	}
}
