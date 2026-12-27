package app

import (
	"net/netip"
	"net/url"
	"slices"
	"testing"
)

// A CRS rule can score from variables that a helper rule collected from the
// arguments. An exception for one parameter on the scoring rule has to take the
// parameter from the helper too, and must not reach any other parameter.
func TestParameterExceptionCoversHelperRules(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.9")
	for _, c := range []struct {
		name, value     string
		scoring, helper int
	}{
		{"equal pair", "price=price", 942133, 942130},
		{"unequal pair", "price!=cost", 942134, 942131},
	} {
		t.Run(c.name, func(t *testing.T) {
			paranoid := func(o *managedSignatureOptions) { o.Paranoia = 2 }
			a, runtime, options := decodeRuntime(t, "block", paranoid)
			if !slices.Contains(runtime.ParameterRuleHelpers[c.scoring], c.helper) {
				t.Fatalf("helpers of %d = %v, want %d", c.scoring, runtime.ParameterRuleHelpers[c.scoring], c.helper)
			}
			target := func(path, name string) string { return path + "?" + name + "=" + url.QueryEscape(c.value) }
			result, _, _ := a.inspectManaged(runtime, options, decodeRequest("GET", target("/s", "q"), "", "", nil), ip)
			if !slices.Contains(result.RuleIDs, c.scoring) {
				t.Fatalf("precondition: %d matches %q, got %v", c.scoring, c.value, result.RuleIDs)
			}
			scoped, scopedRuntime, scopedOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) {
				paranoid(o)
				o.ScopedExclusions = []signatureException{{RuleIDs: []int{c.scoring}, PathPrefix: "/s", Parameters: []string{"q"}}}
			})
			for _, probe := range []struct {
				path, name string
				match      bool
			}{{"/s", "q", false}, {"/s", "other", true}, {"/elsewhere", "q", true}} {
				result, _, _ := scoped.inspectManaged(scopedRuntime, scopedOptions, decodeRequest("GET", target(probe.path, probe.name), "", "", nil), ip)
				if got := slices.Contains(result.RuleIDs, c.scoring); got != probe.match {
					t.Errorf("%s %s: rule %d matched = %v, want %v (%v)", probe.path, probe.name, c.scoring, got, probe.match, result.RuleIDs)
				}
			}
		})
	}
}

func TestWithHelperRulesLeavesTheSharedExceptions(t *testing.T) {
	helpers := map[int][]int{942133: {942130}}
	values := []signatureException{{RuleIDs: []int{942133, 942100}, Parameters: []string{"q"}}, {RuleIDs: []int{942133}}}
	got := withHelperRules(values, helpers)
	if !slices.Equal(got[0].RuleIDs, []int{942133, 942100, 942130}) || !slices.Equal(got[1].RuleIDs, []int{942133}) {
		t.Errorf("expanded = %v, %v", got[0].RuleIDs, got[1].RuleIDs)
	}
	if !slices.Equal(values[0].RuleIDs, []int{942133, 942100}) || !slices.Equal(values[1].RuleIDs, []int{942133}) {
		t.Errorf("shared exceptions changed: %v", values)
	}
}
