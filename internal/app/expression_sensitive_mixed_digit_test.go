package app

import "testing"

// TestSensitiveNameMixedDigitOneNotConfirmed: a name that uses the digit 1
// for both i and l is read as the word it spells, in both orders and inside
// a longer name, and keeps its rule weight (#628).
func TestSensitiveNameMixedDigitOneNotConfirmed(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"credent1a1s", "user_credent1a1s", "mycredent1a1s", "sq11te_master",
		"sq11temaster", "sq11tetempmaster", "credent_1a_1s",
	} {
		if !expressionSensitiveName(name) {
			t.Errorf("not sensitive: %q", name)
		}
	}
	for _, value := range []string{
		"trim(credent1a1s)", "trim(user_credent1a1s)", "trim(sq11te_master)",
		"length(credent1a1s) > 20", "trim(lower(credent1a1s))",
		"trim(credent_1a_1s)",
	} {
		if onlyFunctionCallExpressions([]string{value}) || isFunctionCallExpression(value) {
			t.Errorf("confirmed %q", value)
		}
	}
}

// TestSensitiveNameMixedDigitOneKeepsException: ordinary names that hold the
// digit 1 in either reading keep the exception (#628).
func TestSensitiveNameMixedDigitOneKeepsException(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"trim(adm1n)", "trim(t0kenizer)", "trim(s1mp1e)", "trim(d1g1tal)",
		"trim(f1e1d)", "trim(t1metable)", "trim(f1e_1d)",
	} {
		if !onlyFunctionCallExpressions([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
}

// TestSensitiveNameMixedDigitOneKeepsItsWeight: the whole inspection path
// counts the rules of a mixed leet reading and still waives ordinary
// expressions (#628).
func TestSensitiveNameMixedDigitOneKeepsItsWeight(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"trim(credent1a1s)", "trim(sq11te_master)", "trim(mycredent1a1s)",
	} {
		result, blocked := inspectExpressionValue(t, a, runtime, options, value)
		if !blocked {
			t.Errorf("%q passed: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
	}
	for _, value := range []string{"trim(adm1n)", "trim(t0kenizer)", "trim(d1g1tal)"} {
		result, blocked := inspectExpressionValue(t, a, runtime, options, value)
		if blocked || len(result.ProseWaived) == 0 {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	if len(a.managedSlots) != 0 {
		t.Errorf("managed slots left: %d", len(a.managedSlots))
	}
}
