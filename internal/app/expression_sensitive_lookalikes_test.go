package app

import "testing"

// TestSensitiveNameLookalikesNotConfirmed: a name that spells a listed word
// with characters the plain readings do not cover keeps its rule weight:
// letters that read as either of two look-alike letters, a digit that reads
// as a second letter, a digit run read as a separator wherever it stands,
// and a hash-algorithm word spelled with a digit in front of its digit run
// (#801).
func TestSensitiveNameLookalikesNotConfirmed(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"credentIaIs", "credentla1s", "credentLaLs", "credentlais",
		"user_credentIaIs", "mycredentla1s",
		"p4ssw0rd1", "credent1a1s1", "passw0rd7", "t0ken1",
		"p4ss1w0rd", "x1p4ssw0rd",
		"syso6jects", "catalo6",
		"sh4256", "x_5h4256", "sh41",
	} {
		if !expressionSensitiveName(name) {
			t.Errorf("not sensitive: %q", name)
		}
	}
	for _, value := range []string{
		"trim(credentIaIs)", "trim(credentla1s)", "trim(credentLaLs)",
		"trim(p4ssw0rd1)", "trim(credent1a1s1)", "trim(passw0rd7)",
		"trim(syso6jects)", "trim(sh4256)",
		"trim(credentlais)", "trim(p4ss1w0rd)", "trim(catalo6)", "trim(x_5h4256)",
		"length(credentIaIs) > 20", "trim(lower(credentla1s))",
	} {
		if onlyFunctionCallExpressions([]string{value}) || isFunctionCallExpression(value) {
			t.Errorf("confirmed %q", value)
		}
	}
}

// TestSensitiveNameLookalikesKeepException: ordinary names that hold
// look-alike letters, a leetspeak digit of a second reading or a digit run in
// front of letters keep the exception (#801).
func TestSensitiveNameLookalikesKeepException(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"trim(t0kenizer)", "trim(adm1n)", "trim(s1mp1e)", "trim(d1g1tal)",
		"trim(f1e1d)", "trim(t1metable)", "trim(f1e_1d)",
		"trim(s1te)", "trim(sty1e)", "trim(f1na1)", "trim(va1id)", "trim(bi11ing)",
		"trim(t1metab1e)", "trim(p4ssport)", "trim(s3cretary)", "trim(pa55enger)",
		"trim(co6umn)", "trim(us3rn4me)", "trim(sh4)", "trim(x_5h4)",
	} {
		if !onlyFunctionCallExpressions([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
}

// TestSensitiveNameLookalikesKeepTheirWeight: the whole inspection path
// counts the rules of a look-alike spelling and still waives ordinary
// expressions (#801).
func TestSensitiveNameLookalikesKeepTheirWeight(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"trim(credentIaIs)", "trim(p4ssw0rd1)", "trim(syso6jects)", "trim(sh4256)",
	} {
		result, blocked := inspectExpressionValue(t, a, runtime, options, value)
		if !blocked {
			t.Errorf("%q passed: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
	}
	for _, value := range []string{"trim(t0kenizer)", "trim(t1metab1e)", "trim(p4ssport)"} {
		result, blocked := inspectExpressionValue(t, a, runtime, options, value)
		if blocked || len(result.ProseWaived) == 0 {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	if len(a.managedSlots) != 0 {
		t.Errorf("managed slots left: %d", len(a.managedSlots))
	}
}
