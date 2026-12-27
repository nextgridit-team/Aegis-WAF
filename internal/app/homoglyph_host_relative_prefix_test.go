package app

import (
	"slices"
	"testing"
)

// homoglyphRelativePrefixAttacks are homoglyph hosts behind the
// scheme-relative prefix written as a run of two or more separators,
// slashes or backslashes in any mix, with a tab between the separators
// or behind a word and space or an equals sign, with or without a path
// behind the host, and behind the plain // form as the control. URL
// parsing treats both separator kinds alike in that position, so the
// host resolves at the resolver the same way the // form does. Hosts
// are made up; nothing contacts any host.
var homoglyphRelativePrefixAttacks = []string{
	"\\\\ⓔxample.com\\fetch",
	"\\\\ｅｘａｍｐｌｅ.com\\fetch",
	"/\\ⓔxample.com/fetch",
	"\\/ⓔxample.com/fetch",
	"\\\\\\ⓔxample.com\\fetch",
	"\\\\\t\\ⓔxample.com\\fetch",
	"see \\\\ⓔxample.com\\fetch",
	"target=\\\\ⓔxample.com\\fetch",
	"\\\\ⓔxample.com",
	"//ⓔxample.com/fetch",
}

// homoglyphRelativePrefixOrdinaryPaths carry no scheme-relative prefix
// run in front of a homoglyph authority: a Windows path whose
// backslashes are single and whose homoglyph sits in a later component,
// a UNC path whose host is ordinary ASCII and whose homoglyph sits in a
// later component, and a double-backslash drive path whose homoglyph
// sits in a later component.
var homoglyphRelativePrefixOrdinaryPaths = []string{
	"C:\\Users\\ⓔxample.com",
	"\\\\server\\share\\ⓔxample.com",
	"dir\\ⓔxample.com\\file",
	"C:\\\\Users\\\\ⓔxample.com",
}

// TestHomoglyphRelativePrefixSeparatorsRefused: a homoglyph host behind
// a scheme-relative prefix written with slashes or backslashes in any
// run of two or more, mixed runs included, with a tab between the
// separators or behind a word and space or an equals sign, with or
// without a path behind the host, is refused in every placement, with
// the detection pack rule in the rule IDs and its weight kept.
func TestHomoglyphRelativePrefixSeparatorsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphRelativePrefixAttacks {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, homoglyphHostRule) {
				t.Errorf("%q, %s: rule weight left out: %v", value, request.name, result.ProseWaived)
			}
		}
	}
}

// TestHomoglyphRelativePrefixOrdinaryPathsPass: Windows paths with
// single backslashes, a UNC path whose host is ordinary ASCII and whose
// homoglyph sits in a later component, and a double-backslash drive
// path whose homoglyph sits in a later component keep passing in every
// placement, without the detection pack rule.
func TestHomoglyphRelativePrefixOrdinaryPathsPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphRelativePrefixOrdinaryPaths {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}
