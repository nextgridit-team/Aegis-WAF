package app

import (
	"slices"
	"testing"
)

// homoglyphHostWidenedEvidenceAttacks are homoglyph hosts behind the widened
// URL spellings (the WHATWG scheme-separator forms, any other scheme name
// and the scheme-relative prefix) whose authority carries fullwidth digits
// as its homoglyph characters, and hosts whose label dot is followed by a
// CR or LF in front of the next label. IDNA mapping folds fullwidth digits
// to ASCII digits and URL clients strip CR and LF before parsing, so both
// resolve at the resolver the way their plain spellings do, and the
// scheme-relative spellings resolve against an http base. Hosts are made
// up; nothing contacts any host.
var homoglyphHostWidenedEvidenceAttacks = []string{
	"//１２３.example.com/fetch",
	"http:１２３.example.com/fetch",
	"https:１２３.example.com/fetch",
	"http:/１２３.example.com/fetch",
	"ssh://１２３.example.com/repo",
	"\\\\１２３.example.com\\fetch",
	"//１２３．example.com/fetch",
	"//example.１２３.com/fetch",
	"//ⓔxample.\rcom/fetch",
	"//ⓔxample.\ncom/fetch",
	"//ⓔxample.\r\ncom/fetch",
	"http:ⓔxample.\rcom/fetch",
	"ssh://ⓔxample.\ncom/repo",
	"\\\\ⓔxample.\ncom\\fetch",
	"//example.\nⓒom/fetch",
}

// homoglyphHostWidenedEvidenceOrdinaryText carries fullwidth digits and
// line breaks behind a widened spelling without the host shape the widened
// spellings read: dotted values whose final label is a digit (versions), a
// digit-initial final label with nothing behind it, and fullwidth digits
// with no label dot keep their requests.
var homoglyphHostWidenedEvidenceOrdinaryText = []string{
	"//１２３ free text",
	"//example.１２３",
	"http:１．２ plain",
	"update //１．０の修正",
	"see //ｖ１.０ changes",
}

// TestHomoglyphHostWidenedEvidenceRefused: a homoglyph host behind a widened
// URL spelling whose homoglyph characters are fullwidth digits, and a host
// whose label dot is followed by a CR or LF before the next label, is
// refused in every placement with the detection pack rule in the rule IDs
// and its weight kept.
func TestHomoglyphHostWidenedEvidenceRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphHostWidenedEvidenceAttacks {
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

// TestHomoglyphHostWidenedEvidenceOrdinaryTextPasses: fullwidth digits
// behind a widened spelling that carry no host shape — dotted version
// values whose final label is a digit, a digit-initial final label with
// nothing behind it, and fullwidth digits with no label dot — keep passing
// in every placement without the detection pack rule.
func TestHomoglyphHostWidenedEvidenceOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphHostWidenedEvidenceOrdinaryText {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}
