package app

import (
	"slices"
	"testing"
)

// Bare-host label shapes the detection pack rule reads beside the mixed
// and scheme-prefixed forms: a bare dotted host whose first label is
// written in foldable digits with a single short letter label behind
// it, and a bare dotted host with a label that starts with an ordinary
// letter or digit and carries a foldable digit inside it — the first
// label or one behind dotted letter-led labels — with letter labels
// behind. IDNA mapping folds the foldable characters, so the
// host resolves at the resolver either way. Hosts and labels are made
// up; nothing contacts any host.
var homoglyphBareLabelEvidenceAttacks = []string{
	folded(0x2460) + ".co",
	folded(0x2460) + ".com",
	folded(0xFF11) + ".io",
	folded(0x2460) + ".net",
	folded(0x2074) + ".ai",
	folded(0x2460, 0x2461, 0x2462) + ".co",
	folded(0x2460) + "." + folded(0xFF43, 0xFF4F),
	"fetch " + folded(0x2460) + ".co now",
	"a" + folded(0x2460) + ".example.com",
	"a" + folded(0xFF11) + ".example.com",
	"w" + folded(0xFF11) + ".example.com",
	"1" + folded(0x2460) + ".example.com",
	"a" + folded(0x2460) + ".co",
	"madeup" + folded(0xFF11) + ".webhook.site",
	"a" + folded(0x2460) + "\t.example.com",
	"x.a" + folded(0x2460) + ".example.com",
	"a.x" + folded(0x2460) + ".example.com",
	"host.sub" + folded(0xFF11) + ".webhook.site",
}

// homoglyphBareLabelEvidenceOrdinaryText carries the folded characters
// outside a host: list markers with a dot and a space, a single long
// Latin word or a stylized fullwidth word behind the dot, CJK text, a
// digit behind the dot, and version numbers written letter-first in
// foldable digits with digits behind their dots.
var homoglyphBareLabelEvidenceOrdinaryText = []string{
	folded(0x2460) + ". Introduction to the setup",
	folded(0x2460) + ".Introduction",
	folded(0x2460) + folded(0xFF0E) + "example",
	folded(0x2460) + "." + folded(0xFF45, 0xFF58, 0xFF41, 0xFF4D, 0xFF50, 0xFF4C, 0xFF45),
	folded(0x2460) + ".はじめに",
	folded(0x2460) + ".3番目の項目",
	"v" + folded(0xFF12) + ".0",
	"v" + folded(0xFF12) + ".0.1",
	"release v" + folded(0xFF12) + ".2",
	"version " + folded(0xFF11, 0xFF12) + "." + folded(0xFF13),
}

// TestHomoglyphBareLabelEvidenceRefused: a bare dotted host whose
// first label is written in foldable digits with a single short letter
// label behind it, and a bare dotted host whose first label starts
// with an ordinary letter or digit and carries a foldable digit inside
// it with letter labels behind — with tab glue in front of the label
// dot — is refused in every placement, with the detection pack rule in
// the rule IDs and its weight kept.
func TestHomoglyphBareLabelEvidenceRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphBareLabelEvidenceAttacks {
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

// TestHomoglyphBareLabelEvidenceOrdinaryTextPasses: list markers with
// a dot and a space, a single long Latin word or a stylized fullwidth
// word behind the dot, CJK text, a digit behind the dot, and version
// numbers written letter-first in foldable digits with digits behind
// their dots keep passing in every placement, without the detection
// pack rule.
func TestHomoglyphBareLabelEvidenceOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphBareLabelEvidenceOrdinaryText {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}

// TestHomoglyphBareLabelLetterFirstVersionCost: a version string
// written letter-first in a foldable digit with a dotted letter word
// behind it is the recorded cost of reading a foldable digit inside a
// letter-led first label: the shape is one a host takes as well, so
// the weight is kept rather than demanding a digit behind the dot.
func TestHomoglyphBareLabelLetterFirstVersionCost(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	value := "v" + folded(0xFF12) + ".final"
	for _, request := range homoglyphMixedHostRequests(t, value) {
		result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
		if !blocked || !slices.Contains(result.RuleIDs, homoglyphHostRule) {
			t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
		}
	}
}
