package app

import (
	"slices"
	"testing"
)

// Bare-host label shapes the detection pack rule reads behind dotted
// labels: a foldable-digit-led label at any label position behind a run
// of dotted labels of any led kind — letter-led, digit-led or
// foldable-digit-led, of any depth — carrying the same two boundaries
// the first position carries (two or more dotted letter labels behind,
// or one short letter label ending at a label boundary), and a label
// that starts with an ordinary ASCII letter or digit and carries a
// foldable digit inside it behind digit-led dotted labels as well.
// IDNA mapping folds the foldable characters, so the host resolves at
// the resolver either way. Hosts and labels are made up; nothing
// contacts any host.
var homoglyphPrefixedLabelEvidenceAttacks = []string{
	"x." + folded(0x2460) + ".co",
	"a." + folded(0x2460) + ".example.com",
	"1.a" + folded(0x2460) + ".example.com",
	"a.b.c.d." + folded(0x2460) + ".example.com",
	"a.b.c.d.e.f." + folded(0x2460) + ".example.com",
	"x." + folded(0x2460) + "." + folded(0x2461) + ".example.com",
	"x.y.z.w.a" + folded(0x2460) + ".example.com",
	"1.2.3.a" + folded(0xFF11) + ".example.com",
	"a.b.c.d." + folded(0xFF11) + ".co",
	"x." + folded(0xFF11) + ".example.com",
	"x." + folded(0x2074) + ".co",
	"node.x." + folded(0x2460) + ".io",
	"host." + folded(0x2460) + "\t.co",
	"x." + folded(0x2460) + ".\texample.com",
	"fetch host x." + folded(0x2460) + ".co now",
}

// homoglyphPrefixedLabelEvidenceOrdinaryText carries the folded
// characters outside a host: version strings written in foldable digits
// with a letter word behind a number label, dotted number pairs and
// chains behind a stylized digit, and a single four-plus-letter word
// behind the dot, which keeps its request at every position as the
// recorded follow-up of the same class.
var homoglyphPrefixedLabelEvidenceOrdinaryText = []string{
	folded(0xFF11) + "." + folded(0xFF12) + "." + folded(0xFF52) + "c1",
	folded(0xFF11) + "." + folded(0xFF12) + "." + folded(0xFF52) + "c",
	folded(0xFF12) + "." + folded(0xFF10) + "." + folded(0xFF52) + "c1",
	"x." + folded(0x2460) + ".info",
	folded(0x2460) + ".info",
	"a." + folded(0x2460) + "." + folded(0xFF12) + "." + folded(0xFF13),
	"x." + folded(0x2460) + "." + folded(0xFF12) + "." + folded(0xFF13),
	"1.2.3." + folded(0x2460) + "." + folded(0xFF14) + "." + folded(0xFF15),
}

// TestHomoglyphPrefixedLabelEvidenceRefused: a bare dotted host whose
// foldable-digit-led label stands behind dotted labels of any led kind
// and any depth, with two or more dotted letter labels behind it or one
// short letter label ending at a label boundary, and a bare label that
// starts with an ordinary letter or digit and carries a foldable digit
// inside it behind digit-led dotted labels, is refused in every
// placement, with the detection pack rule in the rule IDs and its
// weight kept.
func TestHomoglyphPrefixedLabelEvidenceRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphPrefixedLabelEvidenceAttacks {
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

// TestHomoglyphPrefixedLabelEvidenceOrdinaryTextPasses: version
// strings written in foldable digits with a letter word behind a
// number label, dotted number pairs and chains behind a stylized
// digit, and a single four-plus-letter word behind the dot keep
// passing in every placement, without the detection pack rule.
func TestHomoglyphPrefixedLabelEvidenceOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphPrefixedLabelEvidenceOrdinaryText {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}

// TestHomoglyphPrefixedLabelEvidenceVersionCost: a version string
// written letter-first in a foldable digit behind digit-led dotted
// labels with a dotted letter word behind it is the recorded cost of
// reading a foldable digit inside a letter-led label behind digit-led
// prefixes: the shape is one a host takes as well, so the weight is
// kept rather than demanding a digit behind the dot.
func TestHomoglyphPrefixedLabelEvidenceVersionCost(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	value := "1.2.v" + folded(0xFF12) + ".final"
	for _, request := range homoglyphMixedHostRequests(t, value) {
		result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
		if !blocked || !slices.Contains(result.RuleIDs, homoglyphHostRule) {
			t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
		}
	}
}
