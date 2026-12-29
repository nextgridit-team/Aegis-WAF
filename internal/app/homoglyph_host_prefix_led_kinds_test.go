package app

import (
	"slices"
	"testing"
)

// Bare-host label shapes the detection pack rule reads behind dotted
// prefix labels: a homoglyph letter label behind dotted labels of any
// led kind — letter-led, digit-led, foldable-digit-led, or carrying a
// foldable letter, led by it or inside it — and any depth, when the
// labels behind the evidence label start with a letter, and a
// homoglyph letter label that ends the value behind letter-led
// prefixes of any depth; a foldable-digit-led label and a label that
// starts with an ordinary letter or digit and carries a foldable digit
// inside it read their prefix labels of any led kind, foldable letters
// included, the same way. IDNA mapping folds the foldable characters,
// so the host resolves at the resolver either way. Hosts and labels
// are made up; nothing contacts any host.
var homoglyphPrefixLedKindsAttacks = []string{
	"a.b.c.d." + folded(0x24BA) + "xample.com",
	"a.b.c.d.e." + folded(0x24BA) + "xample.com",
	folded(0x24BA) + "." + folded(0x2460) + ".example.com",
	"a" + folded(0x24BA) + "." + folded(0x2460) + ".example.com",
	"1.x." + folded(0x24BA) + "xample.com",
	"x.1.2." + folded(0x24BA) + "xample.com",
	"1." + folded(0x24BA) + ".a" + folded(0x2460) + ".example.com",
	"1.2.x" + folded(0x24BA) + "." + folded(0x2460) + ".example.com",
	"a.b.c.d." + folded(0x24BA) + "xample",
	"a.b.c.d.x" + folded(0x24BA) + "ample.com",
	"1." + folded(0x24BA) + "xample.co",
	"n1.s2.node.sub." + folded(0x24BA) + "xample.com",
}

// homoglyphPrefixLedKindsOrdinaryText carries the folded characters
// outside a host: a stylized letter label in front of foldable-digit
// version labels with a letter word behind them, a foldable letter
// word at the end behind digit-led prefixes, a single short letter
// label behind a foldable-letter-led or foldable-digit-led prefix,
// a stylized letter in front of a dotted number pair, and a single
// four-plus-letter word behind the dot, which keeps its request at
// every position as the recorded follow-up of the same class.
var homoglyphPrefixLedKindsOrdinaryText = []string{
	folded(0xFF56) + folded(0xFF12) + "." + folded(0xFF10) + "." + folded(0xFF52) + "c1",
	"2.0." + folded(0xFF52) + "c1",
	"1.2." + folded(0xFF52) + "c1",
	folded(0x24BA) + "." + folded(0x2460) + ".co",
	"x." + folded(0x2460) + "." + folded(0xFF12) + ".co",
	folded(0x24BA) + "." + folded(0xFF11) + "." + folded(0xFF12),
	folded(0x2460) + ".info",
	"x." + folded(0x2460) + ".info",
}

// TestHomoglyphPrefixLedKindsEvidenceRefused: a bare dotted host whose
// homoglyph letter label stands behind dotted prefix labels of any led
// kind and any depth, with letter labels behind the dot or ending the
// value behind letter-led prefixes, and whose foldable-digit evidence
// labels stand behind prefix labels carrying foldable letters, is
// refused in every placement, with the detection pack rule in the
// rule IDs and its weight kept.
func TestHomoglyphPrefixLedKindsEvidenceRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphPrefixLedKindsAttacks {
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

// TestHomoglyphPrefixLedKindsOrdinaryTextPasses: stylized letter labels
// in front of foldable-digit version labels with a letter word behind
// them, foldable letter words at the end behind digit-led prefixes,
// single short letter labels behind foldable-letter-led or
// foldable-digit-led prefixes, stylized letters in front of dotted
// number pairs, and single four-plus-letter words behind the dot keep
// passing in every placement, without the detection pack rule.
func TestHomoglyphPrefixLedKindsOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphPrefixLedKindsOrdinaryText {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}
