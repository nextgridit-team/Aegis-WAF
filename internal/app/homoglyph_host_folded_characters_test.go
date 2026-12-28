package app

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The ranges below are the exact list of code points that IDNA host
// processing maps to plain ASCII characters, derived from the Unicode
// IDNA mapping table (UTS 46, IdnaMappingTable.txt version 18.0.0,
// https://www.unicode.org/Public/idna/latest/): every entry whose
// status is mapped or disallowed_STD3_mapped — the two statuses a
// WHATWG URL client folds in a host, where disallowed_STD3_mapped
// counts because domain-to-ASCII runs with UseSTD3ASCIIRules=false —
// whose mapping target is made only of ASCII letters, or only of
// ASCII digits. The rule's character classes carry covering ranges
// that merge across a small gap only when the Unicode assignment
// data beside the mapping table marks every code point inside it
// unassigned, so an assigned code point the client does not fold
// never sits inside a range; this test compares the compiled rule
// with the exact list in both directions, so a code point the
// classes have lost fails it and so does a matched code point
// outside the list that is not one of the recorded unassigned gap
// fillers. Regenerate the derived lists, the gap fillers and the
// rule from the mapping table and the assignment data when the rule
// moves to a newer Unicode version. The rule itself, not the list,
// is the source of truth for what folds: the values are host
// spellings, never inputs to a client here, and every host is made
// up.

// homoglyphFoldedLetterRanges: every code point IDNA host processing
// maps to ASCII letters.
var homoglyphFoldedLetterRanges = [][2]rune{
	{0x00AA, 0x00AA},
	{0x00BA, 0x00BA},
	{0x0132, 0x0133},
	{0x017F, 0x017F},
	{0x01C7, 0x01CC},
	{0x01F1, 0x01F3},
	{0x02B0, 0x02B0},
	{0x02B2, 0x02B3},
	{0x02B7, 0x02B8},
	{0x02E1, 0x02E3},
	{0x1D2C, 0x1D2C},
	{0x1D2E, 0x1D2E},
	{0x1D30, 0x1D31},
	{0x1D33, 0x1D3A},
	{0x1D3C, 0x1D3C},
	{0x1D3E, 0x1D43},
	{0x1D47, 0x1D49},
	{0x1D4D, 0x1D4D},
	{0x1D4F, 0x1D50},
	{0x1D52, 0x1D52},
	{0x1D56, 0x1D58},
	{0x1D5B, 0x1D5B},
	{0x1D62, 0x1D65},
	{0x1D9C, 0x1D9C},
	{0x1DA0, 0x1DA0},
	{0x1DBB, 0x1DBB},
	{0x2071, 0x2071},
	{0x207F, 0x207F},
	{0x2090, 0x2093},
	{0x2095, 0x209F},
	{0x20A8, 0x20A8},
	{0x2102, 0x2102},
	{0x210A, 0x210E},
	{0x2110, 0x2113},
	{0x2115, 0x2116},
	{0x2119, 0x211D},
	{0x2120, 0x2122},
	{0x2124, 0x2124},
	{0x2128, 0x2128},
	{0x212A, 0x212A},
	{0x212C, 0x212D},
	{0x212F, 0x2131},
	{0x2133, 0x2134},
	{0x2139, 0x2139},
	{0x213B, 0x213B},
	{0x2145, 0x2149},
	{0x2160, 0x217F},
	{0x24B6, 0x24E9},
	{0x2C7C, 0x2C7D},
	{0x3250, 0x3250},
	{0x32CC, 0x32CF},
	{0x3371, 0x3377},
	{0x337A, 0x337A},
	{0x3380, 0x3381},
	{0x3383, 0x338B},
	{0x338E, 0x3394},
	{0x3396, 0x339A},
	{0x339C, 0x339E},
	{0x33A9, 0x33AD},
	{0x33B0, 0x33B1},
	{0x33B3, 0x33B5},
	{0x33B7, 0x33BB},
	{0x33BD, 0x33BF},
	{0x33C3, 0x33C5},
	{0x33C8, 0x33D7},
	{0x33D9, 0x33DD},
	{0x33FF, 0x33FF},
	{0xA7F1, 0xA7F4},
	{0xFB00, 0xFB06},
	{0xFF21, 0xFF3A},
	{0xFF41, 0xFF5A},
	{0x107A5, 0x107A5},
	{0x1CCD6, 0x1CCEF},
	{0x1D400, 0x1D454},
	{0x1D456, 0x1D49C},
	{0x1D49E, 0x1D49F},
	{0x1D4A2, 0x1D4A2},
	{0x1D4A5, 0x1D4A6},
	{0x1D4A9, 0x1D4AC},
	{0x1D4AE, 0x1D4B9},
	{0x1D4BB, 0x1D4BB},
	{0x1D4BD, 0x1D4C3},
	{0x1D4C5, 0x1D505},
	{0x1D507, 0x1D50A},
	{0x1D50D, 0x1D514},
	{0x1D516, 0x1D51C},
	{0x1D51E, 0x1D539},
	{0x1D53B, 0x1D53E},
	{0x1D540, 0x1D544},
	{0x1D546, 0x1D546},
	{0x1D54A, 0x1D550},
	{0x1D552, 0x1D6A3},
	{0x1D6A6, 0x1D6A6},
	{0x1DF95, 0x1DF95},
	{0x1F12B, 0x1F12E},
	{0x1F130, 0x1F14F},
	{0x1F16A, 0x1F16C},
	{0x1F190, 0x1F190},
}

// homoglyphFoldedDigitRanges: every code point IDNA host processing
// maps to ASCII digits.
var homoglyphFoldedDigitRanges = [][2]rune{
	{0x00B2, 0x00B3},
	{0x00B9, 0x00B9},
	{0x2070, 0x2070},
	{0x2074, 0x2079},
	{0x2080, 0x2089},
	{0x2460, 0x2473},
	{0x24EA, 0x24EA},
	{0x3251, 0x325F},
	{0x32B1, 0x32BF},
	{0xFF10, 0xFF19},
	{0x1CCF0, 0x1CCF9},
	{0x1D7CE, 0x1D7FF},
	{0x1FBF0, 0x1FBF9},
}

// homoglyphFoldedDots are the code points IDNA host processing maps to
// the ASCII full stop, beside the fullwidth full stop (U+FF0E) the
// rule has always read.
var homoglyphFoldedDots = []rune{0x3002, 0xFF61}

// homoglyphFoldedColons and homoglyphFoldedSlashes are the code points
// IDNA host processing maps to the ASCII colon and solidus.
var homoglyphFoldedColons = []rune{0xFE13, 0xFE55, 0xFF1A}

var homoglyphFoldedSlashes = []rune{0xFF0F}

// homoglyphHostUnassignedGapFillers lists the code points the rule's
// covering ranges cover that are not in the derived lists above: the
// unassigned code points of the small gaps the ranges merge across,
// derived from the Unicode assignment data beside the IDNA mapping
// table (UnicodeData.txt version 18.0.0,
// https://www.unicode.org/Public/18.0.0/ucd/UnicodeData.txt). A
// merged gap holds at most two of them and no assigned code point.
// Regenerate this list alongside the derived lists when the rule
// moves to a newer Unicode version.
var homoglyphHostUnassignedGapFillers = []rune{
	0x2072, 0x2073,
	0x1D455,
	0x1D49D,
	0x1D4A0, 0x1D4A1,
	0x1D4A3, 0x1D4A4,
	0x1D4A7, 0x1D4A8,
	0x1D4AD,
	0x1D4BA,
	0x1D4BC,
	0x1D4C4,
	0x1D506,
	0x1D50B, 0x1D50C,
	0x1D515,
	0x1D51D,
	0x1D53A,
	0x1D53F,
	0x1D545,
	0x1D551,
}

// bundledHomoglyphHostPattern reads the homoglyph-host rule's pattern
// from the bundled detection pack and compiles it.
func bundledHomoglyphHostPattern(t *testing.T) *regexp.Regexp {
	t.Helper()
	pack, _ := bundledDetectionPack(t)
	idLine := regexp.MustCompile(`^"id:(\d+),`)
	for name, content := range pack.Files {
		if !strings.HasSuffix(name, ".conf") {
			continue
		}
		lines := strings.Split(string(content), "\n")
		for i, line := range lines {
			if !strings.HasPrefix(line, "SecRule ") || i+1 >= len(lines) {
				continue
			}
			match := idLine.FindStringSubmatch(strings.TrimSpace(lines[i+1]))
			if match == nil || match[1] != "600130" {
				continue
			}
			at := strings.Index(line, `"@rx `)
			end := strings.LastIndex(line, `" \`)
			if at < 0 || end <= at+len(`"@rx `) {
				t.Fatalf("homoglyph-host rule pattern not found in %s", name)
			}
			pattern, e := regexp.Compile(line[at+len(`"@rx `) : end])
			if e != nil {
				t.Fatalf("homoglyph-host rule pattern: %v", e)
			}
			return pattern
		}
	}
	t.Fatal("bundled pack carries no homoglyph-host rule")
	return nil
}

// TestHomoglyphHostPatternCoversEveryIDNAFoldedCodePoint: for every
// code point of the derived list, the bundled homoglyph-host rule
// matches a host spelling that carries it — a letter or digit as host
// evidence behind the standard scheme, behind a widened spelling and
// as a bare dotted host, a folded full stop as the label dot behind a
// widened spelling, and a folded colon or slash in the scheme-separator
// positions. The Kelvin sign (U+212A) is skipped for the letters: the
// rule lowercases values before matching, which maps it to the ASCII
// k, so it never reaches the classes as itself.
func TestHomoglyphHostPatternCoversEveryIDNAFoldedCodePoint(t *testing.T) {
	t.Parallel()
	pattern := bundledHomoglyphHostPattern(t)
	foldedLettersMustMatch := func(value string, cp rune) {
		if !pattern.MatchString(strings.ToLower(value)) {
			t.Errorf("folded letter U+%04X not covered: %q", cp, value)
		}
	}
	foldedDigitsMustMatch := func(value string, cp rune) {
		if !pattern.MatchString(strings.ToLower(value)) {
			t.Errorf("folded digit U+%04X not covered: %q", cp, value)
		}
	}
	for _, rg := range homoglyphFoldedLetterRanges {
		for cp := rg[0]; cp <= rg[1]; cp++ {
			if cp == 0x212A {
				continue
			}
			ch := string(cp)
			foldedLettersMustMatch("http://x"+ch+"y.example.com/f", cp)
			foldedLettersMustMatch("//"+ch+".example.com/f", cp)
			foldedLettersMustMatch(ch+"ample.example.com", cp)
		}
	}
	for _, rg := range homoglyphFoldedDigitRanges {
		for cp := rg[0]; cp <= rg[1]; cp++ {
			ch := string(cp)
			foldedDigitsMustMatch("http://x"+ch+"y.example.com/f", cp)
			foldedDigitsMustMatch("//"+ch+".example.com/f", cp)
			foldedDigitsMustMatch(ch+".example.com", cp)
		}
	}
	for _, cp := range homoglyphFoldedDots {
		ch := string(cp)
		if !pattern.MatchString(strings.ToLower("//ｗｅｂ" + ch + "example.com/f")) {
			t.Errorf("folded dot U+%04X not a label dot behind a widened spelling", cp)
		}
		if pattern.MatchString(strings.ToLower("ｗｅｂ" + ch + "example")) {
			t.Errorf("folded dot U+%04X must stay out of the bare-host label dot", cp)
		}
	}
	for _, cp := range homoglyphFoldedColons {
		if !pattern.MatchString(strings.ToLower("http" + string(cp) + "//ｗｅｂ.example.com/f")) {
			t.Errorf("folded colon U+%04X not accepted as the scheme colon", cp)
		}
	}
	for _, cp := range homoglyphFoldedSlashes {
		ch := string(cp)
		if !pattern.MatchString(strings.ToLower("http:" + ch + ch + "ｗｅｂ.example.com/f")) {
			t.Errorf("folded slash U+%04X not accepted in the scheme separators", cp)
		}
		if !pattern.MatchString(strings.ToLower(ch + ch + "ｗｅｂ.example.com/f")) {
			t.Errorf("folded slash U+%04X not accepted in the scheme-relative prefix", cp)
		}
	}
}

// TestHomoglyphHostPatternMatchesNoAssignedNonFoldedCodePoint: every
// code point between the first and the last of the derived lists that
// is outside them — an assigned character a URL client does not fold
// in a host — does not match in an evidence role, in every shape the
// rule reads: behind the standard scheme, behind a widened spelling,
// behind a label dot and as a bare dotted host, letter-led or
// digit-led. The unassigned gap fillers the covering ranges merge
// across are the only code points outside the derived lists allowed
// to match.
func TestHomoglyphHostPatternMatchesNoAssignedNonFoldedCodePoint(t *testing.T) {
	t.Parallel()
	pattern := bundledHomoglyphHostPattern(t)
	derived := map[rune]bool{}
	for _, rg := range homoglyphFoldedLetterRanges {
		for cp := rg[0]; cp <= rg[1]; cp++ {
			derived[cp] = true
		}
	}
	for _, rg := range homoglyphFoldedDigitRanges {
		for cp := rg[0]; cp <= rg[1]; cp++ {
			derived[cp] = true
		}
	}
	for _, cp := range homoglyphFoldedDots {
		derived[cp] = true
	}
	derived[0xFF0E] = true // fullwidth full stop, read beside the mapped dots
	for _, cp := range homoglyphFoldedColons {
		derived[cp] = true
	}
	for _, cp := range homoglyphFoldedSlashes {
		derived[cp] = true
	}
	filler := map[rune]bool{}
	for _, cp := range homoglyphHostUnassignedGapFillers {
		filler[cp] = true
	}
	upper := rune(0)
	for cp := range derived {
		if cp > upper {
			upper = cp
		}
	}
	for _, cp := range homoglyphHostUnassignedGapFillers {
		if cp > upper {
			upper = cp
		}
	}
	for cp := rune(0xAA); cp <= upper; cp++ {
		if derived[cp] || filler[cp] {
			continue
		}
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue // surrogates do not form a rune
		}
		ch := string(cp)
		for _, value := range []string{
			"http://x" + ch + "y.example.com/f",
			"//" + ch + ".example.com/f",
			"http://x." + ch + "y.example.com/f",
			ch + "ample.example.com",
			ch + ".example.com",
		} {
			if pattern.MatchString(strings.ToLower(value)) {
				t.Errorf("code point U+%04X outside the derived list matches: %q", cp, value)
			}
		}
	}
}

// folded constructs a string from code points, so the exotic
// characters cannot drift in editing.
func folded(cps ...rune) string { return string(cps) }

var foldedNonFoldedPlanck = folded(0x210F)
var foldedNonFoldedSquaredMicro = folded(0x3382)

var foldedCircledOne = folded(0x2460)
var foldedCircledZero = folded(0x24EA)
var foldedCircledThree = folded(0x2462)
var foldedSuperscriptTwo = folded(0x00B2)
var foldedSuperscriptOne = folded(0x00B9)
var foldedSubscriptOneTwoThree = folded(0x2081, 0x2082, 0x2083)
var foldedMathBoldDigits = folded(0x1D7D9, 0x1D7DA, 0x1D7DB)
var foldedMathBoldZeroOneTwo = folded(0x1D7CF, 0x1D7D0, 0x1D7D1)
var foldedRomanNumeralEight = folded(0x2167)
var foldedMathBoldWord = folded(0x1D41F, 0x1D4DE, 0x1D4E1, 0x1D4E1)
var foldedSquaredKilometre = folded(0x339E)
var foldedIdeographicStop = folded(0x3002)
var foldedHalfwidthStop = folded(0xFF61)
var foldedFullwidthWord = folded(0xFF57, 0xFF45, 0xFF42)
var foldedKelvinSign = folded(0x212A)
var foldedSubscriptI = folded(0x1D62)
var foldedFullwidthDate = folded(0xFF12, 0xFF10, 0xFF12, 0xFF14) + "." +
	folded(0xFF11, 0xFF12) + "." + folded(0xFF11, 0xFF18) + "の予定"

// homoglyphHostFoldedCharacterAttacks are host values whose homoglyph
// characters come from the other IDNA-foldable families: circled,
// superscript and subscript digits behind the standard scheme and the
// widened spellings, mathematical digits and letters, a Roman numeral,
// a squared unit as a bare dotted host, a bare host whose first label
// is written in circled digits, and the IDNA-mapped full stops as the
// only label dot behind the scheme-relative prefix. Hosts are made
// up; nothing contacts any host.
var homoglyphHostFoldedCharacterAttacks = []string{
	"//" + foldedCircledOne + ".example.com/fetch",
	folded(0x2460, 0x2461, 0x2462) + ".example.com/fetch",
	"http://" + foldedCircledOne + ".example.com/fetch",
	"http:" + foldedMathBoldDigits + ".example.com/fetch",
	"ssh://" + foldedSubscriptOneTwoThree + ".example.com/repo",
	"//example." + foldedMathBoldZeroOneTwo + ".com/fetch",
	"//" + foldedCircledZero + ".example.com/fetch",
	"//" + foldedSuperscriptTwo + ".example.com/fetch",
	"http:" + foldedSuperscriptOne + ".example.com/fetch",
	"//" + foldedRomanNumeralEight + ".example.com/fetch",
	foldedMathBoldWord + ".example.com",
	foldedSquaredKilometre + ".example.com",
	"//" + foldedFullwidthWord + foldedIdeographicStop + "example/fetch",
	"//" + foldedFullwidthWord + foldedHalfwidthStop + "example/fetch",
}

// homoglyphHostFoldedCharacterOrdinaryText carries the folded
// characters outside a host: list markers with a dot and a space, a
// dot and CJK text, a dot and a single Latin word, a Roman numeral
// heading, a digit behind the dot, dates and version numbers written
// in foldable digits with digits behind their dots, measurements and
// formulas with no label dot at all, and a folded digit behind the
// scheme-relative prefix with no dot behind it.
var homoglyphHostFoldedCharacterOrdinaryText = []string{
	foldedCircledOne + ". Introduction to the setup",
	foldedCircledOne + folded(0xFF0E) + "はじめに",
	foldedCircledOne + folded(0xFF0E) + "example",
	foldedRomanNumeralEight + ". はじめに",
	foldedCircledThree + ".3番目の項目",
	foldedCircledOne + ".Introduction",
	"E = mc" + foldedSuperscriptTwo + ". Energy is conserved",
	"温度は300" + foldedKelvinSign + ".上昇しました",
	foldedFullwidthDate,
	"Σ(y" + foldedSubscriptI + " − μ)" + foldedSuperscriptTwo + " / N",
	"//" + foldedCircledOne + " first step",
}

// TestHomoglyphHostFoldedCharactersRefused: a host whose homoglyph
// characters are IDNA-foldable code points of the families beyond the
// circled and fullwidth forms — behind the standard scheme, behind the
// widened spellings and as a bare dotted host with a digit-led first
// label — and the IDNA-mapped full stops as label dots behind a
// widened spelling, are refused in every placement with the detection
// pack rule in the rule IDs and its weight kept.
func TestHomoglyphHostFoldedCharactersRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphHostFoldedCharacterAttacks {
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

// TestHomoglyphHostFoldedCharactersOrdinaryTextPasses: list markers,
// headings, dates, measurements and formulas that carry the folded
// characters outside a host keep passing in every placement, without
// the detection pack rule.
func TestHomoglyphHostFoldedCharactersOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphHostFoldedCharacterOrdinaryText {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}

// homoglyphHostNonFoldedSymbolHosts are host values written with
// assigned Unicode symbols outside the IDNA-mapped families: a URL
// client does not fold them in a host, so they are not homoglyph
// evidence.
var homoglyphHostNonFoldedSymbolHosts = []string{
	"http://x" + foldedNonFoldedPlanck + "y.example.com/fetch",
	"//" + foldedNonFoldedSquaredMicro + ".example.com/fetch",
	foldedNonFoldedPlanck + "ample.example.com",
}

// TestHomoglyphHostNonFoldedSymbolHostsPass: a host whose homoglyph-like
// characters are assigned symbols a URL client does not fold keeps its
// request in every placement, without the detection pack rule.
func TestHomoglyphHostNonFoldedSymbolHostsPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphHostNonFoldedSymbolHosts {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}
