package app

import (
	"fmt"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// Issue #1339: the regex pre-filter is checked rule by rule against inputs
// made from each rule's own pattern. The same value must match the same rule
// set with SecRxPreFilter On and Off. The ordinary test runs a small sample of
// the active rules; the complete check over every active rule is opt-in with
// AEGIS_RX_PARITY_COMPLETE=1 and names the rules its inputs do not reach.

const (
	rxParityProfileSmall    = "small"
	rxParityProfileComplete = "complete"
	rxParityPaddingBytes    = 64 << 10
	rxParitySampleLimit     = 8
)

type rxRulePattern struct {
	ID      int
	Pattern string
}

type rxParityReport struct {
	RulesTotal    int
	RulesRun      int
	ValuesRun     int
	NotExercised  []int
	ParseFailures []int
	Failures      []string
}

var rxRuleBlockStart = regexp.MustCompile(`^SecRule\s+\S+\s+"((?:[^"\\]|\\.)*)"`)

func rxLogicalRuleLines(text string) []string {
	lines := strings.Split(text, "\n")
	var logical []string
	buffer := ""
	for _, line := range lines {
		if buffer != "" {
			buffer += line
		} else {
			buffer = line
		}
		if strings.HasSuffix(strings.TrimRight(buffer, " \t"), "\\") {
			trimmed := strings.TrimRight(buffer, " \t")
			buffer = strings.TrimSuffix(trimmed, "\\")
			continue
		}
		logical = append(logical, strings.TrimLeft(buffer, " \t"))
		buffer = ""
	}
	if buffer != "" {
		logical = append(logical, strings.TrimLeft(buffer, " \t"))
	}
	return logical
}

// rxOperatorPattern returns the regex pattern of one SecRule operator, or
// false when the operator is not @rx (nor an implicit regex operator).
func rxOperatorPattern(line string) (string, bool) {
	match := rxRuleBlockStart.FindStringSubmatch(line)
	if match == nil || match[1] == "" {
		return "", false
	}
	operator := match[1]
	if strings.HasPrefix(operator, "!@rx ") {
		return strings.TrimPrefix(operator, "!@rx "), true
	}
	if strings.HasPrefix(operator, "@rx ") {
		return strings.TrimPrefix(operator, "@rx "), true
	}
	if strings.HasPrefix(operator, "@") {
		return "", false
	}
	operator = strings.TrimPrefix(operator, "!")
	if operator == "" {
		return "", false
	}
	return operator, true
}

func rxRulePatternsFromFiles(files signatureFS) []rxRulePattern {
	byID := map[int]rxRulePattern{}
	names := make([]string, 0, len(files))
	for name := range files {
		if strings.HasSuffix(name, ".conf") || strings.Contains(name, ".conf.") ||
			strings.HasSuffix(name, "@coraza.conf-recommended") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		lines := rxLogicalRuleLines(string(files[name]))
		for start := 0; start < len(lines); start++ {
			if !strings.HasPrefix(lines[start], "SecRule ") {
				continue
			}
			end := start + 1
			for end < len(lines) && !strings.HasPrefix(lines[end], "SecRule ") &&
				!strings.HasPrefix(lines[end], "SecAction ") {
				end++
			}
			pattern, ok := rxOperatorPattern(lines[start])
			id := ruleIDInBlock(lines[start:end])
			if ok && id != 0 {
				if _, exists := byID[id]; !exists {
					byID[id] = rxRulePattern{ID: id, Pattern: pattern}
				}
			}
			start = end - 1
		}
	}
	out := make([]rxRulePattern, 0, len(byID))
	for _, rule := range byID {
		out = append(out, rule)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func rxActiveRulePatterns(t *testing.T) []rxRulePattern {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	files := signatureFS{}
	for name, content := range set.Files {
		files[name] = content
	}
	pack, _ := bundledDetectionPack(t)
	for name, content := range pack.Files {
		files[name] = content
	}
	rules := rxRulePatternsFromFiles(files)
	if len(rules) == 0 {
		t.Fatal("no regex rules found in the active sets")
	}
	return rules
}

func rxReadableRune(ranges []rune) rune {
	for n := 0; n+1 < len(ranges); n += 2 {
		for candidate := ranges[n]; candidate <= ranges[n+1]; candidate++ {
			if candidate >= 0x20 && candidate <= 0x7e {
				return candidate
			}
		}
	}
	return 'a'
}

func rxConcatSamples(subs []*syntax.Regexp) []string {
	samples := []string{""}
	for _, sub := range subs {
		options := rxSamples(sub)
		if len(options) == 0 {
			return nil
		}
		if len(options) > 4 {
			options = options[:4]
		}
		next := make([]string, 0, len(samples)*len(options))
		for _, prefix := range samples {
			for _, suffix := range options {
				next = append(next, prefix+suffix)
			}
		}
		if len(next) > rxParitySampleLimit {
			next = next[:rxParitySampleLimit]
		}
		samples = next
	}
	return samples
}

func rxRepeatSamples(re *syntax.Regexp) []string {
	if len(re.Sub) == 0 {
		return []string{""}
	}
	inner := rxSamples(re.Sub[0])
	if len(inner) == 0 {
		return nil
	}
	unit := inner[0]
	minimum := min(re.Min, rxParitySampleLimit)
	maximum := re.Max
	if maximum < 0 || maximum > minimum+2 {
		maximum = minimum + 2
	}
	if maximum < minimum {
		maximum = minimum
	}
	samples := []string{strings.Repeat(unit, minimum)}
	if maximum > minimum {
		samples = append(samples, strings.Repeat(unit, maximum))
	}
	return samples
}

func rxSamples(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpCharClass:
		return []string{string(rxReadableRune(re.Rune))}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []string{"x"}
	case syntax.OpConcat:
		return rxConcatSamples(re.Sub)
	case syntax.OpAlternate:
		var samples []string
		for _, sub := range re.Sub {
			samples = append(samples, rxSamples(sub)...)
			if len(samples) >= rxParitySampleLimit*2 {
				return samples[:rxParitySampleLimit*2]
			}
		}
		return samples
	case syntax.OpStar, syntax.OpQuest:
		if len(re.Sub) == 0 {
			return []string{""}
		}
		return append([]string{""}, rxSamples(re.Sub[0])...)
	case syntax.OpPlus:
		if len(re.Sub) == 0 {
			return []string{""}
		}
		return rxSamples(re.Sub[0])
	case syntax.OpRepeat:
		return rxRepeatSamples(re)
	case syntax.OpCapture:
		if len(re.Sub) == 0 {
			return []string{""}
		}
		return rxSamples(re.Sub[0])
	case syntax.OpNoMatch:
		return nil
	default:
		return []string{""}
	}
}

func rxPatternSamples(pattern string) ([]string, error) {
	re, e := syntax.Parse(pattern, syntax.Perl)
	if e != nil {
		return nil, e
	}
	re = re.Simplify()
	samples := append([]string{""}, rxSamples(re)...)
	seen := map[string]bool{}
	unique := make([]string, 0, len(samples))
	for _, sample := range samples {
		if seen[sample] {
			continue
		}
		seen[sample] = true
		unique = append(unique, sample)
	}
	return unique, nil
}

func rxFoldVariant(value string) string {
	return strings.NewReplacer("s", "\u017f", "S", "\u017f", "k", "\u212a", "K", "\u212a").Replace(value)
}

func rxValueVariants(sample string) []string {
	variants := []string{sample, strings.ToUpper(sample), strings.ToLower(sample),
		rxFoldVariant(sample), "\r\n" + sample, sample + "\r\n",
		"\xff" + sample, sample + "\xff", "prefix " + sample + " suffix"}
	seen := map[string]bool{}
	out := variants[:0]
	for _, variant := range variants {
		if seen[variant] {
			continue
		}
		seen[variant] = true
		out = append(out, variant)
	}
	return out
}

func rxPaddingVariants(value string) []string {
	pad := strings.Repeat("a", rxParityPaddingBytes)
	return []string{pad + value, value + pad}
}

func rxParityWAFForRules(t testing.TB, rules []rxRulePattern, prefilter string) coraza.WAF {
	t.Helper()
	var directives strings.Builder
	directives.WriteString("SecRuleEngine DetectionOnly\nSecRequestBodyAccess Off\nSecRxPreFilter " + prefilter + "\n")
	for _, rule := range rules {
		fmt.Fprintf(&directives, "SecRule ARGS \"@rx %s\" \"id:%d,phase:1,pass,nolog,t:none,msg:'rx parity'\"\n",
			rule.Pattern, rule.ID)
	}
	waf, e := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives.String()))
	if e != nil {
		t.Fatalf("compile rx parity engine (%s): %v", prefilter, e)
	}
	t.Cleanup(func() {
		if closer, ok := waf.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	})
	return waf
}

func rxMatchedIDsFor(waf coraza.WAF, value string) []int {
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("q", value)
	tx.ProcessRequestHeaders()
	ids := make([]int, 0, len(tx.MatchedRules()))
	for _, match := range tx.MatchedRules() {
		ids = append(ids, match.Rule().ID())
	}
	tx.Close()
	sort.Ints(ids)
	return ids
}

type rxParityRunner struct {
	profile string
	report  *rxParityReport
	reached map[int]bool
}

func (r rxParityRunner) runRule(t *testing.T, rule rxRulePattern, index int) {
	t.Helper()
	samples, e := rxPatternSamples(rule.Pattern)
	if e != nil {
		r.report.ParseFailures = append(r.report.ParseFailures, rule.ID)
		return
	}
	off := rxParityWAFForRules(t, []rxRulePattern{rule}, "Off")
	on := rxParityWAFForRules(t, []rxRulePattern{rule}, "On")
	for _, sample := range samples {
		variants := rxValueVariants(sample)
		if r.profile == rxParityProfileComplete && index%10 == 0 {
			variants = append(variants, rxPaddingVariants(sample)...)
		}
		for _, variant := range variants {
			r.report.ValuesRun++
			offIDs := rxMatchedIDsFor(off, variant)
			onIDs := rxMatchedIDsFor(on, variant)
			if slices.Contains(offIDs, rule.ID) {
				r.reached[rule.ID] = true
			}
			if !slices.Equal(offIDs, onIDs) {
				r.report.Failures = append(r.report.Failures, fmt.Sprintf(
					"rule %d: prefilter changed matches for a generated value (len %d): off=%v on=%v",
					rule.ID, len(variant), offIDs, onIDs))
			}
		}
	}
}

func rxRunParity(t *testing.T, rules []rxRulePattern, profile string) rxParityReport {
	t.Helper()
	report := rxParityReport{RulesTotal: len(rules), RulesRun: len(rules)}
	runner := rxParityRunner{profile: profile, report: &report, reached: map[int]bool{}}
	for index, rule := range rules {
		runner.runRule(t, rule, index)
	}
	for _, rule := range rules {
		if !runner.reached[rule.ID] {
			report.NotExercised = append(report.NotExercised, rule.ID)
		}
	}
	return report
}

func rxSampleRules(rules []rxRulePattern) []rxRulePattern {
	if len(rules) <= rxParitySampleLimit {
		return rules
	}
	picked := make([]rxRulePattern, 0, rxParitySampleLimit)
	step := len(rules) / rxParitySampleLimit
	for n := 0; n < rxParitySampleLimit; n++ {
		picked = append(picked, rules[n*step])
	}
	return picked
}

// TestRxPreFilterGeneratedParitySmall runs a small deterministic sample of
// active regex rules with inputs generated from each pattern, checking that
// SecRxPreFilter On matches exactly what Off matches.
func TestRxPreFilterGeneratedParitySmall(t *testing.T) {
	rules := rxSampleRules(rxActiveRulePatterns(t))
	report := rxRunParity(t, rules, rxParityProfileSmall)
	if len(report.Failures) > 0 {
		t.Fatalf("prefilter parity failures:\n%s", strings.Join(report.Failures, "\n"))
	}
	if len(report.ParseFailures) > 0 || len(report.NotExercised) > 0 {
		t.Fatalf("sample rules were not exercised: parse=%v not_reached=%v",
			report.ParseFailures, report.NotExercised)
	}
}

// TestRxPreFilterGeneratedParityComplete runs every active regex rule with
// generated pattern inputs, case and encoding variants and periodic long
// padding. It is opt-in: the ordinary tests keep a small deterministic sample,
// and the full rule sets stay an on-demand check.
func TestRxPreFilterGeneratedParityComplete(t *testing.T) {
	if os.Getenv("AEGIS_RX_PARITY_COMPLETE") == "" {
		t.Skip("set AEGIS_RX_PARITY_COMPLETE=1 to run the complete regex pre-filter check")
	}
	rules := rxActiveRulePatterns(t)
	report := rxRunParity(t, rules, rxParityProfileComplete)
	if len(report.Failures) > 0 {
		t.Fatalf("prefilter parity failures (%d):\n%s", len(report.Failures),
			strings.Join(report.Failures[:min(len(report.Failures), 20)], "\n"))
	}
	if len(report.ParseFailures) > 0 || len(report.NotExercised) > 0 {
		t.Logf("complete prefilter check: patterns not parsed %v; rules not reached %v",
			report.ParseFailures, report.NotExercised)
	}
	t.Logf("complete prefilter check: %d rules, %d generated values, %d not reached",
		report.RulesRun, report.ValuesRun, len(report.NotExercised))
}
