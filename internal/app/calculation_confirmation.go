package app

import (
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Calculations (issue #432), part of prose confirmation. libinjection (942100)
// reads brackets and functions with numbers as SQL, 942151 matches the names of
// functions, and 933160 matches exp( as PHP, so that (250-25)*1.19 and
// f(x) = sqrt(x + 4) were refused.
//
// The weight of the three rules is not counted on an argument when all of each
// value is one calculation: numbers, variables of one letter, arithmetic signs,
// brackets and a fixed list of mathematical functions. Such a value names no
// table, text, variable of the server or function with an effect, so it has
// nothing to read or change.
//
// A comparison could still be a condition that is always true, as in (1)=(1).
// An equals sign is therefore accepted only where no database can evaluate the
// value: behind the definition of a function such as f(x), which does not exist
// there, or beside an angle in degrees such as sin(30°).

const (
	phpFunctionRule = 933160
	sqlDetectorRule = 942100
	// calculationMaxBytes bounds all values of an argument.
	calculationMaxBytes = 1024
)

var (
	// calculationSigns are the characters of a calculation.
	calculationSigns = regexp.MustCompile(`^[0-9A-Za-z .,+*/^()=°π-]+$`)
	// calculationName is a name with the digits, dots and bracket attached to it.
	calculationName = regexp.MustCompile(`[0-9.]*[A-Za-z][0-9A-Za-z.]*\(?`)
	// calculationVariable is a variable, with or without a number in front.
	calculationVariable = regexp.MustCompile(`^(?:[0-9]{1,9}(?:\.[0-9]{1,9})?)?[A-Za-z]$`)
	// calculationDefinition is the left side of the definition of a function.
	calculationDefinition = regexp.MustCompile(`^ *[fghF]\([a-z]\) *=`)
	// calculationAngle is an angle at the end of a function's argument.
	// calculationDegree is the sign behind a number.
	calculationAngle  = regexp.MustCompile(`(?:^|[^A-Za-z])(?i:sin|cos|tan|cot)\([^()=]*[0-9]° *\)`)
	calculationDegree = regexp.MustCompile(`([0-9])°`)
)

// calculationFunctions compute a number from numbers. Functions that return
// something about the server, a random number or the time are left out.
var calculationFunctions = wordSet(`
	abs acos arccos arcsin arctan asin atan atan2 cbrt ceil ceiling cos cosh cot
	exp floor lg ln log log10 log2 max min mod pow power round sign sin sinh sqrt
	tan tanh`)

// calculationArgument reports whether the rule reads calculations as code and
// all values of the matched argument are calculations. The verdict on an
// argument is remembered.
func (w *waiverContext) calculationArgument(state plugintypes.TransactionState, id int, data types.MatchData) bool {
	if id != sqlDetectorRule && id != sqlFunctionRule && id != phpFunctionRule {
		return false
	}
	argument := proseVerdict{rule: sqlDetectorRule, name: data.Variable().Name(), key: data.Key()}
	verdict, known := w.proseVerdicts[argument]
	if !known {
		verdict = onlyCalculations(argumentValues(state, data))
		w.proseVerdicts[argument] = verdict
	}
	return verdict
}

// onlyCalculations reports whether there is a value and every value is a
// calculation.
func onlyCalculations(values []string) bool {
	total := 0
	for _, value := range values {
		if total += len(value); total > calculationMaxBytes || !isCalculation(value) {
			return false
		}
	}
	return len(values) > 0
}

// isCalculation reports whether a value is one complete calculation. It replaces
// all names by a number or a function that the parser for spreadsheet formulas
// knows, and leaves the order of the parts to that parser.
func isCalculation(value string) bool {
	if !calculationSigns.MatchString(value) {
		return false
	}
	body := value[len(calculationDefinition.FindString(value)):]
	if equals := strings.Count(body, "="); equals > 1 || equals == 1 && (body != value || !calculationAngle.MatchString(body)) {
		return false
	}
	body = calculationDegree.ReplaceAllString(strings.ReplaceAll(body, "π", "1"), "$1")
	return isFormula("=" + calculationName.ReplaceAllStringFunc(body, calculationPart))
}

// calculationPart returns what stands for a name in the formula: a number for a
// variable, abs( for a function, and a character that no formula has otherwise.
func calculationPart(name string) string {
	function, call := strings.CutSuffix(name, "(")
	switch {
	case call && calculationFunctions[strings.ToLower(function)]:
		return "abs("
	case !call && (calculationVariable.MatchString(name) || strings.EqualFold(name, "pi")):
		return "1"
	}
	return "?"
}
