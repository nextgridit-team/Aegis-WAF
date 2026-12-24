package app

import (
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Formula confirmation (issue #382), part of prose confirmation. CRS 942230
// reads IF( and a comparison as SQL, and 942151 reads function names such as
// MID( as SQL functions. Spreadsheet formulas contain both.
//
// The weight of the two rules is not counted on a value that is one complete
// formula: an equals sign and an expression of known functions, cells, numbers,
// texts and operators. Such an expression names no table, column, variable or
// subquery, so it has nothing to read from a database. Its texts are limited
// because an application could put the value between double quotes in a query,
// where the texts of the formula would be outside of the quotes. All other
// rules, libinjection among them, count as before.

const (
	conditionalRule = 942230
	sqlFunctionRule = 942151
	// formulaMaxBytes and formulaMaxDepth bound the values considered.
	formulaMaxBytes = 4096
	formulaMaxDepth = 64
)

var (
	// formulaOperand finds a function with its bracket, a cell or range with or
	// without the name of a sheet, a logical value, a number, or a text.
	formulaOperand = regexp.MustCompile(`^(?:([A-Za-z][A-Za-z0-9.]{0,30})\(|(?:[\p{L}_][\p{L}\p{N}_]{0,30}!)?(?:\$?[A-Za-z]{1,3}\$?[0-9]{1,7}(?::\$?[A-Za-z]{1,3}(?:\$?[0-9]{1,7})?)?|\$?[A-Za-z]{1,3}:\$?[A-Za-z]{1,3})|(?i:TRUE|FALSE)|[0-9]{1,15}(?:\.[0-9]{1,15})?|"([^"]{0,255})")`)
	// formulaEscape finds two hyphens, a comment in SQL, and a percent sign that
	// begins an escape such as %22 or %u0022.
	formulaEscape = regexp.MustCompile(`--|%[0-9A-Fa-fuU]`)
	// formulaOperator stands between two operands.
	formulaOperator = regexp.MustCompile(`^(?:<=|>=|<>|[-+*/^&=<>])`)
	// formulaText is the content of a text. formulaSQLWord finds the words that
	// could continue a query behind a closing quote.
	formulaText    = regexp.MustCompile(`^(?: ?[\p{L}\p{N}€£](?:[\p{L}\p{N}€£ .:!?%°/_]|-[\p{L}\p{N} ])*)?$`)
	formulaSQLWord = regexp.MustCompile(`(?i)\b(?:all|alter|and|as|backup|between|by|call|case|collate|create|cross|declare|delete|deny|div|drop|except|exec|execute|exists|from|grant|having|if|in|insert|intersect|into|is|join|kill|like|limit|merge|minus|mod|natural|not|null|offset|on|or|procedure|regexp|replace|restore|revoke|rlike|select|shutdown|similar|sounds|truncate|union|update|using|values|waitfor|when|where|while|with|xor)\b`)
)

// formulaFunctions are functions that compute a value from their arguments. The
// ones that load data, follow a reference in a text or start a program are left
// out.
var formulaFunctions = markupSet(`abs and average averagea averageif ceiling choose column columns concat concatenate cos
	count counta countblank countif countifs date datedif datevalue day days edate eomonth even exact exp filter find fixed floor
	frequency hlookup hour if iferror ifna ifs index int isblank iserror iseven isna isnumber isodd istext large left len ln log log10
	lookup lower match max maxifs median mid min minifs minute mod mode month mround networkdays not now odd or percentile pi pmt power
	proper quartile rand randbetween rank rept right round rounddown roundup row rows search second sign sin small sort sqrt stdev
	substitute subtotal sum sumif sumifs sumproduct switch tan text textjoin time today transpose trim trunc unique upper value var
	vlookup weekday weeknum workday xlookup xor year`)

// formulaArgument reports whether all values of a matched argument are
// formulas. The verdict on an argument is remembered.
func (w *waiverContext) formulaArgument(state plugintypes.TransactionState, data types.MatchData) bool {
	argument := proseVerdict{rule: conditionalRule, name: data.Variable().Name(), key: data.Key()}
	verdict, known := w.proseVerdicts[argument]
	if !known {
		verdict = onlyFormulas(argumentValues(state, data))
		w.proseVerdicts[argument] = verdict
	}
	return verdict
}

// onlyFormulas reports whether there is a value and every value is a formula.
func onlyFormulas(values []string) bool {
	total := 0
	for _, value := range values {
		if total += len(value); total > formulaMaxBytes || !isFormula(value) {
			return false
		}
	}
	return len(values) > 0
}

// formulaParser reads a formula from left to right. open holds a true for each
// open function and a false for each other open bracket.
type formulaParser struct {
	rest string
	open []bool
	// operand reports that an operand has to follow; empty that an argument may
	// be left out at this place.
	operand, empty bool
}

// isFormula reports whether a value is one complete formula.
func isFormula(value string) bool {
	rest, found := strings.CutPrefix(value, "=")
	if !found || formulaEscape.MatchString(value) {
		return false
	}
	p := formulaParser{rest: rest, operand: true}
	for {
		p.rest = strings.TrimLeft(p.rest, " \t\r\n")
		if p.rest == "" {
			return !p.operand && len(p.open) == 0
		}
		if !p.punctuation() && !p.expression() {
			return false
		}
	}
}

// inFunction reports whether the innermost open bracket is that of a function.
func (p *formulaParser) inFunction() bool { return len(p.open) > 0 && p.open[len(p.open)-1] }

// push opens a bracket, unless too many are open.
func (p *formulaParser) push(function bool) bool {
	p.open = append(p.open, function)
	p.operand, p.empty = true, function
	return len(p.open) <= formulaMaxDepth
}

// punctuation reads a bracket or the sign between two arguments.
func (p *formulaParser) punctuation() bool {
	var read bool
	switch p.rest[0] {
	case '(':
		read = p.operand && p.push(false)
	case ')':
		read = p.closeBracket()
	case ',', ';':
		read = p.inFunction() && p.complete()
		p.operand, p.empty = true, true
	}
	if read {
		p.rest = p.rest[1:]
	}
	return read
}

// complete reports whether an argument or a bracket can end here.
func (p *formulaParser) complete() bool { return !p.operand || p.empty }

// closeBracket closes the innermost bracket, which completes an operand.
func (p *formulaParser) closeBracket() bool {
	if len(p.open) == 0 || !p.complete() {
		return false
	}
	p.open = p.open[:len(p.open)-1]
	p.operand, p.empty = false, false
	return true
}

// expression reads an operand, or an operator behind one.
func (p *formulaParser) expression() bool {
	if !p.operand {
		return p.operator()
	}
	if p.rest[0] == '-' || p.rest[0] == '+' {
		p.rest, p.empty = p.rest[1:], false
		return true
	}
	found := formulaOperand.FindStringSubmatch(p.rest)
	if found == nil {
		return false
	}
	p.rest = p.rest[len(found[0]):]
	if found[1] != "" {
		return formulaFunctions[strings.ToLower(found[1])] && p.push(true)
	}
	p.operand, p.empty = false, false
	return formulaText.MatchString(found[2]) && !formulaSQLWord.MatchString(found[2])
}

// operator reads a percent sign, which ends an operand, or an operator.
func (p *formulaParser) operator() bool {
	if p.rest[0] == '%' {
		p.rest = p.rest[1:]
		return true
	}
	sign := formulaOperator.FindString(p.rest)
	p.rest, p.operand = p.rest[len(sign):], true
	return sign != ""
}
