package app

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Formulas in LaTeX notation (issue #434), part of prose confirmation. Three
// rules read them as code: 932130 matches $(a+b)^2$ as a shell command, 932280
// the index of $m_{i,j}$ as a brace expansion, and 933180 $f(x) = 2x$ as a PHP
// call through a variable.
//
// The weight of a rule on an argument is left out when the rule finds nothing
// in the values once these forms are taken out:
//
//   - Sums of single letters and numbers in $(...). A shell would run a program
//     with a name such as "a+b". What follows must be attached and part of a
//     formula, because the output is empty: in "$(a+b) reboot" and
//     "$(a+b)/bin/ls" the shell would run what comes next.
//   - Lists of single letters and numbers behind one letter and "_", or in
//     escaped braces. They expand to words such as x_1, which name nothing.
//   - A function of one letter in a formula that ends with a dollar sign. PHP
//     refuses the whole code because of that sign, as no name follows it. The
//     formula holds no quote and no comment, which could hide the sign.

const (
	phpVariableCallRule = 933180
	// mathMaxBytes bounds the values considered; longer ones always count.
	mathMaxBytes = 8 << 10
	// mathTerm is a number, or a letter with or without a number and a power.
	mathTerm = `(?:[0-9]{0,4}[A-Za-z](?:\^[0-9])?|[0-9]{1,9}(?:\.[0-9]{1,9})?)`
	// mathGroup is a sum of at least two terms, or a list such as (3,4).
	// Spaces stand on both sides of a sign, or it could begin an option.
	mathGroup = `\(-?` + mathTerm + `(?:(?:[-+,]| [-+] |, )` + mathTerm + `)+\)`
	// mathItems is a list of single letters and short numbers.
	mathItems = `(?:[A-Za-z]|[0-9]{1,3})(?:, ?(?:[A-Za-z]|[0-9]{1,3}))+`
	// mathEnd is a dollar sign that ends a formula. No "!" follows it, because
	// $! is a variable that is usually empty.
	mathEnd = `\${1,2}(?:$|[ \t\r\n.,;:?)])`
)

var (
	// mathSum is one group and the part of a formula attached to it, or two
	// groups that touch, which are a syntax error or a file pattern in a shell.
	// A minus sign needs a letter or a number behind it: alone, it makes zsh run
	// the next word.
	mathSum = regexp.MustCompile(`\$` + mathGroup + `(?:` + mathGroup + `|\^[0-9A-Za-z](?:$|[^0-9A-Za-z_])|[\^_]\{|[!,+]|-[0-9A-Za-z]| [=+] |` + mathEnd + `)`)
	// mathProgram is a group that begins with the name of a program or a shell
	// command of one letter.
	mathProgram = regexp.MustCompile(`^\$\([wrRX] `)
	// mathSet is a set such as $\{1,2,3\}$.
	mathSet = regexp.MustCompile(`\$\\\{` + mathItems + `\\\}`)
	// mathIndex is an index list behind a letter or a name such as \lambda.
	mathIndex = regexp.MustCompile(`(^|[^0-9A-Za-z_./~\\])(?:[A-Za-z]|\\[A-Za-z]{2,12})_\{` + mathItems + `\}($|[^0-9A-Za-z_{(])`)
	// mathVariable gives a variable such as x_1 a value, or puts what could be a
	// command behind an index that a shell reads as empty variables.
	mathVariable = regexp.MustCompile(`_[0-9A-Za-z]+=|\$[A-Za-z]_\{` + mathItems + `\}[ \t]*[0-9A-Za-z./~!\\'"-]`)
	// mathFunction is a formula that begins with a function.
	mathFunction = regexp.MustCompile(`\${1,2}[A-Za-z]\([0-9A-Za-z \\{}()\[\]_^+*/=,.!|<>:-]*` + mathEnd)
	// mathComment begins a comment in PHP.
	mathComment = regexp.MustCompile(`/[/*]`)
	// phpVariableCall is the pattern of 933180 without its end, and for all
	// characters outside ASCII.
	phpVariableCall = regexp.MustCompile(`\$+(?:[A-Z_a-z\x7f-\x{10ffff}][0-9A-Z_a-z\x7f-\x{10ffff}]*|[\s\x0b]*\{[^}]+\})(?:[\s\x0b]|\[(?:[^\[\]]|\[[^\]]+\])+\]|\{[^}]+\}|/(?:\*[^*]*\*+(?:[^*/][^*]*\*+)*/|/[^\n\r]*[\n\r])|#[^\n\r]*[\n\r])*\(`)
)

// onlyMathNotation reports whether the values hold formulas, and nothing else
// that the rule looks for.
func onlyMathNotation(rule int, values []string) bool {
	total, found := 0, false
	for _, value := range values {
		if total += len(value); total > mathMaxBytes || !utf8.ValidString(value) || strings.Contains(value, "\x00") {
			return false
		}
		rest, left := withoutFormulas(rule, value)
		if left {
			return false
		}
		found = found || rest != value
	}
	return found
}

// withoutFormulas takes the formulas out of a value and reports whether the
// rule still finds something in the rest.
func withoutFormulas(rule int, value string) (rest string, left bool) {
	switch rule {
	case shellExpressionRule:
		rest = mathSet.ReplaceAllString(mathSum.ReplaceAllStringFunc(value, withoutSum), " ")
		left = leavesShellExpression(rest)
	case braceRule:
		rest = mathIndex.ReplaceAllString(mathSet.ReplaceAllString(value, " "), "$1 $2")
		left = braceList.MatchString(rest) || mathVariable.MatchString(value)
	case phpVariableCallRule:
		rest = withoutFunctions(value)
		left = phpVariableCall.MatchString(rest)
	default:
		return value, true
	}
	return rest, left
}

// leavesShellExpression reports whether a text holds a form that 932130 looks
// for, after the changes that the rule makes to it.
func leavesShellExpression(text string) bool {
	return shellExpression.MatchString(shellSpaces.ReplaceAllString(shellQuotes.ReplaceAllString(text, ""), "$1"))
}

// withoutSum returns what is left of a match of mathSum: the part behind the
// first group, or all of it when the group could run a program.
func withoutSum(match string) string {
	if mathProgram.MatchString(match) {
		return match
	}
	return " " + match[strings.IndexByte(match, ')')+1:]
}

// withoutFunctions takes the formulas that begin with a function out of a text.
// A formula stays when PHP could read the sign at its end as the beginning of a
// variable, which may stand behind white space and comments.
func withoutFunctions(value string) string {
	var kept strings.Builder
	copied := 0
	for _, at := range mathFunction.FindAllStringIndex(value, -1) {
		formula, behind := value[at[0]:at[1]], strings.TrimLeft(value[at[1]:], " \t\r\n")
		variable := behind != "" && strings.ContainsAny(behind[:1], "{$/#") && strings.TrimRight(formula, " \t\r\n") != formula
		if variable || mathComment.MatchString(formula) {
			continue
		}
		kept.WriteString(value[copied:at[0]])
		kept.WriteString(" ")
		copied = at[1]
	}
	return kept.String() + value[copied:]
}
