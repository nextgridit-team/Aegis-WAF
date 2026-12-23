package app

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// OData query options (issue #297), read by a strict parser. It accepts the
// common part of the OData 2 to 4 URL syntax and refuses everything else, so a
// value it accepts has no statement, comment, comparison sign or function
// outside a fixed list. Free text can only stand in string literals, which are
// collected for the attack detectors.

const (
	odataMaxBytes = 4096
	// odataMaxDepth bounds nested parentheses, functions and expands.
	odataMaxDepth = 16
	// odataLiterals bounds the string literals per request.
	odataLiterals = 32
)

var (
	odataFunctions = markupSet(`contains startswith endswith substringof indexof length substring tolower toupper trim
		concat replace year month day hour minute second fractionalseconds totaloffsetminutes date time now
		mindatetime maxdatetime round floor ceiling`)
	odataOptions    = markupSet("$top $skip $levels $count $filter $select $orderby $expand")
	odataJoin       = markupSet("and or")
	odataIn         = markupSet("in")
	odataCompare    = markupSet("eq ne gt ge lt le has")
	odataArithmetic = markupSet("add sub mul div divby mod")
	odataReserved   = markupSet("eq ne gt ge lt le has in and or not add sub mul div divby mod asc desc")

	// odataScalar is a literal without quotes: a GUID, a date with an optional
	// time, a time, or a number with the type suffix of OData 2.
	odataScalar = regexp.MustCompile(`^(?:[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}` +
		`|\d{4}-\d\d-\d\d(?:T\d\d:\d\d(?::\d\d(?:\.\d{1,12})?)?(?:Z|[+-]\d\d:\d\d)?)?` +
		`|\d\d:\d\d(?::\d\d(?:\.\d{1,12})?)?` +
		`|-?\d{1,30}(?:\.\d{1,30})?(?:[eE][+-]?\d{1,3})?[LlMmDdFf]?)`)
	// odataTyped is the text of a literal with a type in front, such as
	// guid'...', datetime'...' or an enumeration value.
	odataTyped = regexp.MustCompile(`^'[A-Za-z0-9_:.,+-]*'`)
	odataWhole = regexp.MustCompile(`^\d{1,10}`)
	// odataEscape finds percent encoding that is left after decoding.
	odataEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
)

// odataParser reads one option value. Each method consumes what it accepts and
// reports whether the text was valid.
type odataParser struct {
	text     string
	depth    int
	literals []string
}

// parseODataOption reports whether value is valid for the option, and returns
// the string literals in it.
func parseODataOption(name, value string) (literals []string, valid bool) {
	if len(value) > odataMaxBytes || !utf8.ValidString(value) || odataEscape.MatchString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return nil, false
	}
	if value == "" {
		return nil, odataOptions[name]
	}
	p := odataParser{text: value}
	if !p.option(name) || p.text != "" || len(p.literals) > odataLiterals {
		return nil, false
	}
	return p.literals, true
}

func (p *odataParser) option(name string) bool {
	switch name {
	case "$top", "$skip":
		return p.pattern(odataWhole)
	case "$levels":
		return p.pattern(odataWhole) || p.take("max")
	case "$count":
		return p.take("true") || p.take("false")
	case "$filter":
		return p.expression()
	case "$select":
		return p.list(p.selected)
	case "$orderby":
		return p.list(p.ordered)
	case "$expand":
		return p.list(p.expanded)
	}
	return false
}

func (p *odataParser) take(token string) bool {
	rest, found := strings.CutPrefix(p.text, token)
	p.text = rest
	return found
}

func (p *odataParser) pattern(expression *regexp.Regexp) bool {
	match := expression.FindString(p.text)
	p.text = p.text[len(match):]
	return match != ""
}

func (p *odataParser) spaces() bool {
	trimmed := strings.TrimLeft(p.text, " ")
	found := len(trimmed) < len(p.text)
	p.text = trimmed
	return found
}

// name reads an identifier, with dots for a namespace.
func (p *odataParser) name() string {
	end := strings.IndexFunc(p.text, func(r rune) bool {
		return r != '_' && r != '.' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if end < 0 {
		end = len(p.text)
	}
	name := p.text[:end]
	if name == "" || name[0] == '.' || name[0] >= '0' && name[0] <= '9' || strings.Contains(name, "..") {
		return ""
	}
	p.text = p.text[end:]
	return name
}

// operator consumes one of the words when it stands between spaces.
func (p *odataParser) operator(words map[string]bool) bool {
	before := *p
	if p.spaces() && words[p.name()] && p.spaces() {
		return true
	}
	*p = before
	return false
}

// list reads comma-separated items.
func (p *odataParser) list(item func() bool) bool {
	for {
		p.spaces()
		if !item() {
			return false
		}
		p.spaces()
		if !p.take(",") {
			return true
		}
	}
}

// segment reads an identifier that is not an operator.
func (p *odataParser) segment() string {
	if name := p.name(); !odataReserved[name] {
		return name
	}
	return ""
}

// path reads a property path such as "Address/City".
func (p *odataParser) path() bool {
	for {
		if p.segment() == "" {
			return false
		}
		if !p.take("/") {
			return true
		}
	}
}

func (p *odataParser) selected() bool { return p.take("*") || p.path() }

func (p *odataParser) ordered() bool {
	if !p.expression() {
		return false
	}
	before := *p
	if direction := p.spaces(); direction && (p.take("asc") || p.take("desc")) {
		return true
	}
	*p = before
	return true
}

// expanded reads one item of $expand, with options in parentheses.
func (p *odataParser) expanded() bool {
	if !p.selected() {
		return false
	}
	return !p.take("(") || p.nested(func() bool {
		for {
			name, value, found := strings.Cut(p.text, "=")
			p.text = value
			if !found || !p.option(name) {
				return false
			}
			if !p.take(";") {
				return p.take(")")
			}
		}
	})
}

func (p *odataParser) nested(read func() bool) bool {
	p.depth++
	defer func() { p.depth-- }()
	return p.depth <= odataMaxDepth && read()
}

// expression reads comparisons joined by "and" and "or". Their precedence does
// not matter here.
func (p *odataParser) expression() bool {
	return p.nested(func() bool {
		for {
			for p.negation() {
			}
			if !p.comparison() {
				return false
			}
			if !p.operator(odataJoin) {
				return true
			}
		}
	})
}

// negation consumes "not" in front of a space or parenthesis.
func (p *odataParser) negation() bool {
	if !strings.HasPrefix(p.text, "not ") && !strings.HasPrefix(p.text, "not(") {
		return false
	}
	p.take("not")
	p.spaces()
	return true
}

func (p *odataParser) comparison() bool {
	property := *p
	if property.path() && property.operator(odataIn) {
		*p = property
		return p.take("(") && p.list(p.literal) && p.take(")")
	}
	if !p.sum() {
		return false
	}
	return !p.operator(odataCompare) || p.sum()
}

func (p *odataParser) sum() bool {
	for {
		if !p.operand() {
			return false
		}
		if !p.operator(odataArithmetic) {
			return true
		}
	}
}

func (p *odataParser) operand() bool {
	if p.take("(") {
		p.spaces()
		if !p.expression() {
			return false
		}
		p.spaces()
		return p.take(")")
	}
	before := *p
	if p.literal() {
		return true
	}
	*p = before
	return p.property()
}

// literal reads a string, a typed literal, true, false, null or a scalar.
func (p *odataParser) literal() bool {
	if strings.HasPrefix(p.text, "'") {
		return p.quoted()
	}
	if p.pattern(odataScalar) {
		return p.ended()
	}
	switch p.name() {
	case "":
		return false
	case "true", "false", "null":
		return p.ended()
	}
	return p.pattern(odataTyped) && p.ended()
}

// ended reports whether a literal ends here and does not run into more text.
func (p *odataParser) ended() bool {
	return p.text == "" || strings.ContainsRune(" ),;", rune(p.text[0]))
}

// quoted reads a string literal; two quotes stand for one. A backslash in
// front of a quote is refused, because some databases end the string elsewhere.
func (p *odataParser) quoted() bool {
	var value strings.Builder
	rest := p.text[1:]
	for {
		part, after, found := strings.Cut(rest, "'")
		if !found || strings.HasSuffix(part, `\`) {
			return false
		}
		value.WriteString(part)
		if !strings.HasPrefix(after, "'") {
			p.text = after
			p.literals = append(p.literals, value.String())
			return p.ended()
		}
		value.WriteByte('\'')
		rest = after[1:]
	}
}

// property reads a property path, which may start with $it and end with $count
// or with any or all, or a call of a known function.
func (p *odataParser) property() bool {
	if p.take("$it") {
		return !p.take("/") || p.member()
	}
	before := *p
	if odataFunctions[p.name()] && p.take("(") {
		return p.arguments()
	}
	*p = before
	return p.member()
}

// member reads a property path without a function call in front.
func (p *odataParser) member() bool {
	name := p.segment()
	for name != "" {
		if !p.take("/") {
			return true
		}
		if p.take("$count") {
			return true
		}
		name = p.segment()
		if (name == "any" || name == "all") && p.take("(") {
			return p.lambda(name)
		}
	}
	return false
}

func (p *odataParser) arguments() bool {
	p.spaces()
	return p.take(")") || p.list(p.expression) && p.take(")")
}

// lambda reads "x:x/Name eq 'a')"; only any may be empty.
func (p *odataParser) lambda(name string) bool {
	if p.take(")") {
		return name == "any"
	}
	if p.name() == "" || !p.take(":") {
		return false
	}
	p.spaces()
	if !p.expression() {
		return false
	}
	p.spaces()
	return p.take(")")
}
