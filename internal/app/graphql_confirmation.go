package app

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// GraphQL confirmation (issue #166). GraphQL selection syntax reads as SQL or
// shell to CRS regexes (user(id: 42), fragment spreads, the Relay field node).
// When the GraphQL-over-HTTP argument parses as a valid executable document,
// its grammar — names, punctuation, numbers, variables — cannot carry an
// injection; only string literals carry data. The threshold decision then
// does not count regex-only SQLi/XSS/command-injection weight, or the
// detection pack's database operator weight, on that argument, and the
// document's string literals are inspected on their own by the same detectors
// (the decode engine). libinjection rules on the whole
// argument and every other family still count. A value that does not parse,
// or exceeds a bound, scores exactly as before, and a request that would
// confirm more than graphqlMaxDocuments documents confirms none of them (the
// whole batch then scores exactly as before), so the cap's boundary never
// depends on argument order; the string literals of every value that parsed
// are inspected whatever the cap decided.
const (
	graphqlMaxBytes     = 64 << 10 // per document
	graphqlMaxTokens    = 20000
	graphqlMaxDepth     = 64
	graphqlMaxLiterals  = 256 // per document
	graphqlMaxDocuments = 16  // per request (batches)
)

// graphqlArgumentName matches the GraphQL-over-HTTP argument names: the query
// parameter, and json.query or json.<n>.query in JSON bodies (batches, at
// every index).
var graphqlArgumentName = regexp.MustCompile(`^(?:json\.(?:[0-9]+\.)?)?query$`)

// graphqlConfirmable reports whether a rule's weight on a valid GraphQL
// document is grammar noise: regex command-injection, XSS and SQLi rules. The
// detection pack's database operator rules have a check of their own
// (graphql_operators.go). libinjection's rules
// (941100, 941101, 942100) always count.
func graphqlConfirmable(id int) bool {
	switch {
	case id == 941100 || id == 941101 || id == 942100:
		return false
	case id >= 932000 && id < 933000, id >= 941000 && id < 943000:
		return true
	}
	return false
}

// graphqlDocument holds what a confirmed argument contributes: its string
// literals, decoded, for separate inspection.
type graphqlDocument struct {
	key      string
	literals []string
}

// graphqlArguments returns the request's GraphQL documents in two views.
// documents maps every argument name the confirmation reads to the decoded
// string literals of each raw value that parses as a valid executable
// document: the literal pass inspects these whatever the threshold decided,
// and a value written with an escape under any other name is read for that
// view alone (escapedDocument), so the name decides what is confirmed,
// never what is inspected. confirmed maps the names whose every value
// parsed — the documents whose grammar weight the threshold may waive. A
// request that would confirm more than graphqlMaxDocuments documents
// confirms none of them, so the cap's boundary is a count and never the
// argument iteration order (#176); the literals of every value that parsed
// are returned for inspection either way. A name whose values cannot be
// read literally — a spelling the engine folds to the same PHP argument
// name — confirms nothing (#530): FindString also reads those spellings,
// and what it returns is inspected but never waived.
func graphqlArguments(tx types.Transaction) (documents, confirmed map[string]*graphqlDocument) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil, nil
	}
	keyed, ok := state.Variables().Args().(collection.Keyed)
	if !ok {
		return nil, nil
	}
	var checked map[string]bool
	for _, match := range state.Variables().Args().FindAll() {
		key := match.Key()
		if !graphqlArgumentName.MatchString(key) {
			if value := match.Value(); escapedValue(value) {
				if documents == nil {
					documents = map[string]*graphqlDocument{}
				}
				collectEscapedDocument(documents, key, value)
			}
			continue
		}
		if checked[key] {
			continue
		}
		if checked == nil {
			checked = map[string]bool{}
		}
		checked[key] = true
		document, valid, parsed := graphqlArgumentDocuments(keyed, key)
		if parsed {
			if documents == nil {
				documents = map[string]*graphqlDocument{}
			}
			documents[key] = document
		}
		if valid {
			if confirmed == nil {
				confirmed = map[string]*graphqlDocument{}
			}
			confirmed[key] = document
		}
	}
	if len(confirmed) > graphqlMaxDocuments {
		confirmed = nil
	}
	return documents, confirmed
}

// escapedDocument reads a GraphQL document written with an escape under an
// argument name the confirmation does not confirm. The name decides only
// what is confirmed, never what is inspected: a value written with an
// escape is decoded only by the document's own grammar, so it is read here,
// while without one the text stands in the value as it is and the main pass
// reads it there. A value that does not parse is read by the lexer alone.
func escapedDocument(key, value string) *graphqlDocument {
	if !escapedValue(value) {
		return nil
	}
	literals, ok := parseGraphQL(value)
	if ok {
		return &graphqlDocument{key: key, literals: literals}
	}
	literals = escapedLiterals(value, nil)
	if len(literals) == 0 {
		return nil
	}
	return &graphqlDocument{key: key, literals: literals}
}

// escapedValue reports whether a value holds a backslash and a brace: the
// shortest test for a value that may hide text behind an escape, since an
// executable document always carries a brace.
func escapedValue(value string) bool {
	return strings.Contains(value, `\`) && strings.Contains(value, "{")
}

// escapedValueLiterals reads the escaped literals of a value the document
// parser refused, when it holds a backslash and a brace.
func escapedValueLiterals(value string) []string {
	if !escapedValue(value) {
		return nil
	}
	return escapedLiterals(value, nil)
}

// collectEscapedDocument adds the document an escaped value under a name
// the confirmation does not confirm holds to the inspection view; a name
// with several values contributes each value's literals.
func collectEscapedDocument(documents map[string]*graphqlDocument, key, value string) {
	document := escapedDocument(key, value)
	if document == nil {
		return
	}
	if prior := documents[key]; prior != nil {
		document.literals = append(prior.literals, document.literals...)
	}
	documents[key] = document
}

// graphqlArgumentDocuments reads one argument name's values: the document
// holding the literals of each value that parsed, whether every value parsed
// under a name the collection holds literally (a confirmed document), and
// whether any value was read for inspection at all — a value the parser
// refuses still has the literals it wrote with an escape read by the lexer
// alone, so a value is never left unread because it is invalid or large.
func graphqlArgumentDocuments(keyed collection.Keyed, key string) (document *graphqlDocument, valid, parsed bool) {
	document = &graphqlDocument{key: key}
	literal := keyed.Get(key)
	matches := keyed.FindString(key)
	valid = len(literal) > 0 && len(literal) == len(matches)
	for _, matchValue := range matches {
		value := matchValue.Value()
		literals, ok := parseGraphQL(value)
		if !ok {
			valid = false
			if escaped := escapedValueLiterals(value); len(escaped) > 0 {
				parsed = true
				document.literals = append(document.literals, escaped...)
			}
			continue
		}
		parsed = true
		document.literals = append(document.literals, literals...)
	}
	return document, valid, parsed
}

// graphqlArgument reports whether a matched variable is a confirmed document.
func graphqlArgument(documents map[string]*graphqlDocument, data types.MatchData) bool {
	name := data.Variable().Name()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return false
	}
	return documents[data.Key()] != nil
}

// parseGraphQL parses an executable document (operations and fragments) and
// returns its string literals, decoded. ok is false for anything that is not
// a complete, valid document within the bounds.
func parseGraphQL(source string) (literals []string, ok bool) {
	if len(source) > graphqlMaxBytes || !utf8.ValidString(source) {
		return nil, false
	}
	p := &graphqlParser{src: source}
	p.next()
	if p.kind == gqlEOF {
		return nil, false
	}
	for p.kind != gqlEOF && p.err == nil {
		p.definition()
	}
	if p.err != nil {
		return nil, false
	}
	return p.literals, true
}

type gqlKind int

const (
	gqlEOF gqlKind = iota
	gqlPunct
	gqlName
	gqlNumber
	gqlString
)

type graphqlParser struct {
	src      string
	pos      int
	kind     gqlKind
	text     string // punctuator, name or number text; decoded string value
	tokens   int
	depth    int
	literals []string
	err      error
}

type gqlError struct{}

func (gqlError) Error() string { return "invalid GraphQL document" }

func (p *graphqlParser) fail() {
	if p.err == nil {
		p.err = gqlError{}
	}
	p.kind, p.text = gqlEOF, ""
}

// next lexes one token, skipping whitespace, commas, the BOM and comments.
func (p *graphqlParser) next() {
	if p.err != nil {
		return
	}
	p.tokens++
	if p.tokens > graphqlMaxTokens {
		p.fail()
		return
	}
	for p.pos < len(p.src) {
		switch c := p.src[p.pos]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			p.pos++
		case c == '#':
			for p.pos < len(p.src) && p.src[p.pos] != '\n' && p.src[p.pos] != '\r' {
				p.pos++
			}
		case strings.HasPrefix(p.src[p.pos:], "\uFEFF"):
			p.pos += len("\uFEFF")
		default:
			p.lex()
			return
		}
	}
	p.kind, p.text = gqlEOF, ""
}

func (p *graphqlParser) lex() {
	start := p.pos
	c := p.src[p.pos]
	switch {
	case strings.HasPrefix(p.src[p.pos:], "..."):
		p.pos += 3
		p.kind, p.text = gqlPunct, "..."
	case strings.IndexByte("!$&()[]{}:=@|", c) >= 0:
		p.pos++
		p.kind, p.text = gqlPunct, string(c)
	case c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		for p.pos < len(p.src) && gqlNameByte(p.src[p.pos]) {
			p.pos++
		}
		p.kind, p.text = gqlName, p.src[start:p.pos]
	case c == '-' || c >= '0' && c <= '9':
		p.number()
	case strings.HasPrefix(p.src[p.pos:], `"""`):
		p.blockString()
	case c == '"':
		p.stringValue()
	default:
		p.fail()
	}
}

func gqlNameByte(c byte) bool {
	return c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func (p *graphqlParser) digits() int {
	n := 0
	for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
		p.pos++
		n++
	}
	return n
}

func (p *graphqlParser) number() {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
	}
	if p.pos < len(p.src) && p.src[p.pos] == '0' {
		p.pos++
	} else if p.digits() == 0 {
		p.fail()
		return
	}
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		if p.digits() == 0 {
			p.fail()
			return
		}
	}
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.digits() == 0 {
			p.fail()
			return
		}
	}
	// A number may not run into a name or another number part.
	if p.pos < len(p.src) && (gqlNameByte(p.src[p.pos]) || p.src[p.pos] == '.') {
		p.fail()
		return
	}
	p.kind, p.text = gqlNumber, p.src[start:p.pos]
}

func (p *graphqlParser) stringValue() {
	p.pos++ // opening quote
	var out strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			p.kind, p.text = gqlString, out.String()
			return
		case c == '\n' || c == '\r':
			p.fail()
			return
		case c == '\\':
			if p.pos+1 >= len(p.src) {
				p.fail()
				return
			}
			escape := p.src[p.pos+1]
			p.pos += 2
			switch escape {
			case '"', '\\', '/':
				out.WriteByte(escape)
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'u':
				r, ok := p.unicodeEscape()
				if !ok {
					p.fail()
					return
				}
				out.WriteRune(r)
			default:
				p.fail()
				return
			}
		default:
			out.WriteByte(c)
			p.pos++
		}
	}
	p.fail()
}

// unicodeEscape reads XXXX or {X…} after \u; surrogate pairs are joined.
func (p *graphqlParser) unicodeEscape() (rune, bool) {
	read := func() (rune, bool) {
		if strings.HasPrefix(p.src[p.pos:], "{") {
			r, next, ok := bracedHexEscape(p.src, p.pos, nil)
			if ok {
				p.pos = next
			}
			return r, ok
		}
		if p.pos+4 > len(p.src) {
			return 0, false
		}
		v, e := strconv.ParseUint(p.src[p.pos:p.pos+4], 16, 32)
		p.pos += 4
		return rune(v), e == nil //nolint:gosec // G115: four hex digits read here are at most 0xFFFF and fit in a rune
	}
	r, ok := read()
	if !ok {
		return 0, false
	}
	if r >= 0xD800 && r < 0xDC00 && strings.HasPrefix(p.src[p.pos:], `\u`) {
		p.pos += 2
		low, ok := read()
		if !ok || low < 0xDC00 || low >= 0xE000 {
			return 0, false
		}
		return (r-0xD800)<<10 + (low - 0xDC00) + 0x10000, true
	}
	return r, true
}

func (p *graphqlParser) blockString() {
	p.pos += 3
	var out strings.Builder
	for p.pos < len(p.src) {
		switch {
		case strings.HasPrefix(p.src[p.pos:], `\"""`):
			out.WriteString(`"""`)
			p.pos += 4
		case strings.HasPrefix(p.src[p.pos:], `"""`):
			p.pos += 3
			p.kind, p.text = gqlString, out.String()
			return
		default:
			out.WriteByte(p.src[p.pos])
			p.pos++
		}
	}
	p.fail()
}

// is reports whether the current token is the given punctuator or name.
func (p *graphqlParser) is(kind gqlKind, text string) bool {
	return p.err == nil && p.kind == kind && p.text == text
}

func (p *graphqlParser) expect(kind gqlKind, text string) {
	if !p.is(kind, text) {
		p.fail()
		return
	}
	p.next()
}

func (p *graphqlParser) name() string {
	if p.err != nil || p.kind != gqlName {
		p.fail()
		return ""
	}
	text := p.text
	p.next()
	return text
}

func (p *graphqlParser) enter() bool {
	p.depth++
	if p.depth > graphqlMaxDepth {
		p.fail()
		return false
	}
	return true
}

func (p *graphqlParser) leave() { p.depth-- }

func (p *graphqlParser) definition() {
	switch {
	case p.is(gqlPunct, "{"):
		p.selectionSet()
	case p.is(gqlName, "query"), p.is(gqlName, "mutation"), p.is(gqlName, "subscription"):
		p.next()
		if p.kind == gqlName {
			p.next()
		}
		if p.is(gqlPunct, "(") {
			p.variableDefinitions()
		}
		p.directives()
		p.selectionSet()
	case p.is(gqlName, "fragment"):
		p.next()
		if p.is(gqlName, "on") {
			p.fail()
			return
		}
		p.name()
		p.expect(gqlName, "on")
		p.name()
		p.directives()
		p.selectionSet()
	default:
		p.fail()
	}
}

func (p *graphqlParser) variableDefinitions() {
	p.expect(gqlPunct, "(")
	if p.is(gqlPunct, ")") {
		p.fail()
		return
	}
	for p.err == nil && !p.is(gqlPunct, ")") {
		p.expect(gqlPunct, "$")
		p.name()
		p.expect(gqlPunct, ":")
		p.typeReference()
		if p.is(gqlPunct, "=") {
			p.next()
			p.value()
		}
		p.directives()
	}
	p.expect(gqlPunct, ")")
}

func (p *graphqlParser) typeReference() {
	if !p.enter() {
		return
	}
	defer p.leave()
	if p.is(gqlPunct, "[") {
		p.next()
		p.typeReference()
		p.expect(gqlPunct, "]")
	} else {
		p.name()
	}
	if p.is(gqlPunct, "!") {
		p.next()
	}
}

func (p *graphqlParser) directives() {
	for p.is(gqlPunct, "@") {
		p.next()
		p.name()
		if p.is(gqlPunct, "(") {
			p.arguments()
		}
	}
}

func (p *graphqlParser) arguments() {
	p.expect(gqlPunct, "(")
	if p.is(gqlPunct, ")") {
		p.fail()
		return
	}
	for p.err == nil && !p.is(gqlPunct, ")") {
		p.name()
		p.expect(gqlPunct, ":")
		p.value()
	}
	p.expect(gqlPunct, ")")
}

func (p *graphqlParser) selectionSet() {
	if !p.enter() {
		return
	}
	defer p.leave()
	p.expect(gqlPunct, "{")
	if p.is(gqlPunct, "}") {
		p.fail()
		return
	}
	for p.err == nil && !p.is(gqlPunct, "}") {
		p.selection()
	}
	p.expect(gqlPunct, "}")
}

func (p *graphqlParser) selection() {
	if p.is(gqlPunct, "...") {
		p.next()
		switch {
		case p.is(gqlName, "on"):
			p.next()
			p.name()
			p.directives()
			p.selectionSet()
		case p.err == nil && p.kind == gqlName:
			p.next()
			p.directives()
		default:
			p.directives()
			p.selectionSet()
		}
		return
	}
	p.name()
	if p.is(gqlPunct, ":") {
		p.next()
		p.name()
	}
	if p.is(gqlPunct, "(") {
		p.arguments()
	}
	p.directives()
	if p.is(gqlPunct, "{") {
		p.selectionSet()
	}
}

func (p *graphqlParser) value() {
	if !p.enter() {
		return
	}
	defer p.leave()
	switch {
	case p.err != nil:
	case p.is(gqlPunct, "$"):
		p.next()
		p.name()
	case p.kind == gqlNumber:
		p.next()
	case p.kind == gqlString:
		if len(p.literals) >= graphqlMaxLiterals {
			p.fail()
			return
		}
		p.literals = append(p.literals, p.text)
		p.next()
	case p.kind == gqlName:
		p.next() // true, false, null or an enum value
	case p.is(gqlPunct, "["):
		p.next()
		for p.err == nil && !p.is(gqlPunct, "]") {
			p.value()
		}
		p.expect(gqlPunct, "]")
	case p.is(gqlPunct, "{"):
		p.next()
		for p.err == nil && !p.is(gqlPunct, "}") {
			p.name()
			p.expect(gqlPunct, ":")
			p.value()
		}
		p.expect(gqlPunct, "}")
	default:
		p.fail()
	}
}

// GraphQL structural confirmation options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeGraphQLOptions(o *managedSignatureOptions) error {
	if o.GraphQLConfirmation == "" {
		o.GraphQLConfirmation = "on"
	}
	if o.GraphQLConfirmation != "on" && o.GraphQLConfirmation != "off" {
		return refused("GraphQL confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures." + "graphql_confirmation", Received: o.GraphQLConfirmation, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return nil
}

func init() { registerOptionNormaliser(normalizeGraphQLOptions) }
