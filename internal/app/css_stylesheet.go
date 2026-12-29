package app

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Theme custom CSS stylesheets with @import (issue #569), part of prose
// confirmation. CRS 941170 reads the @import rule of a font or theme
// stylesheet as an attribute injection, so a theme editor save whose whole
// field is a plain stylesheet was refused.
//
// The weight of 941170 on a request argument is not counted when every value
// is a plain CSS stylesheet with a harmless font or theme import:
//
//   - the value is valid UTF-8 without control characters other than CSS
//     whitespace (space, tab, line feed, carriage return and form feed), is
//     at most cssStylesheetMaxBytes long, and holds no backslash, so no CSS
//     escape can spell a keyword;
//   - every comment is closed, every string is closed on its line, every
//     brace, parenthesis and bracket balances, and nesting never exceeds
//     cssStylesheetMaxDepth; a comment never joins two parts of one word;
//   - every at-keyword starts an identifier of letters, digits and hyphens,
//     and at least one at-keyword is import;
//   - the target of every @import is a quoted string or a url() token whose
//     URL is relative (same-origin) or an absolute http or https URL naming
//     a host the application declared for the field (issue #769): a theme-css
//     field declaration's import_hosts. Every other origin, any other scheme,
//     an authority without a scheme and a host the check cannot read exactly
//     keep the weight;
//   - the same host rule covers every other url() token in the stylesheet —
//     background, font, cursor, list-style, border-image and content images,
//     filters and masks all load through url() — and every string inside an
//     image function (image() and image-set()), because the browser resolves
//     those strings as image URLs too: a target or member that is not
//     relative, or that names a host the application did not declare, keeps
//     the weight;
//   - no form of the value holds an HTML tag, a javascript:, vbscript: or
//     data: URL, or the legacy active-CSS forms expression(, behavior: or
//     -moz-binding, checked on the value as written and on the value CRS
//     decodes it to, each with comments and blanks removed.
//
// A stylesheet of this shape has no HTML context, can load no script URL or
// inline data, uses no legacy active-CSS form, and can direct the browser to
// no origin the application did not configure. Anything outside the grammar,
// an unbalanced or unterminated part, a second value that is not a stylesheet,
// or a hit on another rule keeps its weight.

const (
	// cssImportRule is CRS's rule for attribute injection forms such as
	// @import.
	cssImportRule = 941170
	// cssStylesheetMaxBytes bounds the values considered, over all values of
	// one argument.
	cssStylesheetMaxBytes = 64 << 10
	// cssStylesheetMaxDepth bounds nested braces, parentheses and brackets.
	cssStylesheetMaxDepth = 32
)

// cssForbidden are the forms that make a stylesheet active or give it an HTML
// context. They are matched case-insensitively on the text as written and on
// the text with comments and blanks removed.
var cssForbidden = [...]string{"<", "\\", "javascript:", "vbscript:", "data:", "expression(", "behavior:", "-moz-binding"}

// stylesheetArguments remembers, per request, whether all raw values of an
// argument are plain stylesheets, so a repeated parameter is parsed once.
type stylesheetArguments map[proseVerdict]bool

// cssStylesheetClaimed reports whether all values of the matched argument are
// plain CSS stylesheets and rule 941170 may leave its weight out on data.
// The memo covers the raw values only; the value the rule matched is checked
// on every match because a repeated parameter has a different value each time.
// The hosts a remote import may name come from the application's theme-css
// declarations for the argument, so they are read once per call.
func (w *waiverContext) cssStylesheetClaimed(state plugintypes.TransactionState, data types.MatchData) bool {
	argument := proseVerdict{rule: cssImportRule, name: data.Variable().Name(), key: data.Key()}
	hosts := stylesheetImportHosts(state, w.modes.declarations, data)
	verdict, known := w.stylesheets[argument]
	if !known {
		verdict = onlyStylesheets(argumentValues(state, data), hosts)
		w.stylesheets[argument] = verdict
	}
	return verdict && isStylesheet(data.Value(), hosts)
}

// onlyStylesheets reports whether there is at least one value and every value
// is a plain CSS stylesheet.
func onlyStylesheets(values []string, hosts map[string]bool) bool {
	total := 0
	for _, value := range values {
		total += len(value)
		if total > cssStylesheetMaxBytes || !isStylesheet(value, hosts) {
			return false
		}
	}
	return len(values) > 0
}

// isStylesheet reports whether a value is a plain CSS stylesheet whose only
// active-looking part could be a font or theme @import, and whose every
// import target is relative or names a declared host.
func isStylesheet(value string, hosts map[string]bool) bool {
	if len(value) == 0 || len(value) > cssStylesheetMaxBytes || !utf8.ValidString(value) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] == 0x7f || value[i] < 0x20 && !cssSpaceByte(value[i]) {
			return false
		}
	}
	if cssHasForbidden(asciiLower(value)) {
		return false
	}
	compact, ok := scanStylesheet(value, hosts)
	if !ok {
		return false
	}
	return !cssHasForbidden(compact)
}

// cssHasForbidden reports whether a lower-case text holds one of the forms
// that make a stylesheet active or give it an HTML context.
func cssHasForbidden(value string) bool {
	for _, form := range cssForbidden {
		if strings.Contains(value, form) {
			return true
		}
	}
	return false
}

func cssSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func cssWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c >= 0x80
}

func cssPlainByte(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return true
	}
	switch c {
	case ':', ';', ',', '.', '>', '+', '~', '*', '#', '%', '&', '!', '|', '^', '$', '=', '?', '/', '_', '-', '(', ')', '[', ']', '{', '}':
		return true
	}
	return false
}

func cssCommentStart(c, next byte) bool {
	return c == '/' && next == '*'
}

func cssQuote(c byte) bool {
	return c == '\'' || c == '"'
}

func cssOpenDelim(c byte) bool {
	return c == '{' || c == '(' || c == '['
}

func cssCloseDelim(c byte) bool {
	return c == '}' || c == ')' || c == ']'
}

func cssPair(open, close byte) bool {
	return open == '(' && close == ')' || open == '[' && close == ']' || open == '{' && close == '}'
}

func cssAtStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-' || c >= 0x80
}

func asciiLowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// stylesheetScan walks one value: it keeps the delimiter stack, the at-keyword
// import flag and the compact text used for the forbidden-form check.
type stylesheetScan struct {
	value     string
	stack     []byte
	compact   []byte
	hasImport bool
	// hosts are the origins a remote load may name; nil when the
	// application declared none.
	hosts map[string]bool
	// importOpen is set while the next token completes the target of an
	// @import; remote records a load that did not pass.
	importOpen bool
	remote     bool
	// fnStack names the function each open parenthesis on stack belongs to,
	// so strings inside image functions can be classified as loads. It holds
	// one entry per stack entry.
	fnStack []string
}

// cssImageFunctions are the CSS functions whose string members the browser
// resolves as image URLs.
var cssImageFunctions = map[string]bool{"image": true, "image-set": true, "-webkit-image": true, "-webkit-image-set": true}

// scanStylesheet checks the CSS shapes and returns the lower-case text with
// comments and blanks removed, for the forbidden-form check.
func scanStylesheet(value string, hosts map[string]bool) (string, bool) {
	s := stylesheetScan{value: value, hosts: hosts}
	for i := 0; i < len(value); {
		next, ok := s.step(i)
		if !ok {
			return "", false
		}
		i = next
	}
	if len(s.stack) != 0 || !s.hasImport || s.importOpen || s.remote {
		return "", false
	}
	return string(s.compact), true
}

func (s *stylesheetScan) step(i int) (int, bool) {
	c := s.value[i]
	switch {
	case i+1 < len(s.value) && cssCommentStart(c, s.value[i+1]):
		return s.comment(i)
	case cssQuote(c):
		return s.quoted(i, c)
	case c == '@':
		return s.atKeyword(i)
	case cssOpenDelim(c):
		return s.open(i, c)
	case cssCloseDelim(c):
		return s.close(i, c)
	case cssSpaceByte(c):
		return i + 1, true
	case s.importOpen:
		return s.importTarget(i)
	case cssURLTokenStart(s.value, i):
		return s.urlTokenAt(i)
	default:
		return s.plain(i)
	}
}

// importTarget reads the target of one @import: a url() token, classified by
// the shared url-token path. The quoted-string form has gone through quoted.
// Any other token keeps the rule's weight.
func (s *stylesheetScan) importTarget(i int) (int, bool) {
	if !cssURLTokenStart(s.value, i) {
		return 0, false
	}
	return s.urlTokenAt(i)
}

// cssURLTokenStart reports whether a url() token begins at i: the letters
// url immediately followed by the opening parenthesis, at a word boundary,
// so an identifier that merely ends in url is not a load. It reads bytes
// only: the scanner asks at every plain byte.
func cssURLTokenStart(value string, i int) bool {
	if i+3 >= len(value) || value[i+3] != '(' {
		return false
	}
	if asciiLowerByte(value[i]) != 'u' || asciiLowerByte(value[i+1]) != 'r' || asciiLowerByte(value[i+2]) != 'l' {
		return false
	}
	return i == 0 || !cssWordByte(value[i-1])
}

// urlTokenAt reads one url() token from its first letter.
func (s *stylesheetScan) urlTokenAt(i int) (int, bool) {
	return s.urlToken(i + 3)
}

// urlToken reads a url() token from its opening parenthesis: it opens the
// delimiter, skips blanks, reads the quoted or unquoted target, and classifies
// the target against the declared hosts — every origin-bearing load a
// stylesheet can direct the browser to goes through a url() token or a
// string inside an image function — before closing the delimiter.
func (s *stylesheetScan) urlToken(open int) (int, bool) {
	if len(s.stack) >= cssStylesheetMaxDepth {
		return 0, false
	}
	s.stack = append(s.stack, '(')
	s.fnStack = append(s.fnStack, "url")
	s.compact = append(s.compact, '(')
	k := open + 1
	for k < len(s.value) && cssSpaceByte(s.value[k]) {
		k++
	}
	if k >= len(s.value) {
		return 0, false
	}
	var target string
	var next int
	var ok bool
	if cssQuote(s.value[k]) {
		target, next, ok = s.quotedTarget(k, s.value[k])
		if !ok {
			return 0, false
		}
	} else if target, next, ok = s.unquotedTarget(k); !ok {
		return 0, false
	}
	if !cssLoadTarget(target, s.hosts) {
		s.remote = true
	}
	s.importOpen = false
	for next < len(s.value) && cssSpaceByte(s.value[next]) {
		next++
	}
	if next >= len(s.value) || s.value[next] != ')' {
		return 0, false
	}
	return s.close(next, ')')
}

// quotedTarget reads one quoted url() target, writing it to the compact text
// like quoted does, and returns its content for classification.
func (s *stylesheetScan) quotedTarget(i int, quote byte) (string, int, bool) {
	j := i + 1
	for ; j < len(s.value) && s.value[j] != quote; j++ {
		if s.value[j] < 0x20 || s.value[j] == 0x7f {
			return "", 0, false
		}
	}
	if j >= len(s.value) {
		return "", 0, false
	}
	for k := i; k <= j; k++ {
		if !cssSpaceByte(s.value[k]) {
			s.compact = append(s.compact, asciiLowerByte(s.value[k]))
		}
	}
	return s.value[i+1 : j], j + 1, true
}

// unquotedTarget writes one unquoted url() target to the compact text and
// returns it with the position after it; false on a byte the grammar refuses.
func (s *stylesheetScan) unquotedTarget(k int) (string, int, bool) {
	start := k
	for k < len(s.value) && !cssSpaceByte(s.value[k]) && s.value[k] != ')' {
		if s.value[k] < 0x80 && !cssPlainByte(s.value[k]) {
			return "", 0, false
		}
		s.compact = append(s.compact, asciiLowerByte(s.value[k]))
		k++
	}
	return s.value[start:k], k, true
}

func (s *stylesheetScan) comment(i int) (int, bool) {
	end := strings.Index(s.value[i+2:], "*/")
	if end < 0 {
		return 0, false
	}
	after := i + 2 + end + 2
	if i > 0 && after < len(s.value) && cssWordByte(s.value[i-1]) && cssWordByte(s.value[after]) {
		return 0, false
	}
	return after, true
}

func (s *stylesheetScan) quoted(i int, quote byte) (int, bool) {
	j := i + 1
	for ; j < len(s.value) && s.value[j] != quote; j++ {
		if s.value[j] < 0x20 || s.value[j] == 0x7f {
			return 0, false
		}
	}
	if j >= len(s.value) {
		return 0, false
	}
	if s.importOpen {
		s.importOpen = false
		if !cssLoadTarget(s.value[i+1:j], s.hosts) {
			s.remote = true
		}
	} else if s.insideImageFunction() && !cssLoadTarget(s.value[i+1:j], s.hosts) {
		// A string inside an image function is an image URL the browser
		// resolves, like a url() target.
		s.remote = true
	}
	for k := i; k <= j; k++ {
		if !cssSpaceByte(s.value[k]) {
			s.compact = append(s.compact, asciiLowerByte(s.value[k]))
		}
	}
	return j + 1, true
}

// insideImageFunction reports whether the string being read sits directly
// inside an image function's parentheses, whose string members the browser
// resolves as image URLs.
func (s *stylesheetScan) insideImageFunction() bool {
	return len(s.stack) > 0 && s.stack[len(s.stack)-1] == '(' && cssImageFunctions[s.fnStack[len(s.fnStack)-1]]
}

func (s *stylesheetScan) atKeyword(i int) (int, bool) {
	j := i + 1
	for j < len(s.value) && cssWordByte(s.value[j]) {
		j++
	}
	if j == i+1 || !cssAtStart(s.value[i+1]) {
		return 0, false
	}
	name := asciiLower(s.value[i+1 : j])
	s.importOpen = name == "import"
	if s.importOpen {
		s.hasImport = true
	}
	s.compact = append(s.compact, '@')
	s.compact = append(s.compact, name...)
	return j, true
}

// cssFunctionWord returns the identifier the next open parenthesis follows:
// the trailing run of word bytes at the end of the compact text.
func cssFunctionWord(compact []byte) string {
	start := len(compact)
	for start > 0 && cssWordByte(compact[start-1]) {
		start--
	}
	return string(compact[start:])
}

func (s *stylesheetScan) open(i int, c byte) (int, bool) {
	if len(s.stack) >= cssStylesheetMaxDepth {
		return 0, false
	}
	s.stack = append(s.stack, c)
	if c == '(' {
		s.fnStack = append(s.fnStack, cssFunctionWord(s.compact))
	} else {
		s.fnStack = append(s.fnStack, "")
	}
	s.compact = append(s.compact, c)
	return i + 1, true
}

func (s *stylesheetScan) close(i int, c byte) (int, bool) {
	if len(s.stack) == 0 || !cssPair(s.stack[len(s.stack)-1], c) {
		return 0, false
	}
	s.stack = s.stack[:len(s.stack)-1]
	s.fnStack = s.fnStack[:len(s.fnStack)-1]
	s.compact = append(s.compact, c)
	return i + 1, true
}

func (s *stylesheetScan) plain(i int) (int, bool) {
	c := s.value[i]
	if cssSpaceByte(c) {
		return i + 1, true
	}
	if c < 0x80 {
		if !cssPlainByte(c) {
			return 0, false
		}
		s.compact = append(s.compact, asciiLowerByte(c))
		return i + 1, true
	}
	r, size := utf8.DecodeRuneInString(s.value[i:])
	if r == utf8.RuneError || unicode.IsControl(r) {
		return 0, false
	}
	s.compact = append(s.compact, asciiLower(s.value[i:i+size])...)
	return i + size, true
}

// cssLoadTarget reports whether one load target — the target of a url()
// token or @import, or a string inside an image function — may leave the
// rule's weight out: a relative URL loads same-origin, and an absolute http
// or https URL only a host the application declared for the field. Everything
// else: another scheme, an authority without a scheme, an empty target -
// keeps the weight.
func cssLoadTarget(target string, hosts map[string]bool) bool {
	target = strings.TrimFunc(target, cssSpaceRune)
	if target == "" {
		return false
	}
	if strings.HasPrefix(target, "//") {
		return cssImportHost(target[2:], hosts)
	}
	cut := strings.IndexAny(target, ":/?#")
	if cut < 0 || target[cut] != ':' || !cssSchemeName(target[:cut]) {
		return true
	}
	return cssAbsoluteLoadTarget(target[:cut], target[cut+1:], hosts)
}

// cssAbsoluteLoadTarget reports whether an absolute load URL with a scheme
// names a host the application declared. Only http and https can load a
// stylesheet; the special schemes read any number of slashes as the
// authority.
func cssAbsoluteLoadTarget(scheme, rest string, hosts map[string]bool) bool {
	if asciiLower(scheme) != "http" && asciiLower(scheme) != "https" {
		return false
	}
	return cssImportHost(strings.TrimLeft(rest, "/"), hosts)
}

// cssSpaceRune reports whether a rune is CSS whitespace, for TrimFunc.
func cssSpaceRune(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f'
}

// cssSchemeName reports whether a byte run can begin a URL scheme: a letter
// followed by scheme bytes.
func cssSchemeName(name string) bool {
	if len(name) == 0 || !cssSchemeFirst(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		if !cssSchemeByte(name[i]) {
			return false
		}
	}
	return true
}

// cssSchemeFirst reports whether a byte can start a URL scheme.
func cssSchemeFirst(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// cssSchemeByte reports whether a byte can appear in a URL scheme after its
// first letter.
func cssSchemeByte(c byte) bool {
	return cssSchemeFirst(c) || c >= '0' && c <= '9' || c == '+' || c == '.' || c == '-'
}

// cssImportHost reports whether an import URL's authority names a host the
// application declared. The authority ends at the first path, query or
// fragment delimiter; userinfo is stripped at the last at-sign inside it.
// Anything the check cannot read exactly: userinfo, a percent escape, an
// IPv6 literal, an empty host, an over-long one: fails closed. A port is read
// and dropped: the host decides.
func cssImportHost(authority string, hosts map[string]bool) bool {
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	host, ok := cssHostOf(asciiLower(authority))
	if !ok {
		return false
	}
	return hosts[host]
}

// cssHostOf reads the host name of one authority: at most 253 bytes, a
// numeric port dropped, and only bytes a host name can carry. An empty host,
// a non-numeric port or any other byte fails closed.
func cssHostOf(authority string) (string, bool) {
	if authority == "" || len(authority) > 253 {
		return "", false
	}
	host := authority
	if colon := strings.IndexByte(authority, ':'); colon >= 0 {
		host = authority[:colon]
		if !cssDigits(authority[colon+1:]) {
			return "", false
		}
	}
	for i := 0; i < len(host); i++ {
		if !cssHostByte(host[i]) {
			return "", false
		}
	}
	return host, true
}

// cssHostByte reports whether a byte can appear in a host name this check
// can read exactly: percent escapes, IPv6 brackets and at-signs cannot. The
// declaration host validation shares the grammar.
func cssHostByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-'
}

// cssDigits reports whether a byte run is only ASCII digits.
func cssDigits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

// stylesheetImportHosts returns the hosts the theme-css declarations of this
// application allow a remote @import of the matched argument to name: every
// placement the argument name is carried in must be covered by a declaration
// of that content type, and a host must be allowed at each of them. nil when
// there is none, so a remote import keeps its weight.
func stylesheetImportHosts(state plugintypes.TransactionState, waivers declarationWaivers, data types.MatchData) map[string]bool {
	if waivers.empty() || !argumentVariable(data.Variable().Name()) {
		return nil
	}
	key := data.Key()
	places := argumentPlaces(state, key)
	if places == 0 {
		return nil
	}
	var allowed map[string]bool
	for _, place := range [...]argumentPlace{queryPlace, formPlace, jsonPlace} {
		if places&place == 0 {
			continue
		}
		hosts := placeImportHosts(waivers, key, place, places)
		if hosts == nil {
			return nil
		}
		if allowed == nil {
			allowed = hosts
			continue
		}
		allowed = keepSharedHosts(allowed, hosts)
	}
	return allowed
}

// argumentVariable reports whether a matched variable is a request argument
// a declaration can name.
func argumentVariable(name string) bool {
	return name == "ARGS" || name == "ARGS_GET" || name == "ARGS_POST"
}

// placeImportHosts returns the theme-css import hosts that cover one
// placement of the argument name, or nil when the placement carries no
// declaration of that content type.
func placeImportHosts(waivers declarationWaivers, key string, place, places argumentPlace) map[string]bool {
	switch place {
	case queryPlace:
		return themeCSSImportHosts(waivers.query[key])
	case formPlace:
		return themeCSSImportHosts(waivers.form[key])
	case jsonPlace:
		if places&(queryPlace|formPlace) != 0 {
			return nil
		}
		return themeCSSImportHosts(waivers.json[strings.TrimPrefix(key, jsonPrefix)])
	}
	return nil
}

// keepSharedHosts removes the hosts of allowed that others does not allow.
func keepSharedHosts(allowed, others map[string]bool) map[string]bool {
	for host := range allowed {
		if !others[host] {
			delete(allowed, host)
		}
	}
	return allowed
}

// themeCSSImportHosts returns the import hosts of the theme-css declarations
// in one list, or nil when the list holds none: a placement no declaration of
// that content type covers keeps the weight of a remote import.
func themeCSSImportHosts(declarations []fieldDeclaration) map[string]bool {
	var hosts map[string]bool
	for _, declaration := range declarations {
		if declaration.ContentType != themeCSSContentType {
			continue
		}
		if hosts == nil {
			hosts = map[string]bool{}
		}
		for _, host := range declaration.ImportHosts {
			hosts[host] = true
		}
	}
	return hosts
}
