package app

import "strings"

// javaClassCastException reports whether the exception class is the JDK's
// ClassCastException.
func (c javaMessageClass) classCast() bool {
	return javaSimpleClassName(string(c)) == "classcastexception"
}

// javaStripCastExplanation removes the module and loader explanation that the
// JVM writes at the end of a ClassCastException message, and reports whether
// the message may continue through the other checks. A bracketed remainder
// that does not have one of the fixed JVM forms refuses the report. A module
// name, module version or loader class name that holds a listed name that
// contains a dot, also inside a longer identifier, also refuses it; a whole
// loader class name that is one of the JDK's own class loaders is accepted.
func javaStripCastExplanation(names javaClassIndex, class javaMessageClass, message string) (string, bool) {
	if !class.classCast() {
		return message, true
	}
	first, second, end, ok := javaCastPrefix(message)
	if !ok {
		return message, true
	}
	rest := strings.TrimRight(message[end:], " \t")
	if rest == "" {
		return message[:end], true
	}
	if rest[0] != ' ' && rest[0] != '\t' {
		return "", false
	}
	inner, ok := javaParenthesized(strings.TrimLeft(rest, " \t"))
	if !ok || strings.ContainsAny(inner, "()") || !javaCastExplanationMatches(names, inner, first, second) {
		return "", false
	}
	return message[:end], true
}

// javaParenthesized returns the content of a text that is one parenthesized
// group.
func javaParenthesized(text string) (string, bool) {
	if len(text) < 2 || text[0] != '(' || text[len(text)-1] != ')' {
		return "", false
	}
	return text[1 : len(text)-1], true
}

// javaCastPrefix parses the fixed beginning of a JVM ClassCastException
// message, "class A cannot be cast to class B", and returns both classes and
// the end offset.
func javaCastPrefix(message string) (string, string, int, bool) {
	const open = "class "
	if !strings.HasPrefix(message, open) {
		return "", "", 0, false
	}
	first, pos, ok := javaExplanationType(message, len(open))
	if !ok || !strings.HasPrefix(message[pos:], " cannot be cast to class ") {
		return "", "", 0, false
	}
	pos += len(" cannot be cast to class ")
	second, pos, ok := javaExplanationType(message, pos)
	if !ok {
		return "", "", 0, false
	}
	return first, second, pos, true
}

// javaCastExplanationMatches reports whether text is one of the module and
// loader explanations the JVM writes after a ClassCastException, with the two
// cast classes at the fixed class positions in either order, and no module or
// loader name that as a whole is on the rule's list.
func javaCastExplanationMatches(names javaClassIndex, text, first, second string) bool {
	scan := &javaExplanationScan{text: text, names: names}
	x, ok := scan.typeName()
	if !ok {
		return false
	}
	if scan.take(" and ") {
		return javaJointExplanation(scan, x, first, second)
	}
	if !scan.take(" is in ") {
		return false
	}
	return javaSplitExplanation(scan, x, first, second)
}

// javaJointExplanation parses the joint "A and B are in ..." form from after
// the first class name.
func javaJointExplanation(scan *javaExplanationScan, x, first, second string) bool {
	y, ok := scan.typeName()
	if !ok {
		return false
	}
	if !scan.take(" are in ") || !scan.modulePart() || scan.pos != len(scan.text) {
		return false
	}
	return javaCastClassesMatch(first, second, x, y)
}

// javaSplitExplanation parses the two-clause "A is in ...; B is in ..." form
// from after the first " is in ".
func javaSplitExplanation(scan *javaExplanationScan, x, first, second string) bool {
	if !scan.modulePart() || !scan.take("; ") {
		return false
	}
	y, ok := scan.typeName()
	if !ok {
		return false
	}
	if !scan.take(" is in ") || !scan.modulePart() || scan.pos != len(scan.text) {
		return false
	}
	return javaCastClassesMatch(first, second, x, y)
}

// javaCastClassesMatch reports whether two explanation classes are the two
// cast classes in any order.
func javaCastClassesMatch(first, second, x, y string) bool {
	return x == first && y == second || x == second && y == first
}

// javaExplanationScan reads the fixed pieces of a JVM explanation. names is
// the rule's list, compared with whole module and loader names.
type javaExplanationScan struct {
	text  string
	pos   int
	names javaClassIndex
}

// take consumes prefix when it stands at the current position.
func (s *javaExplanationScan) take(prefix string) bool {
	if !strings.HasPrefix(s.text[s.pos:], prefix) {
		return false
	}
	s.pos += len(prefix)
	return true
}

// peek returns the byte at the current position, or zero at the end.
func (s *javaExplanationScan) peek() byte {
	if s.pos >= len(s.text) {
		return 0
	}
	return s.text[s.pos]
}

// typeName parses a dotted Java class name or an array descriptor and returns
// it.
func (s *javaExplanationScan) typeName() (string, bool) {
	start := s.pos
	if s.peek() == '[' {
		return s.arrayType(start)
	}
	if !s.dottedName() {
		return "", false
	}
	return s.text[start:s.pos], true
}

// arrayType parses an array descriptor such as "[B" or "[Ljava.lang.String;".
func (s *javaExplanationScan) arrayType(start int) (string, bool) {
	for s.peek() == '[' {
		s.pos++
	}
	if s.peek() == 'L' {
		s.pos++
		if !s.dottedName() || !s.take(";") {
			return "", false
		}
		return s.text[start:s.pos], true
	}
	next := s.peek()
	if next == 0 || !strings.ContainsRune("ZBCSIJFD", rune(next)) {
		return "", false
	}
	s.pos++
	return s.text[start:s.pos], true
}

// dottedName parses one or more Java identifiers joined by dots.
func (s *javaExplanationScan) dottedName() bool {
	if !s.identifier() {
		return false
	}
	for s.peek() == '.' {
		s.pos++
		if !s.identifier() {
			return false
		}
	}
	return true
}

// identifier parses one Java identifier.
func (s *javaExplanationScan) identifier() bool {
	c := s.peek()
	if c == 0 || isDigitByte(c) || !isJavaIdentifierByte(c) {
		return false
	}
	s.pos++
	for isJavaIdentifierByte(s.peek()) {
		s.pos++
	}
	return true
}

// modulePart parses a named or unnamed module and its class loader.
func (s *javaExplanationScan) modulePart() bool {
	if s.take("module ") {
		if !s.moduleName() {
			return false
		}
		return s.take(" of loader ") && s.loader()
	}
	if s.take("unnamed module of loader ") {
		return s.loader()
	}
	return false
}

// moduleName parses a module name with its optional version. A module name
// that as a whole is one of the listed names is refused, and so are a module
// name and a version part that hold a listed name that contains a dot, also
// inside a longer identifier.
func (s *javaExplanationScan) moduleName() bool {
	moduleStart := s.pos
	if !s.dottedName() {
		return false
	}
	module := asciiLower(s.text[moduleStart:s.pos])
	if s.names.exact(module) || s.names.containsClassName(module) {
		return false
	}
	if s.peek() != '@' {
		return true
	}
	s.pos++
	versionStart := s.pos
	for isJavaVersionByte(s.peek()) {
		s.pos++
	}
	if s.pos == versionStart {
		return false
	}
	version := asciiLower(s.text[versionStart:s.pos])
	return !s.names.holdsWholeName(version) && !s.names.containsClassName(version)
}

// loader parses a built-in loader name or a class loader class with a hash.
// A loader class name, plain or as an array descriptor, that holds a listed
// name that contains a dot, also inside a longer identifier, is refused,
// except for the JDK's own class loaders, which are accepted whole.
func (s *javaExplanationScan) loader() bool {
	for _, fixed := range [...]string{"'app'", "'bootstrap'", "'platform'"} {
		if s.take(fixed) {
			return true
		}
	}
	start := s.pos
	if _, ok := s.typeName(); !ok {
		return false
	}
	if s.loaderNameListed(asciiLower(s.text[start:s.pos])) {
		return false
	}
	for s.peek() == ' ' || s.peek() == '\t' {
		s.pos++
	}
	if !s.take("@") {
		return false
	}
	return s.hash()
}

// javaJDKLoaderClasses are the JDK's own class-loader class names that a real
// JVM names as the defining loader of a class and whose spelling carries a
// listed name inside. The loader position accepts them whole.
var javaJDKLoaderClasses = map[string]bool{
	"java.net.urlclassloader": true,
}

// loaderNameListed reports whether a loader class name, plain or as an array
// descriptor, holds a listed name: a listed name that contains a dot anywhere
// in it, or a listed bare word as the whole name or the whole element name. A
// whole name or element that is one of the JDK's own class loaders is accepted.
func (s *javaExplanationScan) loaderNameListed(name string) bool {
	if javaJDKLoaderClasses[name] {
		return false
	}
	element, isDescriptor := javaArrayElementName(name)
	if isDescriptor && javaJDKLoaderClasses[element] {
		return false
	}
	if s.names.exact(name) || s.names.containsClassName(name) {
		return true
	}
	return isDescriptor && s.names.exact(element)
}

// javaArrayElementName returns the element class name of a lower-case array
// descriptor such as [Ljava.lang.String;.
func javaArrayElementName(name string) (string, bool) {
	if len(name) < 4 || name[0] != '[' || name[len(name)-1] != ';' {
		return "", false
	}
	open := strings.LastIndexByte(name, '[')
	if open+1 >= len(name)-1 || name[open+1] != 'l' {
		return "", false
	}
	return name[open+2 : len(name)-1], true
}

// hash parses a hexadecimal identity hash.
func (s *javaExplanationScan) hash() bool {
	start := s.pos
	for isHexByte(s.peek()) {
		s.pos++
	}
	digits := s.pos - start
	return digits >= 1 && digits <= 16
}

// isJavaVersionByte reports whether a byte can stand in a module version.
func isJavaVersionByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigitByte(c) ||
		c == '.' || c == '_' || c == '-' || c == '+'
}

// isHexByte reports whether a byte is a hexadecimal digit.
func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// javaExplanationType parses a class name at offset from and returns it and
// its end offset.
func javaExplanationType(text string, from int) (string, int, bool) {
	scan := &javaExplanationScan{text: text, pos: from}
	name, ok := scan.typeName()
	return name, scan.pos, ok
}

// javaMessageHasClassBracket reports whether a message has an opening bracket
// directly after a class name. A valid JVM cast explanation is removed before
// this check; any other bracket there keeps the weight.
func javaMessageHasClassBracket(names javaClassIndex, view string) bool {
	for i := 0; i < len(view); i++ {
		if view[i] != '(' && view[i] != '[' && view[i] != '{' {
			continue
		}
		end := i
		for end > 0 && view[end-1] == ' ' {
			end--
		}
		start := javaTokenStart(view, end)
		token := strings.Trim(view[start:end], ".")
		if token != "" && javaLooksLikeClassName(names, token) {
			return true
		}
	}
	return false
}

// javaLooksLikeClassName reports whether a token is a listed class name or a
// dotted package.Class token whose last segment is capitalised. A single
// capitalised word is ordinary prose.
func javaLooksLikeClassName(names javaClassIndex, token string) bool {
	if names.exact(asciiLower(token)) {
		return true
	}
	dot := strings.LastIndexByte(token, '.')
	if dot < 0 {
		return false
	}
	last := token[dot+1:]
	return last != "" && last[0] >= 'A' && last[0] <= 'Z'
}

// exact reports whether a lower-case text is one of the listed names.
func (names javaClassIndex) exact(lower string) bool {
	if len(lower) < javaClassKey {
		return false
	}
	for _, name := range names.byKey[lower[:javaClassKey]] {
		if lower == name {
			return true
		}
	}
	return false
}
