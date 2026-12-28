package app

import (
	"bytes"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Java exception crash reports (issue #492), part of prose confirmation.
// CRS 944130 looks for the class names of its java-classes.data list anywhere
// in an argument. The list names common Java types and exception classes, so a
// crash report such as "java.lang.NullPointerException: ... java.lang.String
// ..." was refused.
//
// The weight of 944130 on a request argument is not counted when every value
// is a Java exception report and every listed class name in it is explained by
// the report, in one of the places a crash report really carries a class name:
//
//   - as the class of the exception line or of a Caused by or Suppressed line,
//     such as java.lang.ClassCastException: or java.io.IOException:, where the
//     listed name is the class itself, ends a real exception class name, or
//     is followed by more than an exception suffix;
//   - as the class of a stack frame, such as java.io.ObjectInputStream in
//     "at java.io.ObjectInputStream.readObject(...)", or as a listed package
//     prefix of that class, such as java.lang.reflect in
//     "at java.base/java.lang.reflect.Method.invoke(...)";
//   - as a bare common value type inside the message, such as java.lang.String
//     or java.lang.Integer in "java.lang.String cannot be cast to
//     java.lang.Integer", not followed by a call, a member access or a bracket,
//     or as a bare lower camel-case word that matches a single entry of the
//     list, such as declaredClass or classLoader, in the same positions;
//   - inside the message of a NullPointerException, as such a common value
//     type with one member and an empty argument list, in quotes and after
//     "invoke", such as "Attempt to invoke virtual method 'int
//     java.lang.String.length()'";
//   - inside the fixed module and loader explanation the JVM writes at the end
//     of a ClassCastException message, naming only the two cast classes, with
//     a module name, module version or loader class name that holds a listed
//     name that contains a dot refused, also inside a longer identifier, and
//     a whole loader class name that is one of the JDK's own class loaders
//     accepted.
//
// An exception suffix explains nothing by itself: a listed class name with
// Exception, Error or Throwable appended keeps its weight everywhere, except
// where the resulting class is a real Java exception class of its own. A
// listed class name used as a payload rather than a crash-report position, one
// in a serialized stream, one in a member chain that names a listed class, and
// one beside an execution token keep their weight too.
//
// A message that holds code keeps the full weight. The check is by structure,
// not by a list of words: a method call or invocation chain, a constructor call
// ("new X("), an assignment, a string joined by "+", an expression or template
// opener, an import statement, a reflective access (a class literal, a method
// reference, "?.", "!.", "!!" before a type, "@type" as a key, a member access
// on a quoted literal) or a bracket directly after a class name that is not the
// fixed cast explanation refuses the report for the whole value. Spacing that
// Java and the expression languages allow
// around "(", "[" and ".", after "new" and "T", does not change the
// comparison; full-width forms, the HTML entity forms of the dollar sign and
// an invisible character inside an opener are compared as the characters they
// stand for.
//
// Anything else keeps its weight: an attack value beside a crash report, a
// listed class name in another field of the same form or JSON body, and a
// value that names Runtime, getRuntime, exec or ProcessBuilder as a whole
// identifier. Values are bounded by javaExceptionMaxBytes over all values of
// the argument.

const (
	// javaClassRule is CRS's rule for the names of Java classes.
	javaClassRule = 944130
	// javaClassList is the rule's list of Java class names.
	javaClassList = "@owasp_crs/java-classes.data"
	// javaExceptionMaxBytes bounds all values of an argument considered here.
	javaExceptionMaxBytes = 16 << 10
	// javaClassKey is the length of the beginning by which list names are found.
	javaClassKey = 3
)

var (
	// javaExceptionHead matches one Java exception line: a dotted class name
	// ending in Exception, Error or Throwable, a colon and a non-empty message.
	// The first group is the exception class, the second its message.
	javaExceptionHead = regexp.MustCompile(`^(?:Exception in thread "[^"\r\n]{1,64}"[ \t]+)?((?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$][A-Za-z0-9_$]*(?:Exception|Error|Throwable)):[ \t]*(\S.*)$`)
	// javaCausedBy matches a nested exception line in a stack trace.
	javaCausedBy = regexp.MustCompile(`^[ \t]*(?:Caused by|Suppressed):[ \t]*((?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$][A-Za-z0-9_$]*(?:Exception|Error|Throwable)):[ \t]*(\S.*)$`)
	// javaFrame matches one stack frame line, with an optional Java module.
	// The first group is the frame's class, the second the source location.
	// javaFrameLocation checks the location forms a real trace carries.
	javaFrame = regexp.MustCompile(`^[ \t]+at[ \t]+(?:[a-z][A-Za-z0-9_$]*(?:\.[a-z][A-Za-z0-9_$]*)*/)?([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)\.[A-Za-z_$<][A-Za-z0-9_$<>]*\(([^()\r\n]{0,200})\)$`)
	// javaMore matches the trailing frame count of a stack trace.
	javaMore = regexp.MustCompile(`^[ \t]*\.\.\.[ \t]+[0-9]{1,6}[ \t]+more$`)
	// javaImport matches an import statement in an exception message.
	javaImport = regexp.MustCompile(`(?:^|[^a-z0-9_$])import[ \t]+[a-z0-9_$.]+(?:[ \t]+[a-z0-9_$.]+)*[ \t]*;`)
)

// javaMessageOpeners are the expression and template openers, and their closed
// forms, that end the exception when they occur in a message. They are matched
// against the message with every space removed, so spacing between their
// characters does not hide them.
var javaMessageOpeners = [...]string{
	"${", "#{", "%{", "@{", "$[", "#[", "%[", "@[",
	"*{", "~{", "{{", "{%", "<%", "[[", "[(", "[=", "$!{", "<#", "<@", "#set", "<jsp:",
	"}}", "%}", "%>", "]]", ")]", "=]", "#>", "@>", "}*", "}~", "}!$", "</jsp:",
}

// javaURLSchemes are the URL schemes that directly before a class name mark a
// lookup rather than a crash report.
var javaURLSchemes = [...]string{"ldap:", "ldaps:", "rmi:", "jndi:", "iiop:", "iiops:", "corbaname:"}

// javaRealSuffixExceptions are the listed class names whose exception-suffixed
// form is itself a real Java exception class, so the suffix explains the class
// name. Only java.net.SocketException fits in the bundled list.
var javaRealSuffixExceptions = map[string]bool{
	"java.net.socketexception": true,
}

// javaSafeMessageTypes are listed class names that exception messages use for
// values and types. A bare name is explained inside a message. Other listed
// names, such as javax.script.ScriptEngineManager, always count outside an
// exception class.
var javaSafeMessageTypes = [...]string{
	"java.lang.class",
	"java.lang.enum",
	"java.lang.integer",
	"java.lang.number",
	"java.lang.object",
	"java.lang.string",
}

// javaClassIndex holds the names of the rule's list by their first bytes, so
// that a text is searched once and not once for each name. bare holds the
// single-segment entries starting in lower case with an upper-case letter
// later, which an exception message may use as an ordinary word; pkg holds the
// all-lower-case entries that name a Java package.
type javaClassIndex struct {
	byKey map[string][]string
	bare  map[string]bool
	pkg   map[string]bool
}

// empty reports whether the index holds no names.
func (names javaClassIndex) empty() bool {
	return len(names.byKey) == 0
}

// listedJavaClasses returns the entries of 944130's list in lower case, read as
// the engine reads them. An empty list confirms nothing, and so does one with
// a name too short for the index.
func listedJavaClasses(files signatureFS) javaClassIndex {
	source := files[javaClassList]
	javaClasses.Lock()
	defer javaClasses.Unlock()
	if javaClasses.names.byKey != nil && bytes.Equal(javaClasses.source, source) {
		return javaClasses.names
	}
	names := javaClassIndex{byKey: map[string][]string{}, bare: map[string]bool{}, pkg: map[string]bool{}}
	for line := range strings.Lines(string(source)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		lower := asciiLower(line)
		if len(lower) < javaClassKey {
			names = javaClassIndex{}
			break
		}
		names.byKey[lower[:javaClassKey]] = append(names.byKey[lower[:javaClassKey]], lower)
		if javaBareCamelEntry(line) {
			names.bare[lower] = true
		}
		if lower == line {
			names.pkg[lower] = true
		}
	}
	javaClasses.source, javaClasses.names = source, names
	return names
}

// javaBareCamelEntry reports whether a listed name is a bare lower camel-case
// word such as classLoader or declaredClass.
func javaBareCamelEntry(name string) bool {
	if name == "" || name[0] < 'a' || name[0] > 'z' || strings.ContainsRune(name, '.') {
		return false
	}
	for i := 1; i < len(name); i++ {
		if name[i] >= 'A' && name[i] <= 'Z' {
			return true
		}
	}
	return false
}

// javaClasses keeps the list parsed last. Policies nearly always share one
// rule set.
var javaClasses struct {
	sync.Mutex
	source []byte
	names  javaClassIndex
}

// javaArguments remembers, per request, whether an argument holds only Java
// exception reports, so repeating a parameter cannot multiply the work.
type javaArguments map[proseVerdict]bool

// waiveJavaException removes the weight of one matched value of 944130 when
// its argument holds only Java exception reports, and reports whether it did.
func (w *waiverContext) waiveJavaException(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.prose || id != javaClassRule {
		return false
	}
	argument := proseVerdict{rule: id, name: data.Variable().Name(), key: data.Key()}
	verdict, known := w.javaExceptions[argument]
	if !known {
		names := listedJavaClasses(w.modes.files)
		if data.Variable().Name() == "REQUEST_BODY" {
			verdict = onlyJavaBody(names, data.Value())
		} else {
			verdict = onlyJavaExceptions(names, argumentValues(state, data))
		}
		w.javaExceptions[argument] = verdict
	}
	if verdict {
		w.removed += weight
		w.prose.add(id)
	}
	return verdict
}

// onlyJavaExceptions reports whether there is at least one value, every value
// is a Java exception report, and every listed class name in it is explained
// by the report.
func onlyJavaExceptions(names javaClassIndex, values []string) bool {
	if names.empty() || len(values) == 0 {
		return false
	}
	total := 0
	for _, value := range values {
		total += len(value)
		if total > javaExceptionMaxBytes || !javaExceptionReport(names, value) {
			return false
		}
	}
	return true
}

// onlyJavaBody reports whether the raw request body of a match of 944130 is a
// Java exception report, or a form body whose field values are Java exception
// reports or ordinary metadata. Rule 944130 also reads REQUEST_BODY, where a
// form value still carries its percent encoding and field name.
func onlyJavaBody(names javaClassIndex, raw string) bool {
	if len(raw) > javaExceptionMaxBytes {
		return false
	}
	if onlyJavaExceptions(names, []string{raw}) {
		return true
	}
	if raw == "" || !strings.Contains(raw, "=") {
		return false
	}
	for _, pair := range strings.Split(raw, "&") {
		if !javaFormPair(names, pair) {
			return false
		}
	}
	return true
}

// javaFormPair reports whether one field of a form body is safe: its name is
// an ordinary field name, and its value is an exception report or metadata.
func javaFormPair(names javaClassIndex, pair string) bool {
	name, value, ok := strings.Cut(pair, "=")
	if !ok {
		return false
	}
	key, e := url.QueryUnescape(name)
	if e != nil || !javaFormName(key) || javaAttackToken(asciiLower(key)) || names.contains(asciiLower(key)) {
		return false
	}
	decoded, e := url.QueryUnescape(value)
	return e == nil && javaFormValue(names, decoded)
}

// javaFormValue reports whether a form field value of a crash-report body is
// either a Java exception report or ordinary metadata with no listed class
// name, no code, no execution token and no control character.
func javaFormValue(names javaClassIndex, value string) bool {
	if onlyJavaExceptions(names, []string{value}) {
		return true
	}
	if len(value) > javaExceptionMaxBytes || !utf8.ValidString(value) {
		return false
	}
	value = strings.ReplaceAll(value, "\r\n", "\n")
	if strings.ContainsRune(value, '\r') || javaControl(value) {
		return false
	}
	lower := asciiLower(value)
	view := javaCodeView(value)
	viewLower := asciiLower(view)
	if javaAttackToken(lower) || names.contains(lower) ||
		javaAttackToken(viewLower) || names.contains(viewLower) {
		return false
	}
	return !javaCodeHasCode(names, view, viewLower, javaSquashView(value), "")
}

// javaFormName reports whether text can be a form field name.
func javaFormName(text string) bool {
	if text == "" || len(text) > 128 {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !isJavaIdentifierByte(c) && c != '.' && c != '-' && c != '[' && c != ']' {
			return false
		}
	}
	return true
}

// contains reports whether a lower-case text holds one of the listed names.
func (names javaClassIndex) contains(lower string) bool {
	for i := 0; i+javaClassKey <= len(lower); i++ {
		for _, name := range names.byKey[lower[i:i+javaClassKey]] {
			if strings.HasPrefix(lower[i:], name) {
				return true
			}
		}
	}
	return false
}

// containsClassName reports whether a lower-case text holds a listed name
// that contains a dot, also inside a longer identifier. Single-word entries
// of the list are covered by the whole-name rules alone.
func (names javaClassIndex) containsClassName(lower string) bool {
	for i := 0; i+javaClassKey <= len(lower); i++ {
		for _, name := range names.byKey[lower[i:i+javaClassKey]] {
			if strings.ContainsRune(name, '.') && strings.HasPrefix(lower[i:], name) {
				return true
			}
		}
	}
	return false
}

// holdsWholeName reports whether a lower-case text holds a listed name that
// is not part of a longer identifier.
func (names javaClassIndex) holdsWholeName(lower string) bool {
	for i := 0; i+javaClassKey <= len(lower); i++ {
		for _, name := range names.byKey[lower[i:i+javaClassKey]] {
			if !strings.HasPrefix(lower[i:], name) {
				continue
			}
			end := i + len(name)
			if (i == 0 || !isJavaIdentifierByte(lower[i-1])) &&
				(end == len(lower) || !isJavaIdentifierByte(lower[end])) {
				return true
			}
		}
	}
	return false
}

// javaExceptionReport reports whether a value is a Java exception line with
// its message, optionally followed by nested exception lines and stack frames,
// with no control character, no execution token, no code in a message, and
// every listed class name in a place a crash report explains.
func javaExceptionReport(names javaClassIndex, value string) bool {
	text, ok := javaReportText(value)
	if !ok {
		return false
	}
	lines := strings.Split(strings.Trim(text, " \t\n"), "\n")
	if len(lines) == 0 {
		return false
	}
	head := javaExceptionHead.FindStringSubmatchIndex(lines[0])
	if head == nil || !javaHeaderLineAllowed(names, lines[0], head) {
		return false
	}
	return javaTraceLinesAllowed(names, lines[1:])
}

// javaReportText normalizes a value and reports whether it is within bounds,
// valid UTF-8, free of control characters and execution tokens.
func javaReportText(value string) (string, bool) {
	if value == "" || len(value) > javaExceptionMaxBytes || !utf8.ValidString(value) {
		return "", false
	}
	value = strings.ReplaceAll(value, "\r\n", "\n")
	if strings.ContainsRune(value, '\r') || javaControl(value) || javaAttackToken(asciiLower(value)) {
		return "", false
	}
	return value, true
}

// javaTraceLinesAllowed reports whether every line after the exception line is
// an explained nested exception, stack frame or frame count.
func javaTraceLinesAllowed(names javaClassIndex, lines []string) bool {
	for _, line := range lines {
		if !javaTraceLineAllowed(names, line) {
			return false
		}
	}
	return true
}

// javaHeaderLineAllowed reports whether an exception or Caused by line is
// explained: its class names a real exception, its message holds no code, and
// every listed class name in the message is a common value type in a place a
// message carries one.
func javaHeaderLineAllowed(names javaClassIndex, line string, match []int) bool {
	class := asciiLower(line[match[2]:match[3]])
	lower := asciiLower(line)
	if !javaListedAllowed(names, lower, func(start, end int) bool {
		if start >= match[2] && end <= match[3] {
			return javaHeaderClassAllowed(class, start-match[2], end-match[2])
		}
		return start >= match[4] && end <= match[5]
	}) {
		return false
	}
	message, ok := javaStripCastExplanation(names, javaMessageClass(class), line[match[4]:match[5]])
	if !ok {
		return false
	}
	view := javaCodeView(message)
	low := asciiLower(view)
	if javaMessageHasClassBracket(names, view) ||
		javaCodeHasCode(names, view, low, javaSquashView(message), javaMessageClass(class)) {
		return false
	}
	return javaListedAllowed(names, low, func(start, end int) bool {
		return javaMessageTokenAllowed(names, javaMessageClass(class), low, start, end)
	})
}

// javaHeaderClassAllowed reports whether a listed class name that sits in the
// class of an exception line is explained there. A listed name that reaches the
// end of the class is the class itself or the end of a real exception class
// name. A listed name followed by nothing but an exception suffix explains
// nothing by that suffix, unless the whole class is a real Java exception
// class whose name begins that way.
func javaHeaderClassAllowed(class string, _ int, end int) bool {
	if end >= len(class) {
		return true
	}
	if !javaExceptionSuffix(class[end:]) {
		return true
	}
	return javaRealSuffixExceptions[class]
}

// javaExceptionSuffix reports whether text is only an exception suffix.
func javaExceptionSuffix(text string) bool {
	return text == "exception" || text == "error" || text == "throwable"
}

// javaSimpleClassName returns the part of a lowercase class name after its
// last dot.
func javaSimpleClassName(class string) string {
	if dot := strings.LastIndexByte(class, '.'); dot >= 0 {
		return class[dot+1:]
	}
	return class
}

// javaTraceLineAllowed reports whether a line that follows an exception line
// is explained: a Caused by line as above, a stack frame whose listed class
// name is its own class, or a trailing frame count with no listed name.
func javaTraceLineAllowed(names javaClassIndex, line string) bool {
	if caused := javaCausedBy.FindStringSubmatchIndex(line); caused != nil {
		return javaHeaderLineAllowed(names, line, caused)
	}
	if frame := javaFrame.FindStringSubmatchIndex(line); frame != nil {
		lower := asciiLower(line)
		start, end := frame[2], frame[3]
		if !javaFrameLocation(lower[start:end], lower[frame[4]:frame[5]]) {
			return false
		}
		return javaListedAllowed(names, lower, func(from, to int) bool {
			if from < start || to > end {
				return false
			}
			if from > start && lower[from-1] != '.' {
				return false
			}
			if to == end {
				return true
			}
			return lower[to] == '.' && names.pkg[lower[from:to]]
		})
	}
	if javaMore.MatchString(line) {
		return javaListedAllowed(names, asciiLower(line), func(_, _ int) bool { return false })
	}
	return false
}

// javaFrameLocation reports whether a frame's parenthesized part is a source
// location a real stack trace carries and matches the frame class's simple
// name: Name.java:line or Name.java where the name matches, or Native Method
// or Unknown Source. An argument list or a made-up location is not a frame.
func javaFrameLocation(class, location string) bool {
	if location == "native method" || location == "unknown source" {
		return true
	}
	base, ok := javaSourceFile(location)
	if !ok {
		return false
	}
	simple := class
	if dot := strings.LastIndexByte(simple, '.'); dot >= 0 {
		simple = simple[dot+1:]
	}
	if base == simple {
		return true
	}
	nested, _, has := strings.Cut(simple, "$")
	return has && nested != "" && base == nested
}

// javaSourceFile returns the source file's base name from a frame location
// "Name.java" or "Name.java:line".
func javaSourceFile(location string) (string, bool) {
	file, line, hasLine := strings.Cut(location, ":")
	if hasLine && !javaLineNumber(line) {
		return "", false
	}
	base, ok := strings.CutSuffix(file, ".java")
	if !ok || !javaSimpleName(base) {
		return "", false
	}
	return base, true
}

// javaLineNumber reports whether text is a useful source line number.
func javaLineNumber(line string) bool {
	if len(line) == 0 || len(line) > 6 {
		return false
	}
	for i := 0; i < len(line); i++ {
		if line[i] < '0' || line[i] > '9' {
			return false
		}
	}
	return true
}

// javaSimpleName reports whether text can be the name before ".java" of a
// source file.
func javaSimpleName(text string) bool {
	for i := 0; i < len(text); i++ {
		if !isJavaIdentifierByte(text[i]) {
			return false
		}
	}
	return text != ""
}

// javaListedAllowed reports whether every listed class name in a lower-case
// line is accepted by the predicate for its span.
func javaListedAllowed(names javaClassIndex, lower string, allow func(start, end int) bool) bool {
	for i := 0; i+javaClassKey <= len(lower); i++ {
		for _, name := range names.byKey[lower[i:i+javaClassKey]] {
			if strings.HasPrefix(lower[i:], name) && !allow(i, i+len(name)) {
				return false
			}
		}
	}
	return true
}

// javaMessageTokenAllowed reports whether a listed class name in an exception
// message is explained there: it is one of the common value types, bare, and
// not followed by a call, a member access or a bracket; a bare entry of the
// list spelled in both cases is an ordinary word in the same positions; or,
// inside the message of a NullPointerException, a common value type carries
// one member and an empty argument list, in quotes and after "invoke". A
// listed name in the rest of the token keeps its weight.
func javaMessageTokenAllowed(names javaClassIndex, class javaMessageClass, low string, start, end int) bool {
	tokenStart, tokenEnd := javaTokenSpan(low, start, end)
	token := low[tokenStart:tokenEnd]
	if names.bare[token] {
		return javaBareTypeFollow(low, tokenEnd)
	}
	safe, chain, ok := javaSafeTokenSplit(token)
	if !ok {
		return false
	}
	if names.contains(token[len(safe):]) {
		return false
	}
	if chain == "" {
		return javaBareTypeFollow(low, tokenEnd)
	}
	return class.nullPointer() && javaNPEChainToken(low, tokenStart, tokenEnd, chain)
}

// javaSafeTokenSplit reports whether a lower-case dotted token begins with one
// of the common value types, and returns that type and the rest of the token.
func javaSafeTokenSplit(token string) (string, string, bool) {
	for _, safe := range javaSafeMessageTypes {
		if token == safe {
			return safe, "", true
		}
		if strings.HasPrefix(token, safe+".") {
			return safe, token[len(safe)+1:], true
		}
	}
	return "", "", false
}

// javaSafeMessageType reports whether a lower-case token is exactly one of the
// common value types, without a member chain.
func javaSafeMessageType(token string) bool {
	for _, safe := range javaSafeMessageTypes {
		if token == safe {
			return true
		}
	}
	return false
}

// javaBareTypeFollow reports whether what follows a bare common value type is
// allowed: not a call, a member access or a bracket.
func javaBareTypeFollow(low string, end int) bool {
	if end >= len(low) {
		return true
	}
	switch low[end] {
	case '(', '[', '.':
		return false
	}
	if (low[end] == '?' || low[end] == '!') && end+1 < len(low) && low[end+1] == '.' {
		return false
	}
	return true
}

// javaNPEChainToken reports whether a member chain on a common value type is
// the quoted empty invocation of a NullPointerException message: a single
// member name, an empty argument list, in quotes and after "invoke", and not
// ending in a reflective access.
func javaNPEChainToken(low string, tokenStart, tokenEnd int, chain string) bool {
	if strings.ContainsRune(chain, '.') || !javaMethodChain(chain) || javaForbiddenChainEnd(chain) {
		return false
	}
	if !strings.HasPrefix(low[tokenEnd:], "()") {
		return false
	}
	after := tokenEnd + 2
	if after < len(low) && strings.ContainsRune(".([", rune(low[after])) {
		return false
	}
	if !javaInsideQuotes(low, tokenStart, after) {
		return false
	}
	return javaWordBefore(low, tokenStart, "invoke")
}

// javaForbiddenChainEnd reports whether a chain member is a reflective access
// that always keeps the weight.
func javaForbiddenChainEnd(member string) bool {
	switch member {
	case "getclass", "class", "forname", "valueof":
		return true
	}
	return false
}

// javaInsideQuotes reports whether text[start:end] sits inside a quoted
// literal.
func javaInsideQuotes(text string, start, end int) bool {
	open := -1
	for i := start - 1; i >= 0; i-- {
		if text[i] == '\'' || text[i] == '"' {
			open = i
			break
		}
	}
	if open < 0 {
		return false
	}
	quote := text[open]
	for i := start; i < end; i++ {
		if text[i] == quote {
			return false
		}
	}
	for i := end; i < len(text); i++ {
		if text[i] == quote {
			return true
		}
	}
	return false
}

// javaWordBefore reports whether a whole word stands before end in lower-case
// text.
func javaWordBefore(low string, end int, word string) bool {
	for i := 0; i+len(word) <= end; i++ {
		if low[i:i+len(word)] != word {
			continue
		}
		if i > 0 && isJavaIdentifierByte(low[i-1]) {
			continue
		}
		after := i + len(word)
		if after < len(low) && isJavaIdentifierByte(low[after]) {
			continue
		}
		return true
	}
	return false
}

// javaTokenSpan returns the dotted token around a span, without a leading or
// trailing sentence dot.
func javaTokenSpan(lower string, start, end int) (int, int) {
	left := start
	for left > 0 && isJavaTokenByte(lower[left-1]) {
		left--
	}
	right := end
	for right < len(lower) && isJavaTokenByte(lower[right]) {
		right++
	}
	for left < start && lower[left] == '.' {
		left++
	}
	for right > end && lower[right-1] == '.' {
		right--
	}
	return left, right
}

// javaCodeView returns the normalized case-preserving message used by the
// structural checks. Full-width ASCII forms become ASCII, the HTML entity forms
// of the dollar sign become "$", invisible characters are dropped, and runs of
// spaces, tabs and Unicode spaces around "(", "[" and "." are removed. Every
// other whitespace run becomes one space, as after "new" and "T".
func javaCodeView(message string) string {
	runes := javaCleanRunes(message)
	out := make([]rune, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if !javaSpaceRune(r) {
			out = append(out, r)
			continue
		}
		j := i
		for j < len(runes) && javaSpaceRune(runes[j]) {
			j++
		}
		var prev, next rune
		if len(out) > 0 {
			prev = out[len(out)-1]
		}
		if j < len(runes) {
			next = runes[j]
		}
		if !javaTightSpace(prev, next) && (len(out) == 0 || out[len(out)-1] != ' ') {
			out = append(out, ' ')
		}
		i = j - 1
	}
	return string(out)
}

// javaSquashView returns the cleaned message in lower case with every space
// removed, used only for opener and closer shapes whose characters may be
// separated by spaces.
func javaSquashView(message string) string {
	runes := javaCleanRunes(message)
	out := make([]rune, 0, len(runes))
	for _, r := range runes {
		if !javaSpaceRune(r) {
			out = append(out, asciiLowerRune(r))
		}
	}
	return string(out)
}

// javaCleanRunes narrows full-width ASCII forms, decodes the HTML entity forms
// of the dollar sign, drops invisible characters and keeps case.
func javaCleanRunes(message string) []rune {
	decoded := javaDecodeDollar(message)
	runes := make([]rune, 0, len(decoded))
	for _, r := range decoded {
		r = narrowRune(r)
		if javaInvisibleRune(r) {
			continue
		}
		runes = append(runes, r)
	}
	return runes
}

// javaTightSpace reports whether whitespace between prev and next is removed
// for the comparison.
func javaTightSpace(prev, next rune) bool {
	return next == '(' || next == '[' || next == '.' || prev == '(' || prev == '[' || prev == '.'
}

// javaSpaceRune reports whether a rune is a space or separator.
func javaSpaceRune(r rune) bool {
	return unicode.IsSpace(r)
}

// asciiLowerRune lower-cases an ASCII letter.
func asciiLowerRune(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + 'a' - 'A'
	}
	return r
}

// javaInvisibleRune reports whether a rune is an invisible formatting
// character that can split an opener without showing.
func javaInvisibleRune(r rune) bool {
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	switch r {
	case '\u034f', '\u115f', '\u1160', '\u17b4', '\u17b5', '\u180b', '\u180c', '\u180d',
		'\u3164', '\uffa0':
		return true
	}
	return r >= '\ufe00' && r <= '\ufe0f'
}

// javaDecodeDollar replaces the HTML entity forms of the dollar sign with "$".
func javaDecodeDollar(text string) string {
	if !strings.Contains(text, "&") {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		if text[i] == '&' {
			if n, ok := javaDollarEntity(text[i:]); ok {
				b.WriteByte('$')
				i += n
				continue
			}
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// javaDollarEntity reports whether s begins with an HTML entity for "$" and
// returns its length.
func javaDollarEntity(s string) (int, bool) {
	const named = "&dollar;"
	if len(s) >= len(named) && strings.EqualFold(s[:len(named)], named) {
		return len(named), true
	}
	return javaNumericDollar(s)
}

// javaNumericDollar reports whether s begins with a numeric HTML entity for
// "$" and returns its length.
func javaNumericDollar(s string) (int, bool) {
	if len(s) < 4 || s[0] != '&' || s[1] != '#' {
		return 0, false
	}
	j := 2
	base := 10
	if s[j] == 'x' || s[j] == 'X' {
		base = 16
		j++
	}
	end, value := javaEntityNumber(s, j, base)
	if end == j || end >= len(s) || s[end] != ';' || value != 36 {
		return 0, false
	}
	return end + 1, true
}

// javaEntityNumber reads up to eight digits of an entity from index from in
// the given base and returns the end index and value.
func javaEntityNumber(s string, from, base int) (int, int) {
	j, value := from, 0
	for j < len(s) && j-from < 8 {
		d := javaDigitValue(s[j])
		if d < 0 || d >= base {
			break
		}
		value = value*base + d
		j++
	}
	return j, value
}

// javaDigitValue returns the numeric value of a hexadecimal digit, or -1.
func javaDigitValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// javaMessageClass is the lower-case class of an exception line. A message
// may hold a quoted invocation only in a NullPointerException.
type javaMessageClass string

// nullPointer reports whether the exception class is a NullPointerException.
func (c javaMessageClass) nullPointer() bool {
	return javaSimpleClassName(string(c)) == "nullpointerexception"
}

// javaCodeHasCode reports whether a message holds code by its structure. The
// view keeps case; low is the same text in lower case.
func javaCodeHasCode(names javaClassIndex, view, low, squash string, class javaMessageClass) bool {
	if javaMessageHasSyntaxCode(low, squash) || javaMessageHasStatementCode(view, low) {
		return true
	}
	return javaMessageHasCall(view, low, class) || javaMessageHasURLScheme(low, names)
}

// javaMessageHasSyntaxCode reports whether a message holds an opener, a plus
// with content on both sides, a method reference, an assignment, a class
// literal or a member access on a quoted literal.
func javaMessageHasSyntaxCode(low, squash string) bool {
	return javaMessageHasOpener(squash) || javaMessageHasPlus(low) || strings.Contains(low, "::") ||
		javaMessageHasAssignment(low) || javaMessageHasClassLiteral(low) || javaMessageHasQuoteMember(low)
}

// javaMessageHasStatementCode reports whether a message holds a constructor
// call, an import statement, a null-safe or non-null access, a double bang
// before a type, or "@type" as a key.
func javaMessageHasStatementCode(view, low string) bool {
	return javaNewCall(view) || javaMessageHasImport(low) || javaMessageHasSafeNav(view) ||
		javaMessageHasBang(low) || javaMessageHasAtType(low)
}

// javaMessageHasOpener reports whether a message holds an expression or
// template opener or closer, including with spaces between its characters.
func javaMessageHasOpener(squash string) bool {
	for _, opener := range javaMessageOpeners {
		if strings.Contains(squash, opener) {
			return true
		}
	}
	return false
}

// javaMessageHasPlus reports whether a message has a "+" with something on
// both sides.
func javaMessageHasPlus(low string) bool {
	first := 0
	for first < len(low) && low[first] == ' ' {
		first++
	}
	last := len(low) - 1
	for last >= 0 && low[last] == ' ' {
		last--
	}
	for i := 0; i < len(low); i++ {
		if low[i] == '+' && i > first && i < last {
			return true
		}
	}
	return false
}

// javaMessageHasAssignment reports whether a message holds an assignment.
func javaMessageHasAssignment(message string) bool {
	for i := 0; i < len(message); i++ {
		if message[i] == '=' && javaAssignmentByte(message, i) {
			return true
		}
	}
	return false
}

// javaMessageHasClassLiteral reports whether a message holds a class literal
// such as java.lang.String.class.
func javaMessageHasClassLiteral(message string) bool {
	for i := 0; i+1 < len(message); i++ {
		if message[i] == '.' && javaClassLiteral(message, i) {
			return true
		}
	}
	return false
}

// javaMessageHasQuoteMember reports whether a quoted literal is followed by a
// member access or a call.
func javaMessageHasQuoteMember(message string) bool {
	for i := 0; i+2 < len(message); i++ {
		if (message[i] == '\'' || message[i] == '"') && javaQuoteMember(message, i) {
			return true
		}
	}
	return false
}

// javaMessageHasCall reports whether a message holds a method call that is not
// the quoted invocation of a NullPointerException message and is not ordinary
// prosaic parentheses.
func javaMessageHasCall(view, low string, class javaMessageClass) bool {
	for i := 0; i < len(view); i++ {
		if view[i] != '(' || !javaCallStart(view, i) {
			continue
		}
		if javaForbiddenMemberCall(view, low, i) {
			return true
		}
		if class.nullPointer() && javaNPEInvokeCall(view, low, i) {
			continue
		}
		if javaProseParen(view, i) {
			continue
		}
		return true
	}
	return false
}

// javaForbiddenMemberCall reports whether the call at open is a member access
// whose member is getClass, class, forName or valueOf, which always keeps its
// weight whatever its arguments look like.
func javaForbiddenMemberCall(view, low string, open int) bool {
	nameStart := javaIdentifierStart(view, open)
	if nameStart == open || nameStart < 2 || view[nameStart-1] != '.' {
		return false
	}
	return javaForbiddenChainEnd(low[nameStart:open])
}

// javaProseParen reports whether the call at open is an ordinary parenthetical
// remark: its argument list holds only words, digits and spaces with at least
// one space between two parts. A call with code-shaped arguments is not prose.
func javaProseParen(view string, open int) bool {
	close, closed := javaMatchingParen(view, open)
	if !closed {
		return false
	}
	inner := strings.TrimSpace(view[open+1 : close])
	if inner == "" || !strings.ContainsRune(inner, ' ') {
		return false
	}
	for _, r := range inner {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != ' ' && r != '-' {
			return false
		}
	}
	return true
}

// javaNPEInvokeCall reports whether the call at open is the quoted empty
// invocation of a type inside the message of a NullPointerException, as in
// "Attempt to invoke virtual method 'int java.lang.String.length()'". The
// receiver is a common value type or a simple type name, the call has no
// arguments, and a chain that ends in getClass, class, forName or valueOf is
// never accepted.
func javaNPEInvokeCall(view, low string, open int) bool {
	nameStart, ok := javaEmptyCallName(view, open)
	if !ok {
		return false
	}
	if javaForbiddenChainEnd(low[nameStart:open]) || nameStart < 2 || view[nameStart-1] != '.' {
		return false
	}
	tokenStart := javaTokenStart(view, nameStart-1)
	if !javaInvokeReceiver(view[tokenStart : nameStart-1]) {
		return false
	}
	end := open + 2
	if javaCallChainFollows(view, end) || !javaInsideQuotes(low, tokenStart, end) {
		return false
	}
	return javaWordBefore(low, tokenStart, "invoke")
}

// javaEmptyCallName reports whether the call at open has an empty argument
// list and returns the start of its method name.
func javaEmptyCallName(view string, open int) (int, bool) {
	if open+1 >= len(view) || view[open+1] != ')' {
		return 0, false
	}
	nameStart := javaIdentifierStart(view, open)
	return nameStart, nameStart != open
}

// javaCallChainFollows reports whether a call's closing parenthesis is
// followed by another member access, a call or a bracket.
func javaCallChainFollows(view string, end int) bool {
	return end < len(view) && strings.ContainsRune(".([", rune(view[end]))
}

// javaInvokeReceiver reports whether a receiver of the quoted invocation is a
// common value type or a simple type name.
func javaInvokeReceiver(receiver string) bool {
	if receiver == "" {
		return false
	}
	if javaSafeMessageType(asciiLower(receiver)) {
		return true
	}
	if strings.ContainsRune(receiver, '.') || !isUpperByte(receiver[0]) {
		return false
	}
	for i := 1; i < len(receiver); i++ {
		if !isJavaIdentifierByte(receiver[i]) {
			return false
		}
	}
	return true
}

// javaCallStart reports whether a "(" at index i follows a method name or a
// closing bracket. A name that begins with a digit is a number, not a method.
func javaCallStart(message string, i int) bool {
	if i == 0 {
		return false
	}
	prev := message[i-1]
	if prev == ')' || prev == ']' {
		return true
	}
	if !isJavaIdentifierByte(prev) {
		return false
	}
	start := javaIdentifierStart(message, i)
	return start < i && !isDigitByte(message[start])
}

// isDigitByte reports whether a byte is an ASCII digit.
func isDigitByte(c byte) bool {
	return c >= '0' && c <= '9'
}

// javaMatchingParen returns the index of the ")" closing the "(" at open.
func javaMatchingParen(message string, open int) (int, bool) {
	depth := 1
	for j := open + 1; j < len(message); j++ {
		switch message[j] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return j, true
			}
		}
	}
	return 0, false
}

// javaIdentifierStart scans left over identifier bytes from end.
func javaIdentifierStart(text string, end int) int {
	for end > 0 && isJavaIdentifierByte(text[end-1]) {
		end--
	}
	return end
}

// javaTokenStart scans left over dotted Java name bytes from end.
func javaTokenStart(text string, end int) int {
	for end > 0 && isJavaTokenByte(text[end-1]) {
		end--
	}
	return end
}

// isUpperByte reports whether a byte is an upper-case ASCII letter.
func isUpperByte(c byte) bool {
	return c >= 'A' && c <= 'Z'
}

// javaMessageHasImport reports whether a message holds an import statement.
func javaMessageHasImport(low string) bool {
	return javaImport.MatchString(low)
}

// javaMessageHasSafeNav reports whether a message has "?." or "!." after a
// type or a value.
func javaMessageHasSafeNav(view string) bool {
	for i := 1; i+1 < len(view); i++ {
		if (view[i] == '?' || view[i] == '!') && view[i+1] == '.' && javaTypeByteBefore(view, i) {
			return true
		}
	}
	return false
}

// javaTypeByteBefore reports whether a type or value character stands just
// before index i, skipping spaces.
func javaTypeByteBefore(view string, i int) bool {
	for j := i - 1; j >= 0; j-- {
		if view[j] == ' ' {
			continue
		}
		return isJavaIdentifierByte(view[j]) || view[j] == ')' || view[j] == ']'
	}
	return false
}

// javaMessageHasBang reports whether a message has "!!" before a type name.
func javaMessageHasBang(low string) bool {
	for i := 0; i+1 < len(low); i++ {
		if low[i] != '!' || low[i+1] != '!' {
			continue
		}
		j := i + 2
		for j < len(low) && low[j] == ' ' {
			j++
		}
		if j < len(low) && isJavaIdentifierByte(low[j]) {
			return true
		}
	}
	return false
}

// javaMessageHasAtType reports whether a message has "@type" as a key.
func javaMessageHasAtType(low string) bool {
	const key = "@type"
	for i := 0; i+len(key) <= len(low); i++ {
		if low[i:i+len(key)] != key {
			continue
		}
		if i > 0 && isJavaIdentifierByte(low[i-1]) {
			continue
		}
		end := i + len(key)
		if end < len(low) && isJavaIdentifierByte(low[end]) {
			continue
		}
		return true
	}
	return false
}

// javaMessageHasURLScheme reports whether a message has a URL scheme such as
// ldap:, rmi: or jndi: directly before a class name.
func javaMessageHasURLScheme(low string, names javaClassIndex) bool {
	for _, scheme := range javaURLSchemes {
		for from := 0; ; {
			i := strings.Index(low[from:], scheme)
			if i < 0 {
				break
			}
			i += from
			from = i + 1
			if i > 0 && isJavaIdentifierByte(low[i-1]) {
				continue
			}
			if javaSchemeTarget(low[i+len(scheme):], names) {
				return true
			}
		}
	}
	return false
}

// javaSchemeTarget reports whether the text after a URL scheme names a class
// or a URL authority rather than a word.
func javaSchemeTarget(rest string, names javaClassIndex) bool {
	rest = strings.TrimLeft(rest, " ")
	if rest == "" {
		return false
	}
	if strings.HasPrefix(rest, "//") {
		return true
	}
	end := strings.IndexAny(rest, " \t\r\n\"',;()[]{}")
	if end < 0 {
		end = len(rest)
	}
	token := rest[:end]
	return token != "" && (strings.Contains(token, ".") || names.contains(token))
}

// javaNewCall reports whether a message holds a constructor call, "new X(".
func javaNewCall(message string) bool {
	low := asciiLower(message)
	for i := 0; i+3 <= len(low); i++ {
		if !javaNewWord(low, i) {
			continue
		}
		if javaNewTypeCall(message, low, i+3) {
			return true
		}
	}
	return false
}

// javaNewWord reports whether the word "new" stands at index i.
func javaNewWord(lower string, i int) bool {
	if !strings.HasPrefix(lower[i:], "new") {
		return false
	}
	if i > 0 && isJavaIdentifierByte(lower[i-1]) {
		return false
	}
	return i+3 >= len(lower) || !isJavaIdentifierByte(lower[i+3])
}

// javaNewTypeCall reports whether a "new" word is followed by a type name and
// an argument list opener. orig keeps case; lower is the same text in lower
// case.
func javaNewTypeCall(orig, lower string, from int) bool {
	from = javaSkipBlanks(lower, from)
	start := from
	from = javaNameEnd(lower, from)
	name := orig[start:from]
	if name == "" || from >= len(lower) || lower[from] != '(' {
		return false
	}
	return strings.ContainsRune(name, '.') || isUpperByte(name[0])
}

// javaSkipBlanks skips spaces and tabs from i.
func javaSkipBlanks(text string, i int) int {
	for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	return i
}

// javaNameEnd returns the end of a dotted name starting at i.
func javaNameEnd(text string, i int) int {
	for i < len(text) && (isJavaIdentifierByte(text[i]) || text[i] == '.') {
		i++
	}
	return i
}

// javaQuoteMember reports whether a quoted literal at index i is followed by a
// member access or a call.
func javaQuoteMember(message string, i int) bool {
	return i+2 < len(message) && message[i+1] == '.' && isJavaIdentifierByte(message[i+2])
}

// javaAssignmentByte reports whether a "=" at index i is an assignment rather
// than a comparison operator.
func javaAssignmentByte(message string, i int) bool {
	if i+1 < len(message) && message[i+1] == '=' {
		return false
	}
	if i > 0 {
		switch message[i-1] {
		case '=', '!', '<', '>':
			return false
		}
	}
	return true
}

// javaClassLiteral reports whether a "." at index i introduces a class literal
// such as java.lang.String.class.
func javaClassLiteral(message string, i int) bool {
	if i == 0 || !isJavaIdentifierByte(message[i-1]) {
		return false
	}
	rest := message[i+1:]
	if len(rest) < len("class") || !strings.EqualFold(rest[:len("class")], "class") {
		return false
	}
	return len(rest) == len("class") || !isJavaIdentifierByte(rest[len("class")])
}

// javaControl reports whether a value holds a control character other than
// line feed or tab. Carriage returns have already been normalized.
func javaControl(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < 0x20 && c != '\t' && c != '\n') || c == 0x7f {
			return true
		}
	}
	return false
}

// javaAttackToken reports whether a lower-case value holds the identifier
// Runtime, getRuntime, exec or ProcessBuilder as a whole Java identifier.
// RuntimeException and execution do not count as those identifiers.
func javaAttackToken(lower string) bool {
	for i := 0; i < len(lower); {
		if !isJavaIdentifierByte(lower[i]) {
			i++
			continue
		}
		start := i
		for i < len(lower) && isJavaIdentifierByte(lower[i]) {
			i++
		}
		switch lower[start:i] {
		case "runtime", "getruntime", "exec", "processbuilder":
			return true
		}
	}
	return false
}

// javaMethodChain reports whether text is one or more Java identifiers joined
// by dots, as in the "length" of java.lang.String.length.
func javaMethodChain(text string) bool {
	if text == "" {
		return false
	}
	for _, part := range strings.Split(text, ".") {
		if part == "" || !isJavaIdentifierByte(part[0]) {
			return false
		}
		for i := 1; i < len(part); i++ {
			if !isJavaIdentifierByte(part[i]) {
				return false
			}
		}
	}
	return true
}

// isJavaIdentifierByte reports whether a byte can stand in a Java identifier.
func isJavaIdentifierByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
}

// isJavaTokenByte reports whether a byte can stand in a dotted Java name.
func isJavaTokenByte(c byte) bool {
	return isJavaIdentifierByte(c) || c == '.'
}

// asciiLower lower-cases ASCII letters and leaves every byte offset in place,
// as the engine's case-insensitive phrase matcher does.
func asciiLower(value string) string {
	b := []byte(value)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
