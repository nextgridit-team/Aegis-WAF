package app

import (
	"bytes"
	"net/url"
	"regexp"
	"strings"
	"sync"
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
//     such as java.lang.ClassCastException: or java.io.FileNotFoundException:,
//     where a listed name may sit inside the exception class name;
//   - as the class of a stack frame, such as java.io.ObjectInputStream in
//     "at java.io.ObjectInputStream.readObject(...)";
//   - as a bare common value type inside the message, such as java.lang.String
//     or java.lang.Integer in "java.lang.String cannot be cast to
//     java.lang.Integer", or one of those types with a dotted member chain and,
//     at most, an empty argument list, such as "java.lang.String.length()".
//
// A listed name elsewhere keeps its weight: inside the message or a stack
// frame, a listed name followed by a suffix such as Exception, Error or
// Throwable is not explained by the suffix; a listed class name used as a
// payload rather than a crash-report position, a class name in a serialized
// stream, and a class name beside code execution tokens keep their weight too.
//
// A message that holds code keeps the full weight. An exception message with
// a call that has arguments, an invocation chain, a constructor call
// ("new X("), an assignment, a string joined by "+", an expression opener
// (dollar, hash, percent or at sign before a brace or bracket), or a
// reflective access (a class literal, a method reference or a member access on
// a quoted literal) refuses the report for the whole value. Words split by a
// concatenation do not matter: the concatenation itself is refused.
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
	javaFrame = regexp.MustCompile(`^[ 	]+at[ 	]+(?:[a-z][A-Za-z0-9_$]*(?:\.[a-z][A-Za-z0-9_$]*)*/)?([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)\.[A-Za-z_$<][A-Za-z0-9_$<>]*\(([^()\r\n]{0,200})\)$`)
	// javaMore matches the trailing frame count of a stack trace.
	javaMore = regexp.MustCompile(`^[ \t]*\.\.\.[ \t]+[0-9]{1,6}[ \t]+more$`)
)

// javaSafeMessageTypes are listed class names that exception messages use for
// values and types. A bare name, or one of them with a dotted member chain, is
// explained inside a message. Other listed names, such as
// javax.script.ScriptEngineManager, always count outside an exception class.
var javaSafeMessageTypes = [...]string{
	"java.lang.class",
	"java.lang.enum",
	"java.lang.integer",
	"java.lang.number",
	"java.lang.object",
	"java.lang.string",
}

// javaClassIndex holds the names of the rule's list by their first bytes, so
// that a text is searched once and not once for each name.
type javaClassIndex map[string][]string

// listedJavaClasses returns the entries of 944130's list in lower case, read as
// the engine reads them. An empty list confirms nothing, and so does one with
// a name too short for the index.
func listedJavaClasses(files signatureFS) javaClassIndex {
	source := files[javaClassList]
	javaClasses.Lock()
	defer javaClasses.Unlock()
	if javaClasses.names != nil && bytes.Equal(javaClasses.source, source) {
		return javaClasses.names
	}
	names := javaClassIndex{}
	for line := range strings.Lines(string(source)) {
		line = asciiLower(strings.TrimSpace(line))
		if line == "" || line[0] == '#' {
			continue
		}
		if len(line) < javaClassKey {
			names = javaClassIndex{}
			break
		}
		names[line[:javaClassKey]] = append(names[line[:javaClassKey]], line)
	}
	javaClasses.source, javaClasses.names = source, names
	return names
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
	if len(names) == 0 || len(values) == 0 {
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
	if javaAttackToken(lower) || names.contains(lower) {
		return false
	}
	return !javaMessageHasCode(value)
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
		for _, name := range names[lower[i:i+javaClassKey]] {
			if strings.HasPrefix(lower[i:], name) {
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
	lines := strings.Split(strings.Trim(text, " 	\n"), "\n")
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
// explained: its message holds no code, and every listed class name sits in
// the exception class, where an exception suffix is accepted, or is a common
// value type explained inside the message.
func javaHeaderLineAllowed(names javaClassIndex, line string, match []int) bool {
	if javaMessageHasCode(line[match[4]:match[5]]) {
		return false
	}
	lower := asciiLower(line)
	return javaListedAllowed(names, lower, func(start, end int) bool {
		if start >= match[2] && end <= match[3] {
			return true
		}
		return start >= match[4] && end <= match[5] && javaMessageTokenAllowed(lower, start, end)
	})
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
			return from >= start && to == end && (from == start || lower[from-1] == '.')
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
		for _, name := range names[lower[i:i+javaClassKey]] {
			if strings.HasPrefix(lower[i:], name) && !allow(i, i+len(name)) {
				return false
			}
		}
	}
	return true
}

// javaMessageTokenAllowed reports whether a listed class name in an exception
// message is explained there: it sits in a common value type, bare or with a
// dotted member chain, not followed by a method call with arguments, a member
// access or a bracket.
func javaMessageTokenAllowed(lower string, start, end int) bool {
	tokenStart, tokenEnd := javaTokenSpan(lower, start, end)
	if !javaSafeMessageToken(lower[tokenStart:tokenEnd]) {
		return false
	}
	return javaMessageTokenFollows(lower, tokenEnd)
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

// javaMessageTokenFollows reports whether what follows a common value type in
// a message is allowed: punctuation, a colon, or at most an empty argument
// list. A bracket, a member access or a call with arguments is not.
func javaMessageTokenFollows(lower string, end int) bool {
	if end >= len(lower) {
		return true
	}
	switch lower[end] {
	case '[', '.':
		return false
	case '(':
		close := javaClosingParen(lower, end+1)
		if close < 0 || close+1 >= len(lower) {
			return close >= 0
		}
		return !strings.ContainsRune(".([", rune(lower[close+1]))
	}
	return true
}

// javaClosingParen returns the index of the closing parenthesis after only
// whitespace, or -1 when the parentheses do not close empty.
func javaClosingParen(lower string, from int) int {
	for from < len(lower) && (lower[from] == ' ' || lower[from] == '	') {
		from++
	}
	if from >= len(lower) || lower[from] != ')' {
		return -1
	}
	return from
}

// javaMessageHasCode reports whether an exception message holds code rather
// than words, numbers or ordinary punctuation: a call with arguments, an
// invocation chain, a constructor call, an assignment, a string joined by
// "+", an expression opener, or a reflective access.
func javaMessageHasCode(message string) bool {
	if javaMessageHasOpener(message) || strings.Contains(message, "::") ||
		javaMessageHasQuoteJoin(message) || javaMessageHasAssignment(message) ||
		javaMessageHasClassLiteral(message) || javaMessageHasQuoteMember(message) ||
		javaMessageHasCall(message) {
		return true
	}
	return javaNewCall(message)
}

// javaMessageHasOpener reports whether a message holds an expression opener:
// dollar, hash, percent or at sign before a brace or bracket.
func javaMessageHasOpener(message string) bool {
	for i := 0; i+1 < len(message); i++ {
		if !strings.ContainsRune("$#%@", rune(message[i])) {
			continue
		}
		if message[i+1] == '{' || message[i+1] == '[' {
			return true
		}
	}
	return false
}

// javaMessageHasQuoteJoin reports whether a message joins a string with "+".
func javaMessageHasQuoteJoin(message string) bool {
	for i := 0; i < len(message); i++ {
		if message[i] == '+' && javaQuoteNear(message, i) {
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

// javaMessageHasCall reports whether a message holds a method call that is
// refused.
func javaMessageHasCall(message string) bool {
	for i := 0; i < len(message); i++ {
		if message[i] == '(' && javaCallHasArguments(message, i) {
			return true
		}
	}
	return false
}

// javaQuoteNear reports whether a "+" at index i joins a quoted string.
func javaQuoteNear(message string, i int) bool {
	return javaQuotedAfter(message, i-1, -1) || javaQuotedAfter(message, i+1, 1)
}

// javaQuotedAfter reports whether a quote stands next after skipping spaces in
// the given direction.
func javaQuotedAfter(message string, i, step int) bool {
	for i >= 0 && i < len(message) && (message[i] == ' ' || message[i] == '	') {
		i += step
	}
	if i < 0 || i >= len(message) {
		return false
	}
	return message[i] == '\'' || message[i] == '"'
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

// javaQuoteMember reports whether a quoted literal at index i is followed by a
// member access or a call, as in ”.getClass().
func javaQuoteMember(message string, i int) bool {
	return i+2 < len(message) && message[i+1] == '.' && isJavaIdentifierByte(message[i+2])
}

// javaCallHasArguments reports whether a "(" at index i is a method call with
// arguments, or is followed by an invocation chain. A call with an empty
// argument list, as in java.lang.String.length(), is allowed.
func javaCallHasArguments(message string, i int) bool {
	if !javaCallStart(message, i) {
		return false
	}
	close, closed := javaMatchingParen(message, i)
	if !closed || strings.TrimSpace(message[i+1:close]) != "" {
		return true
	}
	if close+1 < len(message) && strings.ContainsRune(".([", rune(message[close+1])) {
		return true
	}
	return !javaTypeReferenceReceiver(message, i)
}

// javaCallStart reports whether a "(" at index i follows a method name or a
// closing bracket.
func javaCallStart(message string, i int) bool {
	if i == 0 {
		return false
	}
	prev := message[i-1]
	return isJavaIdentifierByte(prev) || prev == ')' || prev == ']'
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

// javaTypeReferenceReceiver reports whether the empty call at index i is a
// method reference on a type, such as String.length() or
// java.lang.String.length(). A call with no receiver or on a value is
// reflective access.
func javaTypeReferenceReceiver(message string, i int) bool {
	nameStart := javaIdentifierStart(message, i)
	if nameStart < 2 || message[nameStart-1] != '.' {
		return false
	}
	receiver := message[javaTokenStart(message, nameStart-1) : nameStart-1]
	if receiver == "" {
		return false
	}
	if strings.ContainsRune(receiver, '.') {
		return javaMethodChain(receiver)
	}
	return isUpperByte(receiver[0])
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

// javaNewCall reports whether a message holds a constructor call, "new X(".
func javaNewCall(message string) bool {
	lower := asciiLower(message)
	for i := 0; i+3 <= len(lower); i++ {
		if !javaNewWord(lower, i) {
			continue
		}
		if javaNewTypeCall(lower, i+3) {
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
// an argument list opener.
func javaNewTypeCall(lower string, from int) bool {
	from = javaSkipBlanks(lower, from)
	start := from
	from = javaNameEnd(lower, from)
	name := lower[start:from]
	if name == "" || from >= len(lower) || lower[from] != '(' {
		return false
	}
	return strings.ContainsRune(name, '.') || isUpperByte(name[0])
}

// javaSkipBlanks skips spaces and tabs from i.
func javaSkipBlanks(text string, i int) int {
	for i < len(text) && (text[i] == ' ' || text[i] == '	') {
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

// javaSafeMessageToken reports whether a lower-case dotted token is a common
// value type or one of its method or field chains.
func javaSafeMessageToken(token string) bool {
	for _, safe := range javaSafeMessageTypes {
		if token == safe {
			return true
		}
		if strings.HasPrefix(token, safe+".") {
			return javaMethodChain(token[len(safe)+1:])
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
