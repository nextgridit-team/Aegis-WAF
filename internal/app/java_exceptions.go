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

// Java exceptions in crash reports (issue #492), part of prose confirmation.
// CRS 944130 looks for the class names of its java-classes.data list anywhere
// in an argument. The list names common Java types and exception classes, so a
// crash report such as "java.lang.NullPointerException: ... java.lang.String
// ..." was refused.
//
// The weight of 944130 on a request argument is not counted when every value
// is a Java exception report and every listed class name in it is explained by
// the report:
//
//   - The value begins with a Java exception line: a class name ending in
//     Exception, Error or Throwable, a colon and its message. Further lines, if
//     any, are nested exception lines or stack frames.
//   - A listed class name is allowed only as part of a class name that ends in
//     Exception, Error or Throwable, such as ClassCastException,
//     NumberFormatException, SocketTimeoutException or FileNotFoundException,
//     or as one of the common value types in an exception message, such as
//     java.lang.String or java.lang.Integer, with an optional method or field
//     chain behind it.
//   - No identifier in the value is Runtime, getRuntime, exec or ProcessBuilder,
//     and the value has no control character or serialized stream bytes.
//
// Anything else keeps its weight: a class name used as a payload rather than
// an exception line, a class name in a serialized object stream, a class name
// beside code execution tokens, and an attack value beside a crash report.
// Values are bounded by javaExceptionMaxBytes over all values of the argument.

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
	javaExceptionHead = regexp.MustCompile(`^(?:Exception in thread "[^"\r\n]{1,64}"[ \t]+)?(?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$][A-Za-z0-9_$]*(?:Exception|Error|Throwable):[ \t]*\S.*$`)
	// javaCausedBy matches a nested exception line in a stack trace.
	javaCausedBy = regexp.MustCompile(`^[ \t]*(?:Caused by|Suppressed):[ \t]*(?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$][A-Za-z0-9_$]*(?:Exception|Error|Throwable):[ \t]*\S.*$`)
	// javaFrame matches one stack frame line, with an optional Java module.
	javaFrame = regexp.MustCompile(`^[ \t]+at[ \t]+(?:[a-z][A-Za-z0-9_$]*(?:\.[a-z][A-Za-z0-9_$]*)*/)?(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*[A-Za-z_$<>][A-Za-z0-9_$<>]*(?:\.[A-Za-z_$<>][A-Za-z0-9_$<>]*)?\([^()\r\n]{0,200}\)$`)
	// javaMore matches the trailing frame count of a stack trace.
	javaMore = regexp.MustCompile(`^[ \t]*\.\.\.[ \t]+[0-9]{1,6}[ \t]+more$`)
)

// javaSafeMessageTypes are listed class names that exception messages use for
// values and types. Their method or field chains, as in
// "java.lang.String.length", are allowed too. Other listed names, such as
// javax.script.ScriptEngineManager, always count in a message or stack frame.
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
		if total > javaExceptionMaxBytes || !isJavaExceptionReport(value) || !names.allowed(value) {
			return false
		}
	}
	return true
}

// onlyJavaBody reports whether the raw request body of a match of 944130 is a
// Java exception report, or a form body whose field values are Java exception
// reports and whose field names carry no listed class name or execution token.
// Rule 944130 also reads REQUEST_BODY, where a form value still carries its
// percent encoding and field name.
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
// name and no code execution token.
func javaFormValue(names javaClassIndex, value string) bool {
	if onlyJavaExceptions(names, []string{value}) {
		return true
	}
	if len(value) > javaExceptionMaxBytes || !utf8.ValidString(value) {
		return false
	}
	value = strings.ReplaceAll(value, "\r\n", "\n")
	lower := asciiLower(value)
	return !strings.ContainsRune(value, '\r') && !javaControl(value) && !javaAttackToken(lower) && !names.contains(lower)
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

// isJavaExceptionReport reports whether a value is a Java exception line with
// its message, optionally followed by nested exception lines and stack frames,
// and has no code execution token or control character.
func isJavaExceptionReport(value string) bool {
	if value == "" || len(value) > javaExceptionMaxBytes || !utf8.ValidString(value) {
		return false
	}
	value = strings.ReplaceAll(value, "\r\n", "\n")
	if strings.ContainsRune(value, '\r') || javaControl(value) || javaAttackToken(asciiLower(value)) {
		return false
	}
	lines := strings.Split(strings.Trim(value, " 	\n"), "\n")
	return len(lines) > 0 && javaExceptionLines(lines)
}

// javaExceptionLines reports whether the first line is an exception header and
// every further line is a nested exception line, a stack frame or a frame count.
func javaExceptionLines(lines []string) bool {
	if len(lines) == 0 || !javaExceptionHead.MatchString(lines[0]) {
		return false
	}
	for _, line := range lines[1:] {
		if !javaTraceLine(line) {
			return false
		}
	}
	return true
}

// javaTraceLine reports whether a line can follow an exception line in a stack
// trace.
func javaTraceLine(line string) bool {
	return javaCausedBy.MatchString(line) || javaFrame.MatchString(line) || javaMore.MatchString(line)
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

// allowed reports whether every listed class name in a value is explained by
// a Java exception class name or a common value type in an exception message.
func (names javaClassIndex) allowed(value string) bool {
	lower := asciiLower(value)
	for i := 0; i+javaClassKey <= len(lower); i++ {
		for _, name := range names[lower[i:i+javaClassKey]] {
			if !strings.HasPrefix(lower[i:], name) {
				continue
			}
			if !javaListedClassAllowed(lower, i, i+len(name)) {
				return false
			}
		}
	}
	return true
}

// javaListedClassAllowed reports whether a listed name at the given span of a
// lower-case value stands inside an exception class name or a common value
// type, rather than in a payload, serialized stream or attack class name.
func javaListedClassAllowed(lower string, start, end int) bool {
	left := start
	for left > 0 && isJavaTokenByte(lower[left-1]) {
		left--
	}
	right := end
	for right < len(lower) && isJavaTokenByte(lower[right]) {
		right++
	}
	token := strings.Trim(lower[left:right], ".")
	if javaExceptionToken(token) {
		return true
	}
	return javaSafeMessageToken(token)
}

// javaExceptionToken reports whether a Java class name denotes an exception,
// error or throwable.
func javaExceptionToken(token string) bool {
	return strings.HasSuffix(token, "exception") || strings.HasSuffix(token, "error") || strings.HasSuffix(token, "throwable")
}

// javaSafeMessageToken reports whether a lower-case class token is a common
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
