package app

import (
	"bytes"
	"html"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

// Script words (issue #459), part of structured text confirmation. Confirm,
// import, alert, prompt and fetch are ordinary words and also names of
// JavaScript functions, so 941390 reads "Please confirm (by phone or mail)" as
// a call.
//
// Each hit of the rule ends at a parenthesis behind a name. It is set aside only
// when a script with this text would be a syntax error, so that no part of it
// runs. That is so when two words or numbers stand directly behind each other
// where JavaScript needs an operator, a comma or a new line between them:
//
//   - at the beginning of the parentheses: confirm (by phone or mail)
//   - in front of the name: an alert (red)
//   - behind the parentheses: Import (beta) is new
//
// Only blanks may stand between the two, because a line break can end a
// statement. A few words can stand beside an expression, such as return, typeof
// or in; they never count. The text around the two words does not matter: if
// they are inside a string or a comment, then so is the call. The rule's weight
// is left out only when every hit in the value is set aside.

const (
	// scriptCallRule is CRS's rule for JavaScript functions and methods.
	scriptCallRule = 941390
	scriptCallFile = "@owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf"
	// scriptWordsBytes bounds the values considered; longer ones always count.
	scriptWordsBytes = 16 << 10
	// scriptWordsHits bounds the hits considered in one value.
	scriptWordsHits = 100
	// scriptFrontBytes is how much of the text in front of a name is read, and
	// scriptRemarkBytes how much of the text behind the parenthesis.
	scriptFrontBytes  = 80
	scriptRemarkBytes = 300
)

var (
	// scriptFront is the last word in front of a name, with a "new" behind it.
	scriptFront = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}_$])([\p{L}\p{N}_$]+)(?:[ \t]+new)?[ \t]+$`)
	// scriptPair is two words at the beginning of the parentheses.
	scriptPair = regexp.MustCompile(`^[ \t]*([\p{L}\p{N}_$]+)[ \t]+([\p{L}\p{N}_$]+)`)
	// scriptBehind is a word behind parentheses that hold no sign which could
	// begin a string, a comment or another call.
	scriptBehind = regexp.MustCompile(`^[\p{L}\p{N} \t.,:;?!%€°–-]*\)[ \t]+([\p{L}\p{N}_$]+)`)
	// scriptPlain is a word in Latin letters or a number. Other letters are left
	// out, because an application may convert them to ASCII.
	scriptPlain = regexp.MustCompile(`^(?:[A-Za-zÀ-ÖØ-öø-ž]+|[0-9]{1,9})$`)
	// scriptOther finds what could run a text in another language than
	// JavaScript: a script element, and the attributes of _hyperscript, in which
	// "call alert (1)" is valid.
	scriptOther = regexp.MustCompile(`(?i)<script|(?:_|script)[\s\x0b]*=`)
)

// scriptNames are the ordinary words among the names of the rule.
var scriptNames = wordSet(`alert confirm fetch import prompt`)

// scriptReserved lists the words that can stand directly beside an expression
// in JavaScript or TypeScript, or begin a definition, and those that can follow
// a call in similar languages.
var scriptReserved = wordSet(`
	as async await case class const default delete do else extends for function
	get if in instanceof let new of return satisfies set static throw typeof
	unless until using var void while yield`)

// scriptCalls keeps the pattern compiled last, as unixCommands does.
var scriptCalls struct {
	sync.Mutex
	source  string
	pattern *regexp.Regexp
}

// scriptCallPattern returns the pattern of the rule in a rule set, compiled as
// the engine compiles it, or nil when it cannot be read.
func scriptCallPattern(files signatureFS) *regexp.Regexp {
	source := scriptCallSource(files[scriptCallFile])
	if source == "" {
		return nil
	}
	scriptCalls.Lock()
	defer scriptCalls.Unlock()
	if scriptCalls.source != source {
		pattern, e := regexp.Compile("(?sm)" + strings.ReplaceAll(source, `\"`, `"`))
		if e != nil {
			return nil
		}
		scriptCalls.source, scriptCalls.pattern = source, pattern
	}
	return scriptCalls.pattern
}

// scriptCallSource returns the text of the rule's pattern: what stands between
// the operator and the end of the line in front of the rule's id.
func scriptCallSource(file []byte) string {
	end := bytes.Index(file, []byte("\" \\\n    \"id:941390,"))
	if end < 0 {
		return ""
	}
	line := file[bytes.LastIndexByte(file[:end], '\n')+1 : end]
	_, source, _ := bytes.Cut(line, []byte(` "@rx `))
	return string(source)
}

// onlyScriptWords returns the check for a rule set: whether a value has hits of
// the rule and none of them can be a call. The rule decodes entities and escapes
// before it matches, so a value with either always counts.
func onlyScriptWords(files signatureFS) func(string) bool {
	return func(value string) bool {
		if len(value) > scriptWordsBytes || !utf8.ValidString(value) || strings.Contains(value, `\`) || html.UnescapeString(value) != value || scriptOther.MatchString(value) {
			return false
		}
		pattern := scriptCallPattern(files)
		if pattern == nil {
			return false
		}
		hits := pattern.FindAllStringIndex(value, scriptWordsHits)
		for _, at := range hits {
			if !inertScriptCall(value, at[0], at[1]) {
				return false
			}
		}
		return len(hits) > 0 && len(hits) < scriptWordsHits
	}
}

// inertScriptCall reports whether the hit between two offsets, a name and the
// parenthesis behind it, is a syntax error as a call.
func inertScriptCall(value string, start, end int) bool {
	hit := value[start:end]
	name, isCall := strings.CutSuffix(hit, "(")
	word := strings.TrimRight(name, " \t\r\n\v\f")
	if !isCall || !scriptNames[strings.ToLower(word)] {
		return false
	}
	before := value[max(0, start-scriptFrontBytes):start]
	if front := scriptFront.FindStringSubmatch(before); front != nil && plainScriptWord(front[1]) {
		return true
	}
	behind := remarkBehind(value[end:])
	if pair := scriptPair.FindStringSubmatch(behind); pair != nil && plainScriptWord(pair[1]) && plainScriptWord(pair[2]) {
		return true
	}
	// Without a blank in front of the parenthesis the call could be the whole
	// value of an attribute, as in onfocus=alert(name) and more words.
	next := scriptBehind.FindStringSubmatch(behind)
	return name != word && next != nil && plainScriptWord(next[1])
}

// remarkBehind returns the beginning of the text behind a parenthesis. A longer
// text ends at a blank, so that no word is cut into another one.
func remarkBehind(text string) string {
	if len(text) <= scriptRemarkBytes {
		return text
	}
	text = text[:scriptRemarkBytes]
	return text[:strings.LastIndexAny(text, " \t")+1]
}

// plainScriptWord reports whether a token is an ordinary word or a number, which
// needs an operator, a comma or a line break between itself and the next one.
func plainScriptWord(word string) bool {
	return scriptPlain.MatchString(word) && !scriptReserved[strings.ToLower(word)]
}
