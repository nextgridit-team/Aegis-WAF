package app

import (
	"regexp"
	"strings"
)

// Words behind a semicolon or an ampersand in a sentence (issue #392), part of
// sentence confirmation (sentence_confirmation.go). CRS 932235 reads both signs
// as the start of a new command and does not look at what follows the name, so
// "parts & service in Exampleton" and "make sure it is open" behind a semicolon
// were refused.
//
// In lower case such a word is the name of a real command, so it is replaced
// only where a shell could do nothing with it:
//
//   - The next word is one such as "the" or "sure". The commands listed here
//     then stop at once, because there is no file, service, target or program of
//     that name, whatever follows. Commands that go on with their other
//     arguments, such as find, head, tail and install, are not on the list.
//   - A comma or another sign directly behind the word makes it another name,
//     which no command has.
//
// The rest of the clause must be plain words. An option, path, quote, variable,
// assignment, pipe or redirection keeps the word, and what stands behind the
// clause is still searched by the rule's pattern.

const (
	// clauseFollowers are words that follow a verb or noun in a sentence. None
	// is the name of a program or a usual name of a file or target.
	clauseFollowers = `and|are|by|for|her|him|in|is|it|its|me|my|of|on|or|our|some|sure|that|the|them|these|this|those|to|us|was|well|were|will|with|you|your`
	// clauseEnding closes one of the common text elements at the end of a line
	// or in front of another tag, where a shell has no file to redirect to.
	clauseEnding = `</(?:a|b|blockquote|caption|dd|div|dt|em|figcaption|h[1-6]|i|li|p|small|span|strong|td|th|u)>(?:[\r\n<]|$)`
)

var (
	// clauseCommand is a listed command and the word that stops it. "look" reads
	// the file named by its second argument, so the word stands there.
	clauseCommand = regexp.MustCompile(`([;&][ \t]*)(?:cut|join|make|nice|paste|service|sleep|sort|split|watch|look[ \t]+(?:after|at|into|` + clauseFollowers + `))` +
		`[ \t]+(?:` + clauseFollowers + `)\b([^\r\n;&<]*)`)
	// clauseName is an ordinary word with a sign directly behind it. Names of
	// Windows commands are left out, because a comma ends the name there.
	clauseName = regexp.MustCompile(`([;&][ \t]*)(?:cancel|column|compose|cut|dialog|done|export|fetch|file|fold|function|head|highlight|history|install|join|locate|look|mail|make|nice|paste|post|repeat|screen|script|service|sleep|split|tail|task|touch|view|wall|watch|wish)` +
		`([,.:!][^\r\n;&<]*)`)
	// clauseRest is the rest of a clause: signs, then words, numbers and dashes
	// with spaces between them. A word cannot begin with a hyphen, and a dot or
	// colon inside of it is accepted only in front of a digit.
	clauseRest = regexp.MustCompile(`^[,.:!?]*(?:[ \t]+(?:[–—-]|[€£]?[\p{L}\p{N}](?:[\p{L}\p{N}%€£]|['’-][\p{L}\p{N}]|[.,:][0-9])*[,.:!?]*))*[ \t]*$`)
	// clauseEnd is what may follow a clause.
	clauseEnd = regexp.MustCompile(`^(?:$|[\r\n;]|&[ \t\p{L}]|` + clauseEnding + `)`)
)

// neutralClauses replaces the ordinary words behind a semicolon or an ampersand
// that a shell could do nothing with.
func neutralClauses(value string) string {
	if !strings.ContainsAny(value, ";&") {
		return value
	}
	return replaceClauses(clauseName, replaceClauses(clauseCommand, value))
}

// replaceClauses puts the neutral word between the first group of a match and
// the second, when the second is the plain rest of a clause.
func replaceClauses(pattern *regexp.Regexp, value string) string {
	var out strings.Builder
	copied := 0
	for _, at := range pattern.FindAllStringSubmatchIndex(value, -1) {
		if !clauseRest.MatchString(value[at[4]:at[5]]) || !clauseEnd.MatchString(value[at[1]:]) {
			continue
		}
		out.WriteString(value[copied:at[3]])
		out.WriteString(sentenceWord)
		copied = at[4]
	}
	out.WriteString(value[copied:])
	return out.String()
}
