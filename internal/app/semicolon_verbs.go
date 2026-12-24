package app

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Verbs behind a semicolon in a sentence (issue #445), part of structured text
// confirmation. CRS 942350 reads a semicolon and a verb such as update, delete
// or select as a second SQL statement, so "The date is wrong; update it." was
// refused.
//
// Every such verb is judged on its own, as for the items of a list (issue #429,
// statement_verbs.go). The rule's weight on an argument is not counted when none
// of them can begin a statement that reaches a table:
//
//   - A word such as "the" or "another" and a further word follow the verb.
//   - A pronoun such as "it" follows. No table has that name, but a statement
//     could introduce it as an alias (delete it from members it). What comes next
//     must therefore end the sentence or be a word that cannot continue a
//     statement. A SELECT accepts far more behind a name, so there the text or
//     the element has to end.
//   - A second verb follows, as in "update or drop it", which is no statement.
//     The second verb is then judged in the same way.

// stackedRule is CRS's rule for a second SQL statement behind a semicolon.
const stackedRule = 942350

var (
	// stackedVerb is the part of the rule for a verb behind a semicolon. The rule
	// asks for two letters behind the verb; one is enough here, so that an alias
	// such as "a" is judged too.
	stackedVerb = regexp.MustCompile(`(?i);[\s\x0b]*?(alter|(?:(?:cre|trunc|upd)at|re(?:nam|plac))e|d(?:e(?:lete|sc)|rop)|(?:inser|selec)t|load)\b[\s\x0b]*?[(\[]?[0-9A-Z_a-z]`)
	// stackedOther covers the other part of the rule, and comments and encoded
	// characters, which the rule replaces before it looks at the text.
	stackedOther = regexp.MustCompile(`(?i)%(?:[0-9a-f]{2}|u)|/\*|create[\s\x0b]+function`)
	// verbPair is a verb with a second one. "create or alter" and "or replace"
	// are statements and are left out.
	verbPair = regexp.MustCompile(`(?i)^[a-z]+[ \t\r\n]+(?:and|or)[ \t\r\n]+((?:create|delete|drop|edit|insert|load|remove|rename|select|update)\b)`)
	// verbPronoun is a verb and a pronoun.
	verbPronoun = regexp.MustCompile(`(?i)^([a-z]+)[ \t\r\n]+(?:it|that|them|these|this|those)\b`)
)

// stackedCounted lists the verbs that always count.
var stackedCounted = wordSet(`desc truncate`)

// clauseJoins lists the keywords that cannot stand behind the name of a table in
// a statement that begins with one of the verbs, except in SELECT.
var clauseJoins = wordSet(`and at by for in on or to until when`)

// onlySentenceVerbs reports whether a value has verbs that the rule matches, and
// none of them can begin an SQL statement.
func onlySentenceVerbs(value string) bool {
	if len(value) > statementMaxBytes || !utf8.ValidString(value) {
		return false
	}
	value = strings.ReplaceAll(value, "+", " ") // as the rule does
	if stackedOther.MatchString(value) {
		return false
	}
	verbs := stackedVerb.FindAllStringSubmatchIndex(value, -1)
	for _, verb := range verbs {
		if stackedCounted[strings.ToLower(value[verb[2]:verb[3]])] || !isSentenceVerb(value[verb[2]:]) {
			return false
		}
	}
	return len(verbs) > 0
}

// isSentenceVerb reports whether a text that begins with a verb cannot be a
// statement.
func isSentenceVerb(text string) bool {
	if pair := verbPair.FindStringSubmatchIndex(text); pair != nil {
		text = text[pair[2]:]
	}
	if isTask(text) {
		return true
	}
	verb := verbPronoun.FindStringSubmatch(text)
	if verb == nil {
		return false
	}
	rest := strings.TrimLeft(text[len(verb[0]):], " \t\r\n")
	if strings.EqualFold(verb[1], "select") {
		return strings.HasPrefix(rest, ";") || strings.HasPrefix(rest, "</") || strings.Trim(rest, ".!?) \t\r\n") == ""
	}
	return beginsSentence(rest) || goesOn(rest)
}

// goesOn reports whether a text begins with a word that cannot continue a
// statement behind the name of a table.
func goesOn(rest string) bool {
	word := nextWord.FindString(rest)
	if word == "" || continuesWord(rest[len(word):]) {
		return false
	}
	return clauseJoins[strings.ToLower(word)] || !keepsStatement(strings.ToLower(word))
}

// beginsSentence reports whether a text ends here, with or without the signs
// that end a sentence: its end follows, a semicolon, a closing tag, or, behind
// such signs, a blank and a letter or number.
func beginsSentence(text string) bool {
	next := strings.TrimLeft(text, ".!?)")
	word := strings.TrimLeft(next, " \t\r\n")
	if word == "" || next[0] == ';' || strings.HasPrefix(next, "</") {
		return true
	}
	first, _ := utf8.DecodeRuneInString(word)
	return word != next && unicode.In(first, unicode.L, unicode.N)
}
