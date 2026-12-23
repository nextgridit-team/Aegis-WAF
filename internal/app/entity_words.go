package app

import (
	"regexp"
	"strings"
)

// Words behind an ampersand or an HTML entity (issue #352), part of sentence
// confirmation (sentence_confirmation.go). CRS 932235 reads "&" and ";" as the
// start of a new command. Entities such as &amp; and &nbsp; contain both, so
// editor markup was refused when a word such as service or mail followed one.
//
// Two forms do not start a command:
//
//   - A capitalised word, as in "Sales & Service". Command names are
//     case-sensitive.
//   - A lower-case word behind an entity when only plain words stand between it
//     and a closing tag, as in "&amp; service</p>". A shell reads "</p" as
//     "take the input from the file /p". It does not start the command when that
//     file cannot be opened.
//
// Only words of ordinary language are considered, and they are replaced by the
// neutral word before the rule's pattern runs again. A quote, comment,
// separator, option, path or line break before the closing tag keeps the word.

var (
	// ampersandName is a capitalised ordinary word behind an ampersand or
	// entity, and the text up to the next ampersand, tag or line break.
	ampersandName = regexp.MustCompile(`(&+(?:(?:[A-Za-z][A-Za-z0-9]{1,30}|#[0-9]{1,7});)?[ \t]*)(?:` + sentenceNames + `)\b([^\r\n&<]*)`)
	// entityWord is a lower-case ordinary word behind an entity, followed by
	// plain words and a closing tag. The elements are listed here because a
	// directory can have the name of some others, such as /var or /code.
	entityWord = regexp.MustCompile(`(&(?:[A-Za-z][A-Za-z0-9]{1,30}|#[0-9]{1,7});[ \t]*)` +
		`(?:cancel|column|command|compose|cut|dialog|done|expand|export|fetch|file|find|fold|function|head|highlight|history|install|join|locate|look|mail|make|mount|nice|paste|post|rename|repeat|replace|route|screen|script|service|sleep|sort|split|tail|task|time|touch|view|wall|watch|wish)` +
		`\b([\p{L}\p{N} \t.,:!?-]*)(</(?:a|b|blockquote|caption|dd|div|dt|em|figcaption|h[1-6]|i|li|p|small|span|strong|td|th|u)>)`)
)

// neutralEntities replaces the ordinary words behind an ampersand or entity
// that cannot start a command.
func neutralEntities(value string) string {
	value = replacePlain(ampersandName, value)
	return replacePlain(entityWord, value)
}

// replacePlain puts the neutral word between the first group of a match and
// the others. It leaves the match as it is behind "&&", which only commands
// use, and when the second group, the text behind the word, is part of one.
func replacePlain(pattern *regexp.Regexp, value string) string {
	return pattern.ReplaceAllStringFunc(value, func(match string) string {
		part := pattern.FindStringSubmatch(match)
		if strings.HasPrefix(match, "&&") || !sentenceRest.MatchString(part[2]) || sentenceCommand.MatchString(part[2]) {
			return match
		}
		replaced := part[1] + sentenceWord + part[2]
		for _, tail := range part[3:] {
			replaced += tail
		}
		return replaced
	})
}
