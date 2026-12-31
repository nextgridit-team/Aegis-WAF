package app

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// The functions in this file reproduce the sentence check of the default
// branch before issue #600, so tests can compare what main refused with what
// the branch accepts. They are test-only.

// mainTimeReadings prepares the three readings as the default branch kept
// them: without the empty quoted word carried across the logical line.
func mainTimeReadings(value string) *sentenceTimeReadings {
	reads := newSentenceTimeReadings(value)
	for i := range reads.reads {
		reads.reads[i].emptyTrack = false
	}
	return reads
}

// mainNeutralTime is the neutralTime of the default branch before #600.
func mainNeutralTime(pattern *regexp.Regexp, files signatureFS, value string) string {
	found := sentenceTime.FindAllStringSubmatchIndex(value, -1)
	if len(found) == 0 {
		return value
	}
	set := sentenceWordNameSet(pattern, files)
	if set == nil {
		return value
	}
	reads := mainTimeReadings(value)
	var out []byte
	copied := 0
	var names map[string]struct{}
	namesLoaded := false
	for _, at := range found {
		phrase := sentenceTimeNotPhrase
		if sentenceTimeIsPhrase(value, at) {
			phrase = sentenceTimeInPhrase
		}
		wordStart, ok := sentenceTimeTokenPosition(value, at[1]-len("time"), set, phrase)
		if !ok {
			continue
		}
		reads.advanceTo(wordStart)
		risk := reads.riskAt(wordStart)
		reads.advanceTo(at[1])
		lineEnd := len(value)
		moreLines := false
		if next := strings.IndexAny(value[at[1]:], "\r\n"); next >= 0 {
			lineEnd = at[1] + next
			moreLines = true
		}
		if risk {
			if !namesLoaded {
				names = sentenceTimeShellNames(files)
				namesLoaded = true
			}
			rest := value[at[1]:lineEnd]
			if (moreLines && strings.TrimSpace(rest) == "") || !sentenceTimeSafe(pattern, names, rest) {
				continue
			}
		}
		out = append(out, value[copied:at[3]]...)
		out = append(out, sentenceWord...)
		copied = at[1]
	}
	out = append(out, value[copied:]...)
	return string(out)
}

// mainNeutralTimeStrict is the neutralTimeStrict of the default branch before
// #600.
func mainNeutralTimeStrict(pattern *regexp.Regexp, files signatureFS, value string) string {
	if pattern == nil {
		return value
	}
	found := sentenceTime.FindAllStringSubmatchIndex(value, -1)
	if len(found) == 0 {
		return value
	}
	set := sentenceWordNameSet(pattern, files)
	if set == nil {
		return value
	}
	reads := mainTimeReadings(value)
	names := sentenceCommandNames(pattern, files)
	out := make([]byte, 0, len(value))
	copied := 0
	for _, at := range found {
		phrase := sentenceTimeNotPhrase
		if sentenceTimeIsPhrase(value, at) {
			phrase = sentenceTimeInPhrase
		}
		wordStart, ok := sentenceTimeTokenPosition(value, at[1]-len("time"), set, phrase)
		if !ok {
			continue
		}
		reads.advanceTo(wordStart)
		risk := reads.riskAt(wordStart)
		reads.advanceTo(at[1])
		if risk || !sentenceTimeStrictSafe(names, value[at[1]:]) {
			continue
		}
		out = append(out, value[copied:at[3]]...)
		out = append(out, sentenceWord...)
		copied = at[1]
	}
	out = append(out, value[copied:]...)
	return string(out)
}

// mainNeutralSentencesFor is neutralSentencesFor of the default branch before
// #600.
func mainNeutralSentencesFor(rule int, pattern *regexp.Regexp, files signatureFS, value string) string {
	value = sentenceOpening.ReplaceAllStringFunc(value, func(line string) string {
		part := sentenceOpening.FindStringSubmatch(line)
		rest := sentenceTag.ReplaceAllString(part[4], " ")
		if !sentenceRest.MatchString(rest) || sentenceCommand.MatchString(rest) {
			return line
		}
		return part[1] + part[2] + sentenceWord + part[4]
	})
	if rule != unixCommandRule {
		return mainNeutralTimeStrict(pattern, files, value)
	}
	return mainNeutralTime(pattern, files, value)
}

// mainOnlySentencesFor is onlySentencesFor of the default branch before #600.
func mainOnlySentencesFor(rule int, pattern *regexp.Regexp, files signatureFS, values []string) bool {
	total := 0
	for _, value := range values {
		total += len(value)
		if total > sentenceMaxBytes || !utf8.ValidString(value) {
			return false
		}
	}
	if neutral, ok := neutralMenus(values); ok {
		values = neutral
	}
	for _, value := range values {
		if pattern.MatchString(mainNeutralSentencesFor(rule, pattern, files, neutralClauses(neutralEntities(neutralLinks(value))))) {
			return false
		}
	}
	return len(values) > 0
}

// mainRefuses reports whether the default branch refused value because of one
// of the command rules. Rules 932230, 932235 and 932250 confirmed sentences;
// 932340 had no sentence check and so refused every match.
func mainRefuses(patterns map[int]*regexp.Regexp, files signatureFS, value string) bool {
	if pattern := patterns[unixNoArgumentRule]; pattern != nil && pattern.MatchString(value) {
		return true
	}
	for _, id := range []int{unixShortCommandRule, unixCommandRule, unixDirectCommandRule} {
		pattern := patterns[id]
		if !pattern.MatchString(value) {
			continue
		}
		if !mainOnlySentencesFor(id, pattern, files, []string{value}) {
			return true
		}
	}
	return false
}
