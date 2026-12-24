package app

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Parentheses behind HTML tags (issue #424), part of prose confirmation. CRS
// 932130 looks for shell process substitution such as >(command) and matches
// every angle bracket in front of a parenthesis, so "<p>(from 9 am)</p>" and
// "<b>Note:</b> (see below)" were refused.
//
// A tag does not stop a shell: <b>(id) reads from the file b and runs id. So
// the check judges what stands in the parentheses. It must be one line of plain
// words, without an option or a sign that could start a second command. The
// first word must be no program: a number, a word such as "from" or "incl", or
// a word with a letter outside ASCII. Behind an HTML tag, two more are accepted:
//
//   - a capitalised word, because the names of Unix commands are
//     case-sensitive; PowerShell ignores case, but refuses a line with "<"; and
//   - any word when the line is a syntax error for a shell, which then runs
//     nothing of it: a space stands behind the tag, or two tags touch directly
//     in front of or behind the parentheses;
//   - a remark inside a matching tag pair, such as <i>(door slams)</i>, when
//     it holds plain words and small numbers only and cannot be the argument
//     of a call (#497).
//
// The rule also stops script that is split by tags, such as alert<x>(1), which a
// filter that removes tags turns into a call. So a remark counts when only tags
// stand between it and something that can be called, unless its text cannot be
// the argument of a call: two words with a space between, or a listed word.
//
// No text may begin with a command that 932235 knows, whatever its case. The
// rule's weight on an argument is left out only when no other form that the
// rule looks for remains in the values.

const (
	// shellExpressionRule is CRS's rule for shell expressions.
	shellExpressionRule = 932130
	// tagTextMaxBytes bounds the values considered; longer ones always count.
	tagTextMaxBytes = 16 << 10
	// remarkMaxBytes bounds the text in one pair of parentheses.
	remarkMaxBytes = 300
	// tagMaxBytes is how far the check looks for a tag around a remark.
	tagMaxBytes = 300
	// tagMaxCount bounds the tags looked through in front of a remark.
	tagMaxCount = 20
	// plainRemarkMaxWords bounds the words of a remark inside a tag pair.
	plainRemarkMaxWords = 8
	// remarkText is what may stand in the parentheses: no quote, separator,
	// variable, redirection, wildcard, assignment or line break, and a slash
	// only inside a word.
	remarkText = `(?:[\p{L}\p{N}]+(?:/[\p{L}\p{N}]+)*|[ ,.:!?%€£°²+@’–—-])+`
	// plainWords begin many remarks in parentheses. None is a program that
	// could do harm with plain words behind it. "until" needs a number, because
	// zsh runs the command behind it even without "do".
	plainWords = `a|about|all|also|an|and/or|any|approx|as|auch|based|because|before|bis|both|by|c|ca|cf|currently|depending|e\.g|each|either|every|except|excl|excluding|for|from|i\.e|if|in|incl|included|includes|including|inclusive|inkl|it|its|max|maximum|min|minimum|mit|mostly|no|none|nur|oder|ohne|on|only|optional|other|our|over|per|please|plus|possibly|see|siehe|some|than|that|the|these|und|until [0-9]+|up|usually|valid|via|von|we|when|where|which|with|without|you|your|zzgl`
	// plainTag is an HTML tag without attributes, up to its closing bracket.
	plainTag = `</?[A-Za-z][A-Za-z0-9]*`
)

var (
	// tagGroup is an angle bracket, the space behind it, and the parentheses.
	tagGroup = regexp.MustCompile(`[<>]([ \t\r\n]*)\((` + remarkText + `)\)`)
	// remarkStart is a first word that is no program.
	remarkStart = regexp.MustCompile(`^ ?(?:[!?]+$|(?:[0-9][0-9.,:%–-]*(?:st|nd|rd|th|am|pm|x|h|g|kg|m|cm|mm|km)?|(?:` + plainWords + `)[.,:!?]*|[\p{L}’-]*[^\x00-\x7F’–—€£°²][\p{L}’-]*[.,:!?]*)(?: |$))`)
	// capitalStart is a capitalised first word, and capitalCommand a program
	// whose name begins with a capital letter.
	capitalStart   = regexp.MustCompile(`^ ?[A-Z][A-Za-z]+[.,:!?]*(?: |$)`)
	capitalCommand = regexp.MustCompile(`^ ?(?:GET|HEAD|POST|PUT|DELETE|MAKEDEV|Mail|Rscript|X[A-Za-z]+)\b`)
	// noArgument is a text that script cannot read as the argument of a call,
	// or that names nothing there. Two words make one only with an operator
	// or a keyword between or in front of them, which codeWord finds.
	noArgument = regexp.MustCompile(`^ ?(?:[!?]+$|(?:` + plainWords + `)(?:[ .,:!?]|$))`)
	twoWords   = regexp.MustCompile(`[\p{L}\p{N}] +[\p{L}\p{N}]`)
	codeWord   = regexp.MustCompile(`(?i)\b(?:async|await|case|class|delete|function|in|instanceof|new|select|typeof|union|void|yield)\b`)
	// tagInFront is a tag that ends a text. An attribute holds no quote, so an
	// open quote in front of the tag cannot close inside it.
	tagInFront = regexp.MustCompile(plainTag + `(?:[ ]+[A-Za-z-]+="[^"'<>` + "`" + `\\]*")*[ ]*/?>$`)
	// tagOpenInFront is an opening tag that ends a text, and tagCloseBehind its
	// closing tag at the start of the text after a remark.
	tagOpenInFront = regexp.MustCompile(`<([A-Za-z][A-Za-z0-9]*)(?:[ ]+[A-Za-z-]+="[^"'<>` + "`" + `\\]*")*[ ]*>$`)
	tagCloseBehind = regexp.MustCompile(`^</([A-Za-z][A-Za-z0-9]*)>`)
	// plainRemarkWord is one word of a remark inside a tag pair: ASCII letters
	// or a small number with an optional percent sign.
	plainRemarkWord = regexp.MustCompile(`^(?:[A-Za-z]+|[0-9]{1,4}%?)$`)
	// tagsInFront are two tags that touch, at the end of a text, and tagsBehind
	// a closing tag and the beginning of the next one.
	tagsInFront = regexp.MustCompile(plainTag + `>` + plainTag + `>$`)
	tagsBehind  = regexp.MustCompile(`^</[A-Za-z][A-Za-z0-9]*><`)
	// shellQuotes and shellSpaces are what the rule removes before it matches.
	shellQuotes = regexp.MustCompile(`[\\"'^]`)
	shellSpaces = regexp.MustCompile(`[\s,;]+([(/])`)
	// shellExpression is each form of the rule, also without its end.
	shellExpression = regexp.MustCompile(`\$[({\[]|[<>]\(|/[0-9A-Za-z_]*\[`)
)

// onlyTagParentheses reports whether every shell expression in the values is a
// remark in parentheses behind an angle bracket, and at least one is there.
// commands is the pattern of 932235.
func onlyTagParentheses(commands *regexp.Regexp, values []string) bool {
	total, found := 0, false
	for _, value := range values {
		if total += len(value); total > tagTextMaxBytes || !utf8.ValidString(value) || strings.Contains(value, "\x00") {
			return false
		}
		rest, remarks := withoutRemarks(value)
		if leavesShellExpression(rest) {
			return false
		}
		if remarks != "" && commands.MatchString(neutralSentences(remarks)) {
			return false
		}
		found = found || remarks != ""
	}
	return found
}

// withoutRemarks takes the harmless remarks out of a value and returns the rest
// and the remarks, each on a line of its own.
func withoutRemarks(value string) (rest, remarks string) {
	var kept, lines strings.Builder
	copied := 0
	for _, at := range tagGroup.FindAllStringSubmatchIndex(value, -1) {
		text := value[at[4]:at[5]]
		if len(text) > remarkMaxBytes || sentenceCommand.MatchString(text) {
			continue
		}
		behind := value[at[1]:min(len(value), at[1]+tagMaxBytes)]
		if !remarkAccepted(value, at, text, behind) {
			continue
		}
		if couldBeArgument(text) && callable(value[:at[0]+1]) {
			continue
		}
		kept.WriteString(value[copied:at[0]])
		kept.WriteString(" ")
		lines.WriteString("\n" + strings.TrimSpace(text) + "\n")
		copied = at[1]
	}
	kept.WriteString(value[copied:])
	return kept.String(), lines.String()
}

// couldBeArgument reports whether script could read a text as the argument of
// a call.
func couldBeArgument(text string) bool {
	if noArgument.MatchString(text) {
		return false
	}
	return !twoWords.MatchString(text) || codeWord.MatchString(text)
}

// callable reports whether a text without the tags at its end could end in
// something that script can call. Only an empty text and a few signs cannot;
// more than tagMaxCount tags count as callable, which bounds the work.
func callable(text string) bool {
	for range tagMaxCount {
		text = strings.TrimSpace(text)
		if !strings.HasSuffix(text, ">") {
			return text != "" && !strings.ContainsAny(text[len(text)-1:], ",:;!")
		}
		start := strings.LastIndexByte(text, '<')
		if start < 0 {
			return false
		}
		text = text[:start]
	}
	return true
}

// lastTags returns the end of a text from its second to last "<" on, which is
// all that the patterns for tags in front of a remark need.
func lastTags(text string) string {
	text = text[max(0, len(text)-tagMaxBytes):]
	last := max(0, strings.LastIndexByte(text, '<'))
	return text[max(0, strings.LastIndexByte(text[:last], '<')):]
}

// harmlessBehindTag reports whether a tag stands in front of the space and the
// text, and the text begins with a name or the line is a syntax error. A line
// break ends a command, and a carriage return is part of a word, so neither
// counts as a space.
func harmlessBehindTag(before, space, text, behind string) bool {
	if !tagInFront.MatchString(before) {
		return false
	}
	if capitalStart.MatchString(text) && !capitalCommand.MatchString(text) {
		return true
	}
	if space != "" {
		return !strings.ContainsAny(space, "\r\n")
	}
	return tagsInFront.MatchString(before) || tagsBehind.MatchString(behind)
}

// remarkAccepted reports whether the remark at a match stands behind an angle
// bracket and is harmless in the value.
func remarkAccepted(value string, at []int, text, behind string) bool {
	if remarkStart.MatchString(text) {
		return true
	}
	before := value[:at[0]+1]
	return harmlessBehindTag(lastTags(before), value[at[2]:at[3]], text, behind) ||
		tagPairRemark(value, before, text, behind)
}

// tagPairRemark reports whether a remark stands inside a matching HTML tag
// pair, such as <i>(door slams)</i>, and holds plain words that script cannot
// read as the argument of a call. A value that holds a shell operator or a
// later line outside the remark does not qualify.
func tagPairRemark(value, before, text, behind string) bool {
	open := tagOpenInFront.FindStringSubmatch(before)
	closed := tagCloseBehind.FindStringSubmatch(behind)
	if open == nil || closed == nil || !strings.EqualFold(open[1], closed[1]) {
		return false
	}
	if strings.ContainsAny(value, ";&|`$\\") || startsShellLine(behind[len(closed[0]):]) {
		return false
	}
	if capitalStart.MatchString(text) && capitalCommand.MatchString(text) {
		return false
	}
	return plainRemarkWords(text) && !couldBeArgument(text)
}

// startsShellLine reports whether the text starts a shell line after leading
// blanks, with a line break, a bracket or an operator.
func startsShellLine(rest string) bool {
	rest = strings.TrimLeft(rest, " 	")
	return rest != "" && strings.ContainsRune("\r\n(){};|&", rune(rest[0]))
}

// plainRemarkWords reports whether a remark holds only plain words and small
// numbers, with trailing sentence punctuation.
func plainRemarkWords(text string) bool {
	fields := strings.Fields(text)
	if len(fields) == 0 || len(fields) > plainRemarkMaxWords {
		return false
	}
	for _, field := range fields {
		if !plainRemarkWord.MatchString(strings.TrimRight(field, ".,:!?")) {
			return false
		}
	}
	return true
}
