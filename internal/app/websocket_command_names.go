package app

import (
	"strings"
	"sync"
)

// The command-name share of the WebSocket cheap first check. The names come
// from the bundled rule set's own Unix shell lists — the same data the
// engine's command rules read — so the first check and the engine share one
// vocabulary and cannot drift apart when the rule set is updated. A name
// sends the message to the full engine when it stands at a command position:
// the start of the message, behind a shell command separator, or at the start
// of a quoted string value. A version-numbered spelling of a name — the
// shape of python3.11 or gcc-12 — counts as the name. A name that is also an
// everyday word is flagged only with command syntax beside it, so a chat
// message that merely begins with the word stays cheap.

// websocketCommandSeparators are the shell command separators that put a
// following word at command position.
const websocketCommandSeparators = ";|&\r\n"

// websocketCommandNameMaxBytes bounds the token prefix compared against the
// name lists; no rule-set command name is longer.
const websocketCommandNameMaxBytes = 64

var (
	websocketCommandNamesOnce sync.Once
	websocketCommandNames     map[string]bool
)

// websocketRuleCommandNames returns the bundled rule set's command names,
// lowercased, read from the Unix shell lists the engine's command rules use.
// A load failure leaves the map nil and the check inert; the lists are
// embedded in the build, so a failure means the bundle itself is broken.
func websocketRuleCommandNames() map[string]bool {
	websocketCommandNamesOnce.Do(func() {
		set, err := bundledSignatureSet()
		if err != nil {
			return
		}
		names := sentenceTimeShellNames(set.Files)
		if len(names) == 0 {
			return
		}
		websocketCommandNames = make(map[string]bool, len(names))
		for name := range names {
			websocketCommandNames[name] = true
		}
	})
	return websocketCommandNames
}

// websocketCommandEverydayWords are rule-set command names that are also
// everyday words: a message that begins with one of them and continues as
// prose is ordinary chat, so the name alone is not evidence. These names are
// flagged only with command syntax beside them — a shell separator, an
// option argument or a comma — and every other name at a command position is
// flagged on its own.
var websocketCommandEverydayWords = map[string]bool{
	"alias": true, "as": true, "ash": true, "at": true, "batch": true,
	"bridge": true, "cancel": true, "cargo": true, "chef": true,
	"column": true, "command": true, "compress": true, "crash": true,
	"cut": true, "dash": true, "date": true, "dialog": true, "diff": true,
	"dig": true, "done": true, "echo": true, "expand": true, "expect": true,
	"export": true, "fetch": true, "file": true, "finger": true,
	"fish": true, "flock": true, "fold": true, "gem": true, "get": true,
	"go": true, "group": true, "hash": true, "history": true,
	"install": true, "ip": true, "jobs": true, "join": true, "last": true,
	"local": true, "look": true, "mail": true, "make": true, "man": true,
	"mount": true, "net": true, "nice": true, "null": true, "paste": true,
	"patch": true, "pic": true, "post": true, "red": true, "rename": true,
	"repeat": true, "replace": true, "route": true, "screen": true,
	"script": true, "self": true, "service": true, "set": true,
	"shells": true, "snap": true, "sort": true, "source": true,
	"split": true, "task": true, "time": true, "top": true, "touch": true,
	"view": true, "wall": true, "watch": true, "wish": true, "yelp": true,
	"yes": true, "zero": true, "zip": true,
}

// websocketCommandPosition is where the word being read stands relative to
// the message's command positions.
type websocketCommandPosition struct {
	atStart         bool
	behindSeparator bool
}

// websocketNextCommandPosition moves the tracked position past one non-name
// byte: a shell separator opens a command position for the next word,
// whitespace keeps a pending position open, a double quote opens the start
// of a quoted string value, and any other byte closes the position.
func websocketNextCommandPosition(b byte, position websocketCommandPosition) websocketCommandPosition {
	switch {
	case strings.IndexByte(websocketCommandSeparators, b) >= 0:
		return websocketCommandPosition{atStart: true, behindSeparator: true}
	case b == ' ' || b == '\t':
		return position
	case b == '"':
		return websocketCommandPosition{atStart: true}
	default:
		return websocketCommandPosition{}
	}
}

// flagged reports whether a rule-set command name that matched at this
// position sends the message to the full engine. A name that is also an
// everyday word needs command syntax beside it, so prose that begins with
// the word stays cheap; every other name at a command position is flagged on
// its own.
func (p websocketCommandPosition) sendsToFullEngine(match websocketCommandName, payload []byte, end int) bool {
	if match.name == "" || !p.atStart {
		return false
	}
	if !websocketCommandEverydayWords[match.name] {
		return true
	}
	if !match.whole {
		// An everyday word at the head of a hyphenated spelling is prose.
		return false
	}
	return p.behindSeparator || websocketCommandSyntaxBeside(payload, end)
}

// websocketCommandNameByte reports whether b can occur in a command name
// token. Letters fold to ASCII lower case on the fly; the hyphens, dots and
// plus signs of names like c99-gcc, clang++ or pdb3. are part of the token.
func websocketCommandNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
		b == '_' || b == '-' || b == '.' || b == '+'
}

// websocketScanCommandNames reports whether the message carries a rule-set
// command name at a command position: the start of the message, behind a
// shell command separator, or at the start of a quoted string value. A name
// that is also an everyday word additionally needs command syntax beside it.
func websocketScanCommandNames(payload []byte) bool {
	names := websocketRuleCommandNames()
	if len(names) == 0 {
		return false
	}
	position := websocketCommandPosition{atStart: true}
	var token [websocketCommandNameMaxBytes]byte
	index := 0
	for index < len(payload) {
		b := websocketLowerASCII(payload[index])
		if !websocketCommandNameByte(b) {
			position = websocketNextCommandPosition(b, position)
			index++
			continue
		}
		start := index
		for index < len(payload) && websocketCommandNameByte(websocketLowerASCII(payload[index])) {
			index++
		}
		wordPosition := position
		position = websocketCommandPosition{}
		size := min(index-start, websocketCommandNameMaxBytes)
		for offset := 0; offset < size; offset++ {
			token[offset] = websocketLowerASCII(payload[start+offset])
		}
		if wordPosition.sendsToFullEngine(websocketFindCommandName(token[:size], index-start, names), payload, index) {
			return true
		}
	}
	return false
}

// websocketCommandName is a rule-set command name found in a token: the
// name, and whether the whole token is that name rather than a spelling
// that begins with it.
type websocketCommandName struct {
	name  string
	whole bool
}

// websocketFindCommandName reports the rule-set command name a token
// carries: the whole token, the name a version-numbered spelling begins
// with (python3.11 begins with python), or the name a hyphenated spelling
// begins with (docker-compose begins with docker). length is the full token
// length, so a whole-token match is only possible for a token within the
// bound.
func websocketFindCommandName(token []byte, length int, names map[string]bool) websocketCommandName {
	if length <= len(token) && names[string(token)] {
		return websocketCommandName{name: string(token), whole: true}
	}
	if versioned := websocketFindVersionedName(token, names); versioned.name != "" {
		return versioned
	}
	for position := len(token) - 1; position > 0; position-- {
		if token[position] == '-' && names[string(token[:position])] {
			return websocketCommandName{name: string(token[:position])}
		}
	}
	return websocketCommandName{}
}

// websocketFindVersionedName reports the rule-set command name a
// version-numbered spelling begins with: python3, perl5.38 and gcc-12 begin
// with python, perl and gcc. The version tail is digits with dots and
// hyphens as separators and at least one digit; a tail without a digit —
// letters, or a bare dot — names no program and does not count as the name.
// The split is searched longest name first, so a name that extends past a
// shorter everyday word wins. A version-numbered spelling counts as the
// name itself, so an everyday word with a version tail still needs command
// syntax beside it.
func websocketFindVersionedName(token []byte, names map[string]bool) websocketCommandName {
	// end is the start of the maximal run of version-tail bytes at the
	// token's end; a split in front of it would leave letters in the tail.
	end := len(token)
	for end > 0 && websocketVersionTailByte(token[end-1]) {
		end--
	}
	if end == len(token) {
		return websocketCommandName{}
	}
	lastDigit := websocketLastVersionDigit(token, end)
	if lastDigit < 0 {
		return websocketCommandName{}
	}
	for position := lastDigit; position >= end && position > 0; position-- {
		if names[string(token[:position])] {
			return websocketCommandName{name: string(token[:position]), whole: true}
		}
	}
	return websocketCommandName{}
}

// websocketLastVersionDigit reports the index of the last digit at or after
// end, or -1 when the tail's bytes carry no digit.
func websocketLastVersionDigit(token []byte, end int) int {
	for index := len(token) - 1; index >= end; index-- {
		if token[index] >= '0' && token[index] <= '9' {
			return index
		}
	}
	return -1
}

// websocketVersionTailByte reports whether b can occur in a version-numbered
// tail: a digit, or a dot or hyphen separating its parts.
func websocketVersionTailByte(b byte) bool {
	return b >= '0' && b <= '9' || b == '.' || b == '-'
}

// websocketCommandSyntaxBeside reports whether command syntax stands beside
// an everyday-word name that ends at payload[:index]: a shell separator, an
// option argument, or a comma. Sentence punctuation and a closing quote are
// not evidence, so prose that begins with the word stays cheap.
func websocketCommandSyntaxBeside(payload []byte, index int) bool {
	for index < len(payload) && (payload[index] == ' ' || payload[index] == '\t') {
		index++
	}
	if index >= len(payload) {
		return false
	}
	b := payload[index]
	return b == '-' || b == ',' || strings.IndexByte(websocketCommandSeparators, b) >= 0
}
