package app

import (
	"sync"
)

// The command-name share of the WebSocket first check. The names come
// from the bundled rule set's own Unix shell lists — the same data the
// engine's command rules read — so the first check and the engine share
// one vocabulary and cannot drift apart when the rule set is updated.
// A word of the folded image that is such a name — the word itself, a
// version-numbered spelling of it, or a hyphenated spelling that begins
// with it — is not plain, wherever it stands.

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

// websocketCommandNameByte reports whether b can occur in a command name
// token. Letters fold to ASCII lower case on the fly; the hyphens, dots and
// plus signs of names like c99-gcc, clang++ or pdb3. are part of the token.
func websocketCommandNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
		b == '_' || b == '-' || b == '.' || b == '+'
}

// websocketScanCommandWords reports whether the folded image carries a word
// from the rule set's own command lists: the word itself, a version-numbered
// spelling of it, or a hyphenated spelling that begins with it, wherever in
// the image it stands.
func websocketScanCommandWords(image []byte) bool {
	names := websocketRuleCommandNames()
	if len(names) == 0 {
		return false
	}
	index := 0
	for index < len(image) {
		if !websocketCommandNameByte(image[index]) {
			index++
			continue
		}
		start := index
		for index < len(image) && websocketCommandNameByte(image[index]) {
			index++
		}
		size := min(index-start, websocketCommandNameMaxBytes)
		if websocketFindCommandName(image[start:start+size], index-start, names) != "" {
			return true
		}
	}
	return false
}

// websocketFindCommandName reports the rule-set command name a token
// carries: the whole token, the name a version-numbered spelling begins
// with (python3.11 begins with python3), or the name a hyphenated spelling
// begins with (docker-compose begins with docker). length is the full token
// length, so a whole-token match is only possible for a token within the
// bound.
func websocketFindCommandName(token []byte, length int, names map[string]bool) string {
	if length <= len(token) && names[string(token)] {
		return string(token)
	}
	if versioned := websocketFindVersionedName(token, names); versioned != "" {
		return versioned
	}
	for position := len(token) - 1; position > 0; position-- {
		if token[position] == '-' && names[string(token[:position])] {
			return string(token[:position])
		}
	}
	return ""
}

// websocketFindVersionedName reports the rule-set command name a
// version-numbered spelling begins with: python3, perl5.38 and gcc-12 begin
// with python, perl and gcc. The version tail is digits with dots and
// hyphens as separators and at least one digit; a tail without a digit —
// letters, or a bare dot — names no program and does not count as the name.
// The split is searched longest name first, so a name that extends past a
// shorter one wins.
func websocketFindVersionedName(token []byte, names map[string]bool) string {
	// end is the start of the maximal run of version-tail bytes at the
	// token's end; a split in front of it would leave letters in the tail.
	end := len(token)
	for end > 0 && websocketVersionTailByte(token[end-1]) {
		end--
	}
	if end == len(token) {
		return ""
	}
	lastDigit := websocketLastVersionDigit(token, end)
	if lastDigit < 0 {
		return ""
	}
	for position := lastDigit; position >= end && position > 0; position-- {
		if names[string(token[:position])] {
			return string(token[:position])
		}
	}
	return ""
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
