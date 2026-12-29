package app

import "strings"

// CRS v4.32.0 narrowed the continuation the Unix command rules accept after
// the words that can start another command ("command", "env", "eval",
// "time", "watch"): the patterns of the rule sets before v4.32 accepted a
// separator and any further text after such a word, while the v4.32
// patterns read only option-like words before the next separator. Values
// that combine one of those words with a later command name therefore lost
// the weight the earlier rule sets gave them. Aegis restores the earlier
// continuation in the compiled engine only: the stored set bytes, digest,
// rule ids and the confirmation behavior stay unchanged, and the sentence
// checks keep setting the ordinary words aside where the rest of a line
// reads as plain text.
const (
	// commandWordContinuation is the narrowed continuation as CRS v4.32.0
	// writes it after the word group of the Unix command rules.
	commandWordContinuation = `)[\"']?(?:[\s\x0b]+-[^\s\x0b]+(?:[\s\x0b]+[^\s\x0b\-][^\s\x0b]*)?)*[\s\x0b\$&,<>\|]`
	// restoredWordContinuation is the continuation the rule sets before
	// CRS v4.32.0 accepted after the word group: optional obfuscation, an
	// optional quote, a separator from either version's separator class,
	// and further text. Complete markup tags and bracket runs that end at
	// white space or a separator are crossed so a word in the text keeps
	// its reach, while a word that sits inside a tag name is not read as a
	// command (issue #1110).
	restoredWordContinuation = `)[\"'\)\[\x5c]*(?:(?:(?:\|\||&&)[\s\x0b]*)?\$[!#\(\*\-0-9\?@_a-\{]*)?\x5c?[\"']?[\s\x0b\$&\),<>\|](?:[^<>]|<[^<>]*>|/?[^<>]*>|<(?:[^\s\x0b<>]|<)*[\s\x0b;|&()])*`
)

// commandWordContinuations returns the files compiled into the engine with
// the Unix command rules' word continuation restored, in a copy. Files
// without the narrowed continuation are returned unchanged.
func commandWordContinuations(files signatureFS) signatureFS {
	var patched signatureFS
	for name, data := range files {
		if !strings.HasSuffix(name, ".conf") || !strings.Contains(string(data), commandWordContinuation) {
			continue
		}
		if patched == nil {
			patched = signatureFS{}
			for otherName, otherData := range files {
				patched[otherName] = otherData
			}
		}
		patched[name] = []byte(strings.ReplaceAll(string(data), commandWordContinuation, restoredWordContinuation))
	}
	if patched != nil {
		return patched
	}
	return files
}
