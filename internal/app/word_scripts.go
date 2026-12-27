package app

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// The script families of the word checks: which writing systems a word may
// be written in so that the check can read it. Latin letters form one
// family, accents and compatibility forms such as fullwidth letters
// included. The Han, Hiragana and Katakana letters of written Japanese form
// one more, because that writing system uses the three together. Every
// other named script of ordinary text is a family of its own. Letters that
// belong to no script of ordinary text — the mathematical alphabets and
// similar letterlike characters, which the Unicode script data leaves
// common — form the last family; a word of them is read only through the
// folded image that an application which folds characters sees.
const (
	familyLatin   = "Latin"
	familyUnusual = "unusual"
)

// wordFamily returns the script family of one letter, as above.
func wordFamily(r rune) string {
	switch {
	case unicode.Is(unicode.Latin, r):
		return familyLatin
	case unicode.Is(unicode.Han, r), unicode.Is(unicode.Hiragana, r), unicode.Is(unicode.Katakana, r):
		return "Han+Kana"
	}
	for name, table := range unicode.Scripts {
		if !unicode.Is(table, r) {
			continue
		}
		if name == "Common" || name == "Inherited" {
			return familyUnusual
		}
		return name
	}
	return familyUnusual
}

// readableWords reports whether the check can read every word of a text,
// and none of the words it reads is one of the reserved words. A word is
// read when its letters are Latin, or when it is written entirely in one
// other script of ordinary text, or when the folded image of it — the image
// an application which folds characters reads — is such a word; a word that
// mixes scripts, or whose letters belong to no script of ordinary text and
// fold to none, is not read. A word of one script that reads as one of the
// reserved words through letters that look like Latin ones is not read
// either. Numbers are read as they stand. A text written in ASCII is read
// without a word pass: every word of it is Latin, and a word of it that
// the pass could refuse is a reserved word spelled in ASCII, which the
// reserved-word check of the same text and the same words — run beside
// this pass by its caller — refuses as well, so the pass adds no verdict
// of its own to such a text.
func readableWords(text string, reserved map[string]bool) bool {
	ascii := true
	for i := 0; i < len(text); i++ {
		if text[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return true
	}
	families := map[rune]string{}
	for _, token := range percentageWords.FindAllString(text, -1) {
		if !readableWord(token, reserved, families) {
			return false
		}
	}
	return true
}

// readableWord reports whether one word of letters and numbers is read as
// above; a number is read as it stands. families remembers the script
// family of each letter it has seen.
func readableWord(word string, reserved map[string]bool, families map[rune]string) bool {
	if !strings.ContainsFunc(word, unicode.IsLetter) {
		return true
	}
	if !strings.ContainsFunc(word, func(r rune) bool { return r >= utf8.RuneSelf }) {
		// The letters of a word of ASCII are Latin, and its image through
		// letters that look like Latin ones is the word itself.
		return !lookalikeReserved(word, reserved)
	}
	family, single := wordFamilyOf(word, families)
	if single {
		if lookalikeReserved(word, reserved) {
			return false
		}
		if family != familyUnusual {
			return true
		}
	}
	// A word of mixed scripts, or of letters that belong to no script of
	// ordinary text, is read in its folded image, when folding changes it.
	// Folding is idempotent, so this reads at most one image more.
	folded := norm.NFKC.String(word)
	return folded != word && readableWord(folded, reserved, families)
}

// wordFamilyOf returns the one script family of the letters of a word, and
// whether all its letters belong to it. A word without letters has none;
// numbers between the letters do not divide it.
func wordFamilyOf(word string, families map[rune]string) (string, bool) {
	family := ""
	for _, r := range word {
		if !unicode.IsLetter(r) {
			continue
		}
		known, seen := families[r]
		if !seen {
			known = wordFamily(r)
			families[r] = known
		}
		if family == "" {
			family = known
			continue
		}
		if family != known {
			return "", false
		}
	}
	return family, family != ""
}

// lookalikeReserved reports whether a word reads as one of the reserved
// words through letters that look like Latin ones: every letter of the word
// is read, ASCII letters as they stand and the others through the entries
// of the confusable data, and the letters they spell are one of the
// reserved words. A word with a letter the data does not read as Latin
// cannot spell them.
func lookalikeReserved(word string, reserved map[string]bool) bool {
	var image strings.Builder
	for _, r := range word {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			image.WriteRune(r)
			continue
		}
		letters, ok := confusableASCII[r]
		if !ok {
			return false
		}
		image.WriteString(letters)
	}
	return reserved[strings.ToLower(image.String())]
}
