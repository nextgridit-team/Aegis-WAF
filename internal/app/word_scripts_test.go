package app

import (
	"testing"
)

// TestWordScripts checks how the word checks read words of ordinary text:
// a word of Latin letters, a word written entirely in one other script, and
// a word whose folded image is one of those are read; a word that mixes
// scripts, a word of letters that belong to no script of ordinary text and
// fold to none, and a word of one script that reads as a reserved SQL word
// through letters that look like Latin ones are not.
func TestWordScripts(t *testing.T) {
	t.Parallel()
	for name, word := range map[string]string{
		"latin":             "Revenue",
		"accented latin":    "Réduction",
		"cyrillic":          "выручка",
		"greek":             "έσοδα",
		"arabic":            "الإيرادات",
		"hangul":            "수익",
		"thai":              "รายได้",
		"han":               "前年同期比",
		"kana":              "となった",
		"han and kana":      "対象となった",
		"fullwidth latin":   "Ｒｅｖｅｎｕｅ",
		"number":            "12",
		"latin with number": "Q1",
	} {
		if !readableWords(word, percentageReserved) {
			t.Errorf("%s: not read: %q", name, word)
		}
	}
	// A text written in ASCII is read without a word pass: the words it
	// spells are the caller's to check, and the reserved-word check of the
	// same text refuses them.
	if !readableWords("revenue growth in q1", percentageReserved) {
		t.Error("ascii text: not read")
	}
	for name, word := range map[string]string{
		"mixed cyrillic and latin": "ѕеlect",
		"mixed latin and cyrillic": "uѕer",
		"mixed han and latin":      "対1a",
		"cyrillic sql word":        string([]rune{0x0441, 0x0430, 0x0455, 0x0435}),
		"cyrillic sql word two":    "ѕӏеер",
		"latin lookalike word":     "ın",
	} {
		if readableWords(word, percentageReserved) {
			t.Errorf("%s: read: %q", name, word)
		}
	}
}

// TestWordScriptsOfFoldedWords checks that words whose letters belong to no
// script of ordinary text are read in the image an application which folds
// characters sees: folded spellings of ordinary words keep their reading,
// and folded spellings of SQL words, and mixtures of folded and plain
// letters, do not.
func TestWordScriptsOfFoldedWords(t *testing.T) {
	t.Parallel()
	for name, word := range map[string]string{
		"bold word":    "𝐬𝐞𝐞",
		"mathematical": "𝐬𝐞𝐞 𝐭𝐡𝐞 𝐬𝐮𝐦𝐦𝐚𝐫𝐲",
		"circled":      "Ⓢee",
		"letterlike":   "ℓetter",
	} {
		if !readableWords(word, percentageReserved) {
			t.Errorf("%s: not read: %q", name, word)
		}
	}
	for name, word := range map[string]string{
		"bold sql word":           "𝐬𝐞𝐥𝐞𝐜𝐭",
		"bold and plain mixed":    "𝐬еlect",
		"bold and cyrillic mixed": "ѕ𝐬elect",
	} {
		if readableWords(word, percentageReserved) {
			t.Errorf("%s: read: %q", name, word)
		}
	}
}

// TestWordFamilyOf checks the script family of the letters of a word: Latin
// letters form one family, the Han, Hiragana and Katakana of Japanese one
// more, other named scripts their own, and letters that belong to no script
// of ordinary text the last.
func TestWordFamilyOf(t *testing.T) {
	t.Parallel()
	families := map[rune]string{}
	for word, want := range map[string]string{
		"Revenue": "Latin", "Ｒｅｖｅｎｕｅ": "Latin", "Réduction": "Latin",
		"выручка": "Cyrillic", "έσοδα": "Greek", "الإيرادات": "Arabic",
		"수익": "Hangul", "前年同期比": "Han+Kana", "となったッ": "Han+Kana",
	} {
		family, single := wordFamilyOf(word, families)
		if !single || family != want {
			t.Errorf("%s: family %q single %v", word, family, single)
		}
	}
	for _, word := range []string{"ѕеlect", "対1a"} {
		if family, single := wordFamilyOf(word, families); single {
			t.Errorf("%s: single family %q", word, family)
		}
	}
	if family, single := wordFamilyOf("𝐬𝐞𝐞", map[rune]string{}); !single || family != familyUnusual {
		t.Errorf("mathematical letters: family %q single %v", family, single)
	}
}

// TestLookalikeReservedWords checks the reading of words through letters
// that look like Latin ones: a word every letter of which the confusable
// data reads, and whose image is a reserved word, is refused; a word with a
// letter the data does not read, or whose image is no reserved word, is not.
func TestLookalikeReservedWords(t *testing.T) {
	t.Parallel()
	for name, word := range map[string]string{
		"cyrillic":   string([]rune{0x0441, 0x0430, 0x0455, 0x0435}),
		"cyrillic 2": "ѕӏеер",
		"latin":      "ın",
	} {
		if !lookalikeReserved(word, percentageReserved) {
			t.Errorf("%s: %q does not read as a reserved word", name, word)
		}
	}
	for name, word := range map[string]string{
		"not a reserved word": "сорт",
		"partial reading":     "ѕелецт",
		"number in the word":  "ѕ1",
	} {
		if lookalikeReserved(word, percentageReserved) {
			t.Errorf("%s: %q reads as a reserved word", name, word)
		}
	}
}
