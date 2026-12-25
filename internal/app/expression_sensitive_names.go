package app

import "strings"

// Function calls in automation expressions (issue #484) accept plain field
// names as arguments. A name that usually stands for a credential, or names a
// system table or column, does not belong in such an expression but does
// belong in an attempt to read a user table, so the function-call exception
// is not applied to it (issue #542).
//
// A name is compared as whole words, without regard to case. Words split at
// underscores, at digits and at a capital letter that begins a new word, so
// user_password and userPassword are found and tokenizer is not. Neighbouring
// words joined are compared too, so api_key and apiKey are found through
// apikey, and the whole name joined, so sqlite_master is found through
// sqlitemaster. A word that ends in a listed word of at least two bytes behind
// at least two other letters is found too, so userpwd and userpw are found and
// cmd and spin are not. Digits inside a name are also read as the letters they
// commonly stand for in leetspeak, so pa55word is found and t0kenizer is not
// (issue #565).

const (
	// expressionJoinedMinBytes is the shortest listed word that is found at
	// the end of a longer word without a separator, as pwd in userpwd and pw
	// in userpw.
	expressionJoinedMinBytes = 2
	// expressionJoinedMinPrefixBytes is the shortest prefix in front of a
	// listed word at the end of a longer word, so cmd and spin stay ordinary.
	expressionJoinedMinPrefixBytes = 2
	// expressionLeetDigits are the digits read as letters inside a name.
	expressionLeetDigits = "0123456789"
	// expressionLeetLetters maps the digit 0 to 9 to the letter it commonly
	// stands for in leetspeak; the digit 1 is read as i and as l.
	expressionLeetLetters = "oizeasgtbg"
)

// expressionSensitiveWords lists the words of a field name that mark it as
// holding a credential or naming a system table or column. It is the one list
// for function-call expressions; the tests read it. Single words are matched
// on their own (password, token, column) and two-word names only when joined
// (apikey, sqlitemaster). It also holds the hash-algorithm names md and sha
// (md5, sha256), the truncated credential words pw, cred and pass, and the
// SQL Server system tables (sysobjects, syscolumns and similar).
var expressionSensitiveWords = wordSet(`
	apikey auth authorization bearer cookie cookies cred creds credential credentials
	hash hashes jwt key keys md oauth pass passcode passphrase passwd password
	passwords pin pw pwd salt salts secret secrets session sessions sha ssn
	token tokens catalog catalogs column columns schema schemas table tables
	tablespace tablespaces pgshadow pgclass pgattribute sqlitemaster
	sqlitetempmaster sysobjects syscolumns syscomments sysdatabases sysdepends
	sysfilegroups sysfiles sysforeignkeys sysindexes sysmembers sysmessages
	syspermissions sysprotects sysreferences sysservers systypes sysusers`)

// expressionSensitiveMaxWordBytes is the longest listed word, bounding the
// suffixes expressionEndsSensitiveWord tests.
var expressionSensitiveMaxWordBytes = expressionLongestWordBytes(expressionSensitiveWords)

// expressionSensitiveName reports whether a plain field name stands for a
// credential or names a system table or column.
func expressionSensitiveName(name string) bool {
	if expressionNameSensitive(name) {
		return true
	}
	if !strings.ContainsAny(name, expressionLeetDigits) {
		return false
	}
	if expressionNameSensitive(expressionLeetForm(name, 'i')) {
		return true
	}
	return strings.IndexByte(name, '1') >= 0 && expressionNameSensitive(expressionLeetForm(name, 'l'))
}

// expressionNameSensitive reports whether one spelling of a field name holds a
// listed word.
func expressionNameSensitive(name string) bool {
	words := expressionNameWords(name)
	for i, word := range words {
		if expressionWordSensitive(word) || i > 0 && expressionSensitiveWords[words[i-1]+word] {
			return true
		}
	}
	return len(words) > 2 && expressionSensitiveWords[strings.Join(words, "")]
}

// expressionWordSensitive reports whether a word is listed or ends in a listed
// word behind a prefix of at least expressionJoinedMinPrefixBytes letters.
func expressionWordSensitive(word string) bool {
	if expressionSensitiveWords[word] {
		return true
	}
	return expressionEndsSensitiveWord(word)
}

// expressionEndsSensitiveWord reports whether a word ends in a listed word
// behind a prefix of at least expressionJoinedMinPrefixBytes letters, so
// userpwd and userpw are found and cmd, spin and stable are not.
func expressionEndsSensitiveWord(word string) bool {
	for size := expressionJoinedMinBytes; size <= expressionSensitiveMaxWordBytes && size+expressionJoinedMinPrefixBytes <= len(word); size++ {
		if expressionSensitiveWords[word[len(word)-size:]] {
			return true
		}
	}
	return false
}

// expressionLeetForm returns a spelling with every digit read as its leet
// letter; one is the letter read from the digit 1.
func expressionLeetForm(name string, one byte) string {
	form := []byte(name)
	for i, b := range form {
		if b >= '0' && b <= '9' {
			form[i] = expressionLeetLetter(b, one)
		}
	}
	return string(form)
}

// expressionLeetLetter returns the letter that a leet digit stands for.
func expressionLeetLetter(digit, one byte) byte {
	if digit == '1' {
		return one
	}
	return expressionLeetLetters[digit-'0']
}

// expressionLongestWordBytes returns the length of the longest word of a set.
func expressionLongestWordBytes(words map[string]bool) int {
	longest := 0
	for word := range words {
		if len(word) > longest {
			longest = len(word)
		}
	}
	return longest
}

// expressionNameWords splits a field name into lower-case words at
// underscores, at digits and at the start of a new capitalised word.
func expressionNameWords(name string) []string {
	words := make([]string, 0, 4)
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '_' || name[i] >= '0' && name[i] <= '9' {
			if i > start {
				words = append(words, strings.ToLower(name[start:i]))
			}
			start = i + 1
			continue
		}
		if expressionCapitalStartsWord(name, i, start) {
			words = append(words, strings.ToLower(name[start:i]))
			start = i
		}
	}
	if start < len(name) {
		words = append(words, strings.ToLower(name[start:]))
	}
	return words
}

// expressionCapitalStartsWord reports whether the byte at the index, a capital
// after a non-empty word, begins a new word: it follows a lower-case letter,
// or a capital run ends with it in front of a lower-case letter.
func expressionCapitalStartsWord(name string, at, start int) bool {
	if at == start || name[at] < 'A' || name[at] > 'Z' {
		return false
	}
	if previous := name[at-1]; previous >= 'a' && previous <= 'z' {
		return true
	}
	return at+1 < len(name) && name[at+1] >= 'a' && name[at+1] <= 'z'
}
