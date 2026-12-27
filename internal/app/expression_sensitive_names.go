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
// sqlitemaster. A word that ends in a credential word or system name with no
// ordinary-word homograph, behind at least two other letters, is found too, so
// userpwd and userpw are found while timetable, monkey and bypass keep the
// exception. Digits inside a name are also read as the letters they commonly
// stand for in leetspeak, so pa55word is found and t0kenizer is not; the digit
// 1 reads as i or as l at each place it appears, so credent1a1s is found
// (issue #628). A hash-algorithm name counts only when a digit run follows
// it, so sha256 and md5 are found and commit_sha and page_md stay ordinary
// (issue #565).

const (
	// expressionJoinedMinBytes is the shortest joined word that is found at
	// the end of a longer word without a separator, as pwd in userpwd and pw
	// in userpw.
	expressionJoinedMinBytes = 2
	// expressionJoinedMinPrefixBytes is the shortest prefix in front of a
	// joined word at the end of a longer word, so cmd and spin stay ordinary.
	expressionJoinedMinPrefixBytes = 2
	// expressionJoinedLongPrefixBytes is the shortest prefix in front of a
	// joined word that collides with an ordinary short word, so userhash is
	// found and rehash stays ordinary.
	expressionJoinedLongPrefixBytes = 3
	// expressionLeetDigits are the digits read as letters inside a name.
	expressionLeetDigits = "0123456789"
	// expressionLeetLetters maps the digit 0 to 9 to the letter it commonly
	// stands for in leetspeak; the digit 1 reads as i or as l.
	expressionLeetLetters = "oizeasgtbg"
)

// expressionSensitiveWords lists the words of a field name that mark it as
// holding a credential or naming a system table or column. It is the one list
// for function-call expressions; the tests read it. Single words are matched
// on their own (password, token, column) and two-word names only when joined
// (apikey, sqlitemaster). It also holds the truncated credential words pw,
// cred and pass, and the SQL Server system tables (sysobjects, syscolumns and
// similar).
var expressionSensitiveWords = wordSet(`
	apikey auth authorization bearer cookie cookies cred creds credential credentials
	hash hashes jwt key keys oauth pass passcode passphrase passwd password
	passwords pin pw pwd salt salts secret secrets session sessions ssn
	token tokens catalog catalogs column columns schema schemas table tables
	tablespace tablespaces pgshadow pgclass pgattribute sqlitemaster
	sqlitetempmaster sysobjects syscolumns syscomments sysdatabases sysdepends
	sysfilegroups sysfiles sysforeignkeys sysindexes sysmembers sysmessages
	syspermissions sysprotects sysreferences sysservers systypes sysusers`)

// expressionHashWords lists the hash-algorithm words that are sensitive only
// when a digit run follows them, as sha256 and md5, so commit_sha and page_md
// stay ordinary.
var expressionHashWords = wordSet(`md sha`)

// expressionJoinedWords lists the listed words that are found at the end of a
// longer word behind at least expressionJoinedMinPrefixBytes letters. They are
// credential compounds and system names with no ordinary-word homograph; key,
// pass, pin, salt, session and table are left out so monkey, bypass, lupin,
// basalt, possession and timetable keep the exception.
var expressionJoinedWords = wordSet(`
	apikey auth authorization bearer cookie cookies cred creds credential
	credentials jwt oauth passcode passphrase passwd password passwords pw pwd
	secret secrets ssn token tokens catalog catalogs column columns schema
	schemas tablespace tablespaces pgshadow pgclass pgattribute sqlitemaster
	sqlitetempmaster sysobjects syscolumns syscomments sysdatabases sysdepends
	sysfilegroups sysfiles sysforeignkeys sysindexes sysmembers sysmessages
	syspermissions sysprotects sysreferences sysservers systypes sysusers`)

// expressionJoinedLongWords lists the joined endings that need a prefix of at
// least expressionJoinedLongPrefixBytes letters, so userhash is found and
// rehash stays ordinary.
var expressionJoinedLongWords = wordSet(`hash hashes`)

// expressionJoinedMaxWordBytes is the longest joined word, bounding the
// suffixes expressionEndsSensitiveWord tests.
var expressionJoinedMaxWordBytes = max(
	expressionLongestWordBytes(expressionJoinedWords),
	expressionLongestWordBytes(expressionJoinedLongWords))

// expressionSensitiveName reports whether a plain field name stands for a
// credential or names a system table or column.
func expressionSensitiveName(name string) bool {
	if expressionNameSensitive(name) || expressionHashName(name) {
		return true
	}
	if !strings.ContainsAny(name, expressionLeetDigits) {
		return false
	}
	return expressionLeetNameSensitive(name)
}

// expressionLeetNameSensitive reports whether some reading of the leet digits
// in a name holds a listed word, with the digit 1 read as i or as l at each
// place it appears (issue #628).
func expressionLeetNameSensitive(name string) bool {
	words := expressionLeetWords(expressionLeetForm(name))
	for i, word := range words {
		if expressionLeetWordSensitive(word) || i > 0 && expressionLeetHolds(expressionSensitiveWords, words[i-1]+word) {
			return true
		}
	}
	return len(words) > 2 && expressionLeetHolds(expressionSensitiveWords, strings.Join(words, ""))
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

// expressionHashName reports whether a name holds a hash-algorithm word (md
// or sha) directly followed by a digit run, as in md5 or sha256, without
// refusing a bare sha or md field such as commit_sha or page_md.
func expressionHashName(name string) bool {
	start := 0
	for i := 0; i < len(name); i++ {
		if !expressionHashBoundary(name, i, start) {
			continue
		}
		if expressionHashEndsAt(name, start, i) {
			return true
		}
		start = expressionNextWordStart(name, i)
	}
	return false
}

// expressionHashBoundary reports whether the byte at the index is a word
// boundary: a digit, an underscore or the capital that begins a new word.
func expressionHashBoundary(name string, at, start int) bool {
	if name[at] >= '0' && name[at] <= '9' || name[at] == '_' {
		return true
	}
	return expressionCapitalStartsWord(name, at, start, expressionRawLower)
}

// expressionHashEndsAt reports whether a hash-algorithm word begins at start
// and a digit run follows it at the index.
func expressionHashEndsAt(name string, start, at int) bool {
	if name[at] < '0' || name[at] > '9' || at <= start {
		return false
	}
	return expressionHashWords[strings.ToLower(name[start:at])]
}

// expressionNextWordStart returns the start of the next word after a boundary
// at the index; a capital keeps its place as the first letter of the word.
func expressionNextWordStart(name string, at int) int {
	if name[at] >= '0' && name[at] <= '9' || name[at] == '_' {
		return at + 1
	}
	return at
}

// expressionWordSensitive reports whether a word is listed or ends in a joined
// word behind a prefix of at least expressionJoinedMinPrefixBytes letters.
func expressionWordSensitive(word string) bool {
	if expressionSensitiveWords[word] {
		return true
	}
	return expressionEndsSensitiveWord(word)
}

// expressionEndsSensitiveWord reports whether a word ends in a joined word
// behind at least its required prefix, so userpwd and userpw are found while
// cmd, spin, stable, timetable, monkey, bypass and rehash are not.
func expressionEndsSensitiveWord(word string) bool {
	for size := expressionJoinedMinBytes; size <= expressionJoinedMaxWordBytes && size <= len(word); size++ {
		tail := word[len(word)-size:]
		prefix := len(word) - size
		if expressionJoinedWords[tail] && prefix >= expressionJoinedMinPrefixBytes ||
			expressionJoinedLongWords[tail] && prefix >= expressionJoinedLongPrefixBytes {
			return true
		}
	}
	return false
}

// expressionLeetForm returns a spelling with every leet digit except 1
// replaced by the letter it commonly stands for; the digit 1 stays as a place
// holder that reads as i or as l.
func expressionLeetForm(name string) string {
	form := []byte(name)
	for i, b := range form {
		if b >= '0' && b <= '9' && b != '1' {
			form[i] = expressionLeetLetters[b-'0']
		}
	}
	return string(form)
}

// expressionLeetWordSensitive reports whether some reading of a leet word is
// listed or ends in a joined sensitive word behind its required prefix.
func expressionLeetWordSensitive(word string) bool {
	if expressionLeetHolds(expressionSensitiveWords, word) {
		return true
	}
	for size := expressionJoinedMinBytes; size <= expressionJoinedMaxWordBytes && size <= len(word); size++ {
		tail := word[len(word)-size:]
		prefix := len(word) - size
		if prefix >= expressionJoinedMinPrefixBytes && expressionLeetHolds(expressionJoinedWords, tail) ||
			prefix >= expressionJoinedLongPrefixBytes && expressionLeetHolds(expressionJoinedLongWords, tail) {
			return true
		}
	}
	return false
}

// expressionLeetHolds reports whether some reading of a leet word is a word
// of the set.
func expressionLeetHolds(set map[string]bool, word string) bool {
	for candidate := range set {
		if expressionLeetMatches(word, candidate) {
			return true
		}
	}
	return false
}

// expressionLeetMatches reports whether a leet word can be read as the target
// word: every byte is the same, or a place holder 1 where the target has i or
// l.
func expressionLeetMatches(word, target string) bool {
	if len(word) != len(target) {
		return false
	}
	for i := 0; i < len(word); i++ {
		if word[i] == target[i] {
			continue
		}
		if word[i] != '1' || target[i] != 'i' && target[i] != 'l' {
			return false
		}
	}
	return true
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
	return expressionSplitWords(name, expressionRawSeparates, expressionRawLower)
}

// expressionLeetWords splits a leet form into lower-case words at underscores
// and at the start of a new capitalised word. The digit 1 reads as a
// lower-case letter, so it neither ends a word nor changes where a capital
// begins one.
func expressionLeetWords(form string) []string {
	return expressionSplitWords(form, expressionLeetSeparates, expressionLeetLower)
}

// expressionSplitWords splits a name into lower-case words at separators and
// at the start of a new capitalised word; lower reports whether a byte is a
// lower-case letter.
func expressionSplitWords(name string, separates, lower func(byte) bool) []string {
	words := make([]string, 0, 4)
	start := 0
	for i := 0; i < len(name); i++ {
		if separates(name[i]) {
			if i > start {
				words = append(words, strings.ToLower(name[start:i]))
			}
			start = i + 1
			continue
		}
		if expressionCapitalStartsWord(name, i, start, lower) {
			words = append(words, strings.ToLower(name[start:i]))
			start = i
		}
	}
	if start < len(name) {
		words = append(words, strings.ToLower(name[start:]))
	}
	return words
}

// expressionRawSeparates reports whether a byte ends a word in the raw name:
// an underscore or a digit.
func expressionRawSeparates(b byte) bool {
	return b == '_' || b >= '0' && b <= '9'
}

// expressionRawLower reports whether a byte is a lower-case ASCII letter.
func expressionRawLower(b byte) bool {
	return b >= 'a' && b <= 'z'
}

// expressionLeetSeparates reports whether a byte ends a word in a leet form:
// an underscore; the other leet digits are already letters.
func expressionLeetSeparates(b byte) bool {
	return b == '_'
}

// expressionLeetLower reports whether a byte is a lower-case letter in a leet
// form; the digit 1 is one because it reads as i or as l.
func expressionLeetLower(b byte) bool {
	return b >= 'a' && b <= 'z' || b == '1'
}

// expressionCapitalStartsWord reports whether the byte at the index, a capital
// after a non-empty word, begins a new word: it follows a lower-case letter,
// or a capital run ends with it in front of a lower-case letter.
func expressionCapitalStartsWord(name string, at, start int, lower func(byte) bool) bool {
	if at == start || name[at] < 'A' || name[at] > 'Z' {
		return false
	}
	if lower(name[at-1]) {
		return true
	}
	return at+1 < len(name) && lower(name[at+1])
}
