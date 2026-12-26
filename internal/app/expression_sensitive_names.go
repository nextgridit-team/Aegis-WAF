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
// stand for in leetspeak, so pa55word is found and t0kenizer is not. A
// hash-algorithm name counts only when a digit run follows it, so sha256 and
// md5 are found and commit_sha and page_md stay ordinary (issue #565).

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
	// stands for in leetspeak; the digit 1 is read as i and as l.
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
	return expressionCapitalStartsWord(name, at, start)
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
