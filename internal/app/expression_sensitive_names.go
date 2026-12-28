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
// exception. An ambiguous ending (key, keys, pass, passes, pin, pins, salt,
// salts, session, sessions, table, tables) is found directly behind an owner
// word or its plural, anywhere in the name and with capitals and underscores
// ignored, so userpass, dbpass, sessionkey, userspass, uSeRpass, systemstable
// and userpassport are found while bypass, monkey, basalt, timetable and
// possession keep the exception.
// Digits inside a name are also read as the letters they commonly stand for
// in leetspeak, so pa55word is found and t0kenizer is not; the digit 1 reads
// as i or as l at each place it appears, so credent1a1s is found (issue #628).
// A hash-algorithm name counts only when a digit run follows it, directly,
// behind underscores or in an acronym ending in one, so sha256, user_sha_256,
// myhash, dbhash, USHA256 and Usha256 are found while commit_sha, page_md and
// pasha256 stay ordinary (issue #565, #632).
//
// The name is finally read as a whole, as an attacker may spell it with
// characters that look alike (issue #801): the letters i and l, in either
// case, and the digit 1 read as either of the two letters; every digit reads
// as the letter it commonly stands for in leetspeak, the digit 6 as g or as
// b; and a digit run reads either as those letters or as a separator the
// word is joined across, wherever it stands in the name. Under that reading
// the words above are found wherever the plain spellings find them: as whole
// words, as the joined end of a longer word behind its required prefix,
// behind an owner word in front of an ambiguous ending, and as a
// hash-algorithm word in front of a digit run.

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
	// expressionLeetLetters maps the digit 0 to 9 to the letter it commonly
	// stands for in leetspeak; the digits 1 and 6 read as more than one
	// letter and are handled in expressionFoldByte.
	expressionLeetLetters = "oizeasgtbg"
	// expressionLookAlikeByte is the placeholder the letters i and l, in
	// either case, and the digit 1 fold to; it reads as either letter.
	expressionLookAlikeByte = '1'
	// expressionSixByte is the placeholder the digit 6 folds to; it reads as
	// g and as b.
	expressionSixByte = '6'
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
	hash hashes jwt key keys oauth pass passes passcode passphrase passwd
	password passwords pin pins pw pwd salt salts secret secrets session
	sessions ssn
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

// expressionAmbiguousJoinedWords lists the listed words that ordinary English
// words also end in. They are found directly behind an owner word or its
// plural, with capitals and underscores ignored and letters allowed after
// them, so userpass, dbpass, sessionkey, userspass, uSeRpass, systemstable and
// userpassport are found while bypass, monkey, basalt, timetable, passport and
// possession keep the exception.
var expressionAmbiguousJoinedWords = wordSet(`
	key keys pass passes pin pins salt salts session sessions table tables`)

// expressionOwnerPrefixes lists ordinary field-name words that name the owner
// of a credential or record.
var expressionOwnerPrefixes = wordSet(`
	account admin api app auth client customer database db login member owner
	profile service session sys system user`)

// expressionShortHashPrefixes lists the two-letter prefixes allowed in front
// of a hash compound, so myhash and dbhash are found while rehash keeps the
// exception.
var expressionShortHashPrefixes = wordSet(`db my`)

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
	return expressionReadingNameSensitive(name)
}

// expressionReadingNameSensitive reports whether a listed word can be read in
// the name in a spelling that mixes look-alike letters, leetspeak digits and
// digit runs read as separators, as the plain readings above do not
// (issue #801).
func expressionReadingNameSensitive(name string) bool {
	m := expressionReadingMatcher{name: name, runs: expressionRunEnds(name)}
	return m.readingWord() || m.readingOwnerEnding() || m.readingHash()
}

// expressionReadingMatcher reads folded target words in one name. Every read
// is remembered by target, position and letters read, so no target is read
// twice from the same place and a name of any shape costs work in proportion
// to its length (#801).
type expressionReadingMatcher struct {
	name  string
	runs  []int
	cells map[string][]int32
}

// reads reports whether the folded target word can be read from the
// position on: each of its letters is read by a name byte that folds to it,
// with underscore runs and digit runs that read as separators skipped
// between the letters, each in one step. A digit that can read as the needed
// letter may also read as a separator, so both readings are tried. It
// returns the position after the last letter read.
func (m *expressionReadingMatcher) reads(p int, target string) (int, bool) {
	return m.readsFrom(p, 0, target, m.slots(target))
}

// readsFrom reads target[i:] from the position on, remembering the outcome
// in the target's slots. A letter that does not read as the needed letter
// ends the read at once and is not remembered: it cannot be reached again
// another way.
func (m *expressionReadingMatcher) readsFrom(p, i int, target string, slots []int32) (int, bool) {
	if i == len(target) {
		return p, true
	}
	if p >= len(m.name) {
		return 0, false
	}
	b := m.name[p]
	if !expressionFoldMatches(expressionFoldByte(b), target[i]) &&
		b != '_' && (b < '0' || b > '9') {
		return 0, false
	}
	cell := &slots[p*(len(target)+1)+i]
	if *cell != 0 {
		if *cell < 0 {
			return 0, false
		}
		return int(*cell - 1), true
	}
	end, ok := m.readsStep(p, i, target, slots)
	if ok {
		*cell = int32(end + 1) //nolint:gosec // G115: end is a position in the name, bounded by its length and by expressionMaxBytes on every caller
	} else {
		*cell = -1
	}
	return end, ok
}

// readsStep reads the byte of the name at the position: as the letter it
// folds to, or, for a separator, by skipping its run in one step.
func (m *expressionReadingMatcher) readsStep(p, i int, target string, slots []int32) (int, bool) {
	b := m.name[p]
	if expressionFoldMatches(expressionFoldByte(b), target[i]) {
		if end, ok := m.readsFrom(p+1, i+1, target, slots); ok {
			return end, true
		}
	}
	if b == '_' || b >= '0' && b <= '9' {
		return m.readsFrom(m.runs[p], i, target, slots)
	}
	return 0, false
}

// slots returns the table that holds the outcomes of reading the target,
// allocating it on first use. A slot holds 0 while the outcome is unknown,
// -1 for a failed read and the position after the last letter read plus one
// for a successful one.
func (m *expressionReadingMatcher) slots(target string) []int32 {
	slots, ok := m.cells[target]
	if !ok {
		if m.cells == nil {
			m.cells = map[string][]int32{}
		}
		slots = make([]int32, (len(m.name)+1)*(len(target)+1))
		m.cells[target] = slots
	}
	return slots
}

// expressionFoldByte returns the letter a name byte reads as when characters
// that look alike are interchangeable: the letters i and l, in either case,
// and the digit 1 read as one placeholder that matches either letter, the
// digit 6 reads as g or as b, and another byte is folded by
// expressionFoldPlainByte.
func expressionFoldByte(b byte) byte {
	if b == 'i' || b == 'I' || b == 'l' || b == 'L' || b == '1' {
		return expressionLookAlikeByte
	}
	if b == '6' {
		return expressionSixByte
	}
	return expressionFoldPlainByte(b)
}

// expressionFoldPlainByte folds a byte that is not a look-alike placeholder:
// a capital reads as its lower-case letter, and another digit reads as the
// letter it commonly stands for in leetspeak.
func expressionFoldPlainByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 'a' - 'A'
	}
	if b >= '0' && b <= '9' {
		return expressionLeetLetters[b-'0']
	}
	return b
}

// expressionFoldWord folds a listed word: its letters i and l read as the
// placeholder that matches either letter.
func expressionFoldWord(word string) string {
	form := []byte(word)
	for i, b := range form {
		form[i] = expressionFoldByte(b)
	}
	return string(form)
}

// expressionFoldMatches reports whether a folded name byte reads as a folded
// target byte: they are the same, or the name byte is the digit 6 and the
// target byte is g or b.
func expressionFoldMatches(f, t byte) bool {
	if f == t {
		return true
	}
	return f == expressionSixByte && (t == 'g' || t == 'b')
}

// expressionFoldedSet returns the folded forms of the words of a set.
func expressionFoldedSet(set map[string]bool) []string {
	folded := make([]string, 0, len(set))
	for word := range set {
		folded = append(folded, expressionFoldWord(word))
	}
	return folded
}

// expressionFoldedOwnerPrefixes, expressionFoldedAmbiguousWords and
// expressionFoldedHashWords hold the folded forms of those lists.
var (
	expressionFoldedOwnerPrefixes  = expressionFoldedSet(expressionOwnerPrefixes)
	expressionFoldedAmbiguousWords = expressionFoldedSet(expressionAmbiguousJoinedWords)
	expressionFoldedHashWords      = expressionFoldedSet(expressionHashWords)
)

// expressionReadingKind marks the rule a folded target word is checked
// under: a whole listed word, the joined end of a longer word, or a joined
// hash word behind a longer prefix.
type expressionReadingKind int

const (
	expressionReadingWhole expressionReadingKind = iota
	expressionReadingJoined
	expressionReadingJoinedLong
)

// expressionReadingTarget is a word of the sensitive, joined and joined-long
// lists in folded form, with the rule that finds it.
type expressionReadingTarget struct {
	folded string
	kind   expressionReadingKind
}

// expressionReadingTargets holds the folded target words bucketed by the
// first letter a name byte must read as to begin them; the digit 6 begins
// the words that begin with g or b.
var expressionReadingTargets = expressionReadingTargetIndex()

// expressionReadingTargetIndex builds the bucketed target words.
func expressionReadingTargetIndex() map[byte][]expressionReadingTarget {
	index := map[byte][]expressionReadingTarget{}
	add := func(set map[string]bool, kind expressionReadingKind) {
		for word := range set {
			folded := expressionFoldWord(word)
			index[folded[0]] = append(index[folded[0]], expressionReadingTarget{folded, kind})
		}
	}
	add(expressionSensitiveWords, expressionReadingWhole)
	add(expressionJoinedWords, expressionReadingJoined)
	add(expressionJoinedLongWords, expressionReadingJoinedLong)
	for _, letter := range []byte{'g', 'b'} {
		index[expressionSixByte] = append(index[expressionSixByte], index[letter]...)
	}
	return index
}

// readingWord reports whether a listed word, or a listed joined word as the
// end of a longer word, can be read in the name.
func (m *expressionReadingMatcher) readingWord() bool {
	for t := 0; t < len(m.name); t++ {
		for _, target := range expressionReadingTargets[expressionFoldByte(m.name[t])] {
			if m.readingTargetFound(t, target) {
				return true
			}
		}
	}
	return false
}

// readingTargetFound reports whether the target can be read starting at the
// position and counts under its rule.
func (m *expressionReadingMatcher) readingTargetFound(t int, target expressionReadingTarget) bool {
	end, ok := m.reads(t, target.folded)
	if !ok || !expressionWordEndsAt(m.name, end) {
		return false
	}
	switch target.kind {
	case expressionReadingWhole:
		return expressionWordStartsAt(m.name, t)
	case expressionReadingJoined:
		return expressionWordPrefix(m.name, t) >= expressionJoinedMinPrefixBytes
	default:
		return expressionJoinedLongPrefix(m.name, t)
	}
}

// expressionRunEnds returns, for each digit and underscore byte of the name,
// the position after the run of that byte it belongs to, so a run read as a
// separator is skipped in one step. A run holds one kind of byte only, so a
// digit run ends in front of a following underscore and the other way round.
func expressionRunEnds(name string) []int {
	runs := make([]int, len(name))
	for i := 0; i < len(name); {
		kind := expressionRunKind(name[i])
		if kind == expressionNoRun {
			i++
			continue
		}
		end := i + 1
		for end < len(name) && expressionRunKind(name[end]) == kind {
			end++
		}
		for j := i; j < end; j++ {
			runs[j] = end
		}
		i = end
	}
	return runs
}

const (
	// expressionNoRun marks a byte that belongs to no separator run.
	expressionNoRun = iota
	// expressionUnderscoreRun and expressionDigitRun mark the two kinds of
	// separator run a name byte can belong to.
	expressionUnderscoreRun
	expressionDigitRun
)

// expressionRunKind returns which kind of separator run a byte belongs to.
func expressionRunKind(b byte) int {
	switch {
	case b == '_':
		return expressionUnderscoreRun
	case b >= '0' && b <= '9':
		return expressionDigitRun
	default:
		return expressionNoRun
	}
}

// expressionSeparatesWord reports whether a byte separates words in a name:
// an underscore or a digit.
func expressionSeparatesWord(b byte) bool {
	return b == '_' || b >= '0' && b <= '9'
}

// expressionWordStartsAt reports whether a word begins at the position: the
// start of the name, a separator in front of it, or a capital that begins a
// new word in front of the letters of its own word.
func expressionWordStartsAt(name string, at int) bool {
	if at == 0 || expressionSeparatesWord(name[at-1]) {
		return true
	}
	start := at - expressionWordPrefix(name, at)
	return expressionCapitalStartsWord(name, at, start, expressionRawLower)
}

// expressionWordEndsAt reports whether the word read up to the position ends
// there: the end of the name, a separator behind it, or a capital that
// begins a new word behind it. A digit in front of the end does not end the
// word: the reading read it as a letter.
func expressionWordEndsAt(name string, end int) bool {
	if end == len(name) || expressionSeparatesWord(name[end]) {
		return true
	}
	start := end - expressionWordPrefix(name, end)
	return expressionCapitalStartsWord(name, end, start, expressionRawLower)
}

// expressionWordPrefix returns the number of letters in front of the
// position in the same word, back to the nearest underscore; digits read as
// letters here, and capitals do not end the word.
func expressionWordPrefix(name string, t int) int {
	start := t
	for start > 0 && name[start-1] != '_' {
		start--
	}
	return t - start
}

// expressionJoinedLongPrefix reports whether the letters in front of a
// joined hash word at the position are long enough, or one of the short
// allowed prefixes.
func expressionJoinedLongPrefix(name string, t int) bool {
	prefix := expressionWordPrefix(name, t)
	if prefix >= expressionJoinedLongPrefixBytes {
		return true
	}
	for short := range expressionShortHashPrefixes {
		if prefix == len(short) && expressionReadsPrefix(name, t, short) {
			return true
		}
	}
	return false
}

// expressionReadsPrefix reports whether the bytes in front of the position
// read as the short word.
func expressionReadsPrefix(name string, t int, short string) bool {
	for i := 0; i < len(short); i++ {
		if !expressionFoldMatches(expressionFoldByte(name[t-len(short)+i]), short[i]) {
			return false
		}
	}
	return true
}

// readingOwnerEnding reports whether an owner word, or its plural, directly
// in front of an ambiguous ending can be read in the name.
func (m *expressionReadingMatcher) readingOwnerEnding() bool {
	for t := 0; t < len(m.name); t++ {
		for _, owner := range expressionFoldedOwnerPrefixes {
			end, ok := m.reads(t, owner)
			if ok && m.readingOwnerBeforeAmbiguous(end) {
				return true
			}
		}
	}
	return false
}

// readingOwnerBeforeAmbiguous reports whether an ambiguous ending can be
// read directly behind the position, behind an optional plural s.
func (m *expressionReadingMatcher) readingOwnerBeforeAmbiguous(p int) bool {
	if p >= len(m.name) {
		return false
	}
	if m.readingAmbiguousAt(p) {
		return true
	}
	return expressionFoldByte(m.name[p]) == 's' && m.readingAmbiguousAt(p+1)
}

// readingAmbiguousAt reports whether an ambiguous ending can be read
// starting at the position; letters may follow it.
func (m *expressionReadingMatcher) readingAmbiguousAt(p int) bool {
	for _, ending := range expressionFoldedAmbiguousWords {
		if _, ok := m.reads(p, ending); ok {
			return true
		}
	}
	return false
}

// readingHash reports whether a hash-algorithm word can be read in front of
// a digit run, with the letters in front of it beginning the word or all
// capitals, as expressionHashName finds in a plain name.
func (m *expressionReadingMatcher) readingHash() bool {
	for t := 0; t < len(m.name); t++ {
		for _, word := range expressionFoldedHashWords {
			end, ok := m.reads(t, word)
			if ok && expressionRunFollows(m.name, end) && expressionHashBeginsAt(m.name, t) {
				return true
			}
		}
	}
	return false
}

// expressionRunFollows reports whether a digit run follows the position,
// directly or behind underscores.
func expressionRunFollows(name string, p int) bool {
	for p < len(name) && name[p] == '_' {
		p++
	}
	return p < len(name) && name[p] >= '0' && name[p] <= '9'
}

// expressionHashBeginsAt reports whether a hash word at the position begins
// its word, or the letters in front of it are all capitals.
func expressionHashBeginsAt(name string, t int) bool {
	if expressionWordStartsAt(name, t) {
		return true
	}
	start := t
	for start > 0 && !expressionWordStartsAt(name, start) {
		start--
	}
	for i := start; i < t; i++ {
		if name[i] < 'A' || name[i] > 'Z' {
			return false
		}
	}
	return start < t
}

// expressionNameSensitive reports whether one spelling of a field name holds a
// listed word, checked with capitals splitting words and again with capitals
// folded so a capital inside a name does not hide the owner or the ending.
func expressionNameSensitive(name string) bool {
	if expressionNameWordsSensitive(name) || expressionOwnerEndingSensitive(name) {
		return true
	}
	lower := strings.ToLower(name)
	return lower != name && expressionNameWordsSensitive(lower)
}

// expressionNameWordsSensitive reports whether the words of a spelling hold a
// listed word, a listed joined pair or a listed whole joined name.
func expressionNameWordsSensitive(name string) bool {
	words := expressionNameWords(name)
	for i, word := range words {
		if expressionWordSensitive(word) || i > 0 && expressionSensitiveWords[words[i-1]+word] {
			return true
		}
	}
	return len(words) > 2 && expressionSensitiveWords[strings.Join(words, "")]
}

// expressionOwnerEndingSensitive reports whether a name holds an owner word,
// or its plural, directly followed by an ambiguous ending, anywhere in the
// name with capitals and underscores ignored: userpass, userspass, uSeRpass,
// systemstable and userpassport are found while bypass, monkey, basalt,
// timetable, passport and mytable keep the exception.
func expressionOwnerEndingSensitive(name string) bool {
	return expressionOwnerEndingMatches(expressionJoinedName(name), expressionRawStarts)
}

// expressionJoinedName returns a name in lower case without underscores.
func expressionJoinedName(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", ""))
}

// expressionOwnerEndingMatches reports whether a joined name holds an owner
// word, or its plural, directly followed by an ambiguous ending, with the
// given prefix matcher.
func expressionOwnerEndingMatches(joined string, starts func(word, text string) bool) bool {
	for i := 0; i < len(joined); i++ {
		if expressionOwnerStartsAmbiguous(joined[i:], starts) {
			return true
		}
	}
	return false
}

// expressionOwnerStartsAmbiguous reports whether the text starts with an owner
// word, or with an owner word and a plural s, directly followed by an
// ambiguous ending.
func expressionOwnerStartsAmbiguous(text string, starts func(word, text string) bool) bool {
	for owner := range expressionOwnerPrefixes {
		if !starts(owner, text) {
			continue
		}
		rest := text[len(owner):]
		if expressionStartsAmbiguous(rest, starts) ||
			strings.HasPrefix(rest, "s") && expressionStartsAmbiguous(rest[1:], starts) {
			return true
		}
	}
	return false
}

// expressionStartsAmbiguous reports whether text begins with an ambiguous
// ending, so pass, passes, passport and pins all count.
func expressionStartsAmbiguous(text string, starts func(word, text string) bool) bool {
	for word := range expressionAmbiguousJoinedWords {
		if starts(word, text) {
			return true
		}
	}
	return false
}

// expressionRawStarts reports whether a plain text starts with a word.
func expressionRawStarts(word, text string) bool {
	return strings.HasPrefix(text, word)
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
// and a digit run follows it at the index, directly or behind underscores.
func expressionHashEndsAt(name string, start, at int) bool {
	if at <= start || !expressionHashWord(name[start:at]) {
		return false
	}
	next := at
	for next < len(name) && name[next] == '_' {
		next++
	}
	return next < len(name) && name[next] >= '0' && name[next] <= '9'
}

// expressionHashWord reports whether a word is a hash-algorithm word, or an
// acronym ending in one, as USHA and Usha are.
func expressionHashWord(word string) bool {
	lower := strings.ToLower(word)
	if expressionHashWords[lower] {
		return true
	}
	return expressionAcronymHashSuffix(word, lower)
}

// expressionAcronymHashSuffix reports whether an acronym ending in a
// hash-algorithm word has capitals in front of the hash word, so USHA and
// Usha are found while pasha is not.
func expressionAcronymHashSuffix(word, lower string) bool {
	for hash := range expressionHashWords {
		if len(lower) > len(hash) && strings.HasSuffix(lower, hash) &&
			expressionAllCapitals(word[:len(word)-len(hash)]) {
			return true
		}
	}
	return false
}

// expressionAllCapitals reports whether every byte is an ASCII capital letter.
func expressionAllCapitals(word string) bool {
	if word == "" {
		return false
	}
	for i := 0; i < len(word); i++ {
		if word[i] < 'A' || word[i] > 'Z' {
			return false
		}
	}
	return true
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
	return expressionEndsSensitive(word, expressionSetHolds)
}

// expressionEndsSensitive reports whether a word ends in a joined sensitive
// word behind a prefix, under the given word matcher.
func expressionEndsSensitive(word string, holds func(map[string]bool, string) bool) bool {
	for size := expressionJoinedMinBytes; size <= expressionJoinedMaxWordBytes && size <= len(word); size++ {
		if expressionEndingSensitive(word[:len(word)-size], word[len(word)-size:], holds) {
			return true
		}
	}
	return false
}

// expressionJoinedEndingSensitive reports whether a word ending tail behind
// prefix is sensitive: a credential compound or system name, or a hash
// compound behind a long or owner prefix.
func expressionJoinedEndingSensitive(prefix, tail string) bool {
	return expressionEndingSensitive(prefix, tail, expressionSetHolds)
}

// expressionEndingSensitive reports whether a word ending tail behind prefix
// is sensitive under the given word matcher.
func expressionEndingSensitive(prefix, tail string, holds func(map[string]bool, string) bool) bool {
	if len(prefix) < expressionJoinedMinPrefixBytes {
		return false
	}
	if holds(expressionJoinedWords, tail) {
		return true
	}
	if holds(expressionJoinedLongWords, tail) {
		return len(prefix) >= expressionJoinedLongPrefixBytes || holds(expressionShortHashPrefixes, prefix)
	}
	return false
}

// expressionSetHolds reports whether a word is a member of a set.
func expressionSetHolds(set map[string]bool, word string) bool {
	return set[word]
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
