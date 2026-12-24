package app

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	libinjection "github.com/corazawaf/libinjection-go"
)

// Function words (issue #452), part of structured text confirmation. Words such
// as user, database, quote or interval are also names of SQL functions, so
// 942140, 942151 and 942190 read "The new user (Kim) cannot sign in." as a call,
// and libinjection (942100) agrees on some texts.
//
// A remark in parentheses behind such a word is set aside when SQL cannot call
// the function with it, because the statement would be a syntax error:
//
//   - The remark has two plain words, or a number and a word, with only spaces
//     between them. The arguments of a call need a comma or an operator there.
//     MySQL and MariaDB accept an alias, but only for functions that users add
//     and, in MariaDB, for geometry. So the name has to be one that the rules
//     know, and none of these.
//   - Or a plain word stands directly in front of the name. Behind a word that
//     is no operator and no keyword, SQL expects no expression. As the alias of
//     a table with a list of columns the text would be valid, but calls nothing.
//
// Words are plain when they are ASCII, because a database may convert other
// letters, and when they are not in the lists of SQL words. The remark itself
// has no quote, operator, comment or parenthesis, so it is code or part of a
// string as a whole. Each rule is then applied again to the value without these
// remarks, and its weight is left out only when it finds nothing there. So a
// value passes only when it would also pass without its remarks.

const (
	databaseNameRule = 942140
	informationRule  = 942190
	// functionWordsBytes bounds the values considered.
	functionWordsBytes = 4096
	// functionRemarkBytes and functionRemarkCount bound one remark and how many
	// a value may have.
	functionRemarkBytes = 300
	functionRemarkCount = 100
	// wordInFrontBytes is how far the check looks for the word in front of a
	// name. A longer word is cut, and then is no word of SQL either.
	wordInFrontBytes = 64
	sqlRuleFile      = "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"
)

var (
	// functionRemark is a name and a remark in parentheses behind it.
	functionRemark = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_]+)[ \t\r\n]*\(([\p{Lu}\p{Ll}\p{Lo}\p{N} .,:!?%&/€–-]+)\)`)
	// remarkWord is a plain word, remarkFirst a plain word or a number.
	remarkWord  = regexp.MustCompile(`^[A-Za-z]{2,}$`)
	remarkFirst = regexp.MustCompile(`^(?:[A-Za-z]+|[0-9]{1,9})$`)
	// wordInFront is the last word of a text.
	wordInFront = regexp.MustCompile(`(?:^|[ \t\r\n>(,])([A-Za-z]+)$`)
	// functionEscape finds what the rules decode or remove before they match,
	// and signs that begin a comment.
	functionEscape = regexp.MustCompile(`%(?:[0-9A-Fa-f]{2}|[uU])|/\*|[-–—]{2}|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)
	// commentSigns are what 942190 removes before it matches.
	commentSigns = strings.NewReplacer("/*", "", "*/", "", "--", "", "#", "")
)

// functionReserved lists further words that SQL allows beside an expression or
// inside the parentheses of a call: operators of single databases, keywords,
// and the names of data types.
var functionReserved = wordSet(`
	absent action after against apply ascii at attach authorization before
	bigint bit blob bool boolean both box byte bytea bytes char character clob
	columns concat conditional connect containing contains content conversion
	count date datetime datetime2 dec decimal deferred delayed detach document
	double each elements empty encoding eq equals eqv error evalname every
	exclude execute external final float following format function ge go gt
	handler hierarchyid high ignore image imp immediate include initial int
	int2 int4 int8 integer intersects invalid iterate json jsonb keep key keys
	language large le leading leave level listen long longblob longtext loop
	low lt materialized mediumblob mediumint mediumtext member mode money name
	national nchar ne nested next nfc nfd nfkc nfkd nocase notify ntext number
	numeric nvarchar object omit ordinality out output overflow overriding
	passing path percent placing pragma precedes preceding precision prefix
	preserve pretty prewhere qualify quick quotes raiserror range raw real ref
	refresh reset resignal respect reverse sample satisfies scalar sequence
	session setof sets signal signed skip smallint standalone starting statement
	step strict string strip succeeds system tablesample text ties time timestamp
	timestamptz tinyblob tinyint tinytext trailing transaction treat typed
	unbounded unconditional unnest unpivot unsigned use utf8 utf8mb4 vacuum
	valued varbinary varchar varchar2 variadic varying version waitfor
	whitespace wrapper xml year zerofill zone`)

// definitionWords stand in front of a name with a list of columns, in which a
// name and a type have no comma between them.
var definitionWords = wordSet(`as exists index on table trigger type view`)

// geometryNames are the functions of 942151 whose arguments MariaDB accepts with
// an alias, as in polygon(a b).
var geometryNames = wordSet(`geometrycollection linestring multilinestring multipoint multipolygon polygon`)

// sqlFunctionRules keeps the patterns compiled last, as unixCommands does.
var sqlFunctionRules struct {
	sync.Mutex
	sources  map[int]string
	patterns map[int]*regexp.Regexp
}

// sqlPatterns holds the patterns of the three rules by rule id. A rule that
// cannot be read is nil.
type sqlPatterns map[int]*regexp.Regexp

// functionPatterns returns the patterns of a rule set.
func functionPatterns(files signatureFS) sqlPatterns {
	found := sqlPatterns{}
	for _, id := range []int{sqlFunctionRule, databaseNameRule, informationRule} {
		found[id] = sqlRulePattern(files, id)
	}
	return found
}

// sqlRulePattern returns the pattern of a rule for SQL in a rule set, compiled
// as the engine compiles it, or nil when it cannot be read.
func sqlRulePattern(files signatureFS, id int) *regexp.Regexp {
	source := sqlRuleSource(files[sqlRuleFile], id)
	if source == "" {
		return nil
	}
	sqlFunctionRules.Lock()
	defer sqlFunctionRules.Unlock()
	if sqlFunctionRules.sources[id] == source {
		return sqlFunctionRules.patterns[id]
	}
	pattern, e := regexp.Compile("(?sm)" + strings.ReplaceAll(source, `\"`, `"`))
	if e != nil {
		return nil
	}
	if sqlFunctionRules.sources == nil {
		sqlFunctionRules.sources, sqlFunctionRules.patterns = map[int]string{}, map[int]*regexp.Regexp{}
	}
	sqlFunctionRules.sources[id], sqlFunctionRules.patterns[id] = source, pattern
	return pattern
}

// sqlRuleSource returns the text of a rule's pattern: what stands between the
// operator and the end of the line in front of the rule's id.
func sqlRuleSource(file []byte, id int) string {
	end := bytes.Index(file, []byte("\" \\\n    \"id:"+strconv.Itoa(id)+","))
	if end < 0 {
		return ""
	}
	line := file[bytes.LastIndexByte(file[:end], '\n')+1 : end]
	_, source, _ := bytes.Cut(line, []byte(` "@rx `))
	return string(source)
}

// functionWordRule reports whether a rule reads function words as calls.
func functionWordRule(id int) bool {
	return id == sqlDetectorRule || id == sqlFunctionRule || id == databaseNameRule || id == informationRule
}

// onlyFunctionWords returns the check of one rule: whether a value has remarks
// behind function words and the rule finds nothing in the rest of it.
func onlyFunctionWords(files signatureFS, id int) func(string) bool {
	return func(value string) bool {
		if len(value) > functionWordsBytes || !utf8.ValidString(value) || functionEscape.MatchString(value) {
			return false
		}
		patterns := functionPatterns(files)
		rest := patterns.withoutRemarks(value)
		if rest == value {
			return false
		}
		// The rules decode a plus sign to a space, and it can hide or reveal SQL.
		decoded := strings.ReplaceAll(rest, "+", " ")
		return !patterns.find(id, rest) && (decoded == rest || !patterns.find(id, decoded))
	}
}

// find reports whether a rule matches a text, or whether that is unknown.
func (p sqlPatterns) find(id int, text string) bool {
	if id == sqlDetectorRule {
		found, _ := libinjection.IsSQLi(text)
		return found
	}
	pattern := p[id]
	bare := commentSigns.Replace(text)
	return pattern == nil || pattern.MatchString(text) || bare != text && pattern.MatchString(bare)
}

// withoutRemarks replaces every remark that cannot be the arguments of a call by
// a space.
func (p sqlPatterns) withoutRemarks(value string) string {
	var kept strings.Builder
	copied := 0
	for _, at := range functionRemark.FindAllStringSubmatchIndex(value, functionRemarkCount) {
		if at[5]-at[4] > functionRemarkBytes || !p.inertCall(lastWord(value[:at[2]]), strings.ToLower(value[at[2]:at[3]]), value[at[4]:at[5]]) {
			continue
		}
		kept.WriteString(value[copied : at[4]-1])
		kept.WriteString(" ")
		copied = at[1]
	}
	kept.WriteString(value[copied:])
	return kept.String()
}

// lastWord returns the last word of the text in front of a name, in lower case,
// or nothing. A name takes all letters in front of it, so blanks stand between.
func lastWord(before string) string {
	text := strings.TrimRight(before, " \t\r\n")
	found := wordInFront.FindStringSubmatch(text[max(0, len(text)-wordInFrontBytes):])
	if found == nil {
		return ""
	}
	return strings.ToLower(found[1])
}

// inertCall reports whether SQL cannot call the function name with the remark in
// parentheses, behind the word in front of it.
func (p sqlPatterns) inertCall(word, name, remark string) bool {
	switch {
	case definitionWords[word]:
		return false
	case word == "at":
		// AT needs TIME ZONE or LOCAL behind it, as opposed to "at least (2)".
		return true
	case word == "new" && name != "xmltype" && p.know(name):
		// NEW makes an object of a type, and XMLTYPE is the only name of a
		// function that is also one.
		return true
	case word != "" && !sqlWord(word):
		return true
	}
	return hasWordPair(remark) && !geometryNames[name] && p.know(name)
}

// know reports whether one of the rules reads a name as a function.
func (p sqlPatterns) know(name string) bool {
	for _, pattern := range p {
		if pattern != nil && pattern.MatchString(name+"(") {
			return true
		}
	}
	return false
}

// hasWordPair reports whether two plain words, or a number and a plain word,
// follow each other with only spaces between them. INTERVAL accepts a number
// and a unit in some databases.
func hasWordPair(remark string) bool {
	words := strings.Fields(remark)
	found := false
	for i, word := range words {
		if strings.EqualFold(word, "interval") {
			return false
		}
		if i == 0 || !remarkFirst.MatchString(words[i-1]) {
			continue
		}
		word = strings.TrimRight(word, ".,:!?")
		found = found || remarkWord.MatchString(word) && !sqlWord(word) && !sqlWord(words[i-1])
	}
	return found
}

// sqlWord reports whether a word has a meaning of its own in SQL.
func sqlWord(word string) bool {
	word = strings.ToLower(word)
	return searchReserved[word] || functionReserved[word]
}
