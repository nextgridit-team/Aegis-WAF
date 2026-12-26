package app

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Directory connection settings (issue #570), part of prose confirmation.
// An LDAP address book setting holds a distinguished name such as
// "cn=reader,ou=Service Accounts,dc=example,dc=org" and a configurable filter
// such as "(&(objectClass=person)(uid=%s))". CRS rule 932235 reads the part
// behind an equals sign as a Unix command when a command name stands there
// followed by a blank, the shorter command rules 932230 and 932250 read a
// short name the same way, and detection pack rule 600010 reads the filter
// branch and the pair of parentheses as an LDAP filter injection.
//
// The weight of those rules on a request argument is not counted when
// every value of the argument is a distinguished name or a configurable
// filter, and at least one is:
//
//   - A distinguished name is at least two attribute-value pairs separated by
//     commas, with one optional blank after a comma. The attribute type is one
//     of the usual directory names (cn, ou, dc, o, c, l, st, uid, sn, mail,
//     memberOf, sAMAccountName and the like); the value holds letters, digits,
//     blanks and . - _ @ : and is at most 256 bytes.
//   - A filter is one balanced top-level AND filter of one or two clauses.
//     Each clause is an attribute type, "=" and a value of the same
//     characters; the whole filter carries at most one "%s" placeholder.
//
// A value with a wildcard, an OR or NOT branch, a backslash escape,
// unbalanced parentheses, a further clause or text beside the filter, a
// quote, a semicolon, a shell separator or a control character keeps its
// weight, as does a value over the size bound.

const (
	// directoryMaxBytes bounds all values of an argument.
	directoryMaxBytes = 4 << 10
	// directoryTypeMaxLen bounds the bytes of one attribute type.
	directoryTypeMaxLen = 32
	// directoryValueMaxLen bounds the bytes of one attribute value.
	directoryValueMaxLen = 256
	// directoryDNMaxPairs bounds the attribute-value pairs of one name.
	directoryDNMaxPairs = 12
	// directoryFilterClauses bounds the clauses of one accepted filter.
	directoryFilterClauses = 2
)

// directoryTypes are the directory attribute types accepted in a name or a
// filter, in lower case.
var directoryTypes = map[string]bool{
	"c": true, "cn": true, "co": true, "company": true, "dc": true,
	"department": true, "departmentnumber": true, "description": true,
	"displayname": true, "dn": true, "employeenumber": true, "employeetype": true,
	"facsimiletelephonenumber": true, "gecos": true, "gidnumber": true,
	"givenname": true, "homemountedirectory": true, "initials": true, "l": true,
	"labeleduri": true, "loginshell": true, "mail": true, "manager": true,
	"member": true, "memberof": true, "mobile": true, "name": true, "o": true,
	"objectclass": true, "ou": true, "physicaldeliveryofficename": true,
	"postaladdress": true, "postalcode": true, "preferredlanguage": true,
	"roomnumber": true, "samaccountname": true, "seealso": true, "sn": true,
	"st": true, "street": true, "telephonenumber": true, "title": true,
	"uid": true, "uidnumber": true, "uniquemember": true,
	"userprincipalname": true,
}

// directorySettingRule reports whether the rule's weight a directory setting
// can leave out: the Unix command rules 932230, 932235 and 932250, and the
// detection pack's filter structure 600010.
func directorySettingRule(id int) bool {
	return id == filterRule || id == unixCommandRule || id == unixShortCommandRule || id == unixDirectCommandRule
}

// directorySetting reports whether the match carries the argument values of a
// directory setting. A transaction without state has no argument collection,
// so nothing is confirmed there.
func directorySetting(state plugintypes.TransactionState, data types.MatchData) bool {
	if state == nil {
		return false
	}
	return onlyDirectorySettings(argumentValues(state, data))
}

// onlyDirectorySettings reports whether there is at least one directory
// setting and every value is one: a distinguished name or an AND filter of
// fixed assertions with at most one placeholder. It fails closed over the
// size bound.
func onlyDirectorySettings(values []string) bool {
	total, found := 0, false
	for _, value := range values {
		total += len(value)
		if total > directoryMaxBytes {
			return false
		}
		if !directorySettingValue(value) {
			return false
		}
		if value != "" {
			found = true
		}
	}
	return found
}

// directorySettingValue reports whether one argument value is empty, a
// distinguished name or a configurable filter.
func directorySettingValue(value string) bool {
	if len(value) > directoryMaxBytes || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return false
	}
	return value == "" || isDirectoryName(value) || isDirectoryFilter(value)
}

// directoryScanner walks one directory setting value in a single pass; every
// element consumes at least one byte and every repetition is bounded.
type directoryScanner struct {
	value string
	at    int
}

// peek returns the byte at the scanner position, or 0 at the end.
func (s *directoryScanner) peek() byte {
	if s.at >= len(s.value) {
		return 0
	}
	return s.value[s.at]
}

// attribute scans one attribute type followed by an equals sign. The type must
// be one of the directory types, compared without regard to ASCII case.
func (s *directoryScanner) attribute() bool {
	start := s.at
	for s.at < len(s.value) && isDirectoryTypeByte(s.peek()) {
		s.at++
	}
	name := s.value[start:s.at]
	if name == "" || len(name) > directoryTypeMaxLen || !directoryTypes[strings.ToLower(name)] {
		return false
	}
	if s.peek() != '=' {
		return false
	}
	s.at++
	return true
}

// nameValue scans one attribute value of a distinguished name.
func (s *directoryScanner) nameValue() bool {
	start := s.at
	for s.at < len(s.value) {
		r, width := utf8.DecodeRuneInString(s.value[s.at:])
		if !isDirectoryValueRune(r) {
			break
		}
		s.at += width
	}
	return s.validValue(start)
}

// filterValue scans one attribute value of a filter clause. It reports whether
// the value holds the %s placeholder and whether it is valid.
func (s *directoryScanner) filterValue() (bool, bool) {
	start, placeholder := s.at, false
	for s.at < len(s.value) {
		if s.peek() == '%' {
			if s.at+1 >= len(s.value) || s.value[s.at+1] != 's' || placeholder {
				return false, false
			}
			placeholder = true
			s.at += 2
			continue
		}
		r, width := utf8.DecodeRuneInString(s.value[s.at:])
		if !isDirectoryValueRune(r) {
			break
		}
		s.at += width
	}
	return placeholder, s.validValue(start)
}

// validValue reports whether the value read since start is non-empty, fits
// the length bound and has no blank at either end.
func (s *directoryScanner) validValue(start int) bool {
	value := s.value[start:s.at]
	return value != "" && len(value) <= directoryValueMaxLen &&
		!strings.HasPrefix(value, " ") && !strings.HasSuffix(value, " ")
}

// comma scans the separator between two attribute-value pairs of a name.
func (s *directoryScanner) comma() bool {
	if s.peek() != ',' {
		return false
	}
	s.at++
	if s.peek() == ' ' {
		s.at++
	}
	return true
}

// isDirectoryName reports whether the whole value is a distinguished name of
// at least two attribute-value pairs.
func isDirectoryName(value string) bool {
	s := directoryScanner{value: value}
	pairs := 0
	for pairs < directoryDNMaxPairs {
		if !s.attribute() || !s.nameValue() {
			return false
		}
		pairs++
		if s.at == len(s.value) {
			return pairs >= 2
		}
		if !s.comma() {
			return false
		}
	}
	return false
}

// isDirectoryFilter reports whether the whole value is one balanced top-level
// AND filter of one or two attribute-value clauses with at most one
// placeholder.
func isDirectoryFilter(value string) bool {
	s := directoryScanner{value: value}
	if s.peek() != '(' {
		return false
	}
	s.at++
	if s.peek() != '&' {
		return false
	}
	s.at++
	clauses, placeholders := 0, 0
	for s.peek() == '(' {
		placeholder, ok := s.clause()
		if !ok || clauses == directoryFilterClauses {
			return false
		}
		clauses++
		if placeholder {
			placeholders++
		}
	}
	if clauses == 0 || placeholders > 1 {
		return false
	}
	return s.closeFilter()
}

// clause scans one parenthesised attribute-value assertion of a filter and
// reports whether it holds the %s placeholder.
func (s *directoryScanner) clause() (bool, bool) {
	if s.peek() != '(' {
		return false, false
	}
	s.at++
	if !s.attribute() {
		return false, false
	}
	placeholder, ok := s.filterValue()
	if !ok || s.peek() != ')' {
		return false, false
	}
	s.at++
	return placeholder, true
}

// closeFilter scans the closing parenthesis of the top-level filter and
// requires the value to end there.
func (s *directoryScanner) closeFilter() bool {
	if s.peek() != ')' {
		return false
	}
	s.at++
	return s.at == len(s.value)
}

// isDirectoryTypeByte reports whether c may stand in an attribute type name.
func isDirectoryTypeByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigit(c) || c == '-' || c == '_'
}

// isDirectoryValueRune reports whether r may stand in an attribute value. The
// signs a shell or an LDAP filter reads are left out.
func isDirectoryValueRune(r rune) bool {
	if unicode.IsLetter(r) || unicode.IsDigit(r) {
		return true
	}
	return strings.ContainsRune(" -_.@:", r)
}
