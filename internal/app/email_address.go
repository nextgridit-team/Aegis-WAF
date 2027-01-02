package app

import (
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// E-mail addresses (issue #1471), part of prose confirmation. CRS rule 930120
// looks for the names of well-known files anywhere in a request argument, and
// several of them are dot names such as .boto or .envrc. An e-mail address
// whose local part or domain holds one, such as miss.boto@gmail.com, was
// therefore refused as access to a file.
//
// A complete e-mail address carries no slash, backslash, escape, control
// character or other path sign, so it cannot name a file on the host. The
// weight of 930120 on a request argument is not counted when every raw value
// of the matched argument and the value the rule matched are one complete
// ASCII e-mail address: local@domain, dot-separated labels, letters and
// digits, the local part also . _ -, bounded to 254 bytes overall, 64 in the
// local part and 63 in a label, with a top-level label of two or more
// letters. Values that Aegis inspects as arguments (an application-defined
// header value, a URL path segment) count the same way.
//
// A value with other text, path signs, quotes, escapes, control characters or
// non-ASCII bytes always counts, and so does a match on another variable
// (cookies, argument names, XML element content) or of another rule.

const (
	// emailAddressMaxBytes is the longest address accepted; RFC 5321 allows
	// 254 bytes of local@domain.
	emailAddressMaxBytes = 254
	// emailLocalMaxBytes is the longest local part RFC 5321 allows.
	emailLocalMaxBytes = 64
	// emailLabelMaxBytes is the longest label of a domain name.
	emailLabelMaxBytes = 63
	// emailTopLabelMinBytes is the shortest top-level label accepted.
	emailTopLabelMinBytes = 2
	// emailLocalMinBytes is the shortest local part considered.
	emailLocalMinBytes = 1
)

// isEmailAddress reports whether value is one complete e-mail address within
// the bounds. It walks the bytes once, so it is linear in the value length.
func isEmailAddress(value string) bool {
	if len(value) > emailAddressMaxBytes {
		return false
	}
	local, domain, ok := strings.Cut(value, "@")
	if !ok || strings.Contains(domain, "@") {
		return false
	}
	return isEmailLocal(local) && isEmailDomain(domain)
}

// isEmailLocal reports whether local is a dot-separated run of atoms of ASCII
// letters, digits, "_" and "-", with no leading, trailing or repeated dot.
func isEmailLocal(local string) bool {
	if len(local) < emailLocalMinBytes || len(local) > emailLocalMaxBytes {
		return false
	}
	dot := true
	for i := 0; i < len(local); i++ {
		if local[i] == '.' {
			if dot {
				return false
			}
			dot = true
			continue
		}
		if !isEmailLocalByte(local[i]) {
			return false
		}
		dot = false
	}
	return !dot
}

// isEmailDomain reports whether domain is two or more dot-separated labels of
// ASCII letters, digits and "-", the last of them letters only.
func isEmailDomain(domain string) bool {
	if domain == "" {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels[:len(labels)-1] {
		if !isEmailLabel(label) {
			return false
		}
	}
	return isEmailTopLabel(labels[len(labels)-1])
}

// isEmailLabel reports whether label is a non-empty run of ASCII letters,
// digits and "-" that neither begins nor ends with "-".
func isEmailLabel(label string) bool {
	if len(label) == 0 || len(label) > emailLabelMaxBytes || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		if !isEmailLabelByte(label[i]) {
			return false
		}
	}
	return true
}

// isEmailTopLabel reports whether label is a top-level label: two or more
// ASCII letters, so a domain needs a name beside its dots and holds no number.
func isEmailTopLabel(label string) bool {
	if len(label) < emailTopLabelMinBytes || len(label) > emailLabelMaxBytes {
		return false
	}
	for i := 0; i < len(label); i++ {
		if !isEmailLetter(label[i]) {
			return false
		}
	}
	return true
}

// isEmailLocalByte reports whether c may stand in the local part of an
// address.
func isEmailLocalByte(c byte) bool {
	return isEmailLabelByte(c) || c == '_'
}

// isEmailLabelByte reports whether c may stand in a domain label.
func isEmailLabelByte(c byte) bool {
	return isEmailLetter(c) || (c >= '0' && c <= '9') || c == '-'
}

// isEmailLetter reports whether c is an ASCII letter.
func isEmailLetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// emailArgumentValues returns the raw values of the matched request argument,
// including header and path values Aegis inspects as arguments. Other
// variables have none.
func emailArgumentValues(state plugintypes.TransactionState, data types.MatchData) []string {
	name := data.Variable().Name()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return nil
	}
	keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
	if !ok {
		return nil
	}
	return literalArgumentValues(keyed, data.Key())
}

// onlyEmailAddresses reports whether there is at least one raw value, every
// raw value is one complete e-mail address, and the value the rule matched is
// one too. The hit stays in the evidence when the weight is left out.
func onlyEmailAddresses(values []string, matched string) bool {
	if len(values) == 0 || !isEmailAddress(matched) {
		return false
	}
	for _, value := range values {
		if !isEmailAddress(value) {
			return false
		}
	}
	return true
}

// emailAddressArgument reports whether 930120 reads one complete e-mail
// address in a request argument, which cannot name a file on the host.
func emailAddressArgument(state plugintypes.TransactionState, data types.MatchData) bool {
	return onlyEmailAddresses(emailArgumentValues(state, data), data.Value())
}
