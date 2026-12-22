package app

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Version confirmation (issue #314), part of prose confirmation. CRS 921130
// guards against response splitting and matches "http/" and a digit anywhere in
// an argument, so every text that mentions HTTP/1.1 or HTTP/2 was refused.
//
// Splitting a message needs a line break, because the injected text has to
// begin a header, a status line, a request or a body. The rule's weight on an
// argument is not counted when its values mention a version and nothing in them
// can begin one of these on a new line. Encoded line breaks end the
// confirmation, since the application may decode them.

// splittingRule is CRS's rule for HTTP response splitting by status line or
// document.
const splittingRule = 921130

// versionMaxBytes bounds the values considered; longer ones always count.
const versionMaxBytes = 64 << 10

var (
	versionMention = regexp.MustCompile(`(?i)\bhttp/\d`)
	// versionSplit finds what could split a message:
	versionSplit = regexp.MustCompile(`(?i)` + strings.Join([]string{
		// an HTML document, the other half of the rule;
		`(?:<|&lt)[;\s]*(?:html|meta)`,
		// a line that begins with a status line, a header or markup;
		"[\\r\\n]\\s*(?:http/\\d|[\\w!#$%&'*+.^`|~-]*[ \\t]*:|<)",
		// a line that begins with a request;
		`[\r\n]\s*(?-i:[A-Z]{3,10})[ \t]+[/*h]`,
		// a version that ends a line, as in a request line;
		`http/\d\.\d[ \t]*[\r\n]`,
		// line breaks encoded for URLs, strings or HTML;
		`%(?:0[ad]|25|u|e5%98%8[ad])`, `\\[rnux0-7]`, `&(?:#|newline)`,
		// and characters that some programs read as a line break.
		`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x{85}\x{2028}\x{2029}\x{560a}\x{560d}]`,
	}, "|"))
)

// onlyMentionsVersion reports whether at least one value mentions an HTTP
// version and no value could split a message.
func onlyMentionsVersion(values []string) bool {
	found := false
	for _, value := range values {
		if len(value) > versionMaxBytes || !utf8.ValidString(value) || versionSplit.MatchString(value) {
			return false
		}
		found = found || versionMention.MatchString(value)
	}
	return found
}

// versionArgument reports whether a match is on a request argument that only
// mentions a version. Headers and path segments that Aegis inspects as
// arguments never qualify.
func versionArgument(state plugintypes.TransactionState, data types.MatchData) bool {
	name, key := data.Variable().Name(), data.Key()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" ||
		strings.HasPrefix(key, headerArgumentPrefix) || strings.HasPrefix(key, pathArgumentPrefix) {
		return false
	}
	keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
	return ok && onlyMentionsVersion(keyed.Get(key))
}
