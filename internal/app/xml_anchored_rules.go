package app

import (
	"fmt"
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3"
)

// The XML body view reads the element texts of one element as a single
// joined value, so rules scan that text once instead of once per text beside
// the join. Every rule whose pattern can match in the middle of a value
// finds the same text inside the join. The rules below are the exception:
// each carries an anchor that ties at least one of its matches to the start
// of a value — a pattern that starts with ^ or \A, or a boundary group with
// the value start as one alternative — so a text the join carries, read
// after the text before it, no longer offers that start. Those rules, and
// only those, still read the carried texts as their own values: the
// anchored-rule engine below holds them and the request-inspection path runs
// the carried texts through it (xml_anchored_inspection.go).
//
// A rule joins this list only when one of its matches needs a value start:
// when the anchor is the only entry into the match (921200, 931100, 934170,
// 942220, 942540, 942521, 600190, 600200) or the boundary alternative
// rejects the bytes that precede the text inside the join (930110 rejects a
// letter, 932120 a letter, digit or hyphen, 932270 nearly everything, 941140
// and 941170 a lowercase letter, 600140 a letter, 600151 and 600180 their
// boundary characters, 600160 and 600181 a letter, digit or hyphen, 600193,
// 600194 and 600195 an ampersand or equals). The list is deliberate: it is
// every rule in the bundled set and the detection pack that reads an XML
// body and anchors at a value start, as of the rule sets this file compiles
// against. Feed rules beyond the pack, and an operator's own rules, anchor
// at the value start of the joined view instead.
var anchoredTextRules = map[int]bool{
	921200: true, // protocol attack shape starting with a parenthesis structure
	930110: true, // path traversal after a separator
	931100: true, // remote file inclusion URL in host form
	932120: true, // command word at a value start
	932270: true, // tilde expansion at a value start
	934170: true, // data URL
	941140: true, // CSS javascript URL behind a property
	941170: true, // javascript URL variant behind a non-word byte
	942220: true, // SQL magic number as the whole value
	942540: true, // SQL quote-then-semicolon prefix
	942521: true, // SQL quote-then-word prefix (paranoia 2)

	600140: true, // detection pack: statement at a line start
	600151: true, // detection pack: SQL verb behind a number
	600160: true, // detection pack: out-of-band callback domain
	600180: true, // detection pack: SQL comment sign behind a statement
	600181: true, // detection pack: out-of-band callback service domain
	600190: true, // detection pack: SQL comment sign behind white space
	600193: true, // detection pack: download command at a value start
	600194: true, // detection pack: shell command at a value start
	600195: true, // detection pack: connect command at a value start
	600200: true, // detection pack: command substitution as the whole value
}

// anchoredTextRule reports whether a rule belongs to the anchored-rule
// engine: its pattern can require the start of a value to match.
func anchoredTextRule(id int) bool {
	return anchoredTextRules[id]
}

// anchoredTextSupportRule reports whether a rule stays in the anchored-rule
// engine although no pattern of its own anchors at a value start: the
// initialization chain that sets the transaction variables the anchored
// rules read, the inbound blocking evaluation that applies the per-
// transaction threshold, and the error-page chain beside it.
func anchoredTextSupportRule(id int) bool {
	return id >= 901000 && id < 902000 || id >= 949000 && id < 950000 || id >= 999000 && id < 1000000
}

// compileAnchoredTextWAF compiles the anchored-rule engine from the shared
// base: the bundled request rules and the mounted detection pack with every
// rule removed except the anchored set and its support chains. The engine is
// small — the patterns the carried element texts still need — and it is
// compiled beside the others, once per engine family.
func compileAnchoredTextWAF(base coraza.WAFConfig, known map[int]bool) (coraza.WAF, error) {
	config := base.WithDirectivesFromFile("@owasp_crs/REQUEST-*.conf")
	ids := make([]int, 0, len(known))
	for id := range known {
		if !anchoredTextRule(id) && !anchoredTextSupportRule(id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var removal strings.Builder
	for start := 0; start < len(ids); {
		end := start
		for end+1 < len(ids) && ids[end+1] == ids[end]+1 {
			end++
		}
		if ids[start] == ids[end] {
			fmt.Fprintf(&removal, "SecRuleRemoveById %d\n", ids[start])
		} else {
			fmt.Fprintf(&removal, "SecRuleRemoveById %d-%d\n", ids[start], ids[end])
		}
		start = end + 1
	}
	return coraza.NewWAF(config.WithDirectives(removal.String()))
}
