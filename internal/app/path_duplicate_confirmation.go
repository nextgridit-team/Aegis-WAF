package app

import (
	"strings"

	"github.com/corazawaf/coraza/v3/types"
)

// Path duplicate scoring (issue #1462), part of prose confirmation. Path
// inspection adds each URL path segment that carries syntax to the main
// signature transaction as an argument named path.<n> (path_inspection.go),
// and CRS adds a rule's weight once per matched value. A rule that reads the
// request path itself and matches it therefore counts its weight a second time
// for the path segment argument that repeats the same path text: the warning
// rule 920250 scores 3 on REQUEST_FILENAME and 3 on ARGS:path.<n> and crosses
// the threshold on a request CRS scores once, and a critical rule such as
// 942160 scores 5 twice.
//
// The weight of the path.<n> match is not counted when the same rule also
// matched a request-path variable; the native match keeps the weight CRS
// counts for it. A path.<n> match of a rule that matched no path variable
// keeps its weight, and so does every other matched value of the request (a
// query argument, a cookie, another segment that natively matched nowhere).
// The rule ids whose path weight was left out stay in the evidence and are
// listed in prose_waived_rule_ids with the prose_unconfirmed signal;
// prose_confirmation off restores the double count with the rest of prose
// confirmation.

// isPathNativeVariable reports whether name is a request-path view a CRS rule
// can read natively; a path segment argument repeats text it already carries.
func isPathNativeVariable(name string) bool {
	switch name {
	case "REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_URI", "REQUEST_URI_RAW":
		return true
	}
	return false
}

// pathDuplicateRule carries one matched rule's path status: native is true
// when the rule's matched data holds a match on a request-path variable, so
// its path segment arguments repeat a text the rule already scored.
type pathDuplicateRule struct {
	native bool
}

// pathDuplicateMatch reports the path status of one matched rule's data.
func pathDuplicateMatch(datas []types.MatchData) pathDuplicateRule {
	for _, data := range datas {
		if isPathNativeVariable(data.Variable().Name()) {
			return pathDuplicateRule{native: true}
		}
	}
	return pathDuplicateRule{}
}

// pathArgumentMatch reports whether a matched value is one of the path segment
// arguments path inspection added.
func pathArgumentMatch(data types.MatchData) bool {
	switch data.Variable().Name() {
	case "ARGS", "ARGS_GET":
		return strings.HasPrefix(data.Key(), pathArgumentPrefix)
	}
	return false
}

// waivePathDuplicate removes the weight of one path segment match of rule id
// when the same rule already matched the request path, and reports whether it
// did.
func (w *waiverContext) waivePathDuplicate(id int, data types.MatchData, weight int, rule pathDuplicateRule) bool {
	if !w.modes.prose || !rule.native || !pathArgumentMatch(data) {
		return false
	}
	w.removed += weight
	w.prose.add(id)
	return true
}
