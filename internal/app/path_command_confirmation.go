package app

import (
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Plain URL paths ending in a Unix command name (issue #701), part of prose
// confirmation. CRS rule 932260 refuses a request path whose segment names a
// program, so ordinary routes such as /api/session/whoami or
// /api/settings/ansible were refused as a direct command execution.
//
// A URL path is one shell word that begins with "/": a shell reads it as an
// absolute file path and never looks its last segment up in PATH, so putting a
// plain path in a command line cannot run the program a segment is named
// after. The rule's weight on REQUEST_FILENAME is not counted when the matched
// value is the raw request path without its query and that path is a plain
// absolute path:
//
//   - 2 to 64 non-empty segments and at most 2048 bytes;
//   - ASCII letters, digits and . _ ~ : @ - only, with single "/" separators;
//   - no "." or ".." segment.
//
// Any escaped segment, duplicated or trailing slash, dot segment, other
// character, value past a bound, match on another variable or rule keeps its
// weight. When in doubt the weight counts.

// pathCommandRule is CRS's rule for a direct Unix command execution.
const pathCommandRule = 932260

const (
	// pathCommandMaxBytes bounds a plain path.
	pathCommandMaxBytes = 2048
	// pathCommandMaxSegments bounds the segments of a plain path.
	pathCommandMaxSegments = 64
)

// pathCommandConfirmed reports whether a match of 932260 is confirmed: it must
// be on REQUEST_FILENAME, its value must be the raw request path without its
// query, and that path must be a plain absolute path.
func pathCommandConfirmed(state plugintypes.TransactionState, data types.MatchData) bool {
	if data.Variable().Name() != "REQUEST_FILENAME" {
		return false
	}
	raw, _, _ := strings.Cut(state.Variables().RequestURIRaw().Get(), "?")
	return data.Value() == raw && isPlainPath(raw)
}

// isPlainPath reports whether path is a plain absolute URL path within the
// bounds. It walks the bytes once, so it is linear in the path length.
func isPlainPath(path string) bool {
	if len(path) < 3 || len(path) > pathCommandMaxBytes || path[0] != '/' {
		return false
	}
	segments, ok := plainPathSegments(path)
	return ok && segments >= 2 && segments <= pathCommandMaxSegments
}

// plainPathSegments counts the segments of a path whose bytes are all plain
// path characters, separated by single slashes and none of them "." or "..".
func plainPathSegments(path string) (int, bool) {
	count, start := 0, 1
	for i := 1; i <= len(path); i++ {
		if i < len(path) && path[i] != '/' {
			if !isPathCommandChar(path[i]) {
				return 0, false
			}
			continue
		}
		if !isPlainPathSegment(path[start:i]) {
			return 0, false
		}
		count++
		start = i + 1
	}
	return count, true
}

// isPlainPathSegment reports whether segment is non-empty and not a dot
// segment.
func isPlainPathSegment(segment string) bool {
	return segment != "" && segment != "." && segment != ".."
}

// isPathCommandChar reports whether c may stand in a plain path segment.
func isPathCommandChar(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		strings.IndexByte("._~:@-", c) >= 0
}
