package app

import (
	"strings"
	"sync"
	"unicode/utf8"
)

// Endpoint path classes give the cost-of-protection view a bounded path
// dimension. Dynamic segments are bucketed so per-endpoint aggregates do not
// explode into one row per identifier: numeric segments become {id}, UUIDs
// become {uuid} and long hex identifiers become {hash}. Query strings and
// fragments are excluded; only the URL path is classified.

const (
	// pathClassOverflow is the bucket every class beyond a site's budget folds
	// into, keeping stored cardinality bounded no matter how unusual traffic is.
	pathClassOverflow = "other"
	// pathClassCapPerSite bounds distinct classes tracked per application.
	pathClassCapPerSite = 256
	// pathClassMaxSites bounds the number of applications carrying state; with
	// the per-site cap this is a hard ceiling on tracked classes per replica.
	pathClassMaxSites = 256
	// pathClassMaxBytes bounds the stored class text.
	pathClassMaxBytes = 256
	// pathClassCutFloor is the shortest stored class a cut at pathClassMaxBytes
	// can leave: truncateUTF8 backs off at most utf8.UTFMax-1 bytes from the cut
	// to stay on a rune boundary, so a class at or above this length may have
	// lost its tail.
	pathClassCutFloor = pathClassMaxBytes - utf8.UTFMax + 1
	// pathClassSegmentMax bounds each individual segment before bucketing.
	pathClassSegmentMax = 64
	// pathClassHexMin is the shortest pure-hex segment bucketed as {hash}.
	pathClassHexMin = 16
)

// normalizePathClass buckets dynamic path segments into stable placeholders.
// It is a pure function: identical paths always produce the identical class.
func normalizePathClass(path string) string {
	// Only the path is classified; strip any query or fragment defensively.
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	parts := strings.Split(path, "/")
	for n, segment := range parts {
		parts[n] = classifySegment(segment)
	}
	class := strings.Join(parts, "/")
	// Defensive: NUL is valid UTF-8 but PostgreSQL text rejects it, so a NUL
	// anywhere in the class would fail the whole access-log CopyFrom batch
	// (SQLSTATE 22021). classifySegment already rewrites it; this backstop
	// keeps the invariant true no matter which branch built the class.
	class = strings.ReplaceAll(class, "\x00", string(utf8.RuneError))
	if len(class) > pathClassMaxBytes {
		class = truncateUTF8(class, pathClassMaxBytes)
	}
	return class
}

// classifySegment buckets one path segment; static segments are kept (bounded
// in length) so readable routes stay readable in reports.
func classifySegment(segment string) string {
	// Paths arrive percent-decoded by net/http and can carry invalid UTF-8
	// (e.g. /%ff%fe); one invalid path class would fail the whole access-log
	// CopyFrom batch, so sanitize before any byte-level handling.
	segment = strings.ToValidUTF8(segment, "�")
	// NUL is valid UTF-8, so ToValidUTF8 leaves it in place — but PostgreSQL
	// text rejects it (SQLSTATE 22021) and one bad class drops the whole
	// access-log batch (#75). Replace it with the replacement rune rather than
	// dropping it: the stored segment then reads as rewritten, the way an
	// invalid UTF-8 segment does, and pathClassSegmentLiteral never takes it
	// for a literal part of the request path (#1401).
	segment = strings.ReplaceAll(segment, "\x00", string(utf8.RuneError))
	if len(segment) > pathClassSegmentMax {
		segment = truncateUTF8(segment, pathClassSegmentMax)
	}
	if segment == "" {
		return segment
	}
	if isDigits(segment) {
		return "{id}"
	}
	if isUUID(segment) {
		return "{uuid}"
	}
	if len(segment) >= pathClassHexMin && isHex(segment) {
		return "{hash}"
	}
	return segment
}

// pathClassSegmentLiteral reports whether one stored path-class segment was
// kept as written, so it is still a literal part of the request path.
// normalizePathClass rewrites the segments it buckets ({id}, {uuid}, {hash}),
// replaces invalid UTF-8 and NUL with the replacement rune, truncates a
// segment over pathClassSegmentMax bytes and can cut the whole class at
// pathClassMaxBytes inside a segment or a placeholder. A segment holding a
// brace, a replacement rune or more than pathClassSegmentMax-utf8.UTFMax
// bytes may no longer say what the request path holds there.
func pathClassSegmentLiteral(segment string) bool {
	if strings.ContainsAny(segment, "{}") {
		return false
	}
	if strings.ContainsRune(segment, utf8.RuneError) {
		return false
	}
	return len(segment) <= pathClassSegmentMax-utf8.UTFMax
}

// pathClassNameable reports whether a stored class can name a path at all:
// the overflow bucket holds no path, a class at or above pathClassCutFloor
// may have been cut at pathClassMaxBytes and lost its tail, and a class not
// starting with "/" was never produced by normalizePathClass.
func pathClassNameable(class string) bool {
	return class != pathClassOverflow && len(class) < pathClassCutFloor && strings.HasPrefix(class, "/")
}

// pathClassLiteralPrefix returns the longest leading part of a stored
// path_class that is still a narrow prefix of the request path it was
// classified from, in the spelling a scoped exclusion matches with
// (matchPath). A recorded request keeps its path class and not the path
// itself, so this is the only path a suggestion carrying it can safely name:
// a bucket placeholder, a possibly truncated, sanitized or brace-holding
// segment and everything from the first such segment on stand for bytes the
// class no longer holds, so the prefix ends there.
//
// The kept segments are resolved the way matchPath resolves them: empty
// segments and "." drop out and ".." pops the segment before it. The result
// is withheld (empty) when it resolves to no segment at all, or when resolving
// the rest of the class pops a kept segment. A prefix that resolves to "/"
// would name every path on the application, and one the recorded request no
// longer starts with would not allow that request.
func pathClassLiteralPrefix(class string) string {
	if !pathClassNameable(class) {
		return ""
	}
	if class == "/" {
		return "/"
	}
	segments := strings.Split(class, "/")[1:]
	lead, cut := pathClassLeadingSegments(segments)
	if len(lead) == 0 || !pathClassLeadSurvives(lead, segments[cut:]) {
		return ""
	}
	prefix := "/" + strings.Join(lead, "/")
	if cut < len(segments) || pathClassHasTrailingSlash(class) {
		prefix += "/"
	}
	return prefix
}

// pathClassLeadingSegments resolves the leading literal segments of a class
// and returns them with the index of the first segment that may no longer be
// literal.
func pathClassLeadingSegments(segments []string) ([]string, int) {
	lead := make([]string, 0, len(segments))
	for n, segment := range segments {
		if !pathClassSegmentLiteral(segment) {
			return lead, n
		}
		lead = pathClassResolveSegment(lead, segment)
	}
	return lead, len(segments)
}

// pathClassResolveSegment applies matchPath's segment rule to one stored
// path-class segment: an empty segment or "." is dropped, ".." pops the
// previous segment (at the root it stays there) and any other segment is
// appended.
func pathClassResolveSegment(stack []string, segment string) []string {
	switch segment {
	case "", ".":
		return stack
	case "..":
		if len(stack) > 0 {
			return stack[:len(stack)-1]
		}
		return stack
	}
	return append(stack, segment)
}

// pathClassLeadSurvives reports whether the resolved kept segments still lead
// the request's effective path once the rest of the class is resolved: a ".."
// behind the cut pops a kept segment, so the effective path no longer starts
// with the kept prefix.
func pathClassLeadSurvives(lead, rest []string) bool {
	stack := append([]string{}, lead...)
	for _, segment := range rest {
		stack = pathClassResolveSegment(stack, segment)
		if len(stack) < len(lead) {
			return false
		}
	}
	return true
}

// pathClassHasTrailingSlash mirrors matchPath's trailing-slash rule: a path
// ending in "/", "/." or "/.." keeps its trailing slash.
func pathClassHasTrailingSlash(class string) bool {
	return strings.HasSuffix(class, "/") || strings.HasSuffix(class, "/.") || strings.HasSuffix(class, "/..")
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return len(s) > 0
}

// isUUID matches the canonical 8-4-4-4-12 hexadecimal shape, case-insensitive.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			c := s[i] | 0x20
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// pathClassTracker enforces the per-replica class budget. The zero value is
// ready to use: a bare App without an explicit constructor classifies paths
// with the same bounds. Classification happens while building the access
// event, so one mutex-guarded lookup rides the forwarding goroutine; the map
// itself is bounded by pathClassMaxSites × pathClassCapPerSite entries.
type pathClassTracker struct {
	mu    sync.Mutex
	sites map[int64]map[string]struct{}
}

// classify normalizes the path and enforces the site's class budget: known
// classes resolve to themselves, unknown classes fold into pathClassOverflow
// once the budget is full.
func (t *pathClassTracker) classify(site int64, path string) string {
	class := normalizePathClass(path)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sites == nil {
		t.sites = make(map[int64]map[string]struct{})
	}
	classes := t.sites[site]
	if classes == nil {
		if len(t.sites) >= pathClassMaxSites {
			return pathClassOverflow
		}
		classes = make(map[string]struct{})
		t.sites[site] = classes
	}
	if _, ok := classes[class]; ok {
		return class
	}
	if len(classes) >= pathClassCapPerSite {
		return pathClassOverflow
	}
	classes[class] = struct{}{}
	return class
}
