package app

import "strings"

// matchPath returns the path spelling every operator-configured path-prefix
// surface matches against: dot segments removed (RFC 3986 §5.2.4) and
// duplicate slashes merged, which is the request path a typical front-end
// server routes on. Endpoint rate overrides, scoped signature exceptions,
// custom-rule path conditions and rule/group path scopes all compare this
// spelling (see #63), so one behaviour cannot drift from the others.
//
// Case is deliberately preserved. Folding it would trade one mismatch for
// another: the engine cannot know whether the application behind the proxy
// treats /Admin and /admin as the same resource, and a wrong fold widens
// exclusions instead of tightening them. Percent-decoding stays Go's: the
// request path arrives decoded once and is never decoded again.
//
// Matching uses this spelling only. Access logs and captured evidence keep the
// raw request path, so an operator still sees the probe that was sent.
func matchPath(path string) string {
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// A trailing slash (or a trailing dot segment, which resolves to one) is
	// part of the resource identity: /admin/ and /admin stay distinct, exactly
	// as they are for a server that answers 301 between them.
	trailing := strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.") || strings.HasSuffix(path, "/..")
	parts := make([]string, 0, 8)
	for _, segment := range strings.Split(path, "/") {
		switch segment {
		case "", ".":
			continue
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
			continue
		}
		parts = append(parts, segment)
	}
	if len(parts) == 0 {
		return "/"
	}
	out := "/" + strings.Join(parts, "/")
	if trailing {
		out += "/"
	}
	return out
}

// matchPathFact normalizes a path fact for matching without touching the fact
// the rest of the engine sees: evidence capture records the raw path, and a
// condition or scope compares the normalized one.
func matchPathFact(f Fact) Fact {
	if f.State != "present" || len(f.Values) == 0 {
		return f
	}
	normalized := make([]string, len(f.Values))
	for n, value := range f.Values {
		normalized[n] = matchPath(value)
	}
	return Fact{State: f.State, Values: normalized}
}
