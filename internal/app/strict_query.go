package app

import (
	"net/http"
	"net/url"
	"strings"
)

// The strict query-parameter reads. One shared reader backs every route that
// validates its query parameters through an allowlist, so the whole query
// string — not only the pairs the standard request map happens to hold —
// reaches the allowlist check.

// queryPairTextLimit bounds how much of a pair a refusal names, so a long
// query stays a short message.
const queryPairTextLimit = 96

// strictQueryValues parses the request's raw query string with the standard
// parser and returns its values. A query the parser cannot fully represent
// is refused with 400 naming the first pair it stops at: the request's own
// values map silently omits such a pair, and an omitted pair never reaches
// the allowlist loop that follows. Routes that read filters strictly must
// use this reader instead of r.URL.Query().
func strictQueryValues(r *http.Request) (url.Values, error) {
	values, e := url.ParseQuery(r.URL.RawQuery)
	if e == nil {
		return values, nil
	}
	return nil, invalid("invalid query pair " + unrepresentableQueryPair(r.URL.RawQuery))
}

// unrepresentableQueryPair names the first pair the standard parser skips:
// one that carries an unsupported separator, or one whose percent-escaping
// does not decode. When no single pair stands out, the message stays general.
func unrepresentableQueryPair(raw string) string {
	for _, pair := range strings.Split(raw, "&") {
		if strings.Contains(pair, ";") {
			return boundedQueryPair(pair)
		}
		key, value, _ := strings.Cut(pair, "=")
		if _, e := url.QueryUnescape(key); e != nil {
			return boundedQueryPair(pair)
		}
		if _, e := url.QueryUnescape(value); e != nil {
			return boundedQueryPair(pair)
		}
	}
	return "in the query string"
}

// boundedQueryPair shortens a pair on a rune boundary so the refusal message
// stays bounded and valid.
func boundedQueryPair(pair string) string {
	runes := []rune(pair)
	if len(runes) > queryPairTextLimit {
		runes = runes[:queryPairTextLimit]
		return string(runes) + "..."
	}
	return string(runes)
}
