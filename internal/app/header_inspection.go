package app

import (
	"net/http"
	"net/textproto"
	"sort"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
)

// Header inspection (issue #169). At PL1 CRS runs its injection detectors on
// arguments, cookies and a few named headers, not on application-defined
// headers (X-Customer-Id, X-Forwarded-For, ...), which applications log and
// pass to SQL, templates and shells like parameters. Their values are added to
// the main signature transaction as arguments named header.<name>, so the same
// detectors, threshold, prose confirmation and exclusions apply (a scoped
// exclusion's parameters can name header.<name>), at no extra transaction.
const (
	headerArgumentPrefix       = "header."
	headerInspectMaxValues     = 64
	headerInspectMaxValueBytes = 16 << 10
)

// headerInspectionSkipped are never added as arguments: credentials,
// headers CRS already inspects itself, and registered fields with their own
// grammar (RFC 9110/9111, RFC 7239 Forwarded, CORS, CDN-Loop, W3C trace
// context). Every Sec-* field is skipped too (browser-controlled metadata).
var headerInspectionSkipped = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true,
	"user-agent": true, "referer": true, "host": true,
	"accept": true, "accept-charset": true, "accept-encoding": true, "accept-language": true,
	"access-control-request-method": true, "access-control-request-headers": true,
	"cache-control": true, "connection": true, "keep-alive": true, "proxy-connection": true,
	"content-length": true, "content-type": true, "content-encoding": true, "content-language": true,
	"content-md5": true, "content-range": true, "date": true, "dnt": true, "expect": true,
	"forwarded": true, "via": true, "max-forwards": true, "cdn-loop": true,
	"if-match": true, "if-none-match": true, "if-modified-since": true, "if-unmodified-since": true,
	"if-range": true, "range": true, "origin": true, "pragma": true, "priority": true,
	"te": true, "trailer": true, "transfer-encoding": true, "upgrade": true,
	"upgrade-insecure-requests": true, "traceparent": true, "tracestate": true, "baggage": true,
}

// headerInspectionSkippedCanonical is headerInspectionSkipped keyed by the
// canonical MIME header spelling, so a request header name is tested without
// lowercasing it into a fresh string.
var headerInspectionSkippedCanonical = canonicalHeaderNames(headerInspectionSkipped)

// headerInspected reports whether a header's value is inspected as an
// argument.
func headerInspected(name string) bool {
	canonical := textproto.CanonicalMIMEHeaderKey(name)
	return !headerInspectionSkippedCanonical[canonical] && !hasSecPrefix(canonical)
}

// hasSecPrefix reports whether a header name starts with "sec-" in any case.
func hasSecPrefix(name string) bool {
	return len(name) >= 4 && name[3] == '-' && strings.EqualFold(name[:4], "sec-")
}

// syntaxFree reports whether a value is only tokens of letters, digits and
// "_.:-", optionally in a comma-separated list: request ids, UUIDs, IP
// addresses and lists of them, ports, versions, JWTs, unpadded tokens. Every
// injection technique the detectors look for needs syntax beyond that
// (quotes, brackets, operators, separators, slashes, braces, spaces between
// words), so such values are not inspected; CRS's per-value regex cost is
// spent only on values that can carry a payload. Base64-looking values are
// still decoded and inspected by the decode pass, which reads headers itself.
func syntaxFree(value string) bool {
	token := false
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == ':', c == '-':
			token = true
		case c == ',' && token:
			token = false
			if i+1 < len(value) && value[i+1] == ' ' {
				i++
			}
		default:
			return false
		}
	}
	return token
}

type headerArgument struct {
	name  string // argument name: header.<lower-case header name>
	value string
}

// headerArguments returns the header values to inspect, in a stable order:
// values of inspected headers that are not empty or syntax-free. limit is true
// when there are more than headerInspectMaxValues of them or one exceeds
// headerInspectMaxValueBytes; the caller fails closed.
func headerArguments(header http.Header) (out []headerArgument, limit bool) {
	var names []string
	for name := range header {
		if headerInspected(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range header[name] {
			if strings.TrimSpace(value) == "" || syntaxFree(value) {
				continue
			}
			if len(out) >= headerInspectMaxValues || len(value) > headerInspectMaxValueBytes {
				return out, true
			}
			out = append(out, headerArgument{name: headerArgumentPrefix + strings.ToLower(name), value: value})
		}
	}
	return out, false
}

// collectHeaderFields names the inspected headers whose values matched a
// rule, as REQUEST_HEADERS:<name>; never the values.
func collectHeaderFields(tx types.Transaction, added map[string]bool, result *managedSignatureResult) {
	if len(added) == 0 {
		return
	}
	seen := map[string]bool{}
	for _, match := range tx.MatchedRules() {
		for _, data := range match.MatchedDatas() {
			switch data.Variable().Name() {
			case "ARGS", "ARGS_GET":
			default:
				continue
			}
			key := strings.ToLower(data.Key())
			if added[key] && !seen[key] {
				seen[key] = true
				result.HeaderFields = append(result.HeaderFields, "REQUEST_HEADERS:"+strings.TrimPrefix(key, headerArgumentPrefix))
			}
		}
	}
	sort.Strings(result.HeaderFields)
}

// header inspection options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeHeaderInspectionOptions(o *managedSignatureOptions) error {
	if o.HeaderInspection == "" {
		o.HeaderInspection = "on"
	}
	if o.HeaderInspection != "on" && o.HeaderInspection != "off" {
		return refused("header inspection must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures." + "header_inspection", Received: o.HeaderInspection, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return nil
}

func init() { registerOptionNormaliser(normalizeHeaderInspectionOptions) }
