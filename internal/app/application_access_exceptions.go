package app

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

const (
	maxApplicationAccessExceptions        = 32
	maxApplicationAccessExceptionMethods  = 16
	maxApplicationAccessExceptionPathText = 2048
	maxApplicationAccessExceptionRefs     = 128
)

// applicationAccessException leaves one path prefix or exact path out of the
// application sign-in requirement for the listed methods. An empty Sources
// selection matches every client address. Exceptions never skip inspection,
// rate limits, bot checks or custom rules.
type applicationAccessException struct {
	Match   string           `json:"match"`
	Path    string           `json:"path"`
	Methods []string         `json:"methods"`
	Sources addressSelection `json:"sources"`
}

// compiledApplicationAccessException is one normalized exception with its
// source address selections expanded into prefixes for request matching.
type compiledApplicationAccessException struct {
	Prefix  bool
	Path    string
	Methods map[string]bool
	Sources []netip.Prefix
}

// applicationExceptionOverrideHeaders name requests whose effective path or
// method may differ from the one Aegis sees. Their presence keeps the login.
var applicationExceptionOverrideHeaders = []string{
	"X-Http-Method-Override", "X-Method-Override", "X-Http-Method",
	"X-Original-Url", "X-Rewrite-Url", "X-Original-Uri", "X-Original-Method", "X-Original-Path",
	"X-Forwarded-Uri", "X-Forwarded-Path", "X-Forwarded-Prefix", "X-Forwarded-Method",
}

var httpMethodToken = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,31}$`)

// applicationAccessExceptionMark carries whether the gate opened one request
// without a login back to the request flow for its access-row signal.
type applicationAccessExceptionMark struct {
	matched bool
}

type applicationAccessExceptionMarkKey struct{}

type addressCatalogQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func normalizeApplicationAccessExceptions(exceptions []applicationAccessException) ([]applicationAccessException, error) {
	if len(exceptions) > maxApplicationAccessExceptions {
		return nil, refused("at most 32 sign-in exceptions", refusalProblem{Code: codeTooMany, Field: "exceptions", Received: len(exceptions), Limit: maxLimit(maxApplicationAccessExceptions, "entries"), Hint: "list at most 32 sign-in exceptions"})
	}
	out := make([]applicationAccessException, 0, len(exceptions))
	for index, exception := range exceptions {
		normalized, e := normalizeApplicationAccessException(exception, fmt.Sprintf("exceptions[%d]", index))
		if e != nil {
			return nil, e
		}
		out = append(out, normalized)
	}
	return out, nil
}

func normalizeApplicationAccessException(exception applicationAccessException, field string) (applicationAccessException, error) {
	if exception.Match != "exact" && exception.Match != "prefix" {
		return exception, refused("exception match must be exact or prefix", refusalProblem{Code: codeInvalidValue, Field: field + ".match", Received: exception.Match, Allowed: []string{"exact", "prefix"}, Hint: "set match to exact or prefix"})
	}
	path, e := normalizeApplicationAccessExceptionPath(exception.Path, field+".path")
	if e != nil {
		return exception, e
	}
	methods, e := normalizeApplicationAccessExceptionMethods(exception.Methods, field+".methods")
	if e != nil {
		return exception, e
	}
	sources, e := normalizeApplicationAccessExceptionSources(exception.Sources, field+".sources")
	if e != nil {
		return exception, e
	}
	return applicationAccessException{Match: exception.Match, Path: path, Methods: methods, Sources: sources}, nil
}

func normalizeApplicationAccessExceptionPath(raw, field string) (string, error) {
	if raw == "/" {
		return "", refused("the root path / cannot be a sign-in exception; turn off sign-in to make the application public", refusalProblem{Code: codeInvalidValue, Field: field, Received: raw, Hint: "use a specific path such as /health or a prefix such as /public, or turn off sign-in"})
	}
	if _, ok := clearApplicationRequestPath(raw); !ok || strings.HasSuffix(raw, "/") {
		return "", refused("exception paths must be plain canonical paths", refusalProblem{Code: codeInvalidValue, Field: field, Received: raw, Hint: "use one exact path or prefix without encoding, query, path parameters, dot segments or a trailing slash"})
	}
	if strings.HasPrefix(strings.ToLower(raw), "/__aegis") {
		return "", refused("reserved /__aegis paths cannot be sign-in exceptions", refusalProblem{Code: codeInvalidValue, Field: field, Received: raw, Hint: "choose an application path outside the reserved /__aegis namespace"})
	}
	return raw, nil
}

// clearApplicationRequestPath accepts only a plain path already in the form
// the application receives: no path parameters, percent escapes, trailing dot
// segments, backslashes, whitespace, control characters, dot segments or
// duplicate slashes. The upstream receives the literal request path, so a
// spelling matchPath would rewrite is not clear and the login applies.
func clearApplicationRequestPath(raw string) (string, bool) {
	if !plainApplicationPath(raw) || !clearApplicationPathSegments(raw) {
		return "", false
	}
	if matchPath(raw) != raw {
		return "", false
	}
	return raw, true
}

func plainApplicationPath(raw string) bool {
	if raw == "" || len(raw) > maxApplicationAccessExceptionPathText || !strings.HasPrefix(raw, "/") {
		return false
	}
	if strings.ContainsAny(raw, "\\;?#%") {
		return false
	}
	return strings.IndexFunc(raw, func(r rune) bool { return r <= 0x20 || r == 0x7f }) < 0
}

func clearApplicationPathSegments(raw string) bool {
	for _, segment := range strings.Split(raw, "/") {
		if segment == "" || segment == "." || segment == ".." {
			continue
		}
		if strings.HasSuffix(segment, ".") {
			return false
		}
	}
	return true
}

func normalizeApplicationAccessExceptionMethods(raw []string, field string) ([]string, error) {
	if len(raw) == 0 || len(raw) > maxApplicationAccessExceptionMethods {
		return nil, refused("name 1–16 allowed HTTP methods per exception", refusalProblem{Code: codeInvalidValue, Field: field, Received: len(raw), Limit: rangeLimit(1, maxApplicationAccessExceptionMethods), Hint: "list uppercase HTTP methods such as GET, HEAD or POST"})
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for index, method := range raw {
		if !validHTTPMethodToken(method) || seen[method] {
			return nil, refused("exception methods must be distinct uppercase HTTP method names", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("%s[%d]", field, index), Received: method, Hint: "list distinct uppercase HTTP methods such as GET, HEAD or POST"})
		}
		seen[method] = true
		out = append(out, method)
	}
	return out, nil
}

func validHTTPMethodToken(method string) bool {
	return httpMethodToken.MatchString(method)
}

func normalizeApplicationAccessExceptionSources(raw addressSelection, field string) (addressSelection, error) {
	out := addressSelection{ObjectIDs: []int64{}, GroupIDs: []int64{}}
	if len(raw.ObjectIDs)+len(raw.GroupIDs) > maxApplicationAccessExceptionRefs {
		return out, refused("select at most 128 address objects and groups", refusalProblem{Code: codeTooMany, Field: field, Received: len(raw.ObjectIDs) + len(raw.GroupIDs), Limit: maxLimit(maxApplicationAccessExceptionRefs, "entries"), Hint: "select at most 128 address objects and groups"})
	}
	for _, list := range []struct {
		ids  []int64
		dst  *[]int64
		name string
	}{{raw.ObjectIDs, &out.ObjectIDs, "object_ids"}, {raw.GroupIDs, &out.GroupIDs, "group_ids"}} {
		seen := map[int64]bool{}
		for index, id := range list.ids {
			if id < 1 || seen[id] {
				return out, refused("select each address entry once", refusalProblem{Code: codeDuplicate, Field: fmt.Sprintf("%s.%s[%d]", field, list.name, index), Received: id, Hint: "select each existing address entry id once"})
			}
			seen[id] = true
			*list.dst = append(*list.dst, id)
		}
	}
	return out, nil
}

func (c addressCatalog) accessExceptions(exceptions []applicationAccessException) ([]compiledApplicationAccessException, error) {
	out := make([]compiledApplicationAccessException, 0, len(exceptions))
	for index, exception := range exceptions {
		compiled := compiledApplicationAccessException{Path: exception.Path, Prefix: exception.Match == "prefix", Methods: map[string]bool{}}
		for _, method := range exception.Methods {
			compiled.Methods[method] = true
		}
		if len(exception.Sources.ObjectIDs)+len(exception.Sources.GroupIDs) > 0 {
			values, e := c.expand(exception.Sources, fmt.Sprintf("exceptions[%d].sources", index))
			if e != nil {
				return nil, e
			}
			prefixes, e := exceptionSourcePrefixes(values, fmt.Sprintf("exceptions[%d].sources", index))
			if e != nil {
				return nil, e
			}
			compiled.Sources = prefixes
		}
		out = append(out, compiled)
	}
	return out, nil
}

func exceptionSourcePrefixes(values []string, field string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	seen := map[netip.Prefix]bool{}
	for _, value := range values {
		prefix, e := exceptionSourcePrefix(value)
		if e != nil {
			return nil, refused("exception source addresses are invalid", refusalProblem{Code: codeInvalidValue, Field: field, Received: value, Hint: "select address objects that hold an IP address or CIDR"})
		}
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func exceptionSourcePrefix(value string) (netip.Prefix, error) {
	if prefix, e := netip.ParsePrefix(value); e == nil {
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, refused("mapped IPv4 subnet is too broad")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked(), nil
	}
	address, e := netip.ParseAddr(value)
	if e != nil || address.Zone() != "" {
		return netip.Prefix{}, refused("address object is not an IP or CIDR")
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// validateApplicationAccessExceptionSources checks that every selected address
// object and group exists before an access assignment is saved.
func validateApplicationAccessExceptionSources(ctx context.Context, q addressCatalogQueryer, settings applicationAccessSettings) error {
	if len(settings.Exceptions) == 0 {
		return nil
	}
	catalog, e := loadAddressCatalog(ctx, q)
	if e != nil {
		return e
	}
	_, e = catalog.accessExceptions(settings.Exceptions)
	return e
}

// applicationAccessExceptionPath returns the request path when it is
// unambiguous and already in the form the application receives, or false when
// the login must apply.
func applicationAccessExceptionPath(r *http.Request) (string, bool) {
	for _, name := range applicationExceptionOverrideHeaders {
		if len(r.Header.Values(name)) > 0 {
			return "", false
		}
	}
	if strings.Contains(r.URL.EscapedPath(), "%") {
		return "", false
	}
	return clearApplicationRequestPath(r.URL.Path)
}

func applicationAccessExceptionMatch(exceptions []compiledApplicationAccessException, method, path string, ip netip.Addr) bool {
	for _, exception := range exceptions {
		if !exception.Methods[method] {
			continue
		}
		if !applicationExceptionPathOpens(exception, path) {
			continue
		}
		if len(exception.Sources) > 0 && (!ip.IsValid() || !matchesCIDRs(exception.Sources, ip)) {
			continue
		}
		return true
	}
	return false
}

// applicationExceptionPathOpens compares one canonical path. A prefix ends at
// a path separator, so /public never opens /publicity.
func applicationExceptionPathOpens(exception compiledApplicationAccessException, path string) bool {
	if exception.Prefix {
		return path == exception.Path || strings.HasPrefix(path, exception.Path+"/")
	}
	return path == exception.Path
}

func applicationAccessExceptionRequest(r *http.Request, exceptions []compiledApplicationAccessException, ip netip.Addr) bool {
	if r == nil || len(exceptions) == 0 {
		return false
	}
	path, ok := applicationAccessExceptionPath(r)
	if !ok {
		return false
	}
	return applicationAccessExceptionMatch(exceptions, r.Method, path, ip)
}

// applicationAccessExceptionForRequest matches one live request against the
// stored exceptions, loading the address catalog only when a path and method
// candidate actually restricts source addresses.
func applicationAccessExceptionForRequest(ctx context.Context, q addressCatalogQueryer, settings applicationAccessSettings, r *http.Request, ip netip.Addr) (bool, error) {
	exceptions, e := normalizeApplicationAccessExceptions(settings.Exceptions)
	if e != nil || len(exceptions) == 0 {
		return false, e
	}
	path, ok := applicationAccessExceptionPath(r)
	if !ok {
		return false, nil
	}
	var catalog *addressCatalog
	for _, exception := range exceptions {
		if !exceptionRawOpens(exception, path, r.Method) {
			continue
		}
		matched, e := applicationAccessExceptionSourceAllows(ctx, q, &catalog, exception, ip)
		if e != nil || matched {
			return matched, e
		}
	}
	return false, nil
}

func exceptionRawOpens(exception applicationAccessException, path, method string) bool {
	if !exceptionMethodsAllow(exception.Methods, method) {
		return false
	}
	return applicationExceptionPathOpens(compiledApplicationAccessException{Prefix: exception.Match == "prefix", Path: exception.Path}, path)
}

func applicationAccessExceptionSourceAllows(ctx context.Context, q addressCatalogQueryer, catalog **addressCatalog, exception applicationAccessException, ip netip.Addr) (bool, error) {
	if len(exception.Sources.ObjectIDs)+len(exception.Sources.GroupIDs) == 0 {
		return true, nil
	}
	if *catalog == nil {
		loaded, e := loadAddressCatalog(ctx, q)
		if e != nil {
			return false, e
		}
		*catalog = &loaded
	}
	values, e := (*catalog).expand(exception.Sources, "exceptions.sources")
	if e != nil {
		return false, e
	}
	prefixes, e := exceptionSourcePrefixes(values, "exceptions.sources")
	if e != nil {
		return false, e
	}
	return ip.IsValid() && matchesCIDRs(prefixes, ip), nil
}

func exceptionMethodsAllow(methods []string, method string) bool {
	for _, allowed := range methods {
		if allowed == method {
			return true
		}
	}
	return false
}
