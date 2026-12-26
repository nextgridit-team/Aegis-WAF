package app

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// liveTrafficFilter is the shared filter set of the live traffic summary, the
// bounded live event tail and the access-log reads. One parsed filter builds
// one SQL predicate, so the same values select the same recorded requests in
// every reader.
type liveTrafficFilter struct {
	site      int64
	siteSet   bool
	country   string
	source    string
	client    netip.Prefix
	kind      string
	ruleID    int64
	result    string
	q         string
	scope     []int64
	hasScope  bool
	excludeLo bool
}

// liveSummaryMinutesAllowed are the windows one summary read accepts.
var liveSummaryMinutesAllowed = []int{1, 5, 15, 30, 60}

// liveSummaryPartsAllowed names the parts a caller can ask to expand.
var liveSummaryPartsAllowed = map[string]bool{
	"incidents": true, "applications": true, "sources": true, "top": true, "groups": true,
}

// liveSummaryParamNames are the query parameters the summary accepts.
var liveSummaryParamNames = map[string]bool{
	"minutes": true, "site_id": true, "country": true, "source": true, "client_ip": true,
	"kind": true, "rule_id": true, "result": true, "q": true, "exclude_local": true, "parts": true,
}

// parseBoolParam reads one true/false query value.
func parseBoolParam(name, value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	}
	return false, invalid(name + " must be true or false")
}

// parseLiveFilter reads the filter parameters shared by every live traffic
// reader. Unknown parameters are ignored here; each reader decides which
// parameters it accepts.
func parseLiveFilter(values url.Values) (liveTrafficFilter, error) {
	var f liveTrafficFilter
	for _, parse := range []func(liveTrafficFilter, url.Values) (liveTrafficFilter, error){
		parseLiveSiteCountry, parseLiveSource, parseLiveClient, parseLiveRuleKind, parseLiveText,
	} {
		var e error
		if f, e = parse(f, values); e != nil {
			return f, e
		}
	}
	return f, nil
}

// parseLiveSiteCountry reads the application and country filters.
func parseLiveSiteCountry(f liveTrafficFilter, values url.Values) (liveTrafficFilter, error) {
	if v := strings.TrimSpace(values.Get("site_id")); v != "" {
		site, e := strconv.ParseInt(v, 10, 64)
		if e != nil || site < 0 {
			return f, invalid("site_id must be a positive integer")
		}
		f.site = site
		f.siteSet = true
	}
	v := strings.ToUpper(strings.TrimSpace(values.Get("country")))
	if v == "" {
		return f, nil
	}
	if len(v) != 2 || v[0] < 'A' || v[0] > 'Z' || v[1] < 'A' || v[1] > 'Z' {
		return f, invalid("country must be a two-letter code")
	}
	f.country = v
	return f, nil
}

// parseLiveSource reads the source and Hide LAN traffic switches.
func parseLiveSource(f liveTrafficFilter, values url.Values) (liveTrafficFilter, error) {
	if v := strings.TrimSpace(values.Get("source")); v != "" {
		if v != liveSourceLAN && v != liveSourceInternet {
			return f, invalid("source must be lan or internet")
		}
		f.source = v
	}
	if v := strings.TrimSpace(values.Get("exclude_local")); v != "" {
		exclude, e := parseBoolParam("exclude_local", v)
		if e != nil {
			return f, e
		}
		f.excludeLo = exclude
	}
	switch {
	case f.excludeLo && f.source == liveSourceLAN:
		return f, invalid("exclude_local=true conflicts with source=lan")
	case f.excludeLo:
		f.source = liveSourceInternet
	}
	return f, nil
}

// parseLiveClient reads the address or CIDR filter.
func parseLiveClient(f liveTrafficFilter, values url.Values) (liveTrafficFilter, error) {
	v := strings.TrimSpace(values.Get("client_ip"))
	if v == "" {
		return f, nil
	}
	if len(v) > accessFilterTextMax {
		return f, invalid("client_ip is too long")
	}
	prefix, e := parseClientFilter(v)
	if e != nil {
		return f, e
	}
	f.client = prefix
	return f, nil
}

// parseLiveRuleKind reads the fired rule and block kind filters.
func parseLiveRuleKind(f liveTrafficFilter, values url.Values) (liveTrafficFilter, error) {
	if v := strings.TrimSpace(values.Get("kind")); v != "" {
		if len(liveBlockKindReasons(v)) == 0 {
			return f, invalid("kind is not a known block kind")
		}
		f.kind = v
	}
	v := strings.TrimSpace(values.Get("rule_id"))
	if v == "" {
		return f, nil
	}
	id, e := strconv.ParseInt(v, 10, 64)
	if e != nil || id < 1 {
		return f, invalid("rule_id must be a positive integer")
	}
	f.ruleID = id
	return f, nil
}

// parseLiveText reads the result and text search filters.
func parseLiveText(f liveTrafficFilter, values url.Values) (liveTrafficFilter, error) {
	if v := strings.TrimSpace(values.Get("result")); v != "" {
		if v != "allowed" && v != "blocked" && v != "observed" {
			return f, invalid("result must be allowed, blocked or observed")
		}
		f.result = v
	}
	v := strings.TrimSpace(values.Get("q"))
	if v == "" {
		return f, nil
	}
	if len(v) > 128 {
		return f, invalid("q is too long")
	}
	f.q = v
	return f, nil
}

// withScope returns the filter narrowed to the caller's application scope.
// A nil scope names every application; a scoped caller also loses the
// no-matching-application entry because its id is zero.
func (f liveTrafficFilter) withScope(scope []int64) liveTrafficFilter {
	f.scope = scope
	f.hasScope = scope != nil
	return f
}

// scopeCoversSite reports whether a named application is inside the filter's
// scope. Unscoped filters cover everything.
func (f liveTrafficFilter) scopeCoversSite(site int64) bool {
	if !f.hasScope {
		return true
	}
	for _, id := range f.scope {
		if id == site {
			return true
		}
	}
	return false
}

// activeKeys lists the filter parameters that are set, for the share key.
func (f liveTrafficFilter) activeKeys() string {
	var b strings.Builder
	site := "-"
	if f.siteSet {
		site = fmt.Sprintf("%d", f.site)
	}
	fmt.Fprintf(&b, "s=%s;c=%s;src=%s;ip=%s;k=%s;r=%d;res=%s;q=%s;sc=", site, f.country, f.source,
		f.client.String(), f.kind, f.ruleID, f.result, f.q)
	if f.hasScope {
		for _, id := range f.scope {
			fmt.Fprintf(&b, "%d,", id)
		}
	} else {
		b.WriteString("all")
	}
	return b.String()
}

// where builds the parameterized SQL predicate for the filter over access_logs
// rows aliased a. It returns the AND-joined conditions and the extended
// argument slice.
func (f liveTrafficFilter) where(a string, args []any) (string, []any) {
	conds := []string{}
	conds, args = f.whereApplication(a, conds, args)
	conds, args = f.whereLocation(a, conds, args)
	conds, args = f.whereClassification(a, conds, args)
	if len(conds) == 0 {
		return "true", args
	}
	return strings.Join(conds, " AND "), args
}

// whereApplication bounds rows to the caller's scope and the named site.
func (f liveTrafficFilter) whereApplication(a string, conds []string, args []any) ([]string, []any) {
	if f.hasScope {
		args = append(args, f.scope)
		conds = append(conds, fmt.Sprintf(a+".site_id = ANY($%d)", len(args)))
	}
	if f.siteSet {
		args = append(args, f.site)
		conds = append(conds, fmt.Sprintf(a+".site_id = $%d", len(args)))
	}
	return conds, args
}

// whereLocation bounds rows by country, LAN or internet source and client
// address. A client filter accepts one address or a CIDR over recorded peers.
func (f liveTrafficFilter) whereLocation(a string, conds []string, args []any) ([]string, []any) {
	if f.country != "" {
		args = append(args, f.country)
		conds = append(conds, fmt.Sprintf(a+".country = $%d", len(args)))
	}
	if f.source != "" {
		lan := liveLANRowSQL(a+".peer", a+".location_source", a+".source_network")
		if f.source == liveSourceLAN {
			conds = append(conds, "("+lan+")")
		} else {
			conds = append(conds, "NOT ("+lan+")")
		}
	}
	if f.client.IsValid() {
		args = append(args, peerShapePattern)
		args = append(args, f.client.String())
		conds = append(conds, fmt.Sprintf("(CASE WHEN %s.peer ~ $%d THEN %s.peer::inet END) <<= $%d::inet", a, len(args)-1, a, len(args)))
	}
	return conds, args
}

// whereClassification bounds rows by fired rule, block kind, result and the
// text search.
func (f liveTrafficFilter) whereClassification(a string, conds []string, args []any) ([]string, []any) {
	if f.ruleID != 0 {
		args = append(args, f.ruleID)
		conds = append(conds, liveRuleFiredSQL(a, fmt.Sprintf("$%d", len(args))))
	}
	if f.kind != "" {
		args = append(args, liveBlockKindReasons(f.kind))
		conds = append(conds, fmt.Sprintf("(%s) = ANY($%d)", liveKindReasonSQL(a), len(args)))
	}
	switch f.result {
	case "allowed":
		conds = append(conds, "(NOT "+a+".blocked AND NOT "+liveObservedSQL(a)+")")
	case "blocked":
		conds = append(conds, a+".blocked")
	case "observed":
		conds = append(conds, liveObservedSQL(a))
	}
	if f.q != "" {
		search, withArgs := f.searchSQL(a, args)
		args = withArgs
		conds = append(conds, search)
	}
	return conds, args
}

// searchSQL builds the text-search condition over the same fields as the
// filters: application name, host, method, path class, address, country code
// or name, kind code or name, rule ids and result. Values are bound
// parameters; the pattern escapes LIKE wildcards so the text is literal.
func (f liveTrafficFilter) searchSQL(a string, args []any) (string, []any) {
	pattern := "%" + escapeLikePattern(f.q) + "%"
	args = append(args, pattern)
	like := fmt.Sprintf("$%d", len(args))
	terms := []string{
		"coalesce((SELECT s.name FROM sites s WHERE s.id = " + a + ".site_id), '') ILIKE " + like,
		a + ".host ILIKE " + like,
		a + ".method ILIKE " + like,
		a + ".path_class ILIKE " + like,
		a + ".peer ILIKE " + like,
		a + ".country ILIKE " + like,
		liveRuleSetSQL(a) + " ILIKE " + like,
		liveResultSQL(a) + " ILIKE " + like,
	}
	kindReasons := []string{}
	lower := strings.ToLower(f.q)
	for _, entry := range liveBlockReasonTypeList() {
		if strings.Contains(strings.ToLower(entry.Code), lower) || strings.Contains(strings.ToLower(entry.Type), lower) {
			kindReasons = append(kindReasons, entry.Key)
		}
	}
	if len(kindReasons) > 0 {
		args = append(args, kindReasons)
		terms = append(terms, fmt.Sprintf("(%s) = ANY($%d)", liveKindReasonSQL(a), len(args)))
	}
	if codes := liveCountryCodesNamed(f.q); len(codes) > 0 {
		args = append(args, codes)
		terms = append(terms, fmt.Sprintf("%s.country = ANY($%d)", a, len(args)))
	}
	return "(" + strings.Join(terms, " OR ") + ")", args
}

// escapeLikePattern escapes the LIKE wildcard and escape characters so user
// text matches literally.
func escapeLikePattern(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "%", "\\%")
	value = strings.ReplaceAll(value, "_", "\\_")
	return value
}

// parseLiveSummaryQuery validates one summary read's query parameters.
func parseLiveSummaryQuery(r *http.Request) (liveSummaryQuery, error) {
	values, e := strictQueryValues(r)
	if e != nil {
		return liveSummaryQuery{}, e
	}
	for name := range values {
		if !liveSummaryParamNames[name] {
			return liveSummaryQuery{}, invalid("unknown parameter " + name)
		}
	}
	filter, e := parseLiveFilter(values)
	if e != nil {
		return liveSummaryQuery{}, e
	}
	minutes, e := parseLiveSummaryMinutes(values.Get("minutes"))
	if e != nil {
		return liveSummaryQuery{}, e
	}
	parts, e := parseLiveSummaryParts(values.Get("parts"))
	if e != nil {
		return liveSummaryQuery{}, e
	}
	return liveSummaryQuery{filter: filter, minutes: minutes, parts: parts}, nil
}

// parseLiveSummaryMinutes reads the window in minutes.
func parseLiveSummaryMinutes(value string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return liveSummaryMinutesDefault, nil
	}
	minutes, e := strconv.Atoi(value)
	if e != nil || !slices.Contains(liveSummaryMinutesAllowed, minutes) {
		return 0, invalid("minutes must be 1, 5, 15, 30 or 60")
	}
	return minutes, nil
}

// parseLiveSummaryParts reads the comma-separated parts to expand.
func parseLiveSummaryParts(value string) (map[string]bool, error) {
	parts := map[string]bool{}
	if strings.TrimSpace(value) == "" {
		return parts, nil
	}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if !liveSummaryPartsAllowed[part] {
			return nil, invalid("parts must name incidents, applications, sources, top or groups")
		}
		parts[part] = true
	}
	return parts, nil
}
