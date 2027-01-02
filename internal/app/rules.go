package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxRulesPerSite = 100
const maxRulesTotal = 1000
const maxInspectionBytes = 64 << 10
const maxFieldBytes = 4096

// RuleScope limits a custom rule to one site and an optional path prefix.
type RuleScope struct {
	SiteID     int64  `json:"site_id"`
	PathPrefix string `json:"path_prefix,omitempty"`
}

// RuleCondition matches one request field value in a custom rule.
type RuleCondition struct {
	Field string          `json:"field"`
	Key   string          `json:"key,omitempty"`
	Op    string          `json:"op"`
	Value json.RawMessage `json:"value"`
}

// RuleSpec is the stored definition of one custom rule.
type RuleSpec struct {
	SchemaVersion int             `json:"schema_version"`
	Name          string          `json:"name"`
	Scope         RuleScope       `json:"scope"`
	All           []RuleCondition `json:"all"`
	Action        string          `json:"action"`
	TTLSeconds    int             `json:"ttl_seconds"`
	EvidenceIDs   []string        `json:"evidence_ids,omitempty"`
}
type compiledCondition struct {
	RuleCondition
	values []string
	regex  *regexp.Regexp
	prefix netip.Prefix
}

// compiledRuleBody is the application-independent compiled form of one rule
// snapshot: its validated spec and compiled conditions. One body is compiled
// per distinct rule snapshot and shared read-only by every compiledRule entry
// that assigns it (see ruleCompilePool).
type compiledRuleBody struct {
	Spec       RuleSpec
	Conditions []compiledCondition
}

// compiledRule is one application's assignment of a compiled rule: the shared
// compiled body plus the application, policy, action and group the rule
// serves under. The rare per-assignment fields are cheap; the compiled
// conditions and regular expressions are never copied per application.
type compiledRule struct {
	*compiledRuleBody
	PolicyID, PolicyRevision int64
	GroupName, GroupPrefix   string
	GroupMethods             []string
	ID                       int64
	SiteID                   int64
	Action                   string
	Expires                  time.Time
}

// RuleResult records how one custom rule matched or did not match a request.
type RuleResult struct {
	PolicyID       int64  `json:"policy_id,omitempty"`
	PolicyRevision int64  `json:"policy_revision,omitempty"`
	Group          string `json:"group,omitempty"`
	RuleID         int64  `json:"rule_id"`
	Action         string `json:"action"`
	Result         string `json:"result"`
}

// Fact is one extracted request value under a named state such as present or absent.
type Fact struct {
	State  string   `json:"state"`
	Values []string `json:"values,omitempty"`
}
type requestFacts struct {
	request   *http.Request
	facts     map[string]Fact
	query     url.Values
	queryDone bool
	queryErr  bool
	body      any
	bodyDone  bool
	bodyState string
}

var namedKey = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
var methodName = regexp.MustCompile(`^[A-Z]{1,24}$`)
var mediaTypeToken = regexp.MustCompile(`^[a-z0-9!#$&^_.+-]{1,64}/[a-z0-9!#$&^_.+-]{1,64}$`)

// Operator-saved text that reaches the evidence JSON must be NUL-free:
// json.Marshal escapes NUL as \u0000 and PostgreSQL jsonb rejects that escape
// (SQLSTATE 22P05), so an accepted value fails every evidence write instead of
// the save that introduced it. Values are stripped at capture time (#81, #75);
// configuration is rejected here, before it is stored.
func containsNUL(s string) bool { return strings.IndexByte(s, 0) >= 0 }

func sensitiveKey(key string) bool {
	key = strings.ToLower(key)
	for _, part := range []string{"password", "passwd", "secret", "token", "authorization", "cookie", "apikey", "api_key", "api-key", "session", "credential", "csrf", "xsrf"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}
func validSelector(field, key string) error {
	switch field {
	case "method", "path", "client_ip", "websocket_message":
		if key != "" {
			return errors.New("scalar fields cannot have a key")
		}
	case "header", "query":
		if !namedKey.MatchString(key) || sensitiveKey(key) {
			return errors.New("use a non-sensitive named field")
		}
		if field == "header" && (strings.EqualFold(key, "referer") || strings.HasPrefix(strings.ToLower(key), "x-forwarded-") || strings.EqualFold(key, "forwarded")) {
			return errors.New("referrer and forwarding headers cannot be selected")
		}
	case "json_body":
		if containsNUL(key) {
			return errors.New("JSON field must not contain NUL bytes")
		}
		if len(key) > 128 || !strings.HasPrefix(key, "/") || len(strings.Split(key, "/")) > 9 || sensitiveKey(key) {
			return errors.New("JSON field must be a non-sensitive JSON pointer, at most eight levels")
		}
		for _, p := range strings.Split(key[1:], "/") {
			for i := 0; i < len(p); i++ {
				if p[i] == '~' {
					if i+1 >= len(p) || (p[i+1] != '0' && p[i+1] != '1') {
						return errors.New("invalid JSON pointer escape")
					}
					i++
				}
			}
		}
	default:
		return errors.New("unknown rule field")
	}
	return nil
}

// validateRuleAction accepts the actions compileRule compiles a rule with.
func validateRuleAction(action string) error {
	if action != "observe" && action != "block" && !deceptionAction(action) {
		return refused("action must be observe, block, divert, tarpit or decoy", refusalProblem{Code: codeInvalidValue, Field: "action", Received: action, Allowed: []string{"observe", "block", "divert", "tarpit", "decoy"}, Hint: "set action to observe, block, divert, tarpit or decoy"})
	}
	return nil
}

// ruleActionWeakens reports whether changing a rule's action from prior to
// next weakens the protection the rule enforces (#1416). observe is weaker
// than every other action: it records the match instead of answering the
// request. block is the strongest response, so any other action in its
// place weakens the rule. The deception actions answer the request
// themselves, so a change between them keeps an enforcing response and is
// neither a tightening nor a loosening.
func ruleActionWeakens(prior, next string) bool {
	if prior == next {
		return false
	}
	if next == "observe" {
		return prior != "observe"
	}
	return prior == "block"
}
func compileRule(spec RuleSpec) (compiledRule, error) {
	out := compiledRule{compiledRuleBody: &compiledRuleBody{Spec: spec}, SiteID: spec.Scope.SiteID, Action: spec.Action}
	fail := func(s string, problem refusalProblem) (compiledRule, error) {
		return out, refused(s, problem)
	}
	if spec.SchemaVersion != 1 {
		return fail("schema_version must be 1", refusalProblem{Code: codeInvalidValue, Field: "schema_version", Received: spec.SchemaVersion, Hint: "set schema_version to 1"})
	}
	if strings.TrimSpace(spec.Name) == "" || len(spec.Name) > 120 {
		problem := refusalProblem{Code: codeMissingField, Field: "name", Hint: "give the rule a name of 1–120 bytes"}
		if len(spec.Name) > 120 {
			problem = refusalProblem{Code: codeTooLarge, Field: "name", Received: len(spec.Name), Limit: maxLimit(120, "bytes"), Hint: "shorten the rule name to at most 120 bytes"}
		}
		return fail("name must be 1–120 bytes", problem)
	}
	if spec.Scope.SiteID < 1 {
		return fail("scope.site_id is required", refusalProblem{Code: codeMissingField, Field: "scope.site_id", Received: spec.Scope.SiteID, Hint: "set scope.site_id to the application the rule belongs to"})
	}
	if len(spec.Scope.PathPrefix) > 1024 || (spec.Scope.PathPrefix != "" && !strings.HasPrefix(spec.Scope.PathPrefix, "/")) {
		return fail("path_prefix must start with / and fit 1024 bytes", refusalProblem{Code: codeInvalidValue, Field: "scope.path_prefix", Received: spec.Scope.PathPrefix, Limit: maxLimit(1024, "bytes"), Hint: "start scope.path_prefix with / and fit 1024 bytes"})
	}
	if len(spec.All) < 1 || len(spec.All) > 12 {
		return fail("all must contain 1–12 conditions", refusalProblem{Code: codeInvalidValue, Field: "all", Received: len(spec.All), Limit: rangeLimit(1, 12), Hint: "list 1–12 conditions in all"})
	}
	// Deception actions (issue #246) answer the request at the gateway: a
	// divert sends the client to the policy's alternate upstream, a tarpit
	// holds the request under its caps, a decoy serves a generated 200. Each
	// needs its policy-level deception settings; save-time policy validation
	// enforces that pairing.
	if e := validateRuleAction(spec.Action); e != nil {
		return out, e
	}
	if spec.TTLSeconds < 60 || spec.TTLSeconds > 86400 {
		return fail("ttl_seconds must be between 60 and 86400", refusalProblem{Code: codeOutOfRange, Field: "ttl_seconds", Received: spec.TTLSeconds, Limit: rangeLimit(60, 86400), Hint: "use ttl_seconds between 60 and 86400"})
	}
	if len(spec.EvidenceIDs) > 20 {
		return fail("at most 20 evidence IDs are allowed", refusalProblem{Code: codeTooMany, Field: "evidence_ids", Received: len(spec.EvidenceIDs), Limit: maxLimit(20, "ids"), Hint: "list at most 20 evidence IDs"})
	}
	for i, id := range spec.EvidenceIDs {
		if len(id) < 1 || len(id) > 128 {
			return fail("invalid evidence ID", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("evidence_ids[%d]", i), Limit: rangeLimit(1, 128), Hint: "use evidence ids of 1–128 bytes"})
		}
	}
	for i, condition := range spec.All {
		prefix := fmt.Sprintf("all[%d]", i)
		if e := validSelector(condition.Field, condition.Key); e != nil {
			field := prefix + ".key"
			if e.Error() == "unknown rule field" {
				field = prefix + ".field"
			}
			return fail(e.Error(), refusalProblem{Code: codeInvalidValue, Field: field, Received: condition.Key, Hint: "choose a supported condition selector: " + e.Error()})
		}
		c := compiledCondition{RuleCondition: condition}
		if condition.Op == "in" {
			if e := json.Unmarshal(condition.Value, &c.values); e != nil || len(c.values) < 1 || len(c.values) > 32 {
				return fail("in requires an array of 1–32 strings", refusalProblem{Code: codeInvalidValue, Field: prefix + ".value", Received: len(c.values), Limit: rangeLimit(1, 32), Hint: "send an array of 1–32 strings for the in operator"})
			}
		} else {
			var value string
			if e := json.Unmarshal(condition.Value, &value); e != nil {
				return fail("operator requires a string value", refusalProblem{Code: codeInvalidType, Field: prefix + ".value", Hint: "send the condition value as a JSON string"})
			}
			c.values = []string{value}
		}
		for _, v := range c.values {
			if v == "" || len(v) > 512 || !utf8.ValidString(v) {
				return fail("condition values must contain 1–512 UTF-8 bytes", refusalProblem{Code: codeInvalidValue, Field: prefix + ".value", Received: len(v), Limit: rangeLimit(1, 512), Hint: "use condition values of 1–512 readable bytes"})
			}
		}
		if condition.Field == "method" {
			if condition.Op != "equals" && condition.Op != "in" {
				return fail("method supports equals and in", refusalProblem{Code: codeInvalidValue, Field: prefix + ".op", Received: condition.Op, Allowed: []string{"equals", "in"}, Hint: "use equals or in for a method condition"})
			}
			for _, v := range c.values {
				if !methodName.MatchString(v) {
					return fail("method values must be uppercase HTTP tokens", refusalProblem{Code: codeInvalidValue, Field: prefix + ".value", Received: v, Hint: "use uppercase HTTP method tokens"})
				}
			}
		}
		if condition.Field == "client_ip" && condition.Op != "cidr" {
			return fail("client_ip requires cidr", refusalProblem{Code: codeInvalidValue, Field: prefix + ".op", Received: condition.Op, Allowed: []string{"cidr"}, Hint: "use the cidr operator for a client_ip condition"})
		}
		switch condition.Op {
		case "equals", "in", "contains", "prefix":
			if condition.Field == "path" && condition.Op == "prefix" {
				// A prefix value is compared against the normalized request
				// path (see matchPath), so it is compiled to the same spelling:
				// a value written with dot or duplicate-slash segments would
				// otherwise silently match nothing. Every compiled rule
				// passes through here, sealed-cache restores included, so
				// stored values are covered everywhere. Other operators keep
				// the value as written — traversal rules must see the
				// literal spelling.
				for n, v := range c.values {
					c.values[n] = matchPath(v)
				}
			}
		case "regex":
			var e error
			c.regex, e = regexp.Compile(c.values[0])
			if e != nil {
				return fail("invalid Go/RE2 regex; lookaround and backreferences are unsupported", refusalProblem{Code: codeInvalidValue, Field: prefix + ".value", Hint: "use a Go/RE2 regular expression without lookaround or backreferences"})
			}
			if c.regex.NumSubexp() > 32 {
				return fail("regex has too many capture groups", refusalProblem{Code: codeInvalidValue, Field: prefix + ".value", Received: c.regex.NumSubexp(), Limit: maxLimit(32, "capture groups"), Hint: "use at most 32 capture groups in a regex"})
			}
		case "cidr":
			if condition.Field != "client_ip" {
				return fail("cidr requires client_ip", refusalProblem{Code: codeInvalidValue, Field: prefix + ".field", Received: condition.Field, Allowed: []string{"client_ip"}, Hint: "use the cidr operator only with the client_ip field"})
			}
			var e error
			c.prefix, e = netip.ParsePrefix(c.values[0])
			if e != nil {
				return fail("invalid CIDR network", refusalProblem{Code: codeInvalidValue, Field: prefix + ".value", Received: c.values[0], Hint: "use an IPv4 or IPv6 CIDR network"})
			}
			if c.prefix.Addr().Is4In6() {
				if c.prefix.Bits() < 96 {
					return fail("mapped IPv4 CIDR prefix must be at least /96", refusalProblem{Code: codeOutOfRange, Field: prefix + ".value", Received: c.values[0], Limit: rangeLimit(96, 128), Hint: "use an unmapped IPv4 CIDR or at least a /96 prefix"})
				}
				c.prefix = netip.PrefixFrom(c.prefix.Addr().Unmap(), c.prefix.Bits()-96)
			}
			c.prefix = c.prefix.Masked()
		default:
			return fail("unknown operator", refusalProblem{Code: codeInvalidValue, Field: prefix + ".op", Received: condition.Op, Allowed: []string{"equals", "in", "contains", "prefix", "regex", "cidr"}, Hint: "use equals, in, contains, prefix, regex or cidr"})
		}
		out.Conditions = append(out.Conditions, c)
	}
	return out, nil
}
func factKey(field, key string) string {
	if field == "header" {
		key = strings.ToLower(key)
	}
	return field + ":" + key
}
func newRequestFacts(r *http.Request) *requestFacts {
	return &requestFacts{request: r, facts: map[string]Fact{}}
}
func (f *requestFacts) get(field, key string) Fact {
	// Keep the hit lookup separate from the stored key: repeated conditions can
	// reuse a fact without allocating a new escaping selector string.
	if v, ok := f.facts[factKey(field, key)]; ok {
		return v
	}
	id := factKey(field, key)
	r := f.request
	v := Fact{State: "missing"}
	switch field {
	case "method":
		v = Fact{State: "present", Values: []string{r.Method}}
	case "path":
		v = Fact{State: "present", Values: []string{r.URL.Path}}
	case "client_ip":
		host, _, e := net.SplitHostPort(r.RemoteAddr)
		if e == nil {
			if ip, e := netip.ParseAddr(host); e == nil {
				v = Fact{State: "present", Values: []string{ip.Unmap().String()}}
			}
		}
	case "header":
		if values, ok := r.Header[http.CanonicalHeaderKey(key)]; ok {
			v = Fact{State: "present", Values: append([]string(nil), values...)}
		}
	case "query":
		if !f.queryDone {
			f.queryDone = true
			var e error
			f.query, e = url.ParseQuery(r.URL.RawQuery)
			f.queryErr = e != nil
		}
		if f.queryErr {
			v.State = "invalid"
		} else if values, ok := f.query[key]; ok {
			v = Fact{State: "present", Values: append([]string(nil), values...)}
		}
	case "json_body":
		f.readBody()
		if f.bodyState != "complete" {
			v.State = f.bodyState
		} else {
			current, found := jsonPointer(f.body, key)
			if found {
				switch n := current.(type) {
				case string:
					v = Fact{State: "present", Values: []string{n}}
				case json.Number:
					v = Fact{State: "present", Values: []string{n.String()}}
				case bool:
					v = Fact{State: "present", Values: []string{fmt.Sprint(n)}}
				default:
					v.State = "unsupported"
				}
			}
		}
	}
	if v.State == "present" {
		if len(v.Values) > 32 {
			v = Fact{State: "truncated"}
		} else {
			for _, s := range v.Values {
				if len(s) > maxFieldBytes || !utf8.ValidString(s) {
					v = Fact{State: "truncated"}
					break
				}
			}
		}
	}
	f.facts[id] = v
	return v
}
func (f *requestFacts) readBody() {
	if f.bodyDone {
		return
	}
	f.bodyDone = true
	r := f.request
	f.bodyState = "unsupported"
	contentType, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || (contentType != "application/json" && !strings.HasSuffix(contentType, "+json")) {
		return
	}
	if r.Body == nil {
		f.bodyState = "missing"
		return
	}
	if r.ContentLength > maxInspectionBytes {
		f.bodyState = "truncated"
		return
	}
	body := r.Body
	prefix, e := io.ReadAll(io.LimitReader(body, maxInspectionBytes+1))
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(prefix), body), original: body}
	if e != nil {
		f.bodyState = "invalid"
		return
	}
	if len(prefix) > maxInspectionBytes {
		f.bodyState = "truncated"
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(prefix))
	decoder.UseNumber()
	count := 0
	f.body, e = decodeInspectionJSON(decoder, 0, &count)
	if e != nil {
		f.bodyState = "invalid"
		return
	}
	if _, e = decoder.Token(); !errors.Is(e, io.EOF) {
		f.bodyState = "invalid"
		return
	}
	f.bodyState = "complete"
}

type replayBody struct {
	io.Reader
	original io.Closer
}

func (b *replayBody) Close() error { return b.original.Close() }
func decodeInspectionJSON(d *json.Decoder, depth int, count *int) (any, error) {
	if depth > 16 || *count > 512 {
		return nil, errors.New("JSON inspection budget exceeded")
	}
	*count = *count + 1
	t, e := d.Token()
	if e != nil {
		return nil, e
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			m := map[string]any{}
			for d.More() {
				key, e := d.Token()
				if e != nil {
					return nil, e
				}
				s, ok := key.(string)
				if !ok {
					return nil, errors.New("invalid JSON key")
				}
				if _, ok = m[s]; ok {
					return nil, errors.New("duplicate JSON key")
				}
				val, e := decodeInspectionJSON(d, depth+1, count)
				if e != nil {
					return nil, e
				}
				m[s] = val
			}
			_, e = d.Token()
			return m, e
		case '[':
			a := []any{}
			for d.More() {
				val, e := decodeInspectionJSON(d, depth+1, count)
				if e != nil {
					return nil, e
				}
				a = append(a, val)
			}
			_, e = d.Token()
			return a, e
		}
		return nil, errors.New("invalid JSON delimiter")
	default:
		return v, nil
	}
}
func jsonPointer(value any, pointer string) (any, bool) {
	for _, part := range strings.Split(pointer[1:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		switch current := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = current[part]
			if !ok {
				return nil, false
			}
		case []any:
			index, e := strconv.Atoi(part)
			if e != nil || index < 0 || index >= len(current) || strconv.Itoa(index) != part {
				return nil, false
			}
			value = current[index]
		default:
			return nil, false
		}
	}
	return value, true
}

func (c compiledCondition) match(f Fact) string {
	if f.State == "missing" {
		return "not_matched"
	}
	if f.State != "present" {
		return "unknown"
	}
	for _, s := range f.Values {
		switch c.Op {
		case "equals", "in":
			for _, v := range c.values {
				if s == v {
					return "matched"
				}
			}
		case "contains":
			if strings.Contains(s, c.values[0]) {
				return "matched"
			}
		case "prefix":
			if strings.HasPrefix(s, c.values[0]) {
				return "matched"
			}
		case "regex":
			if c.regex.MatchString(s) {
				return "matched"
			}
		case "cidr":
			if ip, e := netip.ParseAddr(s); e == nil && c.prefix.Contains(ip.Unmap()) {
				return "matched"
			}
		}
	}
	return "not_matched"
}
func (r compiledRule) evaluate(get func(string, string) Fact) string {
	// Path-prefix surfaces match the normalized spelling (see matchPath), while
	// the raw path stays in the facts for evidence capture and for every other
	// operator: a traversal rule matching "\.\." or a regex anchored on the
	// literal request target must keep seeing what the client sent.
	path := func() Fact { return matchPathFact(get("path", "")) }
	if r.GroupPrefix != "" {
		p := path()
		if p.State != "present" || len(p.Values) == 0 {
			return "unknown"
		}
		if !strings.HasPrefix(p.Values[0], matchPath(r.GroupPrefix)) {
			return "not_matched"
		}
	}
	if len(r.GroupMethods) > 0 {
		method := get("method", "")
		if method.State != "present" || len(method.Values) == 0 {
			return "unknown"
		}
		found := false
		for _, allowed := range r.GroupMethods {
			if method.Values[0] == allowed {
				found = true
			}
		}
		if !found {
			return "not_matched"
		}
	}

	unknown := false
	if r.Spec.Scope.PathPrefix != "" {
		p := path()
		if p.State != "present" || len(p.Values) == 0 {
			unknown = true
		} else if !strings.HasPrefix(p.Values[0], matchPath(r.Spec.Scope.PathPrefix)) {
			return "not_matched"
		}
	}
	for _, c := range r.Conditions {
		f := get(c.Field, c.Key)
		if c.Field == "path" && c.Op == "prefix" {
			f = matchPathFact(f)
		}
		switch c.match(f) {
		case "not_matched":
			return "not_matched"
		case "unknown":
			unknown = true
		}
	}
	if unknown {
		return "unknown"
	}
	return "matched"
}
func evaluateRules(rules []compiledRule, f *requestFacts, now time.Time) ([]RuleResult, bool) {
	return evaluateRulesWith(rules, f.get, now)
}

// evaluateRulesWith evaluates a rule set against any fact getter, so the live
// request path and the offline request explanation share one rule evaluator.
func evaluateRulesWith(rules []compiledRule, get func(string, string) Fact, now time.Time) ([]RuleResult, bool) {
	results := []RuleResult{}
	blocked := false
	for _, r := range rules {
		if r.PolicyID == 0 && !now.Before(r.Expires) {
			continue
		}
		result := r.evaluate(get)
		if result != "not_matched" {
			results = append(results, RuleResult{RuleID: r.ID, Action: r.Action, Result: result, PolicyID: r.PolicyID, PolicyRevision: r.PolicyRevision, Group: r.GroupName})
			blocked = blocked || (result == "matched" && r.Action == "block")
		}
	}
	return results, blocked
}
