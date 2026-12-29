package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Optional API contract enforcement (#593 stage 2). An application's imported
// contract always validates requests in Observe: every violation is recorded
// on the access row and the response is unchanged. Enforcement is a separate
// opt-in setting per application: schema violations and undeclared endpoints
// can each be observed or blocked, and endpoint-scoped exceptions keep
// selected method/path/rule combinations observed while the rest block.
// Existing applications have no row and keep the Observe-only behavior.
const (
	contractEnforcementObserve        = "observe"
	contractEnforcementBlock          = "block"
	contractEnforcementExceptionLimit = 64
	contractEnforcementRuleLimit      = 32
	contractEnforcementRuleBytes      = 64
	contractEnforcementMethodBytes    = contractValidateMethodBytes
)

// contractEnforcementSettings is one application's enforcement policy.
type contractEnforcementSettings struct {
	SchemaViolations    string                         `json:"schema_violations"`
	UndeclaredEndpoints string                         `json:"undeclared_endpoints"`
	Exceptions          []contractEnforcementException `json:"exceptions"`
}

// contractEnforcementException scopes enforcement to one endpoint identity: a
// method (or "*" for any), exactly one of path (exact endpoint identity) or
// path_prefix, and optionally the violation rules it covers (empty covers
// every rule at that endpoint). Action defaults to observe (an exemption); an
// explicit block enforces those violations at that endpoint even when the
// application's class switch is observe. When matching entries disagree,
// observe wins.
type contractEnforcementException struct {
	Method     string   `json:"method"`
	Path       string   `json:"path,omitempty"`
	PathPrefix string   `json:"path_prefix,omitempty"`
	Rules      []string `json:"rules,omitempty"`
	Action     string   `json:"action"`
}

// contractEnforcementRecord is the stored read shape for one application.
type contractEnforcementRecord struct {
	SiteID              int64                          `json:"site_id"`
	Revision            int64                          `json:"revision"`
	SchemaViolations    string                         `json:"schema_violations"`
	UndeclaredEndpoints string                         `json:"undeclared_endpoints"`
	Exceptions          []contractEnforcementException `json:"exceptions"`
}

// contractEnforcementInput is the PUT payload: the full settings and the
// revision the caller last read (0 before any row exists).
type contractEnforcementInput struct {
	Revision            int64                          `json:"revision"`
	SchemaViolations    string                         `json:"schema_violations"`
	UndeclaredEndpoints string                         `json:"undeclared_endpoints"`
	Exceptions          []contractEnforcementException `json:"exceptions"`
}

// normalizeContractEnforcementMode defaults an absent mode to observe and
// accepts only observe or block.
func normalizeContractEnforcementMode(value, field string) (string, error) {
	if value == "" {
		return contractEnforcementObserve, nil
	}
	if value == contractEnforcementObserve || value == contractEnforcementBlock {
		return value, nil
	}
	return value, refused("API contract enforcement mode must be observe or block", refusalProblem{
		Code: codeInvalidValue, Field: field, Received: value,
		Allowed: []string{contractEnforcementObserve, contractEnforcementBlock},
		Hint:    "set the field to observe or block",
	})
}

// contractEnforcementMethodValid reports whether an uppercased HTTP method
// token fits the observed-identity bound: 1-32 token characters.
func contractEnforcementMethodValid(method string) bool {
	if len(method) == 0 || len(method) > contractEnforcementMethodBytes {
		return false
	}
	for i := 0; i < len(method); i++ {
		if !contractEnforcementTokenByte(method[i]) {
			return false
		}
	}
	return true
}

// contractEnforcementTokenByte reports whether one byte is an HTTP token
// character (RFC 9110 tchar).
func contractEnforcementTokenByte(b byte) bool {
	if b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' {
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

// normalizeContractEnforcementMethod canonicalizes an exception method: empty
// or "*" matches every method, anything else must be a valid HTTP method token
// and is uppercased so it equals the observed identity's method.
func normalizeContractEnforcementMethod(method string) (string, error) {
	if method == "" || method == "*" {
		return "*", nil
	}
	upper := strings.ToUpper(method)
	if !contractEnforcementMethodValid(upper) {
		return method, refused("API contract enforcement exception method must be a token of 1-32 characters or *", refusalProblem{
			Code: codeInvalidValue, Field: "exceptions.method", Received: method,
			Hint: "use an HTTP method token of at most 32 characters, or * for every method",
		})
	}
	return upper, nil
}

// contractEnforcementPathValid reports whether an exception path or prefix
// starts with / and fits the contract path bound without control bytes.
func contractEnforcementPathValid(path string) bool {
	if len(path) == 0 || len(path) > contractMaxPathBytes || !strings.HasPrefix(path, "/") {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return false
		}
	}
	return true
}

// contractEnforcementRuleValid reports whether an exception rule name is one
// violation rule name shape: 1-64 letters, digits or underscores, starting
// with a letter.
func contractEnforcementRuleValid(rule string) bool {
	if len(rule) == 0 || len(rule) > contractEnforcementRuleBytes {
		return false
	}
	if !contractEnforcementRuleLetter(rule[0]) {
		return false
	}
	for i := 1; i < len(rule); i++ {
		if !contractEnforcementRuleChar(rule[i]) {
			return false
		}
	}
	return true
}

func contractEnforcementRuleChar(b byte) bool {
	return contractEnforcementRuleLetter(b) || b >= '0' && b <= '9' || b == '_'
}

func contractEnforcementRuleLetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// normalizeContractEnforcementRules validates, sorts and deduplicates one
// exception's rule list. An empty list covers every rule at the endpoint.
func normalizeContractEnforcementRules(values []string) ([]string, error) {
	if len(values) > contractEnforcementRuleLimit {
		return nil, refused("an API contract enforcement exception lists at most 32 rules", refusalProblem{
			Code: codeTooMany, Field: "exceptions.rules", Received: len(values),
			Limit: maxLimit(contractEnforcementRuleLimit, "rules"),
			Hint:  "keep at most 32 rules per exception",
		})
	}
	out := make([]string, 0, len(values))
	for _, rule := range values {
		if !contractEnforcementRuleValid(rule) {
			return nil, refused("API contract enforcement exception rules must be 1-64 letters, digits or underscores", refusalProblem{
				Code: codeInvalidValue, Field: "exceptions.rules", Received: rule,
				Hint: "name violation rules with letters, digits and underscores such as required or undeclared_endpoint",
			})
		}
		if !slices.Contains(out, rule) {
			out = append(out, rule)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// normalizeContractEnforcementException validates one endpoint-scoped
// exception: exactly one of path or path_prefix is required.
func normalizeContractEnforcementException(value contractEnforcementException) (contractEnforcementException, error) {
	method, e := normalizeContractEnforcementMethod(value.Method)
	if e != nil {
		return value, e
	}
	if (value.Path == "") == (value.PathPrefix == "") {
		return value, refused("an API contract enforcement exception names exactly one of path or path_prefix", refusalProblem{
			Code: codeInvalidValue, Field: "exceptions.path",
			Hint: "set path for one endpoint identity or path_prefix for a path family",
		})
	}
	if value.Path != "" && !contractEnforcementPathValid(value.Path) {
		return value, refused("API contract enforcement exception path must start with / and fit 1024 bytes", refusalProblem{
			Code: codeInvalidValue, Field: "exceptions.path", Received: value.Path,
			Limit: maxLimit(contractMaxPathBytes, "bytes"),
			Hint:  "start path with / and use no control bytes",
		})
	}
	if value.PathPrefix != "" && !contractEnforcementPathValid(value.PathPrefix) {
		return value, refused("API contract enforcement exception path_prefix must start with / and fit 1024 bytes", refusalProblem{
			Code: codeInvalidValue, Field: "exceptions.path_prefix", Received: value.PathPrefix,
			Limit: maxLimit(contractMaxPathBytes, "bytes"),
			Hint:  "start path_prefix with / and use no control bytes",
		})
	}
	rules, e := normalizeContractEnforcementRules(value.Rules)
	if e != nil {
		return value, e
	}
	action, e := normalizeContractEnforcementMode(value.Action, "exceptions.action")
	if e != nil {
		return value, e
	}
	return contractEnforcementException{Method: method, Path: value.Path, PathPrefix: value.PathPrefix, Rules: rules, Action: action}, nil
}

// normalizeContractEnforcementExceptions validates and canonicalizes the
// exception list: sorted and deduplicated, bounded to 64 entries.
func normalizeContractEnforcementExceptions(values []contractEnforcementException) ([]contractEnforcementException, error) {
	if len(values) > contractEnforcementExceptionLimit {
		return nil, refused("at most 64 API contract enforcement exceptions per application", refusalProblem{
			Code: codeTooMany, Field: "exceptions", Received: len(values),
			Limit: maxLimit(contractEnforcementExceptionLimit, "exceptions"),
			Hint:  "keep at most 64 endpoint-scoped exceptions per application",
		})
	}
	out := make([]contractEnforcementException, 0, len(values))
	for _, value := range values {
		normalized, e := normalizeContractEnforcementException(value)
		if e != nil {
			return nil, e
		}
		out = append(out, normalized)
	}
	sort.Slice(out, func(i, j int) bool { return contractEnforcementExceptionLess(out[i], out[j]) })
	deduped := make([]contractEnforcementException, 0, len(out))
	for n, value := range out {
		if n > 0 && sameContractEnforcementException(value, out[n-1]) {
			continue
		}
		deduped = append(deduped, value)
	}
	if len(deduped) == 0 {
		return []contractEnforcementException{}, nil
	}
	return deduped, nil
}

func contractEnforcementExceptionLess(a, b contractEnforcementException) bool {
	if a.Method != b.Method {
		return a.Method < b.Method
	}
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	if a.PathPrefix != b.PathPrefix {
		return a.PathPrefix < b.PathPrefix
	}
	if joined := strings.Join(a.Rules, "\x00"); joined != strings.Join(b.Rules, "\x00") {
		return joined < strings.Join(b.Rules, "\x00")
	}
	return a.Action < b.Action
}

func sameContractEnforcementException(a, b contractEnforcementException) bool {
	return a.Method == b.Method && a.Path == b.Path && a.PathPrefix == b.PathPrefix && slices.Equal(a.Rules, b.Rules) && a.Action == b.Action
}

// normalizeContractEnforcement validates and canonicalizes one application's
// enforcement settings.
func normalizeContractEnforcement(in contractEnforcementSettings) (contractEnforcementSettings, error) {
	schema, e := normalizeContractEnforcementMode(in.SchemaViolations, "schema_violations")
	if e != nil {
		return in, e
	}
	undeclared, e := normalizeContractEnforcementMode(in.UndeclaredEndpoints, "undeclared_endpoints")
	if e != nil {
		return in, e
	}
	exceptions, e := normalizeContractEnforcementExceptions(in.Exceptions)
	if e != nil {
		return in, e
	}
	return contractEnforcementSettings{SchemaViolations: schema, UndeclaredEndpoints: undeclared, Exceptions: exceptions}, nil
}

// readContractEnforcement loads one application's enforcement settings. An
// application with no row keeps the Observe-only defaults at revision 0.
func readContractEnforcement(ctx context.Context, q rowQuerier, id int64) (contractEnforcementRecord, error) {
	out := contractEnforcementRecord{SiteID: id, SchemaViolations: contractEnforcementObserve, UndeclaredEndpoints: contractEnforcementObserve, Exceptions: []contractEnforcementException{}}
	var raw []byte
	e := q.QueryRow(ctx,
		"SELECT coalesce(e.schema_violations,'observe'),coalesce(e.undeclared_endpoints,'observe'),coalesce(e.exceptions,'[]'::jsonb),coalesce(e.revision,0) FROM sites s LEFT JOIN api_contract_enforcement e ON e.site_id=s.id WHERE s.id=$1", id).
		Scan(&out.SchemaViolations, &out.UndeclaredEndpoints, &raw, &out.Revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, refusedAt(404, "application not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list applications to find a current application id"})
	}
	if e != nil {
		return out, e
	}
	if len(raw) > 0 {
		if e = json.Unmarshal(raw, &out.Exceptions); e != nil {
			return out, e
		}
	}
	normalized, e := normalizeContractEnforcement(contractEnforcementSettings{SchemaViolations: out.SchemaViolations, UndeclaredEndpoints: out.UndeclaredEndpoints, Exceptions: out.Exceptions})
	if e != nil {
		return out, e
	}
	out.SchemaViolations, out.UndeclaredEndpoints, out.Exceptions = normalized.SchemaViolations, normalized.UndeclaredEndpoints, normalized.Exceptions
	return out, nil
}

// apiContractEnforcementRead serves one application's enforcement settings.
func (a *App) apiContractEnforcementRead(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	record, e := readContractEnforcement(r.Context(), a.db, id)
	if e != nil {
		return e
	}
	respond(w, 200, record)
	return nil
}

// saveAPIContractEnforcement replaces one application's enforcement settings
// under a revision check. The change bumps the configuration version, so
// every replica refreshes its snapshot, and is audited.
func (a *App) saveAPIContractEnforcement(w http.ResponseWriter, r *http.Request, actor identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var input contractEnforcementInput
	if e = decode(w, r, &input); e != nil {
		return e
	}
	settings, e := normalizeContractEnforcement(contractEnforcementSettings{SchemaViolations: input.SchemaViolations, UndeclaredEndpoints: input.UndeclaredEndpoints, Exceptions: input.Exceptions})
	if e != nil {
		return e
	}
	raw, e := json.Marshal(settings.Exceptions)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		old, err := readContractEnforcement(ctx, tx, id)
		if err != nil {
			return err
		}
		if old.Revision != input.Revision {
			return refusedAt(409, "API contract enforcement changed; reload before saving", refusalProblem{
				Code: codeConflict, Field: "revision", Received: input.Revision,
				Hint: fmt.Sprintf("API contract enforcement is at revision %d; reload it and retry with that revision", old.Revision),
			})
		}
		if _, err = tx.Exec(ctx,
			"INSERT INTO api_contract_enforcement(site_id,schema_violations,undeclared_endpoints,exceptions) VALUES($1,$2,$3,$4::jsonb) ON CONFLICT(site_id) DO UPDATE SET schema_violations=excluded.schema_violations,undeclared_endpoints=excluded.undeclared_endpoints,exceptions=excluded.exceptions,revision=api_contract_enforcement.revision+1",
			id, settings.SchemaViolations, settings.UndeclaredEndpoints, string(raw)); err != nil {
			return err
		}
		return audit(ctx, tx, actor.Username, "api_contract.enforcement_updated", itoa(id))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"saved": true})
	return nil
}

// loadAPIContractEnforcement loads every application's enforcement settings
// into the snapshot, normalized.
func loadAPIContractEnforcement(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	s.contractEnforcement = map[int64]contractEnforcementSettings{}
	rows, e := tx.Query(ctx, "SELECT site_id,schema_violations,undeclared_endpoints,exceptions FROM api_contract_enforcement ORDER BY site_id")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var site int64
		var schema, undeclared string
		var raw []byte
		if e = rows.Scan(&site, &schema, &undeclared, &raw); e != nil {
			return e
		}
		var exceptions []contractEnforcementException
		if e = json.Unmarshal(raw, &exceptions); e != nil {
			return fmt.Errorf("API contract enforcement for site %d: %w", site, e)
		}
		settings, e := normalizeContractEnforcement(contractEnforcementSettings{SchemaViolations: schema, UndeclaredEndpoints: undeclared, Exceptions: exceptions})
		if e != nil {
			return fmt.Errorf("API contract enforcement for site %d: %w", site, e)
		}
		s.contractEnforcement[site] = settings
	}
	return rows.Err()
}

// blocksAnything reports whether the settings can block a request: either
// violation class is enforced, or an endpoint-scoped exception enforces one.
func (s contractEnforcementSettings) blocksAnything() bool {
	if s.SchemaViolations == contractEnforcementBlock || s.UndeclaredEndpoints == contractEnforcementBlock {
		return true
	}
	for _, exception := range s.Exceptions {
		if exception.Action == contractEnforcementBlock {
			return true
		}
	}
	return false
}

// blocksRule reports whether one violation rule is enforced: an undeclared
// endpoint follows the undeclared switch, every schema mismatch (including
// anomalies, which fail closed) follows the schema switch.
func (s contractEnforcementSettings) blocksRule(rule string) bool {
	if rule == "undeclared_endpoint" {
		return s.UndeclaredEndpoints == contractEnforcementBlock
	}
	return s.SchemaViolations == contractEnforcementBlock
}

// covers reports whether one endpoint-scoped exception matches a method,
// endpoint identity and violation rule.
func (e contractEnforcementException) covers(method, path, rule string) bool {
	if e.Method != "" && e.Method != "*" && e.Method != method {
		return false
	}
	if !contractEnforcementExceptionPathCovers(e, path) {
		return false
	}
	return len(e.Rules) == 0 || slices.Contains(e.Rules, rule)
}

// contractEnforcementExceptionPathCovers matches one exception's path or
// path_prefix against an endpoint identity. An exception with neither never
// matches (fail closed).
func contractEnforcementExceptionPathCovers(exception contractEnforcementException, path string) bool {
	if exception.Path != "" {
		return exception.Path == path
	}
	if exception.PathPrefix != "" {
		return strings.HasPrefix(path, exception.PathPrefix)
	}
	return false
}

// violationBlocked decides whether one violation is blocked: a matching
// endpoint exception chooses observe or block (observe wins when entries
// disagree), and otherwise the application's class switch decides.
func (s contractEnforcementSettings) violationBlocked(method, path, rule string) bool {
	blockedByException := false
	for _, exception := range s.Exceptions {
		if !exception.covers(method, path, rule) {
			continue
		}
		if exception.Action != contractEnforcementBlock {
			return false
		}
		blockedByException = true
	}
	if blockedByException {
		return true
	}
	return s.blocksRule(rule)
}

// contractPathSpellingViolation returns the fail-closed anomaly for a request
// path that is not already in canonical endpoint form. A normalizing upstream
// can route such a spelling to a different endpoint than the validator
// matched, so enforcement that can block refuses it.
func contractPathSpellingViolation(observation contractEndpointObservation) (contractViolation, bool) {
	if observation.PathCanonical {
		return contractViolation{}, false
	}
	return contractViolation{
		Endpoint: contractCleanText(observation.Method+" "+observation.Path, contractValidatePathBytes),
		Field:    "path",
		Rule:     "anomaly",
		Detail:   "non-canonical request path",
	}, true
}

// contractEnforcedObservation adds the path-spelling anomaly to an observation
// when the application's enforcement can block and the request path is not in
// canonical endpoint form, so the recorded evidence names it.
func contractEnforcedObservation(settings contractEnforcementSettings, observation contractEndpointObservation) contractEndpointObservation {
	violation, ambiguous := contractPathSpellingViolation(observation)
	if !ambiguous || !settings.blocksAnything() {
		return observation
	}
	observation.Violations = append(observation.Violations, violation)
	return observation
}

// contractBlockingViolations returns the violations that enforcement blocks.
// A non-canonical request path blocks fail-closed whenever enforcement can
// block, regardless of class switches and endpoint exceptions: a path the
// validator cannot map to one endpoint identity must not pass unvalidated.
func contractBlockingViolations(settings contractEnforcementSettings, observation contractEndpointObservation) []contractViolation {
	if violation, ambiguous := contractPathSpellingViolation(observation); ambiguous && settings.blocksAnything() {
		return []contractViolation{violation}
	}
	var blocked []contractViolation
	for _, violation := range observation.Violations {
		if settings.violationBlocked(observation.Method, observation.Path, violation.Rule) {
			blocked = append(blocked, violation)
		}
	}
	return blocked
}

// contractEnforcementActive reports whether an application has both a
// compiled contract and enforcement that can block a request.
func contractEnforcementActive(s *snapshot, site int64) bool {
	return s.contracts[site] != nil && s.contractEnforcement[site].blocksAnything()
}
