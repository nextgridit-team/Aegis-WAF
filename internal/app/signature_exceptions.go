package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// maxExclusionLifetime bounds how far out any scoped exception may expire.
const maxExclusionLifetime = 30 * 24 * time.Hour

// Exceptions are typed and scoped; no caller-provided SecLang is accepted.
// Path and source predicates are ANDed. Parameter targets only exempt that
// argument from the selected rules, not the entire request or entire rule.
type signatureException struct {
	RuleIDs []int `json:"rule_ids"`
	// RuleCategories names rule categories (the inventory's category labels)
	// instead of, or beside, explicit rule ids. The selected set resolves them
	// to rule ids at compile time, so the stored policy keeps the category
	// names (#873, item 7).
	RuleCategories []string `json:"rule_categories,omitempty"`
	PathPrefix     string   `json:"path_prefix,omitempty"`
	ClientCIDRs    []string `json:"client_cidrs,omitempty"`
	Parameters     []string `json:"parameters,omitempty"`
	// ExpiresAt bounds the exception's lifetime; the engine stops honoring
	// it once the time passes. Tighten-only and capped agent keys must set
	// it on every exclusion they add (#224); administrators may leave it
	// unset for a standing exclusion.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

var exceptionParameter = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// scopedExclusionKeys is the complete allowlist of JSON keys a scoped
// exception accepts. Unknown keys are rejected by name so a misspelled scope
// cannot silently widen an exclusion.
var scopedExclusionKeys = map[string]bool{"rule_ids": true, "rule_categories": true, "path_prefix": true, "parameters": true, "client_cidrs": true, "expires_at": true}

// rejectUnknownScopedExclusionKeys scans a raw policy-save request body for
// scoped exclusion objects carrying keys outside the allowlist. It runs before
// the strict request decode because encoding/json drops unknown keys silently:
// a misspelled scope such as "client_cidr" would leave the struct field empty
// and broaden the exclusion to every client. The rejection names the offending
// key and the exception's 1-based index. Malformed JSON is left to the strict
// decode step, which reports it.
func rejectUnknownScopedExclusionKeys(body []byte) error {
	var probe struct {
		Spec struct {
			ManagedSignatures struct {
				ScopedExclusions []map[string]json.RawMessage `json:"scoped_exclusions"`
			} `json:"managed_signatures"`
		} `json:"spec"`
	}
	// A body that is not valid JSON at all is reported by the strict decode
	// that follows this probe, so the probe only scans bodies that parse; it
	// never rejects what the strict decode would have accepted.
	if e := json.Unmarshal(body, &probe); e == nil {
		for n, entry := range probe.Spec.ManagedSignatures.ScopedExclusions {
			keys := make([]string, 0, len(entry))
			for key := range entry {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if !scopedExclusionKeys[key] {
					return refused(fmt.Sprintf("scoped exception %d has unknown key %q; allowed keys are rule_ids, rule_categories, path_prefix, parameters and client_cidrs", n+1, key), refusalProblem{Code: codeUnknownField, Field: fmt.Sprintf("spec.managed_signatures.scoped_exclusions[%d].%s", n, key), Received: key, Allowed: []string{"rule_ids", "rule_categories", "path_prefix", "parameters", "client_cidrs", "expires_at"}, Hint: "remove the unknown key or rename it to one of the allowed keys"})
				}
			}
		}
	}
	return nil
}

func normalizeSignatureExceptions(values []signatureException) ([]signatureException, error) {
	if len(values) > 32 {
		return nil, refused("at most 32 scoped signature exceptions", refusalProblem{Code: codeTooMany, Field: "spec.managed_signatures.scoped_exclusions", Received: len(values), Limit: maxLimit(32, "exceptions"), Hint: "keep at most 32 scoped exceptions in one policy"})
	}
	for n := range values {
		v := &values[n]
		base := fmt.Sprintf("spec.managed_signatures.scoped_exclusions[%d]", n)
		categories, e := normalizeExceptionRuleCategories(v.RuleCategories, base)
		if e != nil {
			return nil, e
		}
		v.RuleCategories = categories
		if problems := exceptionShapeProblems(*v, base); len(problems) > 0 {
			return nil, refused(exceptionShapeMessage(problems), problems...)
		}
		for j, id := range v.RuleIDs {
			field := fmt.Sprintf("%s.rule_ids[%d]", base, j)
			if !detectionPackBand(id) && (id < 910000 || (id >= 949000 && id < 950000) || id >= 959000) {
				return nil, refused("scoped exceptions apply to pack detection IDs 600000–609999, request detection IDs 910000–948999 or response detection IDs 950000–958999", refusalProblem{Code: codeNotInSet, Field: field, Received: id, Hint: "use a CRS request or response detection id, or a detection pack id 600000–609999"})
			}
			if id >= 950000 && len(v.Parameters) > 0 {
				return nil, refused("response exceptions use path/client scopes, not request parameters", refusalProblem{Code: codeInvalidValue, Field: field, Received: id, Hint: "remove parameters from this exception and scope it by path or client_cidrs"})
			}
		}
		for j, p := range v.Parameters {
			if !exceptionParameter.MatchString(p) {
				return nil, refused("parameter names must contain 1–64 letters, digits, dots, underscores or hyphens", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("%s.parameters[%d]", base, j), Received: p, Hint: "use a parameter name of 1–64 letters, digits, dots, underscores or hyphens"})
			}
		}
		// Only the upper bound is checked here: it holds for every value
		// that was valid when it was saved, whatever time does afterwards,
		// so loading a stored configuration never depends on the current
		// time. The future floor is a save-time rule and lives in
		// requireFutureExclusions.
		if v.ExpiresAt != nil {
			if v.ExpiresAt.After(time.Now().Add(maxExclusionLifetime)) {
				return nil, refused("scoped exception expiry must be at most 30 days out", refusalProblem{Code: codeOutOfRange, Field: fmt.Sprintf("spec.managed_signatures.scoped_exclusions[%d].expires_at", n), Received: v.ExpiresAt, Limit: maxLimit(int(maxExclusionLifetime.Seconds()), "seconds"), Hint: "set expires_at within 30 days of now"})
			}
		}
		cidrs, _, e := normalizeNetworkCIDRs(v.ClientCIDRs)
		if e != nil {
			return nil, e
		}
		v.ClientCIDRs = cidrs
	}
	return values, nil
}

// normalizeExceptionRuleCategories trims the category names, rejects empty,
// oversized or repeated categories and keeps at most maxExceptionRuleCategories
// entries. A category name is matched against the selected set's inventory
// labels at compile time.
func normalizeExceptionRuleCategories(values []string, base string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) > maxExceptionRuleCategories {
		return nil, refused("at most 16 rule categories per exception", refusalProblem{Code: codeTooMany, Field: base + ".rule_categories", Received: len(values), Limit: maxLimit(maxExceptionRuleCategories, "rule categories"), Hint: "name at most 16 rule categories per exception"})
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for n, raw := range values {
		category := strings.TrimSpace(raw)
		key := normalizeRuleCategoryKey(category)
		if key == "" || len(category) > 80 || seen[key] {
			return nil, refused("rule categories must be distinct names of 1–80 bytes", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("%s.rule_categories[%d]", base, n), Received: raw, Hint: "use distinct signature inventory category names of 1–80 bytes"})
		}
		seen[key] = true
		out = append(out, category)
	}
	return out, nil
}

// requireFutureExclusions guards what a policy save carries: a scoped
// exclusion whose end time has already passed may only be carried unchanged
// from the stored policy — the engine stops honoring it at that point —
// while a newly added or re-dated entry must still end in the future.
// Loading stored state never runs this check, so time passing cannot make
// a stored value unloadable.
func requireFutureExclusions(stored, next []signatureException) error {
	now := time.Now()
	for n, v := range next {
		if v.ExpiresAt == nil || now.Before(*v.ExpiresAt) {
			continue
		}
		if !carriedExclusion(stored, v) {
			return refused("scoped exception expiry must be in the future", refusalProblem{Code: codeOutOfRange, Field: fmt.Sprintf("spec.managed_signatures.scoped_exclusions[%d].expires_at", n), Received: v.ExpiresAt, Hint: "set expires_at in the future, or keep the stored entry's expiry unchanged"})
		}
	}
	return nil
}

// exceptionShapeProblems lists every missing or oversized part of one scoped
// exception so a save reports them all (#873).
func exceptionShapeProblems(v signatureException, base string) []refusalProblem {
	problems := exceptionCountProblems(v, base)
	return append(problems, exceptionScopeProblems(v, base)...)
}

// exceptionCountProblems checks the per-exception list bounds.
func exceptionCountProblems(v signatureException, base string) []refusalProblem {
	problems := []refusalProblem{}
	if len(v.RuleIDs) == 0 && len(v.RuleCategories) == 0 {
		problems = append(problems, refusalProblem{Code: codeMissingField, Field: base + ".rule_ids", Limit: rangeLimit(1, 20), Hint: "name 1–20 rule ids or up to 16 rule categories"})
	} else if len(v.RuleIDs) > 20 {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: base + ".rule_ids", Received: len(v.RuleIDs), Limit: maxLimit(20, "rule ids"), Hint: "name at most 20 rule ids; split the scope or use a rule category"})
	}
	if len(v.RuleCategories) > maxExceptionRuleCategories {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: base + ".rule_categories", Received: len(v.RuleCategories), Limit: maxLimit(maxExceptionRuleCategories, "rule categories"), Hint: "name at most 16 rule categories per exception"})
	}
	if len(v.Parameters) > 16 {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: base + ".parameters", Received: len(v.Parameters), Limit: maxLimit(16, "parameters"), Hint: "name at most 16 parameters"})
	}
	if len(v.ClientCIDRs) > 16 {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: base + ".client_cidrs", Received: len(v.ClientCIDRs), Limit: maxLimit(16, "client CIDRs"), Hint: "name at most 16 client CIDRs"})
	}
	return problems
}

// exceptionScopeProblems checks the exception's path prefix and that some
// scope predicate is present.
func exceptionScopeProblems(v signatureException, base string) []refusalProblem {
	problems := []refusalProblem{}
	if len(v.PathPrefix) > 1024 || (v.PathPrefix != "" && !strings.HasPrefix(v.PathPrefix, "/")) {
		problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: base + ".path_prefix", Received: v.PathPrefix, Limit: maxLimit(1024, "bytes"), Hint: "start the path prefix with / and fit 1024 bytes"})
	}
	if v.PathPrefix == "" && len(v.ClientCIDRs) == 0 && len(v.Parameters) == 0 {
		problems = append(problems, refusalProblem{Code: codeMissingField, Field: base, Hint: "scope the exception to path_prefix, client_cidrs or parameters"})
	}
	return problems
}

// exceptionShapeMessage keeps the historical sentence for the shape checks.
func exceptionShapeMessage(problems []refusalProblem) string {
	p := problems[0]
	switch {
	case strings.HasSuffix(p.Field, ".path_prefix"):
		return "exception path prefix must start with / and fit 1024 bytes"
	case strings.HasSuffix(p.Field, ".rule_ids"), strings.HasSuffix(p.Field, ".rule_categories"), strings.HasSuffix(p.Field, ".parameters"), strings.HasSuffix(p.Field, ".client_cidrs"):
		return "exceptions require 1–20 rule IDs or 16 rule categories, at most 16 parameters and 16 client CIDRs"
	default:
		return "scope an exception to a path, client range or parameter"
	}
}

// carriedExclusion reports whether the stored list holds an exclusion with
// the same scope and the same end time.
func carriedExclusion(stored []signatureException, v signatureException) bool {
	for _, prior := range stored {
		if exclusionKey(prior) == exclusionKey(v) && sameExpiryEnd(prior.ExpiresAt, v.ExpiresAt) {
			return true
		}
	}
	return false
}

// sameExpiryEnd compares two optional end times as instants.
func sameExpiryEnd(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// exceptionRequest carries the per-request inputs the scope predicates read.
type exceptionRequest struct {
	r        *http.Request
	ip       netip.Addr
	reliable bool
}

// exceptionInScope reports whether one scoped exclusion's expiry, path prefix
// and client range predicates match this request. An expired exception stops
// being honored: the rules it names keep inspecting.
func exceptionInScope(v signatureException, path string, req exceptionRequest, now time.Time) bool {
	if v.ExpiresAt != nil && !now.Before(*v.ExpiresAt) {
		return false
	}
	if v.PathPrefix != "" && !strings.HasPrefix(path, matchPath(v.PathPrefix)) {
		return false
	}
	if len(v.ClientCIDRs) == 0 {
		return true
	}
	if !req.reliable {
		return false
	}
	for _, raw := range v.ClientCIDRs {
		prefix, e := netip.ParsePrefix(raw)
		if e == nil && prefix.Contains(req.ip.Unmap()) {
			return true
		}
	}
	return false
}

// applySignatureExceptions applies the scoped exclusions that remove whole
// rules from this transaction: entries without parameter scopes. It runs
// before any rule evaluates. Parameter-scoped entries are applied by
// applySignatureParameterExceptions once the argument collections are
// populated.
func applySignatureExceptions(tx types.Transaction, values []signatureException, req exceptionRequest) error {
	if len(values) == 0 {
		return nil
	}
	state, ok := tx.(txManagedTuning)
	if !ok {
		return fmt.Errorf("transaction tuning unavailable")
	}
	now := time.Now()
	path := matchPath(req.r.URL.Path)
	// The per-config compile used to mint reactive phase-1 ctl:ruleRemoveById
	// rules keyed on these predicates (which made every scoped-exclusion shape
	// its own engine); the removals are identical because they apply before
	// any phase-1 detection rule runs.
	for _, v := range values {
		if len(v.Parameters) > 0 || !exceptionInScope(v, path, req, now) {
			continue
		}
		for _, id := range v.RuleIDs {
			state.RemoveRuleByID(id)
		}
	}
	return nil
}

// parameterRemovals applies the parameter-scoped exclusions of one transaction
// as rule-target removals.
type parameterRemovals struct {
	state     txManagedTuning
	arguments plugintypes.TransactionVariables
	declined  map[string]bool
	listed    map[string]bool
	applied   []string
}

// apply removes each parameter of one in-scope exclusion as a target of the
// exclusion's rules. A parameter an earlier pass declined, or whose literal
// name the argument collections file a folded alias under, is left out.
func (r *parameterRemovals) apply(v signatureException, helpers map[int][]int) {
	for _, parameter := range v.Parameters {
		if r.declined[parameter] || foldedAliasFiled(r.arguments.ArgsGet(), parameter) || foldedAliasFiled(r.arguments.ArgsPost(), parameter) {
			continue
		}
		for _, id := range v.RuleIDs {
			r.state.RemoveRuleTargetByID(id, variables.Args, parameter, nil)
			for _, helper := range helpers[id] {
				r.state.RemoveRuleTargetByID(helper, variables.Args, parameter, nil)
			}
		}
		if !r.listed[parameter] {
			r.listed[parameter] = true
			r.applied = append(r.applied, parameter)
		}
	}
}

// applySignatureParameterExceptions applies the parameter-scoped exclusions as
// per-transaction target removals. It must run once the argument collections
// the removal consults are populated (query, header and path arguments before
// phase 1; body arguments only after the body processor ran).
//
// Coraza files urlencoded, multipart and query arguments also under the name a
// PHP application folds them to, and RemoveRuleTargetByID filters matched data
// by key name: a removal for the literal parameter would exempt an argument
// sent under another spelling that folds to the same name whenever a rule
// selects that named argument (issue #530). A parameter whose literal name has
// a folded alias filed under it is therefore declined, so the exclusion stops
// applying to this transaction instead of widening. declined holds the
// parameters an earlier pass of this request already declined; it returns the
// parameter names this call removed.
func applySignatureParameterExceptions(tx types.Transaction, helpers map[int][]int, values []signatureException, req exceptionRequest, declined map[string]bool) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	state, ok := tx.(txManagedTuning)
	if !ok {
		return nil, fmt.Errorf("transaction tuning unavailable")
	}
	now := time.Now()
	path := matchPath(req.r.URL.Path)
	removals := parameterRemovals{state: state, arguments: state.Variables(), declined: declined, listed: map[string]bool{}}
	for _, v := range values {
		if len(v.Parameters) == 0 || !exceptionInScope(v, path, req, now) {
			continue
		}
		removals.apply(v, helpers)
	}
	return removals.applied, nil
}

// scoped exclusion options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeScopedExclusionOptions(o *managedSignatureOptions) error {
	v, e := normalizeSignatureExceptions(o.ScopedExclusions)
	if e != nil {
		return e
	}
	o.ScopedExclusions = v
	return nil
}

func init() { registerOptionNormaliser(normalizeScopedExclusionOptions) }
