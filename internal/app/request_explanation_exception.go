package app

import (
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"
)

// suggestedException is the narrowest scoped exclusion that would allow a
// request blocked by managed signatures (#873, item 6). It uses the exact
// scoped_exclusion input shape, so a caller can pass the object unchanged to
// edit_policy's add_scoped_exclusion or append it to scoped_exclusions.
type suggestedException struct {
	RuleIDs    []int    `json:"rule_ids"`
	PathPrefix string   `json:"path_prefix,omitempty"`
	Parameters []string `json:"parameters,omitempty"`
}

// suggestException derives the exception for an explanation from the matched
// managed rules and the request path. Only the managed-signature layer can be
// answered by a scoped exclusion: it blocked the request, or it recorded
// matches without blocking because the application was watching (#1443).
func (b *decisionBuilder) suggestException() *suggestedException {
	if !b.exceptionApplies() {
		return nil
	}
	path := ""
	if b.ev.pathKnown {
		path = b.ev.path
	}
	return suggestionFromRules(b.exp.Rules, path)
}

// exceptionApplies reports whether the explanation's managed-signature layer
// is the one a scoped exclusion answers. A request that another layer blocked
// carries none, also while the managed layer observed matches: waiving the
// managed rules would not let it through.
func (b *decisionBuilder) exceptionApplies() bool {
	if b.exp.Decision == "block" {
		return b.exp.Layer == "managed_signatures"
	}
	if b.exp.Decision != "allow" {
		return false
	}
	for _, layer := range b.exp.Layers {
		if layer.Layer == "managed_signatures" && layer.Outcome == "observe" {
			return true
		}
	}
	return false
}

// suggestionFromRules collects the exception-eligible managed rules that
// matched and, when every match is an argument target, those parameter names.
func suggestionFromRules(rules []explainRule, path string) *suggestedException {
	ruleIDs := []int{}
	parameters := []string{}
	for _, rule := range rules {
		if rule.Layer != "managed_signatures" || rule.Result != "matched" || !exceptionRuleEligible(int(rule.ID)) {
			continue
		}
		ruleIDs = append(ruleIDs, int(rule.ID))
		if len(rule.Matched) == 0 {
			parameters = nil
			continue
		}
		for _, match := range rule.Matched {
			key, ok := argumentMatchKey(match)
			if !ok {
				parameters = nil
				continue
			}
			if parameters != nil {
				parameters = append(parameters, key)
			}
		}
	}
	return assembleSuggestion(ruleIDs, parameters, path)
}

// recordedManagedSuggestion returns the suggestion a blocked recorded row
// carries. Only a stored managed result that ran in block mode can have been
// the layer that decided the row's block; matches stored in observe mode
// belong to another layer's block and must not suggest waiving managed
// inspection.
func recordedManagedSuggestion(managedRaw []byte, knownPath string) *suggestedException {
	if len(managedRaw) == 0 {
		return nil
	}
	var managed managedSignatureResult
	if json.Unmarshal(managedRaw, &managed) != nil || managed.Mode != "block" {
		return nil
	}
	return suggestionFromRecorded(managed, knownPath)
}

// watchedManagedSuggestion returns the suggestion an allowed recorded row
// carries for the matches the managed layer only observed while the
// application was watching (policy Observe): the same narrow scoped exclusion
// a blocked request gets, built from the stored targets (#1443). A row with
// no observed match or one whose managed layer ran in another mode carries
// none.
func watchedManagedSuggestion(managedRaw []byte, knownPath string) *suggestedException {
	if len(managedRaw) == 0 {
		return nil
	}
	var managed managedSignatureResult
	if json.Unmarshal(managedRaw, &managed) != nil || managed.Mode != "observe" || len(managed.RuleIDs) == 0 {
		return nil
	}
	return suggestionFromRecorded(managed, knownPath)
}

// watchedSuggestion returns the scoped-exclusion suggestion an allowed
// recorded row carries for the matches the managed layer only observed while
// the application was watching (policy Observe) (#1443). Its path prefix is
// resolved the way recordedSuggestion resolves it, so the prefix stays
// narrower than the whole application.
func watchedSuggestion(managedRaw []byte, retainedPath, pathClass string) *suggestedException {
	prefix := suggestionPathPrefix(retainedPath, pathClass)
	if prefix == "" {
		return nil
	}
	return watchedManagedSuggestion(managedRaw, prefix)
}

// suggestionPathPrefix returns the recorded path a suggestion is scoped to:
// the retained request path, or the recorded path class's leading literal
// segments when the path was not captured or the class carries the
// replacement rune marking a rewritten path.
func suggestionPathPrefix(retainedPath, pathClass string) string {
	if retainedPath != "" && !strings.ContainsRune(pathClass, utf8.RuneError) {
		return retainedPath
	}
	return pathClassLiteralPrefix(pathClass)
}

// recordedSuggestion returns the scoped-exclusion suggestion a blocked
// recorded row carries. The retained request path is used when the row has
// it; otherwise the row's recorded path class supplies the leading literal
// segments of the request path, resolved the way a scoped exclusion matches
// them. A path class carrying the replacement rune marks a request path that
// was rewritten when it was classified (a NUL or invalid byte), so the
// retained path is not trusted for such a row either: it may name a path the
// request never spelled, and the class prefix, which ends before that segment,
// covers the request instead. When no path can be named the suggestion is
// withheld, and assembleSuggestion also withholds a path that resolves to
// every path on the application: a suggestion naming only parameters, or a
// wider prefix than the recorded request, is not the narrow exclusion it
// promises.
func recordedSuggestion(managedRaw []byte, retainedPath, pathClass string) *suggestedException {
	prefix := suggestionPathPrefix(retainedPath, pathClass)
	if prefix == "" {
		return nil
	}
	return recordedManagedSuggestion(managedRaw, prefix)
}

// suggestionFromRecorded builds the same object from the managed result a
// logged request stored, since a recorded explanation cannot re-run managed
// inspection on retained metadata alone.
func suggestionFromRecorded(managed managedSignatureResult, path string) *suggestedException {
	ruleIDs := []int{}
	parameters := []string{}
	for _, id := range managed.RuleIDs {
		if !exceptionRuleEligible(id) {
			continue
		}
		ruleIDs = append(ruleIDs, id)
		parts := managed.Targets[id]
		if len(parts) == 0 {
			parameters = nil
			continue
		}
		for _, part := range parts {
			field, key, found := strings.Cut(part, ":")
			if !found || field != "ARGS" || !exceptionParameter.MatchString(key) {
				parameters = nil
				continue
			}
			if parameters != nil {
				parameters = append(parameters, key)
			}
		}
	}
	return assembleSuggestion(ruleIDs, parameters, path)
}

// assembleSuggestion bounds and shapes a suggestion so it is a valid scoped
// exclusion: 1-20 detection rule ids, at most 16 argument parameters and a
// path_prefix that stays narrower than the whole application. The prefix is
// matched after matchPath, so a path that is unknown, too long to name or
// resolves to "/" while the request is not the root path would waive the named
// rules on every path: the suggestion is withheld rather than offered with
// parameters alone or with a prefix that covers the whole application.
func assembleSuggestion(ruleIDs []int, parameters []string, path string) *suggestedException {
	ids := uniqueSuggestionInts(ruleIDs)
	if len(ids) == 0 || len(ids) > 20 || !suggestionPathScopes(path) {
		return nil
	}
	out := &suggestedException{RuleIDs: ids, PathPrefix: path}
	if params := uniqueSorted(parameters); len(params) > 0 && len(params) <= 16 {
		out.Parameters = params
	}
	return out
}

// suggestionPathScopes reports whether path can scope a suggestion: a
// /-prefixed path of at most 1024 bytes whose matchPath image stays narrower
// than the whole application. Only the root request itself may name "/".
func suggestionPathScopes(path string) bool {
	if len(path) > 1024 || !strings.HasPrefix(path, "/") {
		return false
	}
	return matchPath(path) != "/" || path == "/"
}

// argumentMatchKey returns the argument name of an ARGS match location, the
// only match shape a parameter-scoped exception can exempt.
func argumentMatchKey(match explainMatch) (string, bool) {
	if match.Field != "ARGS" || !exceptionParameter.MatchString(match.Key) {
		return "", false
	}
	return match.Key, true
}

// exceptionRuleEligible mirrors the rule-id bands normalizeSignatureExceptions
// accepts, so a suggestion is always a valid scoped exclusion.
func exceptionRuleEligible(id int) bool {
	return detectionPackBand(id) || (id >= 910000 && id <= 948999) || (id >= 950000 && id <= 958999)
}

// uniqueSuggestionInts sorts and dedupes rule ids.
func uniqueSuggestionInts(values []int) []int {
	sorted := append([]int{}, values...)
	sort.Ints(sorted)
	kept := sorted[:0]
	for n, value := range sorted {
		if n == 0 || value != sorted[n-1] {
			kept = append(kept, value)
		}
	}
	return kept
}
