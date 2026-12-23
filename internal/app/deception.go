package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Deception trap paths (docs/policies.md, Deception): a policy may declare a
// bounded list of decoy routes — paths no legitimate client requests — that
// the gateway answers itself so the upstream never sees the probe, while the
// trap_path signal feeds client risk scoring. The option is off unless the
// spec carries a deception object with traps, never appears in compiled
// signature engines, and every bound here keeps a policy small and
// explainable.

// maxTrapRules caps the per-policy trap list; composed scopes share the same
// bound after union.
const maxTrapRules = 32

// maxDecoyContent bounds a static decoy page served in content mode.
const maxDecoyContent = 4096

// maxTrapPattern bounds one path pattern.
const maxTrapPattern = 1024

// Decoy response modes. not_found is the default: a standard 404 page.
const (
	decoyModeNotFound = "not_found"
	decoyModeOK       = "ok"
	decoyModeContent  = "content"
)

// trapKeys and deceptionKeys are the JSON keys the two nesting levels accept;
// rejectUnknownDeceptionKeys reports anything else by name.
var (
	trapKeys      = map[string]bool{"method": true, "path_pattern": true, "match": true}
	deceptionKeys = map[string]bool{"traps": true, "decoy_response": true, "decoy_content": true}
)

// trapRule is one stored deception trap: the method it applies to (empty means
// every method) and the path pattern it matches.
type trapRule struct {
	Method      string `json:"method,omitempty"`
	PathPattern string `json:"path_pattern"`
	Match       string `json:"match,omitempty"`
}

// trapRuleInput is the request twin of trapRule.
type trapRuleInput struct {
	Method      string `json:"method,omitempty"`
	PathPattern string `json:"path_pattern"`
	Match       string `json:"match,omitempty"`
}

// deceptionSettings is the stored deception option: the trap list plus the
// decoy every matched trap is answered with.
type deceptionSettings struct {
	Traps         []trapRule `json:"traps,omitempty"`
	DecoyResponse string     `json:"decoy_response,omitempty"`
	DecoyContent  string     `json:"decoy_content,omitempty"`
}

// deceptionSettingsInput is the request twin of deceptionSettings.
type deceptionSettingsInput struct {
	Traps         []trapRuleInput `json:"traps,omitempty"`
	DecoyResponse string          `json:"decoy_response,omitempty"`
	DecoyContent  string          `json:"decoy_content,omitempty"`
}

// compiledTrap is the compiled form of one trap: the pattern in its
// normalized spelling (see matchPath) and the match mode.
type compiledTrap struct {
	Method  string
	Pattern string
	Exact   bool
}

// compiledDecoy is the response a matched trap serves: not_found (a standard
// 404 with the Go default body), ok (an empty 200) or content (a static
// page served as text/html).
type compiledDecoy struct {
	Status int
	Body   string
	HTML   bool
}

// rejectUnknownDeceptionKeys reports unknown keys in a policy request body's
// deception object and its trap entries. The decode itself uses
// DisallowUnknownFields, but naming the offending key before decode keeps
// the error actionable for the policy editor. Malformed JSON is left to the
// strict decode step, which reports it.
func rejectUnknownDeceptionKeys(body []byte) error {
	var probe struct {
		Spec struct {
			Deception json.RawMessage `json:"deception"`
		} `json:"spec"`
	}
	if e := json.Unmarshal(body, &probe); e == nil && len(probe.Spec.Deception) > 0 {
		var settings map[string]json.RawMessage
		if e := json.Unmarshal(probe.Spec.Deception, &settings); e == nil {
			for _, key := range sortedKeys(settings) {
				if !deceptionKeys[key] {
					return invalid(fmt.Sprintf("deception has unknown key %q; allowed keys are traps, decoy_response and decoy_content", key))
				}
			}
			var traps []map[string]json.RawMessage
			if e := json.Unmarshal(settings["traps"], &traps); e == nil {
				for n, trap := range traps {
					for _, key := range sortedKeys(trap) {
						if !trapKeys[key] {
							return invalid(fmt.Sprintf("deception trap %d has unknown key %q; allowed keys are method, path_pattern and match", n+1, key))
						}
					}
				}
			}
		}
	}
	return nil
}

// sortedKeys lists a raw-message object's keys in order, so unknown-key
// errors name one deterministic offender.
func sortedKeys(entries map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// normalizeDeception validates the request form and materializes defaults:
// match prefix, decoy_response not_found. An absent or fully-empty deception
// object stays off; any other object must carry at least one trap.
func normalizeDeception(in *deceptionSettingsInput) (*deceptionSettings, error) {
	if in == nil {
		return nil, nil
	}
	if len(in.Traps) == 0 && in.DecoyResponse == "" && in.DecoyContent == "" {
		return nil, nil
	}
	if len(in.Traps) == 0 {
		return nil, invalid("deception requires at least one trap")
	}
	if len(in.Traps) > maxTrapRules {
		return nil, invalid(fmt.Sprintf("at most %d deception traps per policy", maxTrapRules))
	}
	response := in.DecoyResponse
	if response == "" {
		response = decoyModeNotFound
	}
	if _, e := compileDecoyResponse(response, in.DecoyContent); e != nil {
		return nil, e
	}
	traps, e := normalizeTrapList(in.Traps)
	if e != nil {
		return nil, e
	}
	return &deceptionSettings{DecoyResponse: response, DecoyContent: in.DecoyContent, Traps: traps}, nil
}

// normalizeTrapList validates every trap rule and returns the stored list.
func normalizeTrapList(in []trapRuleInput) ([]trapRule, error) {
	traps := make([]trapRule, 0, len(in))
	for _, trap := range in {
		method, pattern, match, e := normalizeTrapRule(trap.Method, trap.PathPattern, trap.Match)
		if e != nil {
			return nil, e
		}
		traps = append(traps, trapRule{Method: method, PathPattern: pattern, Match: match})
	}
	return traps, nil
}

// normalizeTrapRule validates one trap triple and returns it with defaults
// materialized: the method in its canonical spelling, the pattern in its
// normalized spelling, the match mode explicit.
func normalizeTrapRule(method, pattern, match string) (string, string, string, error) {
	method = strings.TrimSpace(method)
	if method != "" && !methodName.MatchString(method) {
		return "", "", "", invalid(fmt.Sprintf("deception trap method %q is not an HTTP method", method))
	}
	if match == "" {
		match = "prefix"
	}
	if match != "prefix" && match != "exact" {
		return "", "", "", invalid("deception trap match must be prefix or exact")
	}
	normalized, e := normalizeTrapPattern(pattern)
	return method, normalized, match, e
}

// normalizeTrapPattern validates one trap pattern and returns it in its
// normalized spelling (see matchPath).
func normalizeTrapPattern(pattern string) (string, error) {
	if pattern == "" || len(pattern) > maxTrapPattern || !strings.HasPrefix(pattern, "/") || strings.ContainsRune(pattern, 0) {
		return "", invalid("deception trap path_pattern must start with / and be at most 1024 bytes")
	}
	normalized := matchPath(pattern)
	if normalized == "/" {
		return "", invalid("deception trap path_pattern must not match every path")
	}
	return normalized, nil
}

// compileDecoyResponse validates and compiles the decoy mode. Decoy content
// only travels with the content mode.
func compileDecoyResponse(response, content string) (compiledDecoy, error) {
	if content != "" && response != decoyModeContent {
		return compiledDecoy{}, invalid("deception decoy_content is only used when decoy_response is content")
	}
	switch response {
	case "", decoyModeNotFound:
		return compiledDecoy{Status: http.StatusNotFound}, nil
	case decoyModeOK:
		return compiledDecoy{Status: http.StatusOK}, nil
	case decoyModeContent:
		if content == "" || len(content) > maxDecoyContent {
			return compiledDecoy{}, invalid(fmt.Sprintf("deception decoy_content must be 1-%d bytes when decoy_response is content", maxDecoyContent))
		}
		if strings.ContainsRune(content, 0) {
			return compiledDecoy{}, invalid("deception decoy_content must not contain NUL")
		}
		return compiledDecoy{Status: http.StatusOK, Body: content, HTML: true}, nil
	}
	return compiledDecoy{}, invalid("deception decoy_response must be not_found, ok or content")
}

// compileDeception validates the stored deception settings and compiles the
// matched runtime: the trap list and the decoy. The stored form arrives from
// the database (already normalized) or the sealed disk snapshot cache
// (untrusted), so every bound is re-checked here.
func compileDeception(s *deceptionSettings) ([]compiledTrap, compiledDecoy, error) {
	if s == nil {
		return nil, compiledDecoy{Status: http.StatusNotFound}, nil
	}
	decoy, e := compileDecoyResponse(s.DecoyResponse, s.DecoyContent)
	if e != nil {
		return nil, compiledDecoy{}, e
	}
	if len(s.Traps) > maxTrapRules {
		return nil, compiledDecoy{}, invalid(fmt.Sprintf("at most %d deception traps per policy", maxTrapRules))
	}
	if len(s.Traps) == 0 {
		return nil, compiledDecoy{}, invalid("deception requires at least one trap")
	}
	traps := make([]compiledTrap, 0, len(s.Traps))
	for _, trap := range s.Traps {
		method, pattern, match, e := normalizeTrapRule(trap.Method, trap.PathPattern, trap.Match)
		if e != nil {
			return nil, compiledDecoy{}, e
		}
		traps = append(traps, compiledTrap{Method: method, Pattern: pattern, Exact: match == "exact"})
	}
	return traps, decoy, nil
}

// matchTrap reports the first trap whose method and pattern match the
// request, with the pattern and the request path both in their normalized
// spelling (see matchPath). Matching follows the scoped-exclusion and
// endpoint-rate semantics: a prefix pattern also covers longer paths, an
// exact pattern matches the whole path only.
func (p *protectionPolicy) matchTrap(method, path string) (compiledDecoy, bool) {
	if p == nil {
		return compiledDecoy{}, false
	}
	path = matchPath(path)
	for _, trap := range p.traps {
		if trap.Method != "" && trap.Method != method {
			continue
		}
		if trap.Exact {
			if path == trap.Pattern {
				return p.decoy, true
			}
			continue
		}
		if strings.HasPrefix(path, trap.Pattern) {
			return p.decoy, true
		}
	}
	return compiledDecoy{}, false
}

// validateCachedTraps re-checks the compiled traps restored from the sealed
// disk snapshot cache: a corrupted cache must fail the restore (falling back
// to a database rebuild) instead of answering production traffic with a
// forged decoy response.
func validateCachedTraps(traps []compiledTrap) ([]compiledTrap, error) {
	if len(traps) > maxTrapRules {
		return nil, invalid("at most 32 deception traps")
	}
	for _, trap := range traps {
		if trap.Pattern == "" || len(trap.Pattern) > maxTrapPattern || !strings.HasPrefix(trap.Pattern, "/") || trap.Pattern == "/" {
			return nil, invalid("cached deception trap is invalid")
		}
		if trap.Method != "" && !methodName.MatchString(trap.Method) {
			return nil, invalid("cached deception trap method is invalid")
		}
	}
	return traps, nil
}

// validateCachedDecoy re-checks the compiled decoy restored from the cache:
// the status must be one of the two decoy statuses and a body only travels
// with the HTML content mode. The zero value — an older cache file written
// before the deception option, or a binding without one — restores as the
// default 404 decoy.
func validateCachedDecoy(decoy compiledDecoy) (compiledDecoy, error) {
	if decoy == (compiledDecoy{}) {
		return compiledDecoy{Status: http.StatusNotFound}, nil
	}
	if decoy.Status != http.StatusNotFound && decoy.Status != http.StatusOK {
		return compiledDecoy{}, invalid("cached deception decoy is invalid")
	}
	if len(decoy.Body) > maxDecoyContent || strings.ContainsRune(decoy.Body, 0) {
		return compiledDecoy{}, invalid("cached deception decoy content is invalid")
	}
	if decoy.HTML != (decoy.Status == http.StatusOK && decoy.Body != "") || (!decoy.HTML && decoy.Body != "") {
		return compiledDecoy{}, invalid("cached deception decoy content is invalid")
	}
	return decoy, nil
}

// composeDeception merges the trap lists of every stacked scope member that
// enables traps, keeping the lead member's decoy. Stacked trap lists share
// the per-policy cap: the union is one configured surface, not a way past
// it.
func composeDeception(members []scopeMember) (*deceptionSettings, error) {
	composed := deceptionSettings{}
	any := false
	for _, member := range members {
		settings := member.Spec.Deception
		if settings == nil {
			continue
		}
		if !any {
			composed = *settings
			any = true
			continue
		}
		composed.Traps = append(composed.Traps, settings.Traps...)
	}
	if !any {
		return nil, nil
	}
	if len(composed.Traps) > maxTrapRules {
		return nil, invalid(fmt.Sprintf("stacked deception traps exceed the %d-trap cap; remove traps from a contributing policy", maxTrapRules))
	}
	return &composed, nil
}
