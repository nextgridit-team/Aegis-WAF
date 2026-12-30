package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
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

// maxRobotsDisallow and maxRobotsAllow cap the Disallow and Allow entries
// taken from one application's robots.txt, and robots.txt itself is bounded
// by maxRobotsBytes (robots.go).
const (
	maxRobotsDisallow = 32
	maxRobotsAllow    = 32
)

// robots.txt refresh interval bounds, in seconds. The default hourly refresh
// keeps upstream load small while still noticing a changed file.
const (
	defaultRobotsRefreshSeconds = 3600
	minRobotsRefreshSeconds     = 60
	maxRobotsRefreshSeconds     = 86400
)

// Decoy response modes. not_found is the default: a standard 404 page.
const (
	decoyModeNotFound = "not_found"
	decoyModeOK       = "ok"
	decoyModeContent  = "content"
)

// trapKeys, robotsKeys and deceptionKeys are the JSON keys the nesting levels
// accept; rejectUnknownDeceptionKeys reports anything else by name.
var (
	trapKeys      = map[string]bool{"method": true, "path_pattern": true, "match": true}
	robotsKeys    = map[string]bool{"enabled": true, "refresh_seconds": true}
	deceptionKeys = map[string]bool{"traps": true, "decoy_response": true, "decoy_content": true, "robots_txt": true, "hidden_link": true, "honeypot_field": true}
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

// robotsTxtSettings opts a policy into honoring the application's robots.txt:
// paths the site declares Disallow become deception traps answered with the
// policy's decoy and record the robots_ignored risk signal. Off by default;
// an absent block, or one with enabled false, means off.
type robotsTxtSettings struct {
	Enabled        bool `json:"enabled"`
	RefreshSeconds int  `json:"refresh_seconds,omitempty"`
}

// deceptionSettings is the stored deception option: the trap list plus the
// decoy every matched trap is answered with, and the optional robots.txt
// option.
type deceptionSettings struct {
	Traps         []trapRule             `json:"traps,omitempty"`
	DecoyResponse string                 `json:"decoy_response,omitempty"`
	DecoyContent  string                 `json:"decoy_content,omitempty"`
	RobotsTxt     *robotsTxtSettings     `json:"robots_txt,omitempty"`
	HiddenLink    *hiddenLinkSettings    `json:"hidden_link,omitempty"`
	HoneypotField *honeypotFieldSettings `json:"honeypot_field,omitempty"`
}

// deceptionSettingsInput is the request twin of deceptionSettings.
type deceptionSettingsInput struct {
	Traps         []trapRuleInput             `json:"traps,omitempty"`
	DecoyResponse string                      `json:"decoy_response,omitempty"`
	DecoyContent  string                      `json:"decoy_content,omitempty"`
	RobotsTxt     *robotsTxtSettings          `json:"robots_txt,omitempty"`
	HiddenLink    *hiddenLinkSettingsInput    `json:"hidden_link,omitempty"`
	HoneypotField *honeypotFieldSettingsInput `json:"honeypot_field,omitempty"`
}

// compiledRobots is the compiled robots.txt option: non-nil when the policy
// honors the application's robots.txt, carrying the refresh interval.
type compiledRobots struct {
	Refresh time.Duration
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
					return refused(fmt.Sprintf("deception has unknown key %q; allowed keys are traps, decoy_response, decoy_content, robots_txt, hidden_link and honeypot_field", key), refusalProblem{Code: codeUnknownField, Field: "spec.deception." + key, Allowed: []string{"traps", "decoy_response", "decoy_content", "robots_txt", "hidden_link", "honeypot_field"}, Hint: "remove the unknown key; allowed keys are traps, decoy_response, decoy_content, robots_txt, hidden_link and honeypot_field"})
				}
			}
			var traps []map[string]json.RawMessage
			if e := json.Unmarshal(settings["traps"], &traps); e == nil {
				for n, trap := range traps {
					for _, key := range sortedKeys(trap) {
						if !trapKeys[key] {
							return refused(fmt.Sprintf("deception trap %d has unknown key %q; allowed keys are method, path_pattern and match", n+1, key), refusalProblem{Code: codeUnknownField, Field: fmt.Sprintf("spec.deception.traps[%d].%s", n, key), Allowed: []string{"method", "path_pattern", "match"}, Hint: "remove the unknown trap key"})
						}
					}
				}
			}
			if e := rejectUnknownRobotsKeys(settings["robots_txt"]); e != nil {
				return e
			}
			if e := rejectUnknownHiddenLinkKeys(settings["hidden_link"]); e != nil {
				return e
			}
			if e := rejectUnknownHoneypotFieldKeys(settings["honeypot_field"]); e != nil {
				return e
			}
		}
	}
	return nil
}

// rejectUnknownRobotsKeys reports an unknown key in the deception.robots_txt
// object by name, mirroring the trap-level guard. Malformed JSON is left to
// the strict decode step.
func rejectUnknownRobotsKeys(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var settings map[string]json.RawMessage
	if e := json.Unmarshal(raw, &settings); e == nil {
		for _, key := range sortedKeys(settings) {
			if !robotsKeys[key] {
				return refused(fmt.Sprintf("deception robots_txt has unknown key %q; allowed keys are enabled and refresh_seconds", key), refusalProblem{Code: codeUnknownField, Field: "spec.deception.robots_txt." + key, Allowed: []string{"enabled", "refresh_seconds"}, Hint: "remove the unknown robots_txt key"})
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

// normalizeRobots validates the optional robots.txt option and materializes
// its default refresh interval. An absent block or enabled false is off.
func normalizeRobots(in *robotsTxtSettings) (*robotsTxtSettings, error) {
	if in == nil || !in.Enabled {
		return nil, nil
	}
	refresh := in.RefreshSeconds
	if refresh == 0 {
		refresh = defaultRobotsRefreshSeconds
	}
	if refresh < minRobotsRefreshSeconds || refresh > maxRobotsRefreshSeconds {
		return nil, refused(fmt.Sprintf("deception robots_txt refresh_seconds must be %d-%d", minRobotsRefreshSeconds, maxRobotsRefreshSeconds), refusalProblem{Code: codeOutOfRange, Field: "spec.deception.robots_txt.refresh_seconds", Received: refresh, Limit: rangeLimit(minRobotsRefreshSeconds, maxRobotsRefreshSeconds), Hint: "set refresh_seconds between 60 and 86400"})
	}
	return &robotsTxtSettings{Enabled: true, RefreshSeconds: refresh}, nil
}

// normalizeDeception validates the request form and materializes defaults:
// match prefix, decoy_response not_found, robots_txt refresh interval. An
// absent or fully-empty deception object stays off; any other object must
// carry at least one trap or enable robots_txt.
func normalizeDeception(in *deceptionSettingsInput) (*deceptionSettings, error) {
	if in == nil {
		return nil, nil
	}
	robots, e := normalizeRobots(in.RobotsTxt)
	if e != nil {
		return nil, e
	}
	hidden, e := normalizeHiddenLink(in.HiddenLink)
	if e != nil {
		return nil, e
	}
	honeypot, e := normalizeHoneypotField(in.HoneypotField)
	if e != nil {
		return nil, e
	}
	if len(in.Traps) == 0 && robots == nil && hidden == nil && honeypot == nil && in.DecoyResponse == "" && in.DecoyContent == "" {
		return nil, nil
	}
	if len(in.Traps) == 0 && robots == nil && hidden == nil && honeypot == nil {
		return nil, refused("deception requires at least one trap, robots_txt enabled, hidden_link routes or honeypot_field routes", refusalProblem{Code: codeMissingField, Field: "spec.deception.traps", Hint: "add at least one trap, enable robots_txt, add hidden_link routes, add honeypot_field routes, or omit the deception object"})
	}
	if len(in.Traps) > maxTrapRules {
		return nil, refused(fmt.Sprintf("at most %d deception traps per policy", maxTrapRules), refusalProblem{Code: codeTooMany, Field: "spec.deception.traps", Received: len(in.Traps), Limit: maxLimit(maxTrapRules, "traps"), Hint: "keep at most the allowed number of traps"})
	}
	if robots != nil && len(in.Traps) >= maxTrapRules {
		return nil, refused(fmt.Sprintf("deception robots_txt needs room under the %d-trap cap; remove hand-picked traps", maxTrapRules), refusalProblem{Code: codeTooMany, Field: "spec.deception.robots_txt", Received: len(in.Traps), Limit: maxLimit(maxTrapRules, "traps"), Hint: "remove hand-picked traps so robots.txt entries and hand-picked traps fit the 32-trap cap"})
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
	return &deceptionSettings{DecoyResponse: response, DecoyContent: in.DecoyContent, Traps: traps, RobotsTxt: robots, HiddenLink: hidden, HoneypotField: honeypot}, nil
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
		return "", "", "", refused(fmt.Sprintf("deception trap method %q is not an HTTP method", method), refusalProblem{Code: codeInvalidValue, Field: "spec.deception.traps.method", Received: method, Hint: "use an HTTP method name or leave it empty"})
	}
	if match == "" {
		match = "prefix"
	}
	if match != "prefix" && match != "exact" {
		return "", "", "", refused("deception trap match must be prefix or exact", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.traps.match", Received: match, Allowed: []string{"prefix", "exact"}, Hint: "set match to prefix or exact"})
	}
	normalized, e := normalizeTrapPattern(pattern)
	return method, normalized, match, e
}

// normalizeTrapPattern validates one trap pattern and returns it in its
// normalized spelling (see matchPath).
func normalizeTrapPattern(pattern string) (string, error) {
	if pattern == "" || len(pattern) > maxTrapPattern || !strings.HasPrefix(pattern, "/") || strings.ContainsRune(pattern, 0) {
		return "", refused("deception trap path_pattern must start with / and be at most 1024 bytes", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.traps.path_pattern", Limit: maxLimit(maxTrapPattern, "bytes"), Hint: "start path_pattern with / and fit 1024 bytes"})
	}
	normalized := matchPath(pattern)
	if normalized == "/" {
		return "", refused("deception trap path_pattern must not match every path", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.traps.path_pattern", Received: pattern, Hint: "use a path pattern more specific than /"})
	}
	return normalized, nil
}

// compileDecoyResponse validates and compiles the decoy mode. Decoy content
// only travels with the content mode.
func compileDecoyResponse(response, content string) (compiledDecoy, error) {
	if content != "" && response != decoyModeContent {
		return compiledDecoy{}, refused("deception decoy_content is only used when decoy_response is content", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.decoy_content", Hint: "set decoy_response to content or remove decoy_content"})
	}
	switch response {
	case "", decoyModeNotFound:
		return compiledDecoy{Status: http.StatusNotFound}, nil
	case decoyModeOK:
		return compiledDecoy{Status: http.StatusOK}, nil
	case decoyModeContent:
		if content == "" || len(content) > maxDecoyContent {
			return compiledDecoy{}, refused(fmt.Sprintf("deception decoy_content must be 1-%d bytes when decoy_response is content", maxDecoyContent), refusalProblem{Code: codeOutOfRange, Field: "spec.deception.decoy_content", Received: len(content), Limit: rangeLimit(1, maxDecoyContent), Hint: "set decoy_content of 1 to maxDecoyContent bytes"})
		}
		if strings.ContainsRune(content, 0) {
			return compiledDecoy{}, refused("deception decoy_content must not contain NUL", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.decoy_content", Hint: "remove NUL bytes from decoy_content"})
		}
		return compiledDecoy{Status: http.StatusOK, Body: content, HTML: true}, nil
	}
	return compiledDecoy{}, refused("deception decoy_response must be not_found, ok or content", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.decoy_response", Received: response, Allowed: []string{"not_found", "ok", "content"}, Hint: "set decoy_response to not_found, ok or content"})
}

// compileDeception validates the stored deception settings and compiles the
// matched runtime: the trap list, the decoy and the optional robots.txt
// option. The stored form arrives from the database (already normalized) or
// the sealed disk snapshot cache (untrusted), so every bound is re-checked
// here.
func compileDeception(s *deceptionSettings) ([]compiledTrap, compiledDecoy, *compiledRobots, *compiledHiddenLink, *compiledHoneypotField, error) {
	if s == nil {
		return nil, compiledDecoy{Status: http.StatusNotFound}, nil, nil, nil, nil
	}
	decoy, e := compileDecoyResponse(s.DecoyResponse, s.DecoyContent)
	if e != nil {
		return nil, compiledDecoy{}, nil, nil, nil, e
	}
	robots, e := compileRobots(s.RobotsTxt)
	if e != nil {
		return nil, compiledDecoy{}, nil, nil, nil, e
	}
	hidden, e := compileHiddenLink(s.HiddenLink)
	if e != nil {
		return nil, compiledDecoy{}, nil, nil, nil, e
	}
	honeypot, e := compileHoneypotField(s.HoneypotField)
	if e != nil {
		return nil, compiledDecoy{}, nil, nil, nil, e
	}
	if e = validateDeceptionTrapCount(len(s.Traps), robots, hidden, honeypot); e != nil {
		return nil, compiledDecoy{}, nil, nil, nil, e
	}
	traps := make([]compiledTrap, 0, len(s.Traps))
	for _, trap := range s.Traps {
		method, pattern, match, e := normalizeTrapRule(trap.Method, trap.PathPattern, trap.Match)
		if e != nil {
			return nil, compiledDecoy{}, nil, nil, nil, e
		}
		traps = append(traps, compiledTrap{Method: method, Pattern: pattern, Exact: match == "exact"})
	}
	return traps, decoy, robots, hidden, honeypot, nil
}

// compileRobots validates the stored robots.txt option and compiles its
// refresh interval. Absent or disabled compiles to nil (off).
func compileRobots(s *robotsTxtSettings) (*compiledRobots, error) {
	if s == nil || !s.Enabled {
		return nil, nil
	}
	normalized, e := normalizeRobots(s)
	if e != nil {
		return nil, e
	}
	return &compiledRobots{Refresh: time.Duration(normalized.RefreshSeconds) * time.Second}, nil
}

// validateDeceptionTrapCount enforces the 32-trap cap and the requirement
// that a stored deception block carries traps, enables robots.txt or
// configures hidden-link routes.
func validateDeceptionTrapCount(count int, robots *compiledRobots, hidden *compiledHiddenLink, honeypot *compiledHoneypotField) error {
	if count > maxTrapRules {
		return refused(fmt.Sprintf("at most %d deception traps per policy", maxTrapRules), refusalProblem{Code: codeTooMany, Field: "spec.deception.traps", Received: count, Limit: maxLimit(maxTrapRules, "traps"), Hint: "keep at most the allowed number of traps"})
	}
	if count == 0 && robots == nil && hidden == nil && honeypot == nil {
		return refused("deception requires at least one trap, robots_txt enabled, hidden_link routes or honeypot_field routes", refusalProblem{Code: codeMissingField, Field: "spec.deception.traps", Hint: "add at least one trap, enable robots_txt, add hidden_link routes, add honeypot_field routes, or omit the deception object"})
	}
	if robots != nil && count >= maxTrapRules {
		return refused(fmt.Sprintf("deception robots_txt needs room under the %d-trap cap; remove hand-picked traps", maxTrapRules), refusalProblem{Code: codeTooMany, Field: "spec.deception.robots_txt", Received: count, Limit: maxLimit(maxTrapRules, "traps"), Hint: "remove hand-picked traps so robots.txt entries and hand-picked traps fit the 32-trap cap"})
	}
	return nil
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
		if trapMatches(trap, method, path) {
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
		return nil, refused("at most 32 deception traps", refusalProblem{Code: codeTooMany, Field: "spec.deception.traps", Received: len(traps), Limit: maxLimit(32, "traps"), Hint: "keep at most 32 traps"})
	}
	for _, trap := range traps {
		if trap.Pattern == "" || len(trap.Pattern) > maxTrapPattern || !strings.HasPrefix(trap.Pattern, "/") || trap.Pattern == "/" {
			return nil, refused("cached deception trap is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.traps", Hint: "re-save the policy deception settings"})
		}
		if trap.Method != "" && !methodName.MatchString(trap.Method) {
			return nil, refused("cached deception trap method is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.traps", Hint: "re-save the policy deception settings"})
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
		return compiledDecoy{}, refused("cached deception decoy is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.decoy_response", Hint: "re-save the policy deception settings"})
	}
	if len(decoy.Body) > maxDecoyContent || strings.ContainsRune(decoy.Body, 0) {
		return compiledDecoy{}, refused("cached deception decoy content is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.decoy_content", Hint: "re-save the policy deception settings"})
	}
	if decoy.HTML != (decoy.Status == http.StatusOK && decoy.Body != "") || (!decoy.HTML && decoy.Body != "") {
		return compiledDecoy{}, refused("cached deception decoy content is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.decoy_content", Hint: "re-save the policy deception settings"})
	}
	return decoy, nil
}

// validateCachedRobots re-checks the compiled robots.txt option restored from
// the sealed snapshot cache: a corrupted interval fails the restore instead
// of reaching traffic. Nil (off) is valid.
func validateCachedRobots(robots *compiledRobots) (*compiledRobots, error) {
	if robots == nil {
		return nil, nil
	}
	if robots.Refresh < minRobotsRefreshSeconds*time.Second || robots.Refresh > maxRobotsRefreshSeconds*time.Second {
		return nil, refused("cached deception robots_txt setting is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.robots_txt", Hint: "re-save the policy deception settings"})
	}
	return robots, nil
}

// composeDeception merges the trap lists and robots.txt options of every
// stacked scope member that enables them, keeping the lead member's decoy.
// Stacked trap lists share the per-policy cap: the union is one configured
// surface, not a way past it. Robots.txt is enabled if any member enables it,
// with the most frequent refresh interval among enabling members.
func composeDeception(members []scopeMember) (*deceptionSettings, error) {
	composed := deceptionSettings{}
	any := false
	var hidden *hiddenLinkSettings
	var hiddenErr error
	var honeypot *honeypotFieldSettings
	var honeypotErr error
	for _, member := range members {
		settings := member.Spec.Deception
		if settings == nil {
			continue
		}
		if !any {
			composed = *settings
			any = true
		} else {
			composed.Traps = append(composed.Traps, settings.Traps...)
		}
		composed.RobotsTxt = composeRobotsTxt(composed.RobotsTxt, settings.RobotsTxt)
		hidden, hiddenErr = composeHiddenLink(hidden, settings.HiddenLink)
		if hiddenErr != nil {
			return nil, hiddenErr
		}
		honeypot, honeypotErr = composeHoneypotField(honeypot, settings.HoneypotField)
		if honeypotErr != nil {
			return nil, honeypotErr
		}
	}
	if !any {
		return nil, nil
	}
	if len(composed.Traps) > maxTrapRules {
		return nil, refused(fmt.Sprintf("stacked deception traps exceed the %d-trap cap; remove traps from a contributing policy", maxTrapRules), refusalProblem{Code: codeTooMany, Field: "spec.deception.traps", Limit: maxLimit(maxTrapRules, "traps"), Hint: "remove traps from a contributing policy"})
	}
	composed.HiddenLink = hidden
	composed.HoneypotField = honeypot
	return &composed, nil
}

// composeRobotsTxt combines two members' robots.txt options: any enabling
// member enables it, and the smaller refresh interval wins.
func composeRobotsTxt(current, next *robotsTxtSettings) *robotsTxtSettings {
	if next == nil || !next.Enabled {
		return current
	}
	refresh := next.RefreshSeconds
	if refresh == 0 {
		refresh = defaultRobotsRefreshSeconds
	}
	if current == nil || !current.Enabled {
		return &robotsTxtSettings{Enabled: true, RefreshSeconds: refresh}
	}
	if current.RefreshSeconds > 0 && current.RefreshSeconds < refresh {
		refresh = current.RefreshSeconds
	}
	return &robotsTxtSettings{Enabled: true, RefreshSeconds: refresh}
}
