package app

import (
	"net/url"
	"strconv"
)

// Deception response actions (issue #246, deception epic #243). A rule whose
// action is divert, tarpit or decoy answers the matched request itself so the
// client never reaches the real upstream; the actions are policy options off
// by default, configured through the policy's deception settings block and
// evaluated per request like every other native rule action.
const (
	deceptionDivert = "divert"
	deceptionTarpit = "tarpit"
	deceptionDecoy  = "decoy"
)

// deceptionActionSettings is the per-policy deception configuration: where a divert
// sends clients and for how long, how long a tarpit holds a request and under
// which concurrency caps, and the size bound of a generated decoy body. A nil
// block (or an all-zero block with no deception rules) leaves every control
// off; each knob below is validated when the corresponding action is used.
type deceptionActionSettings struct {
	DivertUpstream      string `json:"divert_upstream,omitempty"`
	DivertSeconds       int    `json:"divert_seconds,omitempty"`
	TarpitSeconds       int    `json:"tarpit_seconds,omitempty"`
	TarpitMaxConcurrent int    `json:"tarpit_max_concurrent,omitempty"`
	TarpitMaxPerClient  int    `json:"tarpit_max_per_client,omitempty"`
	DecoyBytes          int    `json:"decoy_bytes,omitempty"`
}

// deceptionAction reports whether a rule action is one of the deception
// response actions.
func deceptionAction(action string) bool {
	switch action {
	case deceptionDivert, deceptionTarpit, deceptionDecoy:
		return true
	}
	return false
}

// deceptionActionsIn reports which deception actions a policy's rule specs
// use, so save-time validation can require the settings each action needs.
func deceptionActionsIn(groups []policyGroup) map[string]bool {
	used := map[string]bool{}
	for _, group := range groups {
		for _, rule := range group.Rules {
			if rule.Feed == nil && deceptionAction(rule.Spec.Action) {
				used[rule.Spec.Action] = true
			}
		}
	}
	return used
}

// validateDeceptionActionSettings bounds every configured deception knob. The
// per-action requirements (a divert needs an upstream, a tarpit a duration, a
// decoy a byte budget) are enforced by validateDeceptionActionPolicy against the
// policy's rules; this function only rejects out-of-range values so a broken
// block cannot reach the request path.
func validateDeceptionActionSettings(s *deceptionActionSettings) error {
	if s == nil {
		return nil
	}
	if e := validateDivertUpstream(s.DivertUpstream); e != nil {
		return e
	}
	ranges := []struct {
		name string
		min  int
		max  int
	}{
		{"divert_seconds", 0, 86400},
		{"tarpit_seconds", 0, 300},
		{"tarpit_max_concurrent", 0, 1024},
		{"tarpit_max_per_client", 0, 64},
		{"decoy_bytes", 0, 65536},
	}
	values := map[string]int{
		"divert_seconds":        s.DivertSeconds,
		"tarpit_seconds":        s.TarpitSeconds,
		"tarpit_max_concurrent": s.TarpitMaxConcurrent,
		"tarpit_max_per_client": s.TarpitMaxPerClient,
		"decoy_bytes":           s.DecoyBytes,
	}
	for _, r := range ranges {
		if v := values[r.name]; v < r.min || v > r.max {
			return refused("deception "+r.name+" must be between 1 and "+strconv.Itoa(r.max), refusalProblem{Code: codeOutOfRange, Field: "spec.deception_actions." + r.name, Received: v, Limit: rangeLimit(r.min, r.max), Hint: "use a value between " + strconv.Itoa(r.min) + " and " + strconv.Itoa(r.max)})
		}
	}
	return nil
}

// validateDivertUpstream rejects a divert target that is not an absolute
// http or https URL, carries credentials, or is too long to store.
func validateDivertUpstream(upstream string) error {
	if upstream == "" {
		return nil
	}
	target, e := url.Parse(upstream)
	if e != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return refused("deception divert_upstream must be an absolute http or https URL", refusalProblem{Code: codeInvalidValue, Field: "spec.deception_actions.divert_upstream", Hint: "use an absolute http or https URL"})
	}
	if target.User != nil || len(upstream) > 2048 {
		return refused("deception divert_upstream must not carry credentials and must fit 2048 bytes", refusalProblem{Code: codeInvalidValue, Field: "spec.deception_actions.divert_upstream", Limit: maxLimit(2048, "bytes"), Hint: "remove credentials from the URL and fit 2048 bytes"})
	}
	return nil
}

// deceptionActionRequirements names the knob each deception action needs before it
// may execute; the action is the map key.
var deceptionActionRequirements = map[string]func(s *deceptionActionSettings) bool{
	deceptionDivert: func(s *deceptionActionSettings) bool {
		return s.DivertUpstream != "" && s.DivertSeconds >= 1
	},
	deceptionTarpit: func(s *deceptionActionSettings) bool {
		return s.TarpitSeconds >= 1
	},
	deceptionDecoy: func(s *deceptionActionSettings) bool {
		return s.DecoyBytes >= 1
	},
}

// validateDeceptionActionPolicy cross-checks a policy's deception settings against
// the deception actions its rules use: every action must find its required
// knob, so a rule can never reach the request path unable to execute.
func validateDeceptionActionPolicy(s *deceptionActionSettings, groups []policyGroup) error {
	if e := validateDeceptionActionSettings(s); e != nil {
		return e
	}
	used := deceptionActionsIn(groups)
	if len(used) == 0 {
		return nil
	}
	if s == nil {
		return refused("deception rules require a deception settings block", refusalProblem{Code: codeMissingField, Field: "spec.deception", Hint: "add the deception settings block the rules use"})
	}
	for action, ready := range deceptionActionRequirements {
		if !used[action] || ready(s) {
			continue
		}
		return refused(action+" rules require a configured deception "+deceptionKnob(action)+" knob", refusalProblem{Code: codeMissingField, Field: "spec.deception_actions." + deceptionKnob(action), Hint: "configure the deception " + deceptionKnob(action) + " setting the rule action needs"})
	}
	return nil
}

// deceptionKnob names the settings a deception action reads, for validation
// error messages.
func deceptionKnob(action string) string {
	switch action {
	case deceptionDivert:
		return "divert (divert_upstream and divert_seconds)"
	case deceptionTarpit:
		return "tarpit (tarpit_seconds)"
	default:
		return "decoy (decoy_bytes)"
	}
}

// compiledDeceptionActions is the validated deception configuration a policy binding
// carries: the normalized settings plus the divert proxy built from the
// site's forwarding machinery. The proxy is wired per binding after the
// snapshot's routes exist (both on load and on snapshot-cache restore).
