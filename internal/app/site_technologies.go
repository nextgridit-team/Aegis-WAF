package app

import (
	"fmt"
	"net/http"
	"strings"
)

// Technology labels name the stack an application runs (for example "php" or
// "nodejs") so an agent can find which application a CVE exposes. Policy
// community_mitigations.technologies uses the same rules.
const (
	maxTechnologyLabels     = 16
	maxTechnologyLabelBytes = 64
)

// normalizeTechnologyLabels trims and validates technology labels: at most 16
// labels of 1-64 bytes each, listed once. A nil or empty list returns an
// empty, non-nil slice so callers always serialize [].
func normalizeTechnologyLabels(values []string) ([]string, error) {
	if len(values) > maxTechnologyLabels {
		return nil, refused("at most 16 technologies", refusalProblem{Code: codeTooMany, Field: "technologies", Received: len(values), Limit: maxLimit(maxTechnologyLabels, "labels"), Hint: "list at most 16 technologies"})
	}
	out := []string{}
	seen := map[string]bool{}
	for n, value := range values {
		value = strings.TrimSpace(value)
		if len(value) < 1 || len(value) > maxTechnologyLabelBytes {
			return nil, refused("technology labels must be 1-64 bytes", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("technologies[%d]", n), Received: value, Limit: rangeLimit(1, maxTechnologyLabelBytes), Hint: "use technology labels of 1-64 bytes"})
		}
		if seen[value] {
			return nil, refused("select each technology only once", refusalProblem{Code: codeDuplicate, Field: fmt.Sprintf("technologies[%d]", n), Received: value, Hint: "list each technology label once"})
		}
		seen[value] = true
		out = append(out, value)
	}
	return out, nil
}

// siteTechnologyFilter reads the optional ?technology= label that selects
// applications carrying that technology. An absent parameter means no filter;
// a present one must be a valid label and appear once.
func siteTechnologyFilter(r *http.Request) (string, error) {
	query, e := strictQueryValues(r)
	if e != nil {
		return "", e
	}
	values, ok := query["technology"]
	if !ok {
		return "", nil
	}
	if len(values) != 1 {
		return "", invalid("provide one technology filter")
	}
	label := strings.TrimSpace(values[0])
	if len(label) < 1 || len(label) > maxTechnologyLabelBytes {
		return "", invalid("technology labels must be 1-64 bytes")
	}
	return label, nil
}

// effectiveTechnologyLabels returns the labels a technology-scoped guard
// checks for one application: the application's own labels when it carries
// any, otherwise the assigned policy's selection, so an unlabelled
// application keeps the policy-wide behavior it had before labels existed.
func effectiveTechnologyLabels(siteLabels, policyLabels []string) []string {
	if len(siteLabels) > 0 {
		return siteLabels
	}
	return policyLabels
}

// communityTechnologySelectedFor reports whether a catalogue rule's
// technology-scoped guard matches the labels in effect for the application
// being compiled. Rules without a scoped technology always enforce.
func communityTechnologySelectedFor(c *policyCommunity, feed *policyFeedRule, siteLabels []string) bool {
	if feed == nil || !feed.TechnologyScoped || len(feed.Technology) == 0 {
		return true
	}
	var policyLabels []string
	if c != nil {
		policyLabels = c.Technologies
	}
	for _, technology := range effectiveTechnologyLabels(siteLabels, policyLabels) {
		for _, scoped := range feed.Technology {
			if technology == scoped {
				return true
			}
		}
	}
	return false
}

// effectivePolicyRuleActionForSite applies the policy's rule action with the
// application's own labels deciding technology-scoped guards. Catalogue
// actions describe safe import defaults; policy mode caps both.
func effectivePolicyRuleActionForSite(s policySpec, rule policyRule, siteLabels []string) string {
	action := rule.Spec.Action
	if rule.Feed != nil {
		action = "block" // Follow policy, including legacy feed-derived groups.
		if s.Community != nil && s.Community.Mode == "observe" {
			action = "observe"
		}
		if !communityTechnologySelectedFor(s.Community, rule.Feed, siteLabels) {
			action = "observe"
		}
	}
	if s.Mode == "observe" {
		return "observe"
	}
	return action
}
