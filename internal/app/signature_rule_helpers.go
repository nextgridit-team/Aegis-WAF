package app

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var signatureRuleIDRef = regexp.MustCompile(`(?:^|[^0-9A-Za-z])(\d{6})(?:[^0-9A-Za-z]|$)`)
var signatureRuleIDDirective = regexp.MustCompile(`id:(\d{6})`)

// parameterRuleHelpers maps a rule id to the helper rules whose ARGS targets
// must also lose a parameter-scoped exclusion's parameter. Some CRS rules score
// from a transaction variable collected by a pass rule (942133 from 942130,
// 942134 from 942131): removing the target from the scoring rule alone leaves
// the helper matching the argument and populating the variable.
func parameterRuleHelpers(set signatureSet) map[int][]int {
	targets := signatureRuleTargets(set.Files)
	helpers := map[int][]int{}
	for id, target := range targets {
		if !strings.HasPrefix(target, "TX:") {
			continue
		}
		match := signatureRuleIDRef.FindStringSubmatch(target)
		if match == nil {
			continue
		}
		helper, e := strconv.Atoi(match[1])
		if e != nil || helper == id {
			continue
		}
		if !strings.Contains(targets[helper], "ARGS") {
			continue
		}
		helpers[id] = append(helpers[id], helper)
	}
	return helpers
}

// signatureRuleTargets returns the first target of every top-level rule in the
// set's .conf files, keyed by rule id.
func signatureRuleTargets(files signatureFS) map[int]string {
	targets := map[int]string{}
	for name, data := range files {
		if !strings.HasSuffix(name, ".conf") {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for start := 0; start < len(lines); start++ {
			if !strings.HasPrefix(lines[start], "SecRule ") {
				continue
			}
			fields := strings.Fields(lines[start])
			if len(fields) < 2 {
				continue
			}
			end := start + 1
			for end < len(lines) && !strings.HasPrefix(lines[end], "SecRule ") && !strings.HasPrefix(lines[end], "SecAction ") {
				end++
			}
			id := ruleIDInBlock(lines[start:end])
			if id != 0 {
				targets[id] = fields[1]
			}
			start = end - 1
		}
	}
	return targets
}

// ruleIDInBlock returns the first six-digit rule id in a rule block.
func ruleIDInBlock(lines []string) int {
	for _, line := range lines {
		match := signatureRuleIDDirective.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		id, e := strconv.Atoi(match[1])
		if e == nil {
			return id
		}
	}
	return 0
}

// withHelperRules returns the exceptions with the helper rules of every
// excepted scoring rule added to those that name parameters. An exception
// without parameters removes the scoring rule itself, so its helper can keep
// collecting. The given exceptions are shared between requests and are never
// changed.
func withHelperRules(values []signatureException, helpers map[int][]int) []signatureException {
	if len(helpers) == 0 || len(values) == 0 {
		return values
	}
	expanded := slices.Clone(values)
	for i, value := range expanded {
		if len(value.Parameters) == 0 {
			continue
		}
		ids := slices.Clone(value.RuleIDs)
		for _, id := range value.RuleIDs {
			ids = append(ids, helpers[id]...)
		}
		expanded[i].RuleIDs = ids
	}
	return expanded
}
