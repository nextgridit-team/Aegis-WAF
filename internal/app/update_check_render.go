package app

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var (
	updateCheckURLPattern           = regexp.MustCompile(`(?i)postgres(?:ql)?://[^\s"']+`)
	updateCheckIPv4Pattern          = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	updateCheckBracketedIPv6Pattern = regexp.MustCompile(`\[[0-9A-Fa-f:.]+(?:%[0-9A-Za-z_.-]+)?\]`)
	updateCheckIPv6CandidatePattern = regexp.MustCompile(`[0-9A-Fa-f:.]{3,}`)
)

// RenderUpdateCheck writes the plain-word report. It never includes a secret,
// an address or a host name.
func RenderUpdateCheck(report UpdateCheckReport) string {
	var text strings.Builder
	fmt.Fprintf(&text, "Result: %s\n\n", report.Result)
	text.WriteString("Database steps:\n")
	fmt.Fprintf(&text, "  Schema: %s\n", databaseStepsLine(report))
	fmt.Fprintf(&text, "  Expected time: %s\n", report.ExpectedTime)
	fmt.Fprintf(&text, "  PostgreSQL: %d\n", report.PostgresMajor)
	fmt.Fprintf(&text, "  Database rights: %s\n", defaultText(report.RightsLine, "not checked"))
	fmt.Fprintf(&text, "  Free space: %s\n\n", defaultText(report.FreeSpaceLine, "not checked"))
	renderPolicyChanges(&text, report.PolicyChanges)
	renderUnknownSettings(&text, report.UnknownSettings)
	renderListSection(&text, "Problems", report.Problems, "None.")
	renderListSection(&text, "Notes", report.Notes, "None.")
	return text.String()
}

func defaultText(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func databaseStepsLine(report UpdateCheckReport) string {
	if report.NewDatabase {
		return fmt.Sprintf("new database; all %d schema steps will be applied", report.TargetSchema)
	}
	if len(report.PendingSteps) == 0 {
		return fmt.Sprintf("none; schema version %d is current", report.TargetSchema)
	}
	return fmt.Sprintf("%d -> %d; %d pending schema steps (%s)", report.CurrentSchema, report.TargetSchema, len(report.PendingSteps), formatVersionRanges(report.PendingSteps))
}

func formatVersionRanges(versions []int) string {
	if len(versions) == 0 {
		return ""
	}
	parts := []string{}
	start, end := versions[0], versions[0]
	for _, version := range versions[1:] {
		if version == end+1 {
			end = version
			continue
		}
		parts = append(parts, versionRange(start, end))
		start, end = version, version
	}
	parts = append(parts, versionRange(start, end))
	return strings.Join(parts, ", ")
}

func versionRange(start, end int) string {
	if start == end {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d-%d", start, end)
}

func formatExpectedUpdateTime(elapsed time.Duration) string {
	if elapsed < time.Second {
		return "under 1 second (measured by the start-up trial on this data)"
	}
	seconds := int(math.Ceil(elapsed.Seconds()))
	if elapsed < 90*time.Second {
		return fmt.Sprintf("about %d seconds (measured by the start-up trial on this data)", seconds)
	}
	return fmt.Sprintf("about %d minutes (measured by the start-up trial on this data)", int(math.Ceil(elapsed.Minutes())))
}

func renderPolicyChanges(text *strings.Builder, changes []PolicyChange) {
	if len(changes) == 0 {
		text.WriteString("Policies that would change: none.\n\n")
		return
	}
	text.WriteString("Policies that would change:\n")
	for _, change := range changes {
		renderPolicyChange(text, change)
	}
	text.WriteString("\n")
}

func renderPolicyChange(text *strings.Builder, change PolicyChange) {
	fmt.Fprintf(text, "  Policy %s\n", policyLabel(change.Name, change.ID))
	if change.AddedPolicy {
		text.WriteString("    policy: before (not present), after added\n")
	}
	if change.RemovedPolicy {
		text.WriteString("    policy: before present, after (removed)\n")
	}
	fmt.Fprintf(text, "    rules: before %d, after %d\n", change.RulesBefore, change.RulesAfter)
	renderRuleIDList(text, "added", change.AddedRuleIDs)
	renderRuleIDList(text, "removed", change.RemovedRuleIDs)
	for _, setting := range change.Settings {
		fmt.Fprintf(text, "    setting %s: before %s, after %s\n", setting.Path, setting.Before, setting.After)
	}
}

func renderRuleIDList(text *strings.Builder, kind string, ids []int64) {
	if len(ids) == 0 {
		return
	}
	fmt.Fprintf(text, "    %s rules: %d", kind, len(ids))
	const displayLimit = 20
	for index, id := range ids {
		if index == displayLimit {
			break
		}
		fmt.Fprintf(text, " %d", id)
	}
	if len(ids) > displayLimit {
		fmt.Fprintf(text, " ... (%d in total)", len(ids))
	}
	text.WriteString("\n")
}

func renderUnknownSettings(text *strings.Builder, settings []UnknownSetting) {
	if len(settings) == 0 {
		text.WriteString("Settings that are no longer known: none.\n\n")
		return
	}
	text.WriteString("Settings that are no longer known:\n")
	for _, item := range settings {
		fmt.Fprintf(text, "  %s: %s\n", unknownSettingLabel(item), strings.Join(item.Paths, ", "))
	}
	text.WriteString("\n")
}

func unknownSettingLabel(item UnknownSetting) string {
	if item.Scope == "Policy" {
		return "Policy " + policyLabel(item.Name, item.ID)
	}
	return fmt.Sprintf("%s (#%d)", item.Scope, item.ID)
}

func policyLabel(name string, id int64) string {
	safe := safePolicyDisplayName(name)
	if safe == "" {
		return fmt.Sprintf("#%d", id)
	}
	return fmt.Sprintf("%q (#%d)", safe, id)
}

// safePolicyDisplayName keeps a name readable unless it holds characters that
// could spell an address or host name; then the report names the policy by id.
func safePolicyDisplayName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 120 {
		return ""
	}
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		switch r {
		case ' ', '_', '-', '(', ')', ',', '\'', '&', '+':
			continue
		default:
			return ""
		}
	}
	return name
}

func renderListSection(text *strings.Builder, heading string, items []string, none string) {
	fmt.Fprintf(text, "%s:\n", heading)
	if len(items) == 0 {
		fmt.Fprintf(text, "  %s\n\n", none)
		return
	}
	for _, item := range items {
		fmt.Fprintf(text, "  - %s\n", item)
	}
	text.WriteString("\n")
}

// SanitizeUpdateCheckText removes the database address, user and password, and
// any URL, IPv4 or IPv6 address, from a message before it is printed.
func SanitizeUpdateCheckText(text string, cfg Config) string {
	out := updateCheckURLPattern.ReplaceAllString(text, "postgres://[redacted]")
	if parsed, e := url.Parse(cfg.DatabaseURL); e == nil {
		if parsed.User != nil {
			if password, ok := parsed.User.Password(); ok && password != "" {
				out = strings.ReplaceAll(out, password, "[redacted]")
			}
		}
		for _, value := range []string{parsed.Host, parsed.Hostname()} {
			out = replaceWholeWord(out, value, "[database host]")
		}
		if parsed.User != nil {
			out = replaceWholeWord(out, parsed.User.Username(), "[database user]")
		}
	}
	return redactUpdateCheckAddresses(out)
}

// redactUpdateCheckAddresses replaces IPv4 and IPv6 literals with [address].
// IPv6 literals are accepted only when net.ParseIP confirms them, so ordinary
// text that happens to use hex letters and colons is left alone.
func redactUpdateCheckAddresses(text string) string {
	out := updateCheckBracketedIPv6Pattern.ReplaceAllStringFunc(text, redactBracketedIPv6)
	out = updateCheckIPv6CandidatePattern.ReplaceAllStringFunc(out, redactBareIPv6)
	return updateCheckIPv4Pattern.ReplaceAllString(out, "[address]")
}

func redactBracketedIPv6(match string) string {
	inner := strings.TrimSuffix(strings.TrimPrefix(match, "["), "]")
	if address, _, _ := strings.Cut(inner, "%"); net.ParseIP(address) != nil {
		return "[address]"
	}
	return match
}

func redactBareIPv6(match string) string {
	if !strings.Contains(match, ":") || net.ParseIP(match) == nil {
		return match
	}
	return "[address]"
}

func replaceWholeWord(text, word, replacement string) string {
	if len(word) < 2 || strings.ContainsAny(word, " /") {
		return text
	}
	pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(word) + `\b`)
	return pattern.ReplaceAllString(text, replacement)
}
