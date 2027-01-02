package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// packQueryRequest sends one value as a query argument, the placement the
// CRS negative cases use and one no media-type guard intercepts.
func packQueryRequest(value string) *http.Request {
	return httptest.NewRequestWithContext(context.Background(), "GET", "http://localhost/run?d="+url.QueryEscape(value), nil)
}

// TestDetectionPackCrsRegressionNegatives pins the official OWASP CRS
// regression cases that a community detection pack rule refused before:
// plain template output, a PHP open tag without the white space the PHP
// tokenizer requires, and a shell run option whose argument is a quoted
// phrase of ordinary words. Each request must pass the engine unchanged
// at paranoia level 1 and carry no pack rule.
func TestDetectionPackCrsRegressionNegatives(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, test := range map[string]struct {
		method, target, contentType, body string
	}{
		"shell run option with quoted plain phrase": {"GET", "http://localhost/get?932260-1=bash%20-c%20%22echo%20test%22", "", ""},
		"bare php open tag in parameter name":       {"GET", "http://localhost/get?%3C%3Fphp=value", "", ""},
		"erb output tag with a simple variable":     {"GET", "http://localhost/get?x=%3c%25%3dtitle%25%3e", "", ""},
		"php token without white space after php":   {"POST", "http://localhost/reflect", "application/json", `{"body": "<?php12345"}`},
		"erb trim tag with a property":              {"POST", "http://localhost/reflect", "application/json", `{"body": "<%- sidebar.id %>"}`},
		"erb ending tag":                            {"POST", "http://localhost/reflect", "application/json", `{"body": "<% end %>"}`},
		"erb instance variable output":              {"POST", "http://localhost/reflect", "application/json", `{"body": "<p>Name: <%= @user.name %></p>"}`},
	} {
		r := httptest.NewRequestWithContext(context.Background(), test.method, test.target, strings.NewReader(test.body))
		if test.contentType != "" {
			r.Header.Set("Content-Type", test.contentType)
		}
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if blocked {
			t.Errorf("%s: refused (rules %v, waived %v)", name, result.RuleIDs, result.ProseWaived)
		}
		for _, id := range result.RuleIDs {
			if detectionPackBand(id) {
				t.Errorf("%s: pack rule %d matched (rules %v)", name, id, result.RuleIDs)
			}
		}
	}
}

// TestDetectionPackNarrowedRulesScoreAttacks pins the execution shapes the
// narrowed template and value-start rules must keep scoring after a plain
// tag, a bare open tag, a quoted plain phrase or a missing argument is let
// through. The request blocks and the named pack rule is among the matches.
func TestDetectionPackNarrowedRulesScoreAttacks(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, test := range map[string]struct {
		body   string
		wantID int
	}{
		"erb arithmetic":              {"<%= 7*7 %>", 600032},
		"erb addition":                {"<%= 7+7 %>", 600032},
		"erb subtraction":             {"<%= 7-7 %>", 600032},
		"erb call":                    {"<%= File.read('/etc/hosts') %>", 600032},
		"erb paren-less call":         {"<%= system 'id' %>", 600032},
		"erb non-output call":         {"<% system('id') %>", 600032},
		"erb backtick":                {"<%= `id` %>", 600032},
		"erb dunder":                  {"<%= __FILE__ %>", 600032},
		"php tag with code":           {"<?php echo 1; ?>", 600032},
		"php tag with newline":        {"<?php\nsystem('id');", 600032},
		"php tag with tab":            {"<?php\tsystem('id');", 600032},
		"shell run option":            {"bash -c id", 600194},
		"plain shell run option":      {"sh -c whoami", 600194},
		"fish run option":             {"fish -c id", 600194},
		"quoted single word":          {"bash -c \"id\"", 600194},
		"single quoted word":          {"bash -c 'id'", 600194},
		"quoted single word padded":   {"bash -c \" id\"", 600194},
		"quoted single word trailing": {"bash -c \"id \"", 600194},
		"quoted single word tab":      {"bash -c \"id\t\"", 600194},
		"quoted single word newline":  {"bash -c \"id\n\"", 600194},
		"single quoted word padded":   {"bash -c ' id'", 600194},
		"fish quoted word padded":     {"fish -c \" id\"", 600194},
		"quoted command with path":    {"bash -c \"cat /etc/passwd\"", 600194},
		"quoted phrase then operator": {"bash -c \"echo test\" && id", 600194},
		"remove recursive force":      {"rm -rf /", 600194},
		"remove long option":          {"rm --recursive /tmp/x", 600194},
		"indented shell option":       {"       bash -c id", 600194},
	} {
		r := packQueryRequest(test.body)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked {
			t.Errorf("%s: passed (rules %v)", name, result.RuleIDs)
			continue
		}
		found := false
		for _, id := range result.RuleIDs {
			found = found || id == test.wantID
		}
		if !found {
			t.Errorf("%s: rule %d did not match (rules %v)", name, test.wantID, result.RuleIDs)
		}
	}
}

// TestDetectionPackOrdinaryTemplateAndCommandTextPasses pins the look-alikes
// the narrowed rules keep out: plain template values, a PHP open tag that is
// not a tag, a quoted plain phrase behind a shell run option, and an option
// with no argument.
func TestDetectionPackOrdinaryTemplateAndCommandTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, body := range map[string]string{
		"erb variable":             "<%= title %>",
		"erb dotted property":      "<%= user.name %>",
		"erb trim property":        "<%- sidebar.id %>",
		"erb instance variable":    "<%= @user.name %>",
		"erb number":               "<%= 42 %>",
		"erb keyword statement":    "<% if True %>",
		"php bare open tag":        "<?php",
		"php token with digits":    "<?php12345",
		"quoted plain phrase":      "bash -c \"echo test\"",
		"quoted plain across line": "bash -c \"echo\ntest\"",
		"single quoted plain":      "bash -c 'echo test'",
		"quoted hello world":       "bash -c \"hello world\"",
		"option without argument":  "rm -rf",
		"empty quoted argument":    "bash -c \"\"",
	} {
		r := packQueryRequest(body)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if blocked {
			t.Errorf("%s: refused (rules %v, waived %v)", name, result.RuleIDs, result.ProseWaived)
		}
		for _, id := range result.RuleIDs {
			if detectionPackBand(id) {
				t.Errorf("%s: pack rule %d matched (rules %v)", name, id, result.RuleIDs)
			}
		}
	}
}
