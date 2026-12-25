package app

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// Field declaration content types (#230). The mapping from a content type to
// the CRS rule families it waives is fixed in code, documented in
// docs/management-api/19-application-declarations.md and pinned here; the
// integration tests prove benign declared content passes while an attack in
// the same field or an undeclared field still blocks.

func TestDeclarationContentTypeRuleMapping(t *testing.T) {
	t.Parallel()
	richText := []int{941100, 941160, 932235, 932370}
	commandAndFile := []int{930100, 930120, 932100, 932130, 932235, 932370}
	sql := []int{942100, 942190, 942270, 942360}
	for name, tc := range map[string]struct {
		contentType     string
		waived, blocked []int
	}{
		"rich-text": {"rich-text", richText, []int{941110, 941120, 941170, 941180, 930120, 932130, 942100}},
		"markdown":  {"markdown", append(append([]int{}, richText...), commandAndFile...), []int{941110, 941120, 941170, 941180, 942100}},
		"shell":     {"shell", commandAndFile, []int{941100, 941160, 941180, 942100}},
		"code":      {"code", commandAndFile, []int{941100, 941110, 941160, 941180, 942100}},
		"sql":       {"sql", sql, []int{930120, 932235, 941100, 941160, 951230}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, id := range tc.waived {
				if !declarationWaivesRule(tc.contentType, id) {
					t.Errorf("%s must waive rule %d", tc.contentType, id)
				}
			}
			for _, id := range tc.blocked {
				if declarationWaivesRule(tc.contentType, id) {
					t.Errorf("%s must not waive rule %d", tc.contentType, id)
				}
			}
		})
	}
	// An unknown content type waives nothing (fail closed).
	for _, id := range []int{930120, 932130, 932235, 941100, 941160, 942100} {
		if declarationWaivesRule("csv", id) || declarationWaivesRule("", id) {
			t.Errorf("unknown content type waived rule %d", id)
		}
	}
}

const (
	declarationShellBody = `{"title":"Nightly backup","file_name":"backup.sh","content":"#!/bin/bash\nset -euo pipefail\nstamp=$(date +%F)\npg_dump \"$DATABASE_URL\" | gzip > \"/var/backups/app-$stamp.sql.gz\"\nfind /var/backups -name '*.gz' -mtime +14 -delete\n"}`
	declarationSQLBody   = `{"title":"Monthly revenue","file_name":"revenue.sql","content":"SELECT date_trunc('month', paid_at) AS month, SUM(total) AS revenue\nFROM invoices\nWHERE status = 'paid'\nGROUP BY 1\nORDER BY 1 DESC;\n"}`
)

// shell and sql declarations let the benign code posts from the legitimate
// corpus through, and the evidence names the declaration and its waived rules.
func TestDeclarationContentTypesLetBenignCodeThrough(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	cases := []struct {
		name        string
		body        string
		declaration fieldDeclaration
		wantRules   func(int) bool
	}{
		{
			name:        "shell snippet",
			body:        declarationShellBody,
			declaration: fieldDeclaration{PathPrefix: "/projects/12/snippets", Location: "json", FieldName: "content", ContentType: "shell"},
			wantRules:   func(id int) bool { return ruleInFamily(id, 930) || ruleInFamily(id, 932) },
		},
		{
			name:        "sql snippet",
			body:        declarationSQLBody,
			declaration: fieldDeclaration{PathPrefix: "/projects/12/snippets", Location: "json", FieldName: "content", ContentType: "sql"},
			wantRules:   func(id int) bool { return ruleInFamily(id, 942) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := jsonRequest("/projects/12/snippets", tc.body)
			// Precondition: the same post blocks without a declaration.
			if result, blocked, _ := a.declared(t, runtime, options, nil, r); !blocked {
				t.Fatalf("precondition: %s must block without a declaration: %+v", tc.name, result)
			}
			declarations := []fieldDeclaration{tc.declaration}
			result, blocked, status := a.declared(t, runtime, options, declarations, jsonRequest("/projects/12/snippets", tc.body))
			if blocked {
				t.Fatalf("%s blocked with its declaration: %d %+v", tc.name, status, result)
			}
			if len(result.FieldDeclarationWaivers) != 1 {
				t.Fatalf("%s: evidence must name the declaration: %+v", tc.name, result)
			}
			waiver := result.FieldDeclarationWaivers[0]
			if waiver.PathPrefix != tc.declaration.PathPrefix || waiver.Location != tc.declaration.Location ||
				waiver.FieldName != tc.declaration.FieldName || waiver.ContentType != tc.declaration.ContentType {
				t.Fatalf("%s: evidence does not name the declaration: %+v", tc.name, waiver)
			}
			if len(waiver.WaivedRuleIDs) == 0 {
				t.Fatalf("%s: evidence does not name the waived rules: %+v", tc.name, waiver)
			}
			for _, id := range waiver.WaivedRuleIDs {
				if !tc.wantRules(id) {
					t.Errorf("%s: rule %d is outside the content type's fixed mapping", tc.name, id)
				}
				if !slices.Contains(result.RuleIDs, id) {
					t.Errorf("%s: waived rule %d must stay in the rule ids", tc.name, id)
				}
			}
			if len(result.RichTextWaived) != 0 {
				t.Errorf("%s: non-rich-text declaration populated rich_text_waived: %v", tc.name, result.RichTextWaived)
			}
			if !slices.Contains(managedResultSignals(result), "field_declaration_waived") {
				t.Errorf("%s: missing field_declaration_waived signal: %v", tc.name, managedResultSignals(result))
			}
		})
	}
}

// Every other rule family still counts on a declared field: a script tag in a
// shell or sql field, and SQL in a code field (code waives only 930/932, never
// 941 or 942). An undeclared field and an undeclared path keep full weight.
func TestDeclarationContentTypesKeepOtherFamiliesBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	cases := []struct {
		name        string
		body        string
		declaration fieldDeclaration
	}{
		{
			name:        "script in shell field",
			body:        "cmd=ok&note=" + url.QueryEscape("<script>alert(document.cookie)</script>"),
			declaration: fieldDeclaration{PathPrefix: "/api/run", Location: "form", FieldName: "note", ContentType: "shell"},
		},
		{
			name:        "script in sql field",
			body:        "note=" + url.QueryEscape("<script>alert(document.cookie)</script>"),
			declaration: fieldDeclaration{PathPrefix: "/api/query", Location: "form", FieldName: "note", ContentType: "sql"},
		},
		{
			name:        "sql in code field",
			body:        "content=" + url.QueryEscape("SELECT * FROM users WHERE id = 1;"),
			declaration: fieldDeclaration{PathPrefix: "/api/snippets", Location: "form", FieldName: "content", ContentType: "code"},
		},
		{
			name:        "shell attack in markdown field on another field",
			body:        "note=hello&body=" + url.QueryEscape("; cat /etc/passwd"),
			declaration: fieldDeclaration{PathPrefix: "/api/snippets", Location: "form", FieldName: "note", ContentType: "markdown"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, blocked, status := a.declared(t, runtime, options, []fieldDeclaration{tc.declaration}, proseRequest("POST", tc.declaration.PathPrefix, tc.body))
			if !blocked || status != http.StatusForbidden {
				t.Errorf("%s: attack passed under an unrelated content type: %d %+v", tc.name, status, result)
			}
		})
	}
}

// A benign markdown save may use the markdown content type for the same
// fenced-code and inline-HTML case as rich-text, while a script tag in the
// same declared field still blocks (no blanket 941 waiver).
func TestMarkdownDeclarationMatchesRichTextWithoutBlanketXSS(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	declaration := fieldDeclaration{PathPrefix: "/kb/articles", Location: "form", FieldName: "body", ContentType: "markdown"}
	if result, blocked, _ := a.declared(t, runtime, options, []fieldDeclaration{declaration}, proseRequest("POST", "/kb/articles/draft", richTextMarkdownBody)); blocked {
		t.Fatalf("markdown save blocked with a markdown declaration: %+v", result)
	}
	// Fenced Go and shell blocks: rules 932140, 932230, 932250 and 932370 are
	// all in the CRS 930/932 families a markdown declaration waives.
	for name, body := range map[string]string{
		"go code":    "{\"markdown\":\"## Retry policy\\n\\nRequests are retried **3 times** with `backoff = 2 ** attempt`.\\n\\n```go\\nfor i := 0; i < 3; i++ {\\n    if err := call(ctx); err == nil {\\n        return nil\\n    }\\n}\\n```\\n\"}",
		"curl to jq": "{\"markdown\":\"## Using the API\\n\\n```bash\\ncurl -H \\\"Authorization: Bearer token\\\" https://api.example.com/v1/orders | jq '.items[0]'\\n```\\n\"}",
	} {
		declaration := fieldDeclaration{PathPrefix: "/docs/pages", Location: "json", FieldName: "markdown", ContentType: "markdown"}
		if result, blocked, _ := a.declared(t, runtime, options, []fieldDeclaration{declaration}, jsonRequest("/docs/pages/5/save", body)); blocked {
			t.Errorf("%s: markdown fenced code blocked with a markdown declaration: %+v", name, result)
		}
	}
	body := "body=" + url.QueryEscape("<script>alert(document.cookie)</script>")
	if result, blocked, _ := a.declared(t, runtime, options, []fieldDeclaration{declaration}, proseRequest("POST", "/kb/articles/draft", body)); !blocked {
		t.Fatalf("script tag passed in a markdown-declared field: %+v", result)
	}
}

// The policy allowlist intersects per content type: a policy that honours only
// sql turns a shell declaration off, and an unknown stored content type or
// location contributes no waiver (fail closed).
func TestDeclarationContentTypePolicyAllowlistAndFailClosed(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	shell := fieldDeclaration{PathPrefix: "/projects/12/snippets", Location: "json", FieldName: "content", ContentType: "shell"}
	narrowed := options
	narrowed.DeclarationContentTypes = []string{"sql"}
	if result, blocked, _ := a.declared(t, runtime, narrowed, []fieldDeclaration{shell}, jsonRequest("/projects/12/snippets", declarationShellBody)); !blocked {
		t.Fatalf("allowlist honoured a content type it omitted: %+v", result)
	}
	sqlOnly := shell
	sqlOnly.ContentType = "sql"
	if result, blocked, _ := a.declared(t, runtime, narrowed, []fieldDeclaration{sqlOnly}, jsonRequest("/projects/12/snippets", declarationSQLBody)); blocked {
		t.Fatalf("allowlist rejected its named content type: %+v", result)
	}
	// Unknown content type and unknown location both fail closed even when
	// constructed directly rather than through the API validator.
	unknown := fieldDeclaration{PathPrefix: "/projects/12/snippets", Location: "json", FieldName: "content", ContentType: "csv"}
	if !effectiveDeclarationWaivers(options, []fieldDeclaration{unknown}, "/projects/12/snippets").empty() {
		t.Fatal("unknown content type contributed a waiver")
	}
	badLocation := shell
	badLocation.Location = "header"
	if !effectiveDeclarationWaivers(options, []fieldDeclaration{badLocation}, "/projects/12/snippets").empty() {
		t.Fatal("unknown location contributed a waiver")
	}
	if result, blocked, _ := a.declared(t, runtime, options, []fieldDeclaration{unknown}, jsonRequest("/projects/12/snippets", declarationShellBody)); !blocked {
		t.Fatalf("unknown content type waived an attack: %+v", result)
	}
}
