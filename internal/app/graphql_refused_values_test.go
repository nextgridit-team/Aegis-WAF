package app

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// graphqlRefusedDocuments builds the documents the reader refuses: valid
// GraphQL over one of its limits, and text outside its grammar that other
// readers accept. Each carries its payload literal in one string.
func graphqlRefusedDocuments(payload string) map[string]string {
	literal := `f(text: "` + payload + `") { g }`
	return map[string]string{
		"literal count over the reader":     "{ " + strings.Repeat(`f(text: "x") { g } `, 256) + literal + " }",
		"size over the reader in spaces":    "{ " + literal + strings.Repeat(" ", 66000) + " }",
		"size over the reader in a comment": "{ " + literal + "\n#" + strings.Repeat("a", 66000) + "\n }",
		"token count over the reader":       "{ " + literal + strings.Repeat(" a", 20001) + " }",
		"depth over the reader":             strings.Repeat("{ a ", 66) + "{ " + literal + " }" + strings.Repeat(" }", 66),
		"description before the operation":  `"d" query Q { ` + literal + " }",
		"variables on a fragment":           "query { ...F } fragment F($a: Int = 1) on T { " + literal + " }",
		"empty selection set":               "{ " + literal + " h {} }",
		"type definition beside a query":    "type A { a: Int } { " + literal + " }",
		"syntax error at the end":           "{ " + literal + " } }",
	}
}

// TestGraphQLEscapedLiteralsInspectedWhenReadingRefuses drives documents the
// reader refuses — over a limit or outside its grammar — in every placement:
// the escaped literals of such a value are read by the lexer alone and
// inspected, whatever argument name carries the value and whether or not it
// confirmed.
func TestGraphQLEscapedLiteralsInspectedWhenReadingRefuses(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for _, spelling := range []string{"four-digit", "braced"} {
		payload := graphqlLiteralEscape("a' OR 2=2 -- ", spelling)
		for name, document := range graphqlRefusedDocuments(payload) {
			placements := []struct {
				label, key string
				body       func() string
			}{
				{"exact name", "query", func() string { return graphqlJSON(t, map[string]any{"query": document}) }},
				{"other name", "document", func() string { return graphqlJSON(t, map[string]any{"document": document}) }},
				{"batch element", "json.2.query", func() string {
					return graphqlJSON(t, []any{map[string]any{}, map[string]any{}, map[string]any{"query": document}})
				}},
			}
			for _, placement := range placements {
				result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", placement.body(), nil), ip)
				graphqlLiteralRefused(t, name+"/"+placement.label+"/"+spelling, graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
				if len(result.GraphQLWaived) != 0 {
					t.Errorf("%s/%s: a document the reader refuses must not confirm: %v", name, placement.label, result.GraphQLWaived)
				}
			}
		}
	}
	// The control and a byte order mark parse and are refused as before.
	for name, document := range map[string]string{
		"control":         "{ f(text: \"" + graphqlLiteralEscape("a' OR 2=2 -- ", "braced") + `") { g } }`,
		"byte order mark": "\uFEFF{ f(text: \"" + graphqlLiteralEscape("a' OR 2=2 -- ", "braced") + `") { g } }`,
	} {
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": document}), nil), ip)
		graphqlLiteralRefused(t, name, graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
	}
}

// TestGraphQLRefusedValuesBoundedByEnvelope pins the batch bound for values
// the reader refuses: their escaped literals count toward the literal
// envelope, and a request that would need more batches than the bound is
// recorded and refused in Block.
func TestGraphQLRefusedValuesBoundedByEnvelope(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.ArgumentLimit = 8 })
	// Each value is refused by the reader and holds escaped literals only
	// the lexer reads; together they need more batches than the envelope
	// admits at the lowered argument limit.
	var document strings.Builder
	document.WriteString(`x { f(text: "`)
	document.WriteString(graphqlLiteralEscape("a' OR 2=2 -- ", "braced"))
	document.WriteString(`") { g }`)
	for i := 0; i < 200; i++ {
		document.WriteString(` f(text: "`)
		document.WriteString(graphqlLiteralEscape("value '"+strconv.Itoa(i), "braced"))
		document.WriteString(`") { g }`)
	}
	document.WriteString(" } }")
	value := document.String()
	batch := []any{map[string]any{"query": value}, map[string]any{"query": value}, map[string]any{"query": value}, map[string]any{"query": value}}
	result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, batch), nil), ip)
	if !blocked || status != http.StatusForbidden || result.Inspection != "literal_limit" {
		t.Errorf("a request over the literal envelope must be refused with literal_limit: blocked=%v status=%d inspection=%s",
			blocked, status, result.Inspection)
	}
}

// TestGraphQLLiteralInspectionAllowsQuotedTextWithBackslashes pins the
// benign direction for values the reader refuses: source code, templates,
// JSON and Windows paths with backslashes, braces and quotes keep passing,
// and a note whose escaped quotes decode to harmless text is inspected and
// allowed.
func TestGraphQLLiteralInspectionAllowsQuotedTextWithBackslashes(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, value := range map[string]string{
		"source code":       `const out = { path: "a\\b", re: /x{2}/ };`,
		"joined strings":    `if (ok) { msg("saved \\" + name + "\\""); }`,
		"windows path":      `robocopy "C:\Data\{season}" "D:\Backup" /MIR`,
		"template":          `{{ header }}\nHello, "{{ user.name }}" \\ today`,
		"json text":         `{"k": "a \"quoted\" term", "n": 42}`,
		"escaped in a note": `the parser rewrites a\u0027b\u0027c joins in the migration script {v2}`,
	} {
		for _, key := range []string{"query", "note", "snippet"} {
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{key: value}), nil), ip)
			if blocked || status != 0 {
				t.Errorf("%s under %s: harmless text refused: status=%d inspection=%s rules=%v decoded=%+v",
					name, key, status, result.Inspection, result.RuleIDs, result.Decoded)
			}
		}
	}
}

// BenchmarkGraphQLRefusedValuesAtBodyLimit measures the lexer pass and the
// envelope over the largest body a request may carry unrefused, whose single
// value the reader refuses and whose literals are all written with an escape.
func BenchmarkGraphQLRefusedValuesAtBodyLimit(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	one := `f(text: "` + graphqlLiteralEscape("value 'x", "braced") + `") { g }`
	// One literal costs len(one) bytes in the document plus one for each
	// quote and backslash it holds, which the JSON encoding doubles.
	perLiteral := len(one) + strings.Count(one, `"`) + strings.Count(one, `\`)
	count := (options.BodyLimit - 4096) / perLiteral
	var document strings.Builder
	document.WriteString(`x { f(text: "`)
	document.WriteString(graphqlLiteralEscape("a' OR 2=2 -- ", "braced"))
	document.WriteString(`") { g }`)
	for range count {
		document.WriteString(one)
	}
	document.WriteString(" } }")
	body := graphqlJSON(b, map[string]any{"query": document.String()})
	if len(body) >= options.BodyLimit {
		b.Fatalf("benchmark body over the limit: %d >= %d", len(body), options.BodyLimit)
	}
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		r := decodeRequest("POST", "/gql", "application/json", body, nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if !blocked || result.Inspection != "literal_limit" {
			b.Fatalf("a body of escaped literals past the envelope must be refused with literal_limit: blocked=%v %s %v", blocked, result.Inspection, result.RuleIDs)
		}
		_ = r.Body.Close()
	}
}
