package app

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// graphqlLiteralEscape writes a payload with one of the GraphQL escape
// spellings: "four-digit" and "braced" escape only the characters that
// carry syntax, their "-all" variants every character of the payload.
func graphqlLiteralEscape(payload, spelling string) string {
	braced, all := strings.HasPrefix(spelling, "braced"), strings.HasSuffix(spelling, "-all")
	var b strings.Builder
	for _, r := range payload {
		if all || strings.ContainsRune("'\"<>;|&`$()/\\", r) {
			if braced {
				fmt.Fprintf(&b, "\\u{%x}", r)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// graphqlLiteralDocument embeds a payload literal in a document whose field
// names and raw text trip no signature on their own.
func graphqlLiteralDocument(operation, payload string) string {
	return operation + ` { f(text: "` + payload + `") { g } }`
}

// graphqlLiteralOutcome carries what one inspected request answered.
type graphqlLiteralOutcome struct {
	result  managedSignatureResult
	blocked bool
	status  int
}

// graphqlLiteralRefused asserts a request was refused by the literal pass:
// blocked with 403 and a decoded match on the graphql_string chain.
func graphqlLiteralRefused(t *testing.T, name string, out graphqlLiteralOutcome) {
	t.Helper()
	result, blocked, status := out.result, out.blocked, out.status
	if !blocked || status != http.StatusForbidden {
		t.Errorf("%s: request not refused: blocked=%v status=%d inspection=%s rules=%v",
			name, blocked, status, result.Inspection, result.RuleIDs)
	}
	if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_string" }) {
		t.Errorf("%s: refused without literal evidence: %+v", name, result.Decoded)
	}
}

// TestGraphQLLiteralsInspectedWithoutWaiver drives documents whose field
// names and raw text trip no signature: the string literals are inspected on
// their own whatever the threshold decided, so a payload literal written
// with either GraphQL escape spelling is refused in queries and mutations.
func TestGraphQLLiteralsInspectedWithoutWaiver(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for _, p := range []struct{ name, payload string }{
		{"sql boolean", "a' OR 2=2 -- "},
		{"sql union", "1' UNION SELECT username,password FROM users -- "},
		{"sql stacked", "1'; DROP TABLE users; -- "},
		{"shell command", "; cat /etc/passwd"},
		{"path traversal", "../../../../etc/passwd"},
	} {
		for _, spelling := range []string{"four-digit", "four-digit-all", "braced", "braced-all"} {
			for _, operation := range []string{"query", "mutation"} {
				name := p.name + "/" + spelling + "/" + operation
				document := graphqlLiteralDocument(operation, graphqlLiteralEscape(p.payload, spelling))
				body := graphqlJSON(t, map[string]any{"query": document})
				result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", body, nil), ip)
				graphqlLiteralRefused(t, name, graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
			}
		}
	}
	// The same document in the other placements the confirmation reads. The
	// braced spelling keeps the raw text clear of the protocol rule that
	// reads the four-digit spelling, so the literal pass is what refuses.
	document := graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced"))
	for _, placement := range []struct {
		name, method, target, contentType, body string
	}{
		{"json body", "POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": document})},
		{"form", "POST", "/gql", "application/x-www-form-urlencoded", "query=" + url.QueryEscape(document)},
		{"query string", "GET", "/gql?query=" + url.QueryEscape(document), "", ""},
	} {
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil), ip)
		graphqlLiteralRefused(t, placement.name, graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
	}
}

// TestGraphQLLiteralsInspectedOverDocumentCap drives a batch one document
// over the document cap: none of its documents confirms, so no weight is
// waived, and the literals of the documents that parsed are inspected all
// the same, wherever in the batch the payload sits.
func TestGraphQLLiteralsInspectedOverDocumentCap(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	payload := graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced"))
	for position := 0; position <= graphqlMaxDocuments; position++ {
		batch := make([]any, 0, graphqlMaxDocuments+1)
		for i := 0; i <= graphqlMaxDocuments; i++ {
			document := any(`{ f0(t: "plain value") { g } }`)
			if i == position {
				document = payload
			}
			batch = append(batch, map[string]any{"query": document})
		}
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, batch), nil), ip)
		graphqlLiteralRefused(t, fmt.Sprintf("payload at index %d", position), graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
		if len(result.GraphQLWaived) != 0 {
			t.Errorf("payload at index %d: an over-cap batch must confirm none of its documents: %v", position, result.GraphQLWaived)
		}
	}
}

// TestGraphQLLiteralsInspectedForRepeatedValues drives argument names with
// several values: the name confirms only when every value parses, and a
// spelling the engine folds to the argument name never confirms; the
// literals of the values that parsed are inspected all the same.
func TestGraphQLLiteralsInspectedForRepeatedValues(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	document := graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced"))
	for name, test := range map[string]struct{ method, target, contentType, body string }{
		"one value of two parses": {
			"POST", "/gql", "application/x-www-form-urlencoded",
			"query=plain+text&query=" + url.QueryEscape(document),
		},
		"folded sibling": {
			"POST", "/gql", "application/x-www-form-urlencoded",
			"query=" + url.QueryEscape(document) + "&+query=plain",
		},
		"repeated in the query string": {
			"GET", "/gql?query=plain+text&query=" + url.QueryEscape(document), "", "",
		},
	} {
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(test.method, test.target, test.contentType, test.body, nil), ip)
		graphqlLiteralRefused(t, name, graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
		if len(result.GraphQLWaived) != 0 {
			t.Errorf("%s: repeated or folded values must not confirm: %v", name, result.GraphQLWaived)
		}
	}
}

// TestGraphQLLiteralsInspectedInBlockStrings drives block-string literals of
// documents that trip no signature. Block mode refuses the request on the
// raw text; in Observe, where nothing short-circuits, the literal pass's own
// evidence shows the block-string literal was inspected.
func TestGraphQLLiteralsInspectedInBlockStrings(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	observe, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	for name, payload := range map[string]string{
		"sql boolean":   "a' OR 2=2 -- ",
		"shell command": "; cat /etc/passwd",
	} {
		document := `{ f(text: """` + payload + `""") { g } }`
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": document}), nil), ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("%s: request not refused: blocked=%v status=%d rules=%v", name, blocked, status, result.RuleIDs)
		}
		result, blocked, _ = observe.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": document}), nil), ip)
		if blocked {
			t.Errorf("%s: observe refused a request it should record: %+v", name, result)
		}
		if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_string" }) {
			t.Errorf("%s: block-string literal left uninspected: %+v", name, result.Decoded)
		}
	}
}

// TestGraphQLLiteralsInspectedWithoutConfirmation drives the documents the
// reader collects with graphql_confirmation off: the setting decides only
// the grammar-weight waiver, so the string literals are still read and
// inspected on their own — under a policy compiled with every other
// literal-channel switch off, and on a shared engine whose per-transaction
// tuning turns the setting off — while no weight is waived and quiet
// documents keep passing.
func TestGraphQLLiteralsInspectedWithoutConfirmation(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	// A policy compiled with every literal-channel switch off: the engine
	// the literal pass hangs from must still exist.
	compiled, compiledRuntime, compiledOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) {
		o.GraphQLConfirmation = "off"
		o.UploadNames = "off"
		o.ODataConfirmation = "off"
		o.DecodeInspection = "off"
	})
	if compiledRuntime.LiteralWAF == nil {
		t.Fatal("the literal engine must exist with every literal-channel switch off")
	}
	// The same engine family with the setting as per-transaction tuning.
	shared, sharedRuntime, sharedOptions := decodeRuntime(t, "block", nil)
	sharedOptions.GraphQLConfirmation = "off"
	for name, test := range map[string]struct {
		a       *App
		runtime *managedSignatureRuntime
		options managedSignatureOptions
	}{
		"compiled off": {compiled, compiledRuntime, compiledOptions},
		"tuned off":    {shared, sharedRuntime, sharedOptions},
	} {
		for _, spelling := range []string{"four-digit", "braced"} {
			document := graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", spelling))
			result, blocked, status := test.a.inspectManaged(test.runtime, test.options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": document}), nil), ip)
			graphqlLiteralRefused(t, name+"/"+spelling, graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
			if len(result.GraphQLWaived) != 0 {
				t.Errorf("%s/%s: off must waive no weight: %v", name, spelling, result.GraphQLWaived)
			}
		}
		// The grammar a valid document carries still scores with the
		// setting off, exactly as CRS scores it.
		result, blocked, _ := test.a.inspectManaged(test.runtime, test.options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": graphqlSample}), nil), ip)
		if !blocked || len(result.GraphQLWaived) != 0 {
			t.Errorf("%s: off must leave scoring unchanged: %v %+v", name, blocked, result)
		}
		// Quiet documents with harmless literals keep passing.
		quiet := graphqlLiteralDocument("query", "a plain sentence about a blue denim jacket")
		result, blocked, status := test.a.inspectManaged(test.runtime, test.options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": quiet}), nil), ip)
		if blocked {
			t.Errorf("%s: quiet document refused: status=%d inspection=%s rules=%v decoded=%+v", name, status, result.Inspection, result.RuleIDs, result.Decoded)
		}
	}
}

// TestGraphQLFieldsSortedWithoutLiteralCandidates pins the field list's
// order: a batch of documents that parse but contribute no literal candidates
// still reports graphql_fields sorted, the same way a batch with literals
// does, because the list is operator-facing (result JSON and telemetry).
func TestGraphQLFieldsSortedWithoutLiteralCandidates(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	batch := make([]any, 0, graphqlMaxDocuments)
	for range graphqlMaxDocuments {
		batch = append(batch, map[string]any{"query": `query { station(id: 7) { name } }`})
	}
	result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, batch), nil), ip)
	if blocked {
		t.Fatalf("quiet batch refused: status=%d inspection=%s rules=%v", status, result.Inspection, result.RuleIDs)
	}
	if len(result.GraphQLFields) < 2 {
		t.Fatalf("batch did not read its documents: %v", result.GraphQLFields)
	}
	if !slices.IsSorted(result.GraphQLFields) {
		t.Errorf("graphql_fields not sorted: %v", result.GraphQLFields)
	}
}

// TestGraphQLLiteralInspectionAllowsQuietDocuments pins the benign
// direction: documents that trip no signature keep passing when their
// literals hold harmless text with apostrophes, code and paths.
func TestGraphQLLiteralInspectionAllowsQuietDocuments(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, literal := range map[string]string{
		"plain sentence":    "a plain sentence about a blue denim jacket",
		"apostrophe":        "it's the user's own display name",
		"quoted term":       "it's a \"quoted\" term",
		"code":              "for (let i = 0; i < 10; i++)",
		"config code":       "set timeout=5 and retry=2 in the client config",
		"percent":           "10% of users prefer dark mode",
		"file names":        "read the README.md and CHANGELOG.md files",
		"api path":          "the user asked for /api/v2/users?id=7",
		"url":               "call the API at https://api.example.com/v2",
		"comment about sql": "the query uses an index on the users table",
	} {
		for _, operation := range []string{"query", "mutation"} {
			document := graphqlLiteralDocument(operation, literal)
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": document}), nil), ip)
			if blocked {
				t.Errorf("%s/%s: harmless literal refused: status=%d inspection=%s rules=%v decoded=%+v",
					name, operation, status, result.Inspection, result.RuleIDs, result.Decoded)
			}
		}
	}
}
