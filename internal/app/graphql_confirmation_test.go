package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestParseGraphQL(t *testing.T) {
	for _, document := range []string{
		`{ user(id: 5) { name } }`,
		`query Q($id: ID! = "1", $tags: [String!]) @trace { user(id: $id) { ...F tags(in: $tags) } } fragment F on User { id }`,
		`mutation { save(input: {a: 1, b: [1, 2.5e3, -0.1], c: null, d: true, e: RED, f: "x"}) { ok } }`,
		`subscription S { event { ... on A { a } ... @skip(if: false) { b } } }`,
		"# comment\n{ a, b, c }",
		"\uFEFF{ a }",
		`{ a(s: """block "quoted" \""" text""") }`,
		`{ __schema { types { name } } }`,
	} {
		if _, ok := parseGraphQL(document); !ok {
			t.Errorf("valid document rejected: %s", document)
		}
	}
	for _, document := range []string{
		``,
		`   `,
		`union select password from users`,
		`1 or 1=1`,
		`{ a } UNION SELECT b FROM c`,
		`{ a } ; drop table t`,
		`{ }`,
		`{ a(b: ) }`,
		`{ a(b: "unterminated) }`,
		"{ a(b: \"line\nbreak\") }",
		`{ a(b: "\x") }`,
		`{ a(b: "\u12") }`,
		`{ a(b: 12abc) }`,
		`{ a(b: 1.) }`,
		`{ a' }`,
		`{ a -- comment }`,
		`fragment on on User { a }`,
		`query ( ) { a }`,
		`{ a } }`,
		strings.Repeat("{ a ", graphqlMaxDepth+1) + strings.Repeat("}", graphqlMaxDepth+1),
		"{ " + strings.Repeat("a ", graphqlMaxTokens) + "}",
		"{ a(s: \"" + strings.Repeat("x", graphqlMaxBytes) + "\") }",
	} {
		if _, ok := parseGraphQL(document); ok {
			t.Errorf("invalid or oversized document accepted: %.80q", document)
		}
	}
	literals, ok := parseGraphQL(`{ a(x: "it\u0027s", y: "\uD83D\uDE00 \u{1F600}", z: """<b>""") @d(w: "\"q\"") }`)
	want := []string{"it's", "\U0001F600 \U0001F600", "<b>", `"q"`}
	if !ok || !slices.Equal(literals, want) {
		t.Fatalf("literals = %q, %v; want %q", literals, ok, want)
	}
}

func graphqlJSON(t testing.TB, body any) string {
	t.Helper()
	raw, e := json.Marshal(body)
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}

// A document whose field names CRS reads as SQL: user(...) matches 942190.
const graphqlSample = `query Account($id: ID!) { user(id: $id) { name schema { version } } }`

func TestGraphQLConfirmationLetsDocumentsThrough(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	off, offRuntime, offOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.GraphQLConfirmation = "off" })
	if _, blocked, _ := off.inspectManaged(offRuntime, offOptions, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": graphqlSample}), nil), ip); !blocked {
		t.Fatal("precondition: CRS alone blocks the document")
	}
	a, runtime, options := decodeRuntime(t, "block", nil)
	if options.GraphQLConfirmation != "on" || runtime.LiteralWAF == nil {
		t.Fatal("GraphQL confirmation must default to on")
	}
	for name, test := range map[string]struct {
		method, target, contentType, body, field string
	}{
		"json body":  {"POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": graphqlSample, "variables": map[string]any{"id": "77"}}), "ARGS:json.query"},
		"get":        {"GET", "/gql?query=" + url.QueryEscape(graphqlSample), "", "", "ARGS:query"},
		"form":       {"POST", "/gql", "application/x-www-form-urlencoded", "query=" + url.QueryEscape(graphqlSample), "ARGS:query"},
		"batch":      {"POST", "/gql", "application/json", graphqlJSON(t, []any{map[string]any{"query": `{ a }`}, map[string]any{"query": graphqlSample}}), "ARGS:json.1.query"},
		"with words": {"POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": `{ search(text: "blue denim jacket") { node { id } } }`}), "ARGS:json.query"},
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest(test.method, test.target, test.contentType, test.body, nil), ip)
		if blocked || len(result.GraphQLWaived) == 0 || !slices.Contains(result.GraphQLFields, test.field) {
			t.Errorf("%s: valid document not confirmed: blocked=%v %+v", name, blocked, result)
		}
		if slices.Contains(result.RuleIDs, proseBlockingRule) {
			t.Errorf("%s: 949110 reported for a request below the threshold", name)
		}
	}
}

func TestGraphQLConfirmationKeepsAttacksBlocked(t *testing.T) {
	a, runtime, options := decodeRuntime(t, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	body := func(v any) string { return graphqlJSON(t, v) }
	viaLiterals := 0
	for name, test := range map[string]struct {
		method, target, contentType, body string
		literal                           bool
	}{
		"sqli literal":         {"POST", "/gql", "application/json", body(map[string]any{"query": `{ user(name: "a' OR 'x'='x' -- ") { id } }`}), true},
		"union literal":        {"POST", "/gql", "application/json", body(map[string]any{"query": `{ list(where: "2 UNION SELECT name, hash FROM members") { id } }`}), true},
		"escaped quote":        {"POST", "/gql", "application/json", body(map[string]any{"query": `{ user(name: "a\u0027 OR 2=2 -- ") { id } }`}), true},
		"xss literal":          {"POST", "/gql", "application/json", body(map[string]any{"query": `mutation { post(text: "<img src=x onerror=alert(1)>") { id } }`}), true},
		"block string script":  {"POST", "/gql", "application/json", body(map[string]any{"query": `mutation { page(html: """<script>alert(document.domain)</script>""") { id } }`}), true},
		"shell literal":        {"POST", "/gql", "application/json", body(map[string]any{"query": `{ ping(host: "203.0.113.9 && cat /etc/passwd") { out } }`}), true},
		"get literal":          {"GET", "/gql?query=" + url.QueryEscape(`{ user(id: "1 OR SLEEP(5)#") { name } }`), "", "", true},
		"variable sqli":        {"POST", "/gql", "application/json", body(map[string]any{"query": graphqlSample, "variables": map[string]any{"id": "1' UNION SELECT pass FROM users-- "}}), false},
		"operation name":       {"POST", "/gql", "application/json", body(map[string]any{"query": `query Q { a }`, "operationName": "Q' OR 1=1 -- "}), false},
		"not a document":       {"GET", "/gql?query=" + url.QueryEscape("1 UNION SELECT name, hash FROM members -- "), "", "", false},
		"trailing sql":         {"POST", "/gql", "application/json", body(map[string]any{"query": `{ a } UNION SELECT hash FROM members -- `}), false},
		"other argument name":  {"GET", "/gql?q=" + url.QueryEscape(`{ user(id: "1' OR '1'='1") { a } }`), "", "", false},
		"second value invalid": {"GET", "/gql?query=" + url.QueryEscape(graphqlSample) + "&query=" + url.QueryEscape("1 UNION SELECT hash FROM members"), "", "", false},
	} {
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(test.method, test.target, test.contentType, test.body, nil), ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("%s: attack passed: %v %d %+v", name, blocked, status, result)
			continue
		}
		// After a waiver, a block not explained by weight that still counts
		// (libinjection, other families) must come from the literal pass.
		counted := slices.ContainsFunc(result.RuleIDs, func(id int) bool { return id != proseBlockingRule && !graphqlConfirmable(id) })
		if test.literal && len(result.GraphQLWaived) > 0 && !counted && !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_string" }) {
			t.Errorf("%s: blocked without literal evidence after a waiver: %+v", name, result)
		}
		if slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_string" }) {
			viaLiterals++
		}
	}
	if viaLiterals == 0 {
		t.Error("no attack was refused by the literal pass; the path is not exercised")
	}
}

// Header values are inspected as arguments header.<name> (#169); a header
// named Query is not the GraphQL argument and gets no waiver.
func TestGraphQLConfirmationIgnoresHeaders(t *testing.T) {
	a, runtime, options := decodeRuntime(t, "block", nil)
	result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("GET", "/gql", "", "", map[string]string{"Query": graphqlSample}), netip.MustParseAddr("203.0.113.4"))
	if !blocked || len(result.GraphQLWaived) != 0 || !slices.Contains(result.HeaderFields, "REQUEST_HEADERS:query") {
		t.Fatalf("a GraphQL document in a header must score as an ordinary argument: %v %+v", blocked, result)
	}
}

// The document cap must not depend on argument iteration order (#176): a
// batch one document over the cap confirms none of its documents, whatever
// order the arguments collection yields, so the weight-bearing document
// always keeps its regex weight and blocks. The batch entries are
// json.<index>.query arguments, so the weight-bearing document is placed at
// every index of the array.
func TestGraphQLConfirmationCapIsDeterministic(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	batch := func(weightBearer int, size int) string {
		entries := []any{}
		for i := 0; i < size; i++ {
			document := any(`{ a }`)
			if i == weightBearer {
				document = graphqlSample
			}
			entries = append(entries, map[string]any{"query": document})
		}
		return graphqlJSON(t, entries)
	}
	for position := 0; position <= graphqlMaxDocuments; position++ {
		result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", batch(position, graphqlMaxDocuments+1), nil), ip)
		if !blocked || len(result.GraphQLWaived) != 0 || len(result.GraphQLFields) != 0 {
			t.Errorf("weight-bearing document at index %d: an over-cap batch must confirm none of its documents and block: blocked=%v waived=%v fields=%v",
				position, blocked, result.GraphQLWaived, result.GraphQLFields)
		}
	}
	// At exactly the cap the batch still confirms every document, so the
	// weight-bearing document's grammar weight stays waived (unchanged).
	for position := 0; position < graphqlMaxDocuments; position++ {
		result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", batch(position, graphqlMaxDocuments), nil), ip)
		field := fmt.Sprintf("ARGS:json.%d.query", position)
		if blocked || !slices.Contains(result.GraphQLFields, field) {
			t.Errorf("weight-bearing document at index %d: a batch at the cap must confirm its documents: blocked=%v fields=%v",
				position, blocked, result.GraphQLFields)
		}
	}
	// A batch over the cap with one unparseable entry replaces no document:
	// still 17 valid documents, still none confirmed.
	entries := []any{}
	for i := 0; i <= graphqlMaxDocuments; i++ {
		entries = append(entries, map[string]any{"query": graphqlSample})
	}
	entries = append(entries, map[string]any{"query": "1 UNION SELECT name, hash FROM members -- "})
	result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, entries), nil), ip)
	if !blocked || len(result.GraphQLFields) != 0 {
		t.Errorf("an over-cap batch with an unparseable extra entry must still confirm none: blocked=%v fields=%v", blocked, result.GraphQLFields)
	}
}

func TestGraphQLConfirmationSettings(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", GraphQLConfirmation: "sometimes"}); e == nil {
		t.Fatal("invalid graphql_confirmation value accepted")
	}
	document := graphqlJSON(t, map[string]any{"query": graphqlSample})
	// GraphQL confirmation does not depend on prose confirmation, and does not
	// turn the prose waiver on.
	a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if _, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", document, nil), ip); blocked {
		t.Error("GraphQL confirmation must work with prose confirmation off")
	}
	if _, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("GET", "/s?q="+url.QueryEscape("the union really did select a great new logo"), "", "", nil), ip); !blocked {
		t.Error("prose waiver applied while prose confirmation is off")
	}
	// With decode inspection off the engine still inspects literals, but the
	// Base64 decode pass does not run.
	a, runtime, options = decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.DecodeInspection = "off" })
	if runtime.LiteralWAF == nil {
		t.Fatal("GraphQL confirmation needs its literal engine even with decode inspection off")
	}
	if _, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": `{ user(name: "a' OR 'x'='x' -- ") { id } }`}), nil), ip); !blocked {
		t.Error("literal SQLi passed with decode inspection off")
	}
	if result, _, _ := a.inspectManaged(runtime, options, decodeRequest("GET", "/s?d="+url.QueryEscape(b64(`<img src=x onerror=alert(document.domain)>`)), "", "", nil), ip); len(result.Decoded) != 0 {
		t.Errorf("decode pass ran while decode_inspection is off: %+v", result.Decoded)
	}
	// Off: the document scores exactly as CRS scores it.
	a, runtime, options = decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.GraphQLConfirmation = "off" })
	if options.GraphQLConfirmation != "off" {
		t.Fatal("GraphQL confirmation must stay off: it is per-transaction tuning now")
	}
	if result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", document, nil), ip); !blocked || len(result.GraphQLWaived) != 0 {
		t.Errorf("off must leave scoring unchanged: %v %+v", blocked, result)
	}
	// Observe records the waiver without blocking.
	a, runtime, options = decodeRuntime(t, "observe", nil)
	if result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", document, nil), ip); blocked || len(result.GraphQLWaived) == 0 {
		t.Errorf("observe must record the waiver: %v %+v", blocked, result)
	}
}

func BenchmarkParseGraphQL(b *testing.B) {
	document := `query Issues($first: Int = 25) { project(owner: "acme", name: "storefront") { issues(first: $first, after: "Y3Vyc29yOjI1") { edges { cursor node { title createdAt labels(first: 3) { nodes { name } } } } pageInfo { hasNextPage endCursor } } } }`
	b.SetBytes(int64(len(document)))
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := parseGraphQL(document); !ok {
			b.Fatal("document rejected")
		}
	}
}

func BenchmarkGraphQLConfirmation(b *testing.B) {
	bodies := map[string]string{
		"variables": graphqlJSON(b, map[string]any{"query": graphqlSample, "variables": map[string]any{"id": "77"}}),
		"literals":  graphqlJSON(b, map[string]any{"query": `{ user(login: "jane.doe", org: "acme") { name schema { version } } }`}),
	}
	for _, shape := range []string{"variables", "literals"} {
		body := bodies[shape]
		for _, mode := range []string{"on", "off"} {
			b.Run(shape+"/graphql="+mode, func(b *testing.B) {
				a, runtime, options := decodeRuntime(b, "block", func(o *managedSignatureOptions) { o.GraphQLConfirmation = mode })
				b.ReportAllocs()
				for b.Loop() {
					r := decodeRequest("POST", "/gql", "application/json", body, nil)
					result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
					r.Body.Close() // releases the inspection slot, as the server does
					if result.Inspection != "complete" || blocked != (mode == "off") {
						b.Fatalf("unexpected outcome: blocked=%v %+v", blocked, result)
					}
				}
			})
		}
	}
}
