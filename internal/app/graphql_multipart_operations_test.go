package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// graphqlOperationsBody builds a multipart GraphQL upload body: the operations
// field carries the request's operations object as JSON text, beside whatever
// further parts the request names.
func graphqlOperationsBody(parts ...[2]string) string {
	var body strings.Builder
	for _, part := range parts {
		fmt.Fprintf(&body, "--b886\r\nContent-Disposition: form-data; name=%q\r\n\r\n%s\r\n", part[0], part[1])
	}
	body.WriteString("--b886--\r\n")
	return body.String()
}

// graphqlOperationsOutcome carries what one inspected request answered.
type graphqlOperationsOutcome struct {
	result  managedSignatureResult
	blocked bool
	status  int
}

// graphqlOperationsRefused asserts a request was refused by the literal pass
// over the operations field: blocked with 403, literal evidence on the
// graphql_operations chain, the field named in graphql_fields, and nothing
// confirmed.
func graphqlOperationsRefused(t *testing.T, name string, out graphqlOperationsOutcome) {
	t.Helper()
	result, blocked, status := out.result, out.blocked, out.status
	if !blocked || status != http.StatusForbidden {
		t.Errorf("%s: request not refused: blocked=%v status=%d inspection=%s rules=%v",
			name, blocked, status, result.Inspection, result.RuleIDs)
	}
	if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_operations" }) {
		t.Errorf("%s: refused without operations-field evidence: %+v", name, result.Decoded)
	}
	if !slices.Contains(result.GraphQLFields, "ARGS:operations") {
		t.Errorf("%s: operations field not named in graphql_fields: %v", name, result.GraphQLFields)
	}
	if len(result.GraphQLWaived) != 0 {
		t.Errorf("%s: an operations value must confirm nothing: %v", name, result.GraphQLWaived)
	}
}

// TestGraphQLOperationsFieldLiteralsInspected drives the operations field of
// multipart GraphQL uploads: the string literals of the document its query
// member carries are inspected on their own, whatever escape spelling writes
// them, in the single-object and batched array forms and in every placement
// the field can arrive in.
func TestGraphQLOperationsFieldLiteralsInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	// The quiet payload's escaped raw text trips no rule on its own, so the
	// refusal can only come from the literal pass; the other payloads are
	// refused whatever path refuses them.
	document := graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced"))
	single := graphqlOperationsBody(
		[2]string{"operations", graphqlJSON(t, map[string]any{"query": document})},
		[2]string{"map", "{}"},
	)
	batched := graphqlOperationsBody(
		[2]string{"operations", graphqlJSON(t, []any{map[string]any{"query": document}, map[string]any{"query": document}})},
		[2]string{"map", "{}"},
	)
	urlencoded := "operations=" + url.QueryEscape(graphqlJSON(t, map[string]any{"query": document})) + "&map=%7B%7D"
	for _, placement := range []struct {
		name, method, target, contentType, body string
	}{
		{"multipart", "POST", "/gql", "multipart/form-data; boundary=b886", single},
		{"multipart batch", "POST", "/gql", "multipart/form-data; boundary=b886", batched},
		{"urlencoded form", "POST", "/gql", "application/x-www-form-urlencoded", urlencoded},
		{"query string", "GET", "/gql?operations=" + url.QueryEscape(graphqlJSON(t, map[string]any{"query": document})), "", ""},
	} {
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil), ip)
		graphqlOperationsRefused(t, placement.name, graphqlOperationsOutcome{result: result, blocked: blocked, status: status})
	}
	// The other escape spelling, and payloads whose raw text already trips
	// rules: refused on every placement, whatever path refuses them.
	for _, payload := range []string{"a' OR 2=2 -- ", "1' UNION SELECT username,password FROM users -- ", "1'; DROP TABLE users; -- ", "; cat /etc/passwd"} {
		for _, spelling := range []string{"four-digit", "braced"} {
			document := graphqlLiteralDocument("query", graphqlLiteralEscape(payload, spelling))
			body := graphqlOperationsBody(
				[2]string{"operations", graphqlJSON(t, map[string]any{"query": document})},
				[2]string{"map", "{}"},
			)
			for _, placement := range []struct {
				name, method, target, contentType, body string
			}{
				{"multipart", "POST", "/gql", "multipart/form-data; boundary=b886", body},
				{"query string", "GET", "/gql?operations=" + url.QueryEscape(graphqlJSON(t, map[string]any{"query": document})), "", ""},
			} {
				name := spelling + "/" + payload[:9] + "/" + placement.name
				_, blocked, status := a.inspectManaged(runtime, options, decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil), ip)
				if !blocked || status != http.StatusForbidden {
					t.Errorf("%s: request not refused: blocked=%v status=%d", name, blocked, status)
				}
			}
		}
	}
}

// TestGraphQLOperationsFieldVariablesInspected drives the text values of the
// variables member: Block refuses on the raw text where a rule reads it, and
// in Observe, where nothing short-circuits, the literal pass's own evidence
// shows the unwrapped values were inspected.
func TestGraphQLOperationsFieldVariablesInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	observe, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	document := `query Search($term: String!) { search(term: $term) { id } }`
	operations := graphqlJSON(t, map[string]any{"query": document, "variables": map[string]any{"term": "a' OR 2=2 -- "}})
	nested := graphqlJSON(t, map[string]any{"query": document, "variables": map[string]any{"filters": map[string]any{"term": []string{"plain value", "a' OR 2=2 -- "}}}})
	for name, value := range map[string]string{"plain": operations, "nested": nested} {
		body := graphqlOperationsBody(
			[2]string{"operations", value},
			[2]string{"map", "{}"},
		)
		result, blocked, _ := observe.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
		if blocked {
			t.Errorf("%s: observe refused a request it should record: %+v", name, result)
		}
		if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_operations" }) {
			t.Errorf("%s: variables text value left uninspected: %+v", name, result.Decoded)
		}
		if !slices.Contains(result.GraphQLFields, "ARGS:operations") {
			t.Errorf("%s: operations field not named in graphql_fields: %v", name, result.GraphQLFields)
		}
	}
}

// TestGraphQLOperationsFieldRepeatedMembersInspected drives the operations
// field with objects that write a member name more than once: the literals
// of every query member's document are inspected, whatever position the
// member sits in, in every placement the field can arrive in.
func TestGraphQLOperationsFieldRepeatedMembersInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	// The quiet payload's escaped raw text trips no rule on its own, so the
	// refusal can only come from the literal pass.
	quiet, err := json.Marshal(graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced")))
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := json.Marshal(`query { station(name: "North Observatory") { id } }`)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"payload before an ordinary member":   `{"query": ` + string(quiet) + `, "query": ` + string(ordinary) + `}`,
		"payload between ordinary members":    `{"query": ` + string(ordinary) + `, "query": ` + string(quiet) + `, "query": ` + string(ordinary) + `}`,
		"payload before an unparsable member": `{"query": ` + string(quiet) + `, "query": "not a document"}`,
		"batched object with repeated member": `[{"query": ` + string(ordinary) + `}, {"query": ` + string(quiet) + `, "query": ` + string(ordinary) + `}]`,
	} {
		body := graphqlOperationsBody(
			[2]string{"operations", value},
			[2]string{"map", "{}"},
		)
		for _, placement := range []struct {
			name, method, target, contentType, body string
		}{
			{"multipart", "POST", "/gql", "multipart/form-data; boundary=b886", body},
			{"urlencoded form", "POST", "/gql", "application/x-www-form-urlencoded", "operations=" + url.QueryEscape(value) + "&map=%7B%7D"},
			{"query string", "GET", "/gql?operations=" + url.QueryEscape(value), "", ""},
		} {
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil), ip)
			graphqlOperationsRefused(t, name+"/"+placement.name, graphqlOperationsOutcome{result: result, blocked: blocked, status: status})
		}
	}
}

// TestGraphQLOperationsFieldNestedArraysInspected drives the operations
// field with array elements that are themselves arrays: the literals of
// every query member the value's operations objects carry are inspected,
// whatever array depth the object sits at, in every placement the field
// can arrive in.
func TestGraphQLOperationsFieldNestedArraysInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	// The quiet payload's escaped raw text trips no rule on its own, so the
	// refusal can only come from the literal pass.
	quiet, err := json.Marshal(graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced")))
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := json.Marshal(`query { station(name: "North Observatory") { id } }`)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"object inside one nested array":      `[[{"query": ` + string(quiet) + `}]]`,
		"object beside a plain element":       `[7, [[{"query": ` + string(quiet) + `}]]]`,
		"object deeper in nested arrays":      `[[[{"query": ` + string(quiet) + `}]]]`,
		"nested object after an ordinary one": `[[{"query": ` + string(ordinary) + `}], [{"query": ` + string(quiet) + `}]]`,
		"nested object with repeated members": `[[{"query": ` + string(quiet) + `, "query": ` + string(ordinary) + `}]]`,
	} {
		body := graphqlOperationsBody(
			[2]string{"operations", value},
			[2]string{"map", "{}"},
		)
		for _, placement := range []struct {
			name, method, target, contentType, body string
		}{
			{"multipart", "POST", "/gql", "multipart/form-data; boundary=b886", body},
			{"urlencoded form", "POST", "/gql", "application/x-www-form-urlencoded", "operations=" + url.QueryEscape(value) + "&map=%7B%7D"},
			{"query string", "GET", "/gql?operations=" + url.QueryEscape(value), "", ""},
		} {
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil), ip)
			graphqlOperationsRefused(t, name+"/"+placement.name, graphqlOperationsOutcome{result: result, blocked: blocked, status: status})
		}
	}
}

// TestGraphQLOperationsFieldNestedMembersInspected drives the operations
// field with operations objects nested inside the member values of other
// operations objects: the literals of every query member the value's
// operations objects carry are inspected, whatever container depth the
// object sits at, in every placement the field can arrive in.
func TestGraphQLOperationsFieldNestedMembersInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	// The quiet payload's escaped raw text trips no rule on its own, so the
	// refusal can only come from the literal pass.
	quiet, err := json.Marshal(graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced")))
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := json.Marshal(`query { station(name: "North Observatory") { id } }`)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"object inside one member value":      `{"extensions": {"query": ` + string(quiet) + `}}`,
		"object beside an ordinary member":    `{"query": ` + string(ordinary) + `, "extensions": {"query": ` + string(quiet) + `}}`,
		"array inside a member value":         `{"batch": [{"query": ` + string(quiet) + `}]}`,
		"nested array inside a member value":  `{"batch": [[{"query": ` + string(quiet) + `}]]}`,
		"object deeper in member values":      `{"a": {"b": {"query": ` + string(quiet) + `}}}`,
		"object beside a plain member value":  `{"count": 7, "ops": {"query": ` + string(quiet) + `}}`,
		"nested object with repeated members": `{"ops": {"query": ` + string(quiet) + `, "query": ` + string(ordinary) + `}}`,
		"nested object after an ordinary one": `[{"query": ` + string(ordinary) + `}, {"ops": {"query": ` + string(quiet) + `}}]`,
	} {
		body := graphqlOperationsBody(
			[2]string{"operations", value},
			[2]string{"map", "{}"},
		)
		for _, placement := range []struct {
			name, method, target, contentType, body string
		}{
			{"multipart", "POST", "/gql", "multipart/form-data; boundary=b886", body},
			{"urlencoded form", "POST", "/gql", "application/x-www-form-urlencoded", "operations=" + url.QueryEscape(value) + "&map=%7B%7D"},
			{"query string", "GET", "/gql?operations=" + url.QueryEscape(value), "", ""},
		} {
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil), ip)
			graphqlOperationsRefused(t, name+"/"+placement.name, graphqlOperationsOutcome{result: result, blocked: blocked, status: status})
		}
	}
}

// TestGraphQLOperationsFieldNestedMemberVariablesInspected drives the text
// values of variables members of operations objects nested inside the
// member values of other operations objects: in Observe, where nothing
// short-circuits, the literal pass's own evidence shows the unwrapped
// values were inspected.
func TestGraphQLOperationsFieldNestedMemberVariablesInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	observe, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	document := `query Search($term: String!) { search(term: $term) { id } }`
	for name, value := range map[string]string{
		"variables inside a member value":   `{"query": "` + document + `", "extensions": {"variables": {"term": "a' OR 2=2 -- "}}}`,
		"variables beside a nested query":   `{"ops": {"query": "` + document + `", "variables": {"term": "a' OR 2=2 -- "}}}`,
		"variables deeper in member values": `{"a": {"b": {"variables": {"term": "a' OR 2=2 -- "}}}}`,
	} {
		body := graphqlOperationsBody(
			[2]string{"operations", value},
			[2]string{"map", "{}"},
		)
		result, blocked, _ := observe.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
		if blocked {
			t.Errorf("%s: observe refused a request it should record: %+v", name, result)
		}
		if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_operations" }) {
			t.Errorf("%s: variables text value left uninspected: %+v", name, result.Decoded)
		}
		if !slices.Contains(result.GraphQLFields, "ARGS:operations") {
			t.Errorf("%s: operations field not named in graphql_fields: %v", name, result.GraphQLFields)
		}
	}
}

// TestGraphQLOperationsFieldReadMemberValueNestingInspected drives the
// operations field with operations objects nested inside the value a query
// or variables member carries: the literals of every query member those
// objects hold are inspected, whatever container depth the object sits at,
// in every placement the field can arrive in.
func TestGraphQLOperationsFieldReadMemberValueNestingInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	// The quiet payload's escaped raw text trips no rule on its own, so the
	// refusal can only come from the literal pass.
	quiet, err := json.Marshal(graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced")))
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := json.Marshal(`query { station(name: "North Observatory") { id } }`)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"object inside a query member value":      `{"query": {"query": ` + string(quiet) + `}}`,
		"object inside a query member of a batch": `{"batch": [{"query": {"query": ` + string(quiet) + `}}]}`,
		"object inside a variables member value":  `{"variables": {"query": ` + string(quiet) + `}}`,
		"variables member inside a member value":  `{"ops": {"variables": {"query": ` + string(quiet) + `}}}`,
		"object deeper in a query member value":   `{"query": {"a": {"query": ` + string(quiet) + `}}}`,
		"object inside nested variables members":  `{"variables": {"variables": {"query": ` + string(quiet) + `}}}`,
		"variables inside a query member value":   `{"query": {"variables": {"query": ` + string(quiet) + `}}}`,
		"repeated query members inside a value":   `{"query": {"query": ` + string(ordinary) + `, "query": ` + string(quiet) + `}}`,
		"object beside an ordinary member of one": `{"query": {"query": ` + string(quiet) + `, "extensions": {}}}`,
	} {
		body := graphqlOperationsBody(
			[2]string{"operations", value},
			[2]string{"map", "{}"},
		)
		for _, placement := range []struct {
			name, method, target, contentType, body string
		}{
			{"multipart", "POST", "/gql", "multipart/form-data; boundary=b886", body},
			{"urlencoded form", "POST", "/gql", "application/x-www-form-urlencoded", "operations=" + url.QueryEscape(value) + "&map=%7B%7D"},
			{"query string", "GET", "/gql?operations=" + url.QueryEscape(value), "", ""},
		} {
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil), ip)
			graphqlOperationsRefused(t, name+"/"+placement.name, graphqlOperationsOutcome{result: result, blocked: blocked, status: status})
		}
	}
}

// TestGraphQLOperationsFieldReadMemberValueNestingEvidence drives the same
// nesting shapes in Observe, where nothing short-circuits: the literal
// pass's own evidence shows the documents of the nested query members were
// inspected.
func TestGraphQLOperationsFieldReadMemberValueNestingEvidence(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	observe, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	quiet, err := json.Marshal(graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced")))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"object inside a query member value":     `{"query": {"query": ` + string(quiet) + `}}`,
		"object inside a variables member value": `{"variables": {"query": ` + string(quiet) + `}}`,
	} {
		body := graphqlOperationsBody(
			[2]string{"operations", value},
			[2]string{"map", "{}"},
		)
		result, blocked, _ := observe.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
		if blocked {
			t.Errorf("%s: observe refused a request it should record: %+v", name, result)
		}
		if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_operations" }) {
			t.Errorf("%s: nested query member left uninspected: %+v", name, result.Decoded)
		}
		if !slices.Contains(result.GraphQLFields, "ARGS:operations") {
			t.Errorf("%s: operations field not named in graphql_fields: %v", name, result.GraphQLFields)
		}
	}
}

// TestGraphQLOperationsFieldRepeatedVariablesInspected drives the text
// values of variables members an operations object writes more than once,
// and of variables objects that repeat a member name: in Observe, where
// nothing short-circuits, the literal pass's own evidence shows every one
// of the values was inspected.
func TestGraphQLOperationsFieldRepeatedVariablesInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	observe, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	document := `query Search($term: String!) { search(term: $term) { id } }`
	for name, value := range map[string]string{
		"repeated variables member":      `{"query": "` + document + `", "variables": {"term": "a' OR 2=2 -- "}, "variables": {}}`,
		"repeated name inside variables": `{"query": "` + document + `", "variables": {"term": "plain value", "term": "a' OR 2=2 -- "}}`,
	} {
		body := graphqlOperationsBody(
			[2]string{"operations", value},
			[2]string{"map", "{}"},
		)
		result, blocked, _ := observe.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
		if blocked {
			t.Errorf("%s: observe refused a request it should record: %+v", name, result)
		}
		if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_operations" }) {
			t.Errorf("%s: variables text value left uninspected: %+v", name, result.Decoded)
		}
		if !slices.Contains(result.GraphQLFields, "ARGS:operations") {
			t.Errorf("%s: operations field not named in graphql_fields: %v", name, result.GraphQLFields)
		}
	}
}

// TestGraphQLOperationsFieldLiteralInspectionAllowsOrdinaryUploads pins the
// benign direction: ordinary multipart GraphQL uploads — a file mutation with
// its map, a search with variables, a benign string literal in the query
// member — keep passing, and values that are not operations objects leave the
// field unread.
func TestGraphQLOperationsFieldLiteralInspectionAllowsOrdinaryUploads(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, test := range map[string]struct {
		operations string
		extra      [][2]string
		fields     bool
	}{
		"file upload": {
			graphqlJSON(t, map[string]any{"query": "mutation ($file: Upload!) { singleUpload(file: $file) { id name } }", "variables": map[string]any{"file": nil}}),
			[][2]string{{"map", `{"0":["variables.file"]}`}, {"0", "Quarterly station report, northern site.\n"}},
			true,
		},
		"search variables": {
			graphqlJSON(t, map[string]any{"query": "query Search($term: String!) { search(term: $term) { id title } }", "variables": map[string]any{"term": "Gardener and amateur astronomer in the north."}}),
			[][2]string{{"map", "{}"}},
			true,
		},
		"benign literal": {
			graphqlJSON(t, map[string]any{"query": `query { station(name: "North Observatory") { id } }`}),
			[][2]string{{"map", "{}"}},
			true,
		},
		"apostrophe in variables": {
			graphqlJSON(t, map[string]any{"query": document0(), "variables": map[string]any{"term": "it's the user's own display name"}}),
			[][2]string{{"map", "{}"}},
			true,
		},
		"repeated query members": {
			`{"query": "query { station(name: \"North Observatory\") { id } }", "query": "query { station(name: \"South Station\") { id } }"}`,
			[][2]string{{"map", "{}"}},
			true,
		},
		"repeated variables members": {
			`{"query": "query Search($term: String!) { search(term: $term) { id } }", "variables": {"term": "Gardener and amateur astronomer in the north."}, "variables": {}}`,
			[][2]string{{"map", "{}"}},
			true,
		},
		"nested array upload": {
			graphqlJSON(t, []any{[]any{map[string]any{"query": `query { station(name: "North Observatory") { id } }`}}}),
			[][2]string{{"map", "{}"}},
			true,
		},
		"nested member value upload": {
			graphqlJSON(t, map[string]any{"query": `query { station(name: "North Observatory") { id } }`, "extensions": map[string]any{"persistedQuery": map[string]any{"version": 1, "sha256Hash": "5f6a9b"}}}),
			[][2]string{{"map", "{}"}},
			true,
		},
		"object nested in a member value": {
			graphqlJSON(t, map[string]any{"extensions": map[string]any{"query": `query { station(name: "North Observatory") { id } }`}}),
			[][2]string{{"map", "{}"}},
			true,
		},
		"document nested in a query member value": {
			`{"query": {"query": "query { station(name: \"North Observatory\") { id } }"}}`,
			[][2]string{{"map", "{}"}},
			true,
		},
		"document nested in a variables member value": {
			`{"query": "query Search($term: String!) { search(term: $term) { id } }", "variables": {"persisted": {"query": "query { station(name: \"North Observatory\") { id } }"}}}`,
			[][2]string{{"map", "{}"}},
			true,
		},
		"not json":               {`plain text`, [][2]string{{"map", "{}"}}, false},
		"json without an object": {`[1, 2, 3]`, [][2]string{{"map", "{}"}}, false},
		"query is not a string":  {`{"query": 7}`, [][2]string{{"map", "{}"}}, false},
		"query does not parse":   {`{"query": "not a document"}`, [][2]string{{"map", "{}"}}, false},
	} {
		parts := append([][2]string{{"operations", test.operations}}, test.extra...)
		body := graphqlOperationsBody(parts...)
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
		if blocked {
			t.Errorf("%s: ordinary upload refused: status=%d inspection=%s rules=%v decoded=%+v",
				name, status, result.Inspection, result.RuleIDs, result.Decoded)
		}
		if slices.Contains(result.GraphQLFields, "ARGS:operations") != test.fields {
			t.Errorf("%s: graphql_fields = %v, operations present: %v", name, result.GraphQLFields, test.fields)
		}
	}
}

// document0 returns a quiet search document for the benign table.
func document0() string { return `query Search($term: String!) { search(term: $term) { id } }` }

// TestGraphQLOperationsFieldEnvelopeBounded proves the envelope bound for the
// operations field: a batched upload whose literals would need more batches
// than the hard bound allows is refused in Block and recorded in Observe.
func TestGraphQLOperationsFieldEnvelopeBounded(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	// 17 operations objects with one literal each against an argument limit
	// of 1 need 17 envelope batches, above the hard bound.
	batch := make([]any, 0, literalEnvelopeBatches+1)
	for range literalEnvelopeBatches + 1 {
		batch = append(batch, map[string]any{"query": graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced"))})
	}
	body := graphqlOperationsBody([2]string{"operations", graphqlJSON(t, batch)})
	for name, mode := range map[string]string{"block": "block", "observe": "observe"} {
		a, runtime, options := decodeRuntime(t, mode, func(o *managedSignatureOptions) { o.ArgumentLimit = 1 })
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
		if mode == "block" {
			if !blocked || status != http.StatusForbidden {
				t.Errorf("%s: above-bound batch not refused: blocked=%v status=%d", name, blocked, status)
			}
		} else if blocked {
			t.Errorf("%s: observe refused a request it should record: %d", name, status)
		}
		if result.Inspection != "literal_limit" {
			t.Errorf("%s: inspection marker = %q, want literal_limit", name, result.Inspection)
		}
	}
}

// TestGraphQLOperationsFieldValueBound pins the per-value byte bound: a
// variables text value over the per-document bound stays with the raw pass
// and the field keeps passing when its content is ordinary text.
func TestGraphQLOperationsFieldValueBound(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	operations := graphqlJSON(t, map[string]any{
		"query":     "query Search($term: String!) { search(term: $term) { id } }",
		"variables": map[string]any{"term": strings.Repeat("a", graphqlMaxBytes+1)},
	})
	body := graphqlOperationsBody([2]string{"operations", operations}, [2]string{"map", "{}"})
	result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
	if blocked {
		t.Errorf("over-bound text value refused: status=%d inspection=%s rules=%v", status, result.Inspection, result.RuleIDs)
	}
	if slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "graphql_operations" }) {
		t.Errorf("over-bound text value inspected: %+v", result.Decoded)
	}
}

// TestGraphQLOperationsFieldNestedArrayReadOnce pins the work bound of the
// walk over an operations array: the value's text is read once, at every
// array nesting depth, so an object nested close to the JSON decoder's own
// nesting bound reads within a bound its size alone explains — a ceiling on
// the work (allocated bytes) and a deadline far above the one-pass read,
// with the padding literal still inspected so the walk cannot pass by
// skipping its work.
func TestGraphQLOperationsFieldNestedArrayReadOnce(t *testing.T) {
	const depth = 9900 // nesting under the JSON decoder's own bound
	padding := strings.Repeat("a", graphqlMaxBytes-1000)
	value := strings.Repeat(`[`, depth) + `{"query": "query { f(text: \"` + padding + `\") { g } }"}` + strings.Repeat(`]`, depth)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	read := map[string]bool{}
	candidates := appendOperationsValue(nil, read, "operations", value)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if len(candidates) != 1 || candidates[0].value != padding {
		t.Fatalf("padding literal not inspected: %d candidates", len(candidates))
	}
	if !read["ARGS:operations"] {
		t.Fatal("operations field not named as read")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32<<20 {
		t.Errorf("walk over a %d-byte value allocated %d bytes: the bound is one read of the value's text", len(value), allocated)
	}
	if elapsed > 5*time.Second {
		t.Errorf("walk over a %d-byte value took %s: the bound is one read of the value's text", len(value), elapsed)
	}
}

// TestGraphQLOperationsFieldNestedMembersReadOnce pins the work bound of
// the walk over member values of operations objects: the value's text is
// read once, at every member nesting depth, so an object nested close to
// the JSON decoder's own nesting bound reads within a bound its size alone
// explains — a ceiling on the work (allocated bytes) and a deadline far
// above the one-pass read, with the padding literal still inspected so the
// walk cannot pass by skipping its work.
func TestGraphQLOperationsFieldNestedMembersReadOnce(t *testing.T) {
	const depth = 9900 // nesting under the JSON decoder's own bound
	padding := strings.Repeat("a", graphqlMaxBytes-1000)
	value := strings.Repeat(`{"a":`, depth) + `{"query": "query { f(text: \"` + padding + `\") { g } }"}` + strings.Repeat(`}`, depth)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	read := map[string]bool{}
	candidates := appendOperationsValue(nil, read, "operations", value)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if len(candidates) != 1 || candidates[0].value != padding {
		t.Fatalf("padding literal not inspected: %d candidates", len(candidates))
	}
	if !read["ARGS:operations"] {
		t.Fatal("operations field not named as read")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32<<20 {
		t.Errorf("walk over a %d-byte value allocated %d bytes: the bound is one read of the value's text", len(value), allocated)
	}
	if elapsed > 5*time.Second {
		t.Errorf("walk over a %d-byte value took %s: the bound is one read of the value's text", len(value), elapsed)
	}
}

// TestGraphQLOperationsFieldReadMemberValueNestingReadOnce pins the work
// bound of the walk over the values of query members: the value's text is
// read once, at every member nesting depth, so an object nested close to the
// JSON decoder's own nesting bound reads within a bound its size alone
// explains — a ceiling on the work (allocated bytes) and a deadline far
// above the one-pass read, with the padding literal still inspected so the
// walk cannot pass by skipping its work.
func TestGraphQLOperationsFieldReadMemberValueNestingReadOnce(t *testing.T) {
	const depth = 9900 // nesting under the JSON decoder's own bound
	padding := strings.Repeat("a", graphqlMaxBytes-1000)
	value := strings.Repeat(`{"query":`, depth) + `{"query": "query { f(text: \"` + padding + `\") { g } }"}` + strings.Repeat(`}`, depth)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	read := map[string]bool{}
	candidates := appendOperationsValue(nil, read, "operations", value)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if len(candidates) != 1 || candidates[0].value != padding {
		t.Fatalf("padding literal not inspected: %d candidates", len(candidates))
	}
	if !read["ARGS:operations"] {
		t.Fatal("operations field not named as read")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32<<20 {
		t.Errorf("walk over a %d-byte value allocated %d bytes: the bound is one read of the value's text", len(value), allocated)
	}
	if elapsed > 5*time.Second {
		t.Errorf("walk over a %d-byte value took %s: the bound is one read of the value's text", len(value), elapsed)
	}
}

// TestGraphQLOperationsFieldVariablesValueReadOnce pins the work bound of
// the walk over a variables member: the member's text is read once, at every
// nesting depth, so a value nested close to the JSON decoder's own nesting
// bound reads within a bound its size alone explains — a ceiling on the
// work (allocated bytes) and a deadline far above the one-pass read, with
// the padding text value still inspected so the walk cannot pass by
// skipping its work.
func TestGraphQLOperationsFieldVariablesValueReadOnce(t *testing.T) {
	const depth = 9900 // nesting under the JSON decoder's own bound
	padding := strings.Repeat("a", graphqlMaxBytes)
	member := strings.Repeat(`{"a":`, depth) + `"` + padding + `"` + strings.Repeat(`}`, depth)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	read := map[string]bool{}
	candidates := appendVariablesTextValues(nil, read, "operations", json.RawMessage(member))
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if len(candidates) != 1 || candidates[0].value != padding {
		t.Fatalf("padding text value not inspected: %d candidates", len(candidates))
	}
	if !read["ARGS:operations"] {
		t.Fatal("operations field not named as read")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 32<<20 {
		t.Errorf("walk over a %d-byte member allocated %d bytes: the bound is one read of the member's text", len(member), allocated)
	}
	if elapsed > 5*time.Second {
		t.Errorf("walk over a %d-byte member took %s: the bound is one read of the member's text", len(member), elapsed)
	}
}

// TestGraphQLOperationsFieldWithoutConfirmation pins the option's new
// meaning: with graphql_confirmation off the operations field is still read
// — the setting decides only the grammar-weight waiver, and the field's
// unwrapped literals are inspected like every other GraphQL literal channel —
// while nothing is confirmed and ordinary uploads keep passing.
func TestGraphQLOperationsFieldWithoutConfirmation(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.GraphQLConfirmation = "off" })
	document := graphqlLiteralDocument("query", graphqlLiteralEscape("a' OR 2=2 -- ", "braced"))
	body := graphqlOperationsBody(
		[2]string{"operations", graphqlJSON(t, map[string]any{"query": document})},
		[2]string{"map", "{}"},
	)
	result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
	graphqlOperationsRefused(t, "escaped literal", graphqlOperationsOutcome{result: result, blocked: blocked, status: status})
	// An ordinary upload keeps passing and its field is still named: the
	// reader ran, whatever the setting decided about the waiver.
	ordinary := graphqlOperationsBody(
		[2]string{"operations", graphqlJSON(t, map[string]any{"query": `query { station(name: "North Observatory") { id } }`})},
		[2]string{"map", "{}"},
	)
	result, blocked, status = a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", ordinary, nil), ip)
	if blocked {
		t.Errorf("ordinary upload refused with the option off: status=%d rules=%v", status, result.RuleIDs)
	}
	if !slices.Contains(result.GraphQLFields, "ARGS:operations") {
		t.Errorf("graphql_fields must name the operations field with the option off: %v", result.GraphQLFields)
	}
	if len(result.GraphQLWaived) != 0 {
		t.Errorf("off must confirm nothing: %v", result.GraphQLWaived)
	}
}

// TestGraphQLOperationsFieldNamedOnce pins the field list's shape: an
// operations value the literal pass reads through more than one channel still
// names its argument once in graphql_fields, which counts and displays the
// list (result JSON and telemetry). Values without such text name it once on
// every head, so the two cases together show the count never grows with the
// reading channel.
func TestGraphQLOperationsFieldNamedOnce(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, operations := range map[string]string{
		"escaped text in the query member": graphqlJSON(t, map[string]any{"query": `query { station(name: "North Observatory") { id } }`}),
		"plain file upload":                graphqlJSON(t, map[string]any{"query": "mutation ($file: Upload!) { singleUpload(file: $file) { id name } }", "variables": map[string]any{"file": nil}}),
	} {
		body := graphqlOperationsBody(
			[2]string{"operations", operations},
			[2]string{"map", "{}"},
		)
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
		if blocked {
			t.Fatalf("%s: benign upload refused: status=%d inspection=%s rules=%v", name, status, result.Inspection, result.RuleIDs)
		}
		count := 0
		for _, field := range result.GraphQLFields {
			if field == "ARGS:operations" {
				count++
			}
		}
		if count != 1 {
			t.Errorf("%s: graphql_fields names the operations field %d times: %v", name, count, result.GraphQLFields)
		}
	}
}

// TestGraphQLOperationsFieldFollowsSetGate pins the set gate: the reader runs
// on the same runtime every other channel of the literal pass hangs from, so
// a set without the inbound blocking evaluation leaves the field to the raw
// pass instead of taking the request down with it.
func TestGraphQLOperationsFieldFollowsSetGate(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	reduced := bundled
	reduced.ID = bundled.ID + "-without-blocking"
	reduced.Files = signatureFS{}
	for file, data := range bundled.Files {
		if !strings.Contains(file, "REQUEST-949-") {
			reduced.Files[file] = data
		}
	}
	if len(reduced.Files) == len(bundled.Files) {
		t.Fatal("regression fixture did not remove a source file")
	}
	if reduced.Digest, reduced.RuleCount, e = validateSignatureFiles(reduced.Files); e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: reduced.ID, Mode: "block", BodyLimit: 1 << 20, DecodeInspection: "off"}
	runtime, validated, e := testRuntimeFor(reduced, options, nil)
	if e != nil {
		t.Fatal(e)
	}
	if runtime.HasBlockingRule || validated.GraphQLConfirmation != "on" || runtime.LiteralWAF != nil {
		t.Fatal("precondition: the reduced set must leave the blocking rule and the literal engine off while the option stays on")
	}
	a := &App{managedSlots: make(chan struct{}, 64)}
	operations := graphqlJSON(t, map[string]any{"query": `query { station(name: "North Observatory") { id } }`})
	body := graphqlOperationsBody([2]string{"operations", operations}, [2]string{"map", "{}"})
	result, blocked, status := a.inspectManaged(runtime, validated, decodeRequest("POST", "/gql", "multipart/form-data; boundary=b886", body, nil), ip)
	if blocked || status != 0 || result.Inspection == "error" {
		t.Errorf("request not forwarded: blocked=%v status=%d inspection=%s", blocked, status, result.Inspection)
	}
	if slices.Contains(result.GraphQLFields, "ARGS:operations") {
		t.Errorf("graphql_fields names the operations field with the set gate closed: %v", result.GraphQLFields)
	}
}
