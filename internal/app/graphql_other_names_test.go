package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// graphqlOtherNameDocument writes a payload literal with one of the escape
// spellings into a quiet document, for a value that only the literal pass
// can read.
func graphqlOtherNameDocument(spelling, payload string) string {
	return graphqlLiteralDocument("query", graphqlLiteralEscape(payload, spelling))
}

// TestGraphQLLiteralsInspectedUnderOtherNames drives documents that travel
// under an argument name the confirmation does not confirm: a value written
// with an escape is only readable through the literal pass, so the pass
// inspects it whatever name carries it, in every placement, and never
// confirms the document.
func TestGraphQLLiteralsInspectedUnderOtherNames(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	refuse := func(name string, result managedSignatureResult, blocked bool, status int) {
		t.Helper()
		graphqlLiteralRefused(t, name, graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
		if len(result.GraphQLWaived) != 0 {
			t.Errorf("%s: a name the confirmation does not hold literally must not confirm: %v", name, result.GraphQLWaived)
		}
	}
	// Four-digit escapes in form values and query strings are refused by the
	// protocol rule that reads that spelling there, before the literal pass
	// runs, so those placements are asserted without literal evidence.
	refusedRaw := func(name string, result managedSignatureResult, blocked bool, status int) {
		t.Helper()
		if !blocked || status != http.StatusForbidden {
			t.Errorf("%s: request not refused: blocked=%v status=%d inspection=%s rules=%v",
				name, blocked, status, result.Inspection, result.RuleIDs)
		}
	}
	check := func(name, method, target, contentType, body, spelling string) {
		t.Helper()
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(method, target, contentType, body, nil), ip)
		if spelling == "four-digit" && (method != "POST" || contentType != "application/json") {
			refusedRaw(name, result, blocked, status)
			return
		}
		refuse(name, result, blocked, status)
	}
	for _, spelling := range []string{"four-digit", "braced"} {
		document := graphqlOtherNameDocument(spelling, "a' OR 2=2 -- ")
		// JSON bodies under other names, nested and plain.
		for _, key := range []string{"Query", "QUERY", "document", "text", "q"} {
			check("json "+key+"/"+spelling, "POST", "/gql", "application/json", graphqlJSON(t, map[string]any{key: document}), spelling)
		}
		check("json nested/"+spelling, "POST", "/gql", "application/json",
			graphqlJSON(t, map[string]any{"request": map[string]any{"query": document}}), spelling)
		// Forms and query strings under differently spelled and unrelated names.
		for _, name := range []string{"Query", "+query", "++query", "%09query", "query[]", "query[0]", "[query", "q.uery", "document"} {
			body := name + "=" + url.QueryEscape(document)
			check("form "+name+"/"+spelling, "POST", "/gql", "application/x-www-form-urlencoded", body, spelling)
			check("get "+name+"/"+spelling, "GET", "/gql?"+body, "", "", spelling)
		}
		// Two values under one name: the payload value is inspected beside
		// whatever the other value holds.
		other := graphqlOtherNameDocument(spelling, "a'admin'-- ")
		plain := "plain text value"
		check("form two payloads/"+spelling, "POST", "/gql", "application/x-www-form-urlencoded",
			"Query="+url.QueryEscape(document)+"&Query="+url.QueryEscape(other), spelling)
		check("form payload beside plain/"+spelling, "POST", "/gql", "application/x-www-form-urlencoded",
			"Query="+url.QueryEscape(document)+"&Query="+url.QueryEscape(plain), spelling)
		check("get two payloads/"+spelling, "GET", "/gql?Query="+url.QueryEscape(document)+"&Query="+url.QueryEscape(other), "", "", spelling)
	}
}

// TestGraphQLBatchDocumentsReadAtEveryIndex drives batch elements whose
// index needs more than four digits: the batch argument names are read at
// every index, so a payload literal is inspected wherever the element sits,
// and a document whose field names trip a signature has its grammar weight
// waived exactly as at any other index.
func TestGraphQLBatchDocumentsReadAtEveryIndex(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	payload := graphqlOtherNameDocument("braced", "a' OR 2=2 -- ")
	for _, index := range []int{9999, 10000, 10001, 123456} {
		batch := make([]any, index+1)
		for i := range batch {
			batch[i] = map[string]any{}
		}
		batch[index] = map[string]any{"query": payload}
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, batch), nil), ip)
		graphqlLiteralRefused(t, "payload at index over the four-digit bound", graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
	}
	// A quiet document whose field names trip a signature is confirmed at a
	// five-digit index exactly as at any other, so the grammar weight is
	// waived and its benign literals inspected.
	batch := make([]any, 10001)
	for i := range batch {
		batch[i] = map[string]any{}
	}
	batch[10000] = map[string]any{"query": `{ user(login: "a plain display name") { id } }`}
	result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, batch), nil), ip)
	if blocked || status != 0 {
		t.Errorf("a benign document at a five-digit index must not be refused: blocked=%v status=%d rules=%v", blocked, status, result.RuleIDs)
	}
	if len(result.GraphQLWaived) == 0 {
		t.Errorf("a document at a five-digit index must confirm: %v", result.RuleIDs)
	}
	if !containsGraphQLField(result.GraphQLFields, "ARGS:json.10000.query") {
		t.Errorf("the five-digit batch element must be inspected: %v", result.GraphQLFields)
	}
}

// TestGraphQLEscapedValuesBoundedPerRequest pins the work bounds of the pass
// that reads escaped values under other names: a request over the policy's
// argument limit is refused rather than read partially, a request whose
// values would need more literal batches than the envelope bound is refused
// in Block, and in Observe the pass's own evidence shows it ran.
func TestGraphQLEscapedValuesBoundedPerRequest(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	payload := graphqlOtherNameDocument("braced", "a' OR 2=2 -- ")
	benign := `{ f(text: "a plain sentence about a blue denim jacket") { g } }`
	// Over the argument limit the request is refused whole, whatever names
	// its values travel under; at exactly the limit every value is read.
	limit := 8
	atLimit, overLimit := make([]any, 0, limit), make([]any, 0, limit+1)
	for i := 0; i <= limit; i++ {
		document := map[string]any{"Query": payload}
		if i == 0 {
			document = map[string]any{"Query": benign}
		}
		overLimit = append(overLimit, document)
		if i < limit {
			atLimit = append(atLimit, document)
		}
	}
	a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.ArgumentLimit = limit })
	result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, atLimit), nil), ip)
	graphqlLiteralRefused(t, "escaped values at the argument limit", graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
	result, blocked, status = a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, overLimit), nil), ip)
	if !blocked || (status != http.StatusForbidden && status != http.StatusBadRequest) || result.RequestBodyError == "" {
		t.Errorf("a request over the argument limit must be refused, not read partially: blocked=%v status=%d inspection=%s body_error=%s",
			blocked, status, result.Inspection, result.RequestBodyError)
	}
	// Over the literal envelope bound the pass is recorded and refused in
	// Block: the literals are never left unread.
	envelope := make([]any, 0, 4)
	for d := 0; d < 4; d++ {
		var document strings.Builder
		document.WriteString("{ f(")
		for i := 0; i < graphqlMaxLiterals; i++ {
			if i > 0 {
				document.WriteString(", ")
			}
			document.WriteString("t" + strconv.Itoa(i) + ": " + `"` + graphqlLiteralEscape("value '"+strconv.Itoa(i), "braced") + `"`)
		}
		document.WriteString(") { g } }")
		envelope = append(envelope, map[string]any{"Query": document.String()})
	}
	result, blocked, status = a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, envelope), nil), ip)
	if !blocked || status != http.StatusForbidden || result.Inspection != "literal_limit" {
		t.Errorf("a request over the literal envelope must be refused with literal_limit: blocked=%v status=%d inspection=%s",
			blocked, status, result.Inspection)
	}
	// In Observe nothing short-circuits: the pass ran and its evidence names
	// the argument it read.
	observe, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	result, blocked, _ = observe.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"Query": payload}), nil), ip)
	if blocked {
		t.Errorf("observe refused a request it should record: %+v", result)
	}
	if !containsGraphQLField(result.GraphQLFields, "ARGS:json.Query") {
		t.Errorf("observe must record the inspected argument: %v", result.GraphQLFields)
	}
	if !containsDecodedChain(result.Decoded, "graphql_string") {
		t.Errorf("observe must record the literal evidence: %+v", result.Decoded)
	}
}

// containsDecodedChain reports whether a decoded match names the chain.
func containsDecodedChain(fields []decodedField, chain string) bool {
	for _, f := range fields {
		if len(f.Chain) > 0 && f.Chain[0] == chain {
			return true
		}
	}
	return false
}

// TestGraphQLLiteralInspectionAllowsOrdinaryTextUnderAnyName pins the
// benign direction: text with backslashes and braces that is not a document,
// and documents under other names whose literals hold harmless text, keep
// passing, alone and beside a second value under the same name.
func TestGraphQLLiteralInspectionAllowsOrdinaryTextUnderAnyName(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	allow := func(name, method, target, contentType, body string) {
		t.Helper()
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(method, target, contentType, body, nil), ip)
		if blocked || status != 0 {
			t.Errorf("%s: harmless value refused: status=%d inspection=%s rules=%v decoded=%+v",
				name, status, result.Inspection, result.RuleIDs, result.Decoded)
		}
	}
	// Text with backslashes and braces that is not a GraphQL document.
	for name, value := range map[string]string{
		"latex":       `\frac{a}{b} is one half`,
		"regex":       `^\d{4}-\d{2}-\d{2}$`,
		"json text":   `{"k": "\d{2}"}`,
		"code escape": `replace(s, "\\{", "(")`,
	} {
		allow("json "+name, "POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"note": value}))
		allow("form "+name, "POST", "/gql", "application/x-www-form-urlencoded", "note="+url.QueryEscape(value))
	}
	// Documents under other names whose literals hold harmless text, written
	// with both escape spellings, alone and beside a second value. The
	// four-digit spelling is pinned in JSON bodies only: the protocol rule
	// that reads it in form values and query strings refuses those whatever
	// this pass does.
	for _, literal := range []string{
		"it's a \"quoted\" term",
		"a plain sentence about a blue denim jacket",
		"for (let i = 0; i < 10; i++)",
		"the user asked for /api/v2/users?id=7",
	} {
		for _, spelling := range []string{"four-digit", "braced"} {
			document := graphqlLiteralDocument("query", graphqlLiteralEscape(literal, spelling))
			allow("json document/"+spelling, "POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"Query": document}))
			if spelling != "braced" {
				continue
			}
			allow("form document/"+spelling, "POST", "/gql", "application/x-www-form-urlencoded",
				"Query="+url.QueryEscape(document))
			allow("form two values/"+spelling, "POST", "/gql", "application/x-www-form-urlencoded",
				"Query="+url.QueryEscape(document)+"&Query="+url.QueryEscape(`{ f(text: "another plain value") { g } }`))
		}
	}
}

// containsGraphQLField reports whether the evidence names one argument.
func containsGraphQLField(fields []string, field string) bool {
	for _, f := range fields {
		if f == field {
			return true
		}
	}
	return false
}

// BenchmarkGraphQLEscapedDocumentsUnderOtherNames measures the literal pass
// over escaped documents under other names at the documented product maximum
// (16 documents, 256 literals each), beside the confirmed-batch benchmark.
func BenchmarkGraphQLEscapedDocumentsUnderOtherNames(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	body := map[string]any{}
	for d := 0; d < graphqlMaxDocuments; d++ {
		var document []byte
		document = append(document, "{ f("...)
		for i := 0; i < graphqlMaxLiterals; i++ {
			if i > 0 {
				document = append(document, ", "...)
			}
			document = append(document, "t"...)
			document = strconv.AppendInt(document, int64(i), 10)
			document = append(document, ": \""...)
			value := graphqlLiteralEscape("plain value ", "braced")
			document = append(document, value...)
			document = append(document, strconv.AppendInt(nil, int64(i), 10)...)
			document = append(document, '"')
		}
		document = append(document, ") { g } }"...)
		body["d"+strconv.Itoa(d)] = string(document)
	}
	encoded := graphqlJSON(b, body)
	b.SetBytes(int64(len(encoded)))
	b.ReportAllocs()
	for b.Loop() {
		r := decodeRequest("POST", "/gql", "application/json", encoded, nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if blocked {
			b.Fatalf("a benign escaped batch must not block: %s %v", result.Inspection, result.RuleIDs)
		}
		_ = r.Body.Close()
	}
}

// BenchmarkGraphQLNearlyValidDocumentsUnderOtherNames measures the parse
// work the pass spends on values at the document size limit that fail to
// parse, under other names: each value is lexed to its end and refused.
func BenchmarkGraphQLNearlyValidDocumentsUnderOtherNames(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	document := make([]byte, 0, graphqlMaxBytes)
	document = append(document, "{ f(t: \""...)
	for len(document) < graphqlMaxBytes-32 {
		document = append(document, "a\\u{27}bcd e"...)
	}
	document = append(document, `") { g } } z`...)
	body := map[string]any{}
	for d := 0; d < 8; d++ {
		body["n"+strconv.Itoa(d)] = string(document)
	}
	encoded := graphqlJSON(b, body)
	b.SetBytes(int64(len(encoded)))
	b.ReportAllocs()
	for b.Loop() {
		r := decodeRequest("POST", "/gql", "application/json", encoded, nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if blocked {
			b.Fatalf("values that do not parse must not block: %s %v", result.Inspection, result.RuleIDs)
		}
		_ = r.Body.Close()
	}
}

// BenchmarkGraphQLManyEscapedValues measures the pass over a request at the
// default argument limit whose every value holds a backslash and a brace.
func BenchmarkGraphQLManyEscapedValues(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	batch := make([]any, 0, 1000)
	for i := 0; i < 1000; i++ {
		batch = append(batch, map[string]any{"f": "value \\{ " + strconv.Itoa(i) + " with braces"})
	}
	encoded := graphqlJSON(b, batch)
	b.SetBytes(int64(len(encoded)))
	b.ReportAllocs()
	for b.Loop() {
		r := decodeRequest("POST", "/gql", "application/json", encoded, nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if blocked {
			b.Fatalf("ordinary values with braces must not block: %s %v", result.Inspection, result.RuleIDs)
		}
		_ = r.Body.Close()
	}
}
