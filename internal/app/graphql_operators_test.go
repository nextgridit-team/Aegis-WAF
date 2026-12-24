package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// graphqlPackInspect posts a JSON body to a policy with the detection pack.
func graphqlPackInspect(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, body string) (managedSignatureResult, bool) {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://app.test/graphql", strings.NewReader(body))
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Content-Type", "application/json")
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	_ = r.Body.Close()
	return result, blocked
}

func TestGraphQLOperatorVariablesPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, test := range map[string]struct {
		body   string
		waived int
	}{
		"filter":  {`{"query":"query P($where: Filter) { posts(where: $where) { id } }","variables":{"where":{"open":true}}}`, 600000},
		"range":   {`{"query":"query P($gt: Int, $lte: Int) { posts(after: $gt, before: $lte) { id } }"}`, 600001},
		"batch":   {`[{"query":"query P($in: [ID!]) { posts(ids: $in) { id } }"},{"query":"{ viewer { id } }"}]`, 600000},
		"literal": {`{"query":"query P($type: T) { posts(type: $type, title: \"Costs $5 or less\") { id } }"}`, 600000},
	} {
		result, blocked := graphqlPackInspect(a, runtime, options, test.body)
		if blocked || !slices.Contains(result.GraphQLWaived, test.waived) || !slices.Contains(result.RuleIDs, test.waived) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.GraphQLWaived, result.RuleIDs)
		}
	}
}

// TestGraphQLOperatorsInDataBlock: an operator counts wherever it is data, also
// beside a valid document that uses operator-named variables.
func TestGraphQLOperatorsInDataBlock(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	const document = `"query":"query P($where: Filter) { posts(where: $where) { id } }"`
	for name, body := range map[string]string{
		"variable key":      `{` + document + `,"variables":{"where":{"id":{"$ne":null}}}}`,
		"variable text":     `{` + document + `,"variables":{"where":"{$gt: 0}"}}`,
		"empty list":        `{` + document + `,"variables":{"where":{"id":{"$nin":[]}}}}`,
		"empty object":      `{` + document + `,"variables":{"where":{"$or":{}}}}`,
		"escaped key":       `{` + document + `,"variables":{"where":{"\u0024nin":[]}}}`,
		"batch, empty list": `[{` + document + `},{` + document + `,"variables":{"id":{"$nin":[]}}}]`,
		"other field":       `{` + document + `,"sort":{"$where":"1"}}`,
		"string literal":    `{"query":"query P($where: Filter) { posts(where: $where, raw: \"{$ne: 1}\") { id } }"}`,
		"escaped literal":   `{"query":"query P($where: Filter) { posts(where: $where, raw: \"\\u0024ne\") { id } }"}`,
		"block string":      `{"query":"query P($where: Filter) { posts(where: $where, raw: \"\"\"$regex\"\"\") { id } }"}`,
		"default value":     `{"query":"query P($where: String = \"$exists\") { posts(where: $where) { id } }"}`,
		"invalid document":  `{"query":"query P($where: Filter) { posts(where: $where) { id } "}`,
		"not a document":    `{"query":"$where"}`,
		"template in query": `{"query":"query P($where: Filter) { posts(where: $where, raw: \"{{7*7}}\") { id } }"}`,
	} {
		if result, blocked := graphqlPackInspect(a, runtime, options, body); !blocked {
			t.Errorf("%s: passed; waived=%v ids=%v", name, result.GraphQLWaived, result.RuleIDs)
		}
	}
}

func TestGraphQLOperatorsFollowTheSetting(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, GraphQLConfirmation: "off", BodyLimit: 1 << 20}
	runtime, options, e := compilePackRuntime(t, set, options, pack)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{managedSlots: make(chan struct{}, 1)}
	if _, blocked := graphqlPackInspect(a, runtime, options, `{"query":"query P($where: Filter) { posts(where: $where) { id } }"}`); !blocked {
		t.Error("off: the request passed")
	}
}

func TestJSONDollarKey(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{
		`{}`: false, `[]`: false, `"$a"`: false, `{"a":"$b"}`: false, `{"a":["$b",{"c":"$d"}]}`: false,
		`{"$a":1}`: true, `{"a":{},"$b":[]}`: true, `[1,[{"a":[{"b$":{}}]}]]`: true, `{"a":"b","a":{"$c":[]}}`: true, `{"a":[],"$b":0}`: true,
	} {
		if got, e := jsonDollarKey([]byte(body)); e != nil || got != want {
			t.Errorf("%s: %v, %v; want %v", body, got, e, want)
		}
	}
	for _, body := range []string{`{`, `{"a":1`, `{"a" 1}`, `[1,]`, `{"a":1}]`} {
		if found, e := jsonDollarKey([]byte(body)); e == nil && !found {
			t.Errorf("%s: accepted", body)
		}
	}
}

// TestGraphQLOperatorsNeedAReadableBody: a body cut at the inspection limit, or
// a parameter that only looks like a JSON argument, keeps the weight.
func TestGraphQLOperatorsNeedAReadableBody(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		document, body string
		want           bool
	}{
		"complete":     {"json.query", `{"query":"{ a }"}`, true},
		"cut":          {"json.query", `{"query":"{ a }","variables":{"a`, false},
		"operator key": {"json.0.query", `[{"query":"{ a }","variables":{"$in":[]}}]`, false},
		"form":         {"query", "query=%7Ba%7D", true},
		"form, json.":  {"json.query", "json.query=%7Ba%7D", false},
	} {
		w := waiverContext{modes: waiverModes{body: []byte(test.body)}, documents: map[string]*graphqlDocument{test.document: {}}}
		if got := w.graphqlWaives(600000); got != test.want {
			t.Errorf("%s: waived=%v, want %v", name, got, test.want)
		}
	}
}

// FuzzJSONDollarKey compares the walk with the keys the standard decoder sees.
func FuzzJSONDollarKey(f *testing.F) {
	for _, seed := range []string{`{"a":{"$b":[]}}`, `[{"a":"$"},{"$":0}]`, `{"a":[[],{}]}`} {
		f.Add(seed)
	}
	var holds func(value any) bool
	holds = func(value any) bool {
		switch v := value.(type) {
		case map[string]any:
			for key, inner := range v {
				if strings.Contains(key, "$") || holds(inner) {
					return true
				}
			}
		case []any:
			return slices.ContainsFunc(v, holds)
		}
		return false
	}
	f.Fuzz(func(t *testing.T, body string) {
		var value any
		if json.Unmarshal([]byte(body), &value) != nil || !holds(value) {
			return
		}
		if found, e := jsonDollarKey([]byte(body)); e == nil && !found {
			t.Fatalf("missed a key in %q", body)
		}
	})
}

func BenchmarkJSONDollarKey(b *testing.B) {
	body := []byte(`{"items":[` + strings.Repeat(`{"name":"boots","price":12.5,"tags":["a","b"]},`, 1300) + `{}]}`)
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		if found, e := jsonDollarKey(body); found || e != nil {
			b.Fatal(found, e)
		}
	}
}

// TestGraphQLOperatorRules fails when the shipped pack gives the two
// waived IDs to another class, or adds an operator rule nobody has reviewed for
// GraphQL documents.
func TestGraphQLOperatorRules(t *testing.T) {
	t.Parallel()
	pack, _ := bundledDetectionPack(t)
	for name, content := range pack.Files {
		operators := bytes.Contains(content, []byte("tag:'attack-class/nosql-operator'"))
		for id := range signatureIDs(signatureFS{name: content}) {
			if graphqlOperatorRule(id) != operators {
				t.Errorf("%s: rule %d: waived=%v, operator rule=%v", name, id, graphqlOperatorRule(id), operators)
			}
		}
	}
}
