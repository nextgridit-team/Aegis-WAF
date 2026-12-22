package app

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// graphqlPackInspect posts a JSON body to a policy with the detection pack.
func graphqlPackInspect(a *App, runtime *managedSignatureRuntime, body string) (managedSignatureResult, bool) {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://app.test/graphql", strings.NewReader(body))
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Content-Type", "application/json")
	result, blocked, _ := a.inspectManaged(runtime, r, netip.MustParseAddr("203.0.113.4"))
	_ = r.Body.Close()
	return result, blocked
}

func TestGraphQLOperatorVariablesPass(t *testing.T) {
	t.Parallel()
	a, runtime := packRuntime(t)
	for name, test := range map[string]struct {
		body   string
		waived int
	}{
		"filter":  {`{"query":"query P($where: Filter) { posts(where: $where) { id } }","variables":{"where":{"open":true}}}`, 600000},
		"range":   {`{"query":"query P($gt: Int, $lte: Int) { posts(after: $gt, before: $lte) { id } }"}`, 600001},
		"batch":   {`[{"query":"query P($in: [ID!]) { posts(ids: $in) { id } }"},{"query":"{ viewer { id } }"}]`, 600000},
		"literal": {`{"query":"query P($type: T) { posts(type: $type, title: \"Costs $5 or less\") { id } }"}`, 600000},
	} {
		result, blocked := graphqlPackInspect(a, runtime, test.body)
		if blocked || !slices.Contains(result.GraphQLWaived, test.waived) || !slices.Contains(result.RuleIDs, test.waived) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.GraphQLWaived, result.RuleIDs)
		}
	}
}

// TestGraphQLOperatorsInDataBlock: an operator counts wherever it is data, also
// beside a valid document that uses operator-named variables.
func TestGraphQLOperatorsInDataBlock(t *testing.T) {
	t.Parallel()
	a, runtime := packRuntime(t)
	const document = `"query":"query P($where: Filter) { posts(where: $where) { id } }"`
	for name, body := range map[string]string{
		"variable key":      `{` + document + `,"variables":{"where":{"id":{"$ne":null}}}}`,
		"variable text":     `{` + document + `,"variables":{"where":"{$gt: 0}"}}`,
		"other field":       `{` + document + `,"sort":{"$where":"1"}}`,
		"string literal":    `{"query":"query P($where: Filter) { posts(where: $where, raw: \"{$ne: 1}\") { id } }"}`,
		"escaped literal":   `{"query":"query P($where: Filter) { posts(where: $where, raw: \"\\u0024ne\") { id } }"}`,
		"block string":      `{"query":"query P($where: Filter) { posts(where: $where, raw: \"\"\"$regex\"\"\") { id } }"}`,
		"default value":     `{"query":"query P($where: String = \"$exists\") { posts(where: $where) { id } }"}`,
		"invalid document":  `{"query":"query P($where: Filter) { posts(where: $where) { id } "}`,
		"not a document":    `{"query":"$where"}`,
		"template in query": `{"query":"query P($where: Filter) { posts(where: $where, raw: \"{{7*7}}\") { id } }"}`,
	} {
		if result, blocked := graphqlPackInspect(a, runtime, body); !blocked {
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
	runtime, e := compileManagedSignaturesWithPack(set, managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, GraphQLConfirmation: "off", BodyLimit: 1 << 20}, pack)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{managedSlots: make(chan struct{}, 1)}
	if _, blocked := graphqlPackInspect(a, runtime, `{"query":"query P($where: Filter) { posts(where: $where) { id } }"}`); !blocked {
		t.Error("off: the request passed")
	}
}

// TestGraphQLConfirmableOperatorRules fails when the shipped pack gives the two
// waived IDs to another class, or adds an operator rule nobody has reviewed for
// GraphQL documents.
func TestGraphQLConfirmableOperatorRules(t *testing.T) {
	t.Parallel()
	pack, _ := bundledDetectionPack(t)
	for name, content := range pack.Files {
		operators := bytes.Contains(content, []byte("tag:'attack-class/nosql-operator'"))
		for id := range signatureIDs(signatureFS{name: content}) {
			if graphqlConfirmable(id) != operators {
				t.Errorf("%s: rule %d: confirmable=%v, operator rule=%v", name, id, graphqlConfirmable(id), operators)
			}
		}
	}
}
