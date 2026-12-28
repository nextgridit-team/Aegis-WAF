package app

import (
	"encoding/json"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// The operations field of a multipart GraphQL upload (the GraphQL multipart
// request specification) arrives as an ordinary form argument whose value is
// JSON text: one operations object, or an array of them for a batched upload.
// The document the application runs sits inside that JSON, so the reader the
// GraphQL confirmation runs on argument values never sees it as a document.
// This reader unwraps the JSON and joins two of its members to the literal
// pass that reader already feeds: the string literals of the document the
// query member carries, and the text values of the variables member. Nothing
// is confirmed and no weight is waived — the raw argument keeps scoring
// exactly as before; the unwrapped values are only inspected on their own,
// in the same bounded batches (literal_limit, Block rejects).
//
// Bounds: a query member over the per-document byte bound, or outside the
// document grammar, is left to the raw pass, like a document argument of the
// same shape; a variables text value over the per-document byte bound is left
// to the raw pass as well. The recursion over a variables member follows the
// JSON decoder's own nesting bound.
const graphqlOperationsArgument = "operations"

// graphqlOperationsCandidates returns the literal-pass candidates the
// operations field contributes and the argument fields it read. Values are
// read through the folded-name view so a spelling the engine folds to the
// same argument name is read too.
func graphqlOperationsCandidates(tx types.Transaction) (candidates []decodeCandidate, fields []string) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil, nil
	}
	arguments := state.Variables().Args()
	read := map[string]bool{}
	checked := map[string]bool{}
	for _, match := range arguments.FindAll() {
		key := match.Key()
		if checked[key] || key != graphqlOperationsArgument {
			continue
		}
		checked[key] = true
		for _, value := range arguments.FindString(key) {
			candidates = appendOperationsValue(candidates, read, key, value.Value())
		}
	}
	for field := range read {
		fields = append(fields, field)
	}
	return candidates, fields
}

// appendOperationsValue reads one operations value as JSON: an object, or
// an array of objects for a batched upload. Anything else is left to the raw
// pass.
func appendOperationsValue(candidates []decodeCandidate, read map[string]bool, key, value string) []decodeCandidate {
	var raw any
	if json.Unmarshal([]byte(value), &raw) != nil {
		return candidates
	}
	var objects []map[string]any
	switch typed := raw.(type) {
	case map[string]any:
		objects = []map[string]any{typed}
	case []any:
		for _, item := range typed {
			if object, ok := item.(map[string]any); ok {
				objects = append(objects, object)
			}
		}
	}
	for _, object := range objects {
		candidates = appendOperationsObject(candidates, read, key, object)
	}
	return candidates
}

// appendOperationsObject reads one operations object: the string literals of
// the document its query member carries, and the text values of its
// variables member.
func appendOperationsObject(candidates []decodeCandidate, read map[string]bool, key string, object map[string]any) []decodeCandidate {
	if query, ok := object["query"].(string); ok {
		if literals, parsed := parseGraphQL(query); parsed {
			read["ARGS:"+key] = true
			for _, literal := range literals {
				if strings.TrimSpace(literal) != "" {
					candidates = append(candidates, decodeCandidate{name: key, field: "ARGS:" + key, chain: []string{"graphql_operations"}, value: literal})
				}
			}
		}
	}
	if variables, ok := object["variables"]; ok {
		candidates = appendVariablesTextValues(candidates, read, key, variables)
	}
	return candidates
}

// appendVariablesTextValues appends the text values of a variables member —
// the string values at any depth of its objects and arrays — as literal-pass
// candidates.
func appendVariablesTextValues(candidates []decodeCandidate, read map[string]bool, key string, node any) []decodeCandidate {
	switch value := node.(type) {
	case string:
		if len(value) > graphqlMaxBytes || strings.TrimSpace(value) == "" {
			return candidates
		}
		read["ARGS:"+key] = true
		return append(candidates, decodeCandidate{name: key, field: "ARGS:" + key, chain: []string{"graphql_operations"}, value: value})
	case []any:
		for _, item := range value {
			candidates = appendVariablesTextValues(candidates, read, key, item)
		}
	case map[string]any:
		for _, item := range value {
			candidates = appendVariablesTextValues(candidates, read, key, item)
		}
	}
	return candidates
}
