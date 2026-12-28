package app

import (
	"bytes"
	"encoding/json"
	"io"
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
// pass that reader already feeds: the string literals of the documents its
// query members carry, and the text values of its variables members. The
// members are read in the order the JSON writes them, so an object that
// writes a member name more than once contributes every one of its values.
// Nothing is confirmed and no weight is waived — the raw argument keeps
// scoring exactly as before; the unwrapped values are only inspected on
// their own, in the same bounded batches (literal_limit, Block rejects).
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

// operationsMember is one member of an operations object: its name and the
// raw JSON text of its value.
type operationsMember struct {
	name  string
	value json.RawMessage
}

// appendOperationsValue reads one operations value as JSON: an object, or
// an array of objects for a batched upload. A value that is not JSON of
// that shape is left to the raw pass, like a value that is not an
// operations object at all.
func appendOperationsValue(candidates []decodeCandidate, read map[string]bool, key, value string) []decodeCandidate {
	objects, ok := readOperationsJSON([]byte(value))
	if !ok {
		return candidates
	}
	for _, members := range objects {
		for _, member := range members {
			switch member.name {
			case "query":
				candidates = appendOperationsQuery(candidates, read, key, member.value)
			case "variables":
				candidates = appendVariablesTextValues(candidates, read, key, member.value)
			}
		}
	}
	return candidates
}

// readOperationsJSON reads one operations value into the member lists of
// its objects, in the order the JSON writes them: every repetition of a
// member name is kept, where a decode into a map would keep only the last.
// ok is false when the value is not one complete JSON object or array of
// objects.
func readOperationsJSON(data []byte) (objects [][]operationsMember, ok bool) {
	head := bytes.TrimLeft(data, " \t\r\n")
	if len(head) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(head))
	switch head[0] {
	case '{':
		members, ok := readOperationsMembers(dec)
		if !ok {
			return nil, false
		}
		objects = [][]operationsMember{members}
	case '[':
		if objects, ok = readOperationsArray(dec); !ok {
			return nil, false
		}
	default:
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF { // nothing may follow the value
		return nil, false
	}
	return objects, true
}

// readOperationsArray reads the elements of one operations array: each
// element that is an object contributes its member list, and an element of
// another shape is skipped.
func readOperationsArray(dec *json.Decoder) (objects [][]operationsMember, ok bool) {
	if _, err := dec.Token(); err != nil { // the opening bracket
		return nil, false
	}
	for dec.More() {
		var item json.RawMessage
		if dec.Decode(&item) != nil {
			return nil, false
		}
		itemDec := json.NewDecoder(bytes.NewReader(item))
		if members, ok := readOperationsMembers(itemDec); ok {
			objects = append(objects, members)
		}
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return nil, false
	}
	return objects, true
}

// readOperationsMembers reads the members of one operations object as the
// JSON writes them, keeping every repetition of a member name. ok is false
// when the text is not one complete object.
func readOperationsMembers(dec *json.Decoder) (members []operationsMember, ok bool) {
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, false
		}
		name, isString := token.(string)
		if !isString {
			return nil, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, false
		}
		members = append(members, operationsMember{name: name, value: value})
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, false
	}
	return members, true
}

// appendOperationsQuery appends the string literals of the GraphQL document
// one query member carries. A query member that is not a string, or whose
// document does not parse, is left to the raw pass, like a document argument
// of the same shape.
func appendOperationsQuery(candidates []decodeCandidate, read map[string]bool, key string, member json.RawMessage) []decodeCandidate {
	var query string
	if json.Unmarshal(member, &query) != nil {
		return candidates
	}
	literals, parsed := parseGraphQL(query)
	if !parsed {
		return candidates
	}
	read["ARGS:"+key] = true
	for _, literal := range literals {
		if strings.TrimSpace(literal) != "" {
			candidates = append(candidates, decodeCandidate{name: key, field: "ARGS:" + key, chain: []string{"graphql_operations"}, value: literal})
		}
	}
	return candidates
}

// appendVariablesTextValues appends the text values of a variables member —
// the string values at any depth of its objects and arrays, one for every
// repetition of a member name — as literal-pass candidates.
func appendVariablesTextValues(candidates []decodeCandidate, read map[string]bool, key string, node json.RawMessage) []decodeCandidate {
	head := bytes.TrimLeft(node, " \t\r\n")
	if len(head) == 0 {
		return candidates
	}
	switch head[0] {
	case '"':
		return appendVariablesString(candidates, read, key, head)
	case '{':
		return appendVariablesContainer(candidates, read, key, head, '{')
	case '[':
		return appendVariablesContainer(candidates, read, key, head, '[')
	}
	return candidates
}

// appendVariablesString appends one string value of a variables member.
func appendVariablesString(candidates []decodeCandidate, read map[string]bool, key string, head []byte) []decodeCandidate {
	var value string
	if json.Unmarshal(head, &value) != nil {
		return candidates
	}
	if len(value) > graphqlMaxBytes || strings.TrimSpace(value) == "" {
		return candidates
	}
	read["ARGS:"+key] = true
	return append(candidates, decodeCandidate{name: key, field: "ARGS:" + key, chain: []string{"graphql_operations"}, value: value})
}

// appendVariablesContainer walks one container of a variables member — the
// member values of an object, or the elements of an array — and appends the
// text values inside each of them.
func appendVariablesContainer(candidates []decodeCandidate, read map[string]bool, key string, head []byte, open json.Delim) []decodeCandidate {
	dec := json.NewDecoder(bytes.NewReader(head))
	if token, err := dec.Token(); err != nil || token != open {
		return candidates
	}
	for dec.More() {
		if open == '{' {
			if _, err := dec.Token(); err != nil { // the member name
				return candidates
			}
		}
		var member json.RawMessage
		if dec.Decode(&member) != nil {
			return candidates
		}
		candidates = appendVariablesTextValues(candidates, read, key, member)
	}
	return candidates
}
