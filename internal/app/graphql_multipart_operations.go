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
// JSON text: one operations object, or an array of them for a batched upload,
// whose array elements may be arrays in turn. The document the application
// runs sits inside that JSON, so the reader the GraphQL confirmation runs on
// argument values never sees it as a document. This reader unwraps the JSON
// and joins two of its members to the literal pass that reader already
// feeds: the string literals of the documents its query members carry, and
// the text values of its variables members. The members are read in the
// order the JSON writes them, so an object that writes a member name more
// than once contributes every one of its values.
// Nothing is confirmed and no weight is waived — the raw argument keeps
// scoring exactly as before; the unwrapped values are only inspected on
// their own, in the same bounded batches (literal_limit, Block rejects).
//
// Bounds: a query member over the per-document byte bound, or outside the
// document grammar, is left to the raw pass, like a document argument of the
// same shape; a variables text value over the per-document byte bound is left
// to the raw pass as well. A variables member is read with one token walk
// over its whole text, inside the JSON decoder's own nesting bound.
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
// an array of them for a batched upload, whose array elements may be arrays
// in turn — every operations object the value holds, at any array depth, is
// read. A value that is not JSON of that shape is left to the raw pass, like
// a value that is not an operations object at all.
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
// ok is false when the value is not one complete JSON object or array.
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

// readOperationsArray reads the elements of one operations array with a
// single token walk over the value: an element that is an object contributes
// its member list, an element that is an array is descended at any depth, and
// an element of any other shape is skipped. One walk over the whole value
// keeps the reading work proportional to the value's size at every nesting
// depth, inside the JSON decoder's own nesting bound.
func readOperationsArray(dec *json.Decoder) (objects [][]operationsMember, ok bool) {
	if _, err := dec.Token(); err != nil { // the opening bracket
		return nil, false
	}
	depth := 1 // arrays the walk is inside of
	for {
		token, err := dec.Token()
		if err != nil {
			return nil, false
		}
		switch token {
		case json.Delim('['):
			depth++
		case json.Delim(']'):
			if depth--; depth == 0 {
				return objects, true // the value's last array closed
			}
		case json.Delim('{'):
			members, complete := readOperationsMembersRest(dec)
			if !complete {
				return nil, false
			}
			objects = append(objects, members)
		case json.Delim('}'):
			return nil, false // a brace no object opened
		default: // a string, number, bool or null element is skipped
		}
	}
}

// readOperationsMembers reads the members of one operations object as the
// JSON writes them, keeping every repetition of a member name. ok is false
// when the text is not one complete object.
func readOperationsMembers(dec *json.Decoder) (members []operationsMember, ok bool) {
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	return readOperationsMembersRest(dec)
}

// readOperationsMembersRest reads the members of one operations object whose
// opening brace the reader already consumed, up to its closing brace.
func readOperationsMembersRest(dec *json.Decoder) (members []operationsMember, ok bool) {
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

// variablesFrame is one open container inside a variables member: whether
// the container is an object, and for an object, whether the next string it
// writes is a member name rather than a text value.
type variablesFrame struct {
	object     bool
	expectName bool
}

// appendVariablesTextValues appends the text values of a variables member —
// the string values at any depth of its objects and arrays, one for every
// repetition of a member name — as literal-pass candidates. One decoder
// token walk reads the member's whole text, so the reading work stays
// proportional to the member's size at every nesting depth; the member
// names its objects write are passed over, not read as text. The member
// arrives as one complete JSON value, captured raw by the outer reader.
func appendVariablesTextValues(candidates []decodeCandidate, read map[string]bool, key string, member json.RawMessage) []decodeCandidate {
	dec := json.NewDecoder(bytes.NewReader(member))
	dec.UseNumber() // numbers are not decoded, so no number refuses the walk
	var frames []variablesFrame
	for {
		token, err := dec.Token()
		if err != nil {
			return candidates
		}
		switch token := token.(type) {
		case string:
			if len(frames) == 0 { // the member itself is a text value
				return appendVariablesValue(candidates, read, key, token)
			}
			candidates = appendVariablesStringToken(candidates, read, key, frames, token)
		case json.Delim:
			var complete bool
			if frames, complete = stepVariablesContainer(frames, token); complete {
				return candidates // the member's value is complete
			}
		default: // a number, bool or null is not a text value
			var complete bool
			if frames, complete = stepVariablesScalar(frames); complete {
				return candidates // the member's value is complete
			}
		}
	}
}

// appendVariablesStringToken reads one string token of the walk: a member
// name of an object is passed over, every other string is a text value.
func appendVariablesStringToken(candidates []decodeCandidate, read map[string]bool, key string, frames []variablesFrame, text string) []decodeCandidate {
	top := &frames[len(frames)-1]
	if top.object && top.expectName {
		top.expectName = false // a member name, not a text value
		return candidates
	}
	candidates = appendVariablesValue(candidates, read, key, text)
	if top.object {
		top.expectName = true // the next string is a member name
	}
	return candidates
}

// stepVariablesContainer reads one delimiter token of the walk: an opening
// brace or bracket opens a container frame, a closing one pops the
// innermost frame. complete is true once the member's own value has ended.
func stepVariablesContainer(frames []variablesFrame, token json.Delim) (after []variablesFrame, complete bool) {
	switch token {
	case '{':
		return append(frames, variablesFrame{object: true, expectName: true}), false
	case '[':
		return append(frames, variablesFrame{}), false
	default: // the closing brace or bracket of the innermost container
		frames = frames[:len(frames)-1]
		if len(frames) == 0 {
			return nil, true
		}
		if top := &frames[len(frames)-1]; top.object {
			top.expectName = true
		}
		return frames, false
	}
}

// stepVariablesScalar reads one number, bool or null token of the walk: it
// is not a text value. complete is true when it is the member's own value.
func stepVariablesScalar(frames []variablesFrame) (after []variablesFrame, complete bool) {
	if len(frames) == 0 {
		return nil, true
	}
	if top := &frames[len(frames)-1]; top.object {
		top.expectName = true
	}
	return frames, false
}

// appendVariablesValue appends one text value of a variables member. A value
// over the per-document byte bound, or one that holds no text, is left to
// the raw pass.
func appendVariablesValue(candidates []decodeCandidate, read map[string]bool, key, value string) []decodeCandidate {
	if len(value) > graphqlMaxBytes || strings.TrimSpace(value) == "" {
		return candidates
	}
	read["ARGS:"+key] = true
	return append(candidates, decodeCandidate{name: key, field: "ARGS:" + key, chain: []string{"graphql_operations"}, value: value})
}
