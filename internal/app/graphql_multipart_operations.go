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
// query members carry, and the text values of its variables members. Every
// object the value holds is read, whatever container it sits in — an array
// element at any array depth, a member value of another operations object at
// any depth of both container kinds, or the value a query or variables
// member itself carries — because the application that receives the value
// decides its own shape, not the specification. The
// members are read in the order the JSON writes them, so an object that
// writes a member name more than once contributes every one of its values.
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
	var read, checked map[string]bool
	for _, match := range arguments.FindAll() {
		key := match.Key()
		if key != graphqlOperationsArgument || checked[key] {
			continue
		}
		if checked == nil {
			checked = map[string]bool{}
		}
		checked[key] = true
		for _, value := range arguments.FindString(key) {
			if read == nil {
				read = map[string]bool{}
			}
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
// an array of them for a batched upload — every operations object the value
// holds, whatever container it sits in, is read. A value that is not JSON of
// that shape is left to the raw pass, like a value that is not an operations
// object at all.
func appendOperationsValue(candidates []decodeCandidate, read map[string]bool, key, value string) []decodeCandidate {
	members, ok := readOperationsValue([]byte(value))
	if !ok {
		return candidates
	}
	for _, member := range members {
		switch member.name {
		case "query":
			candidates = appendOperationsQuery(candidates, read, key, member.value)
		case "variables":
			candidates = appendVariablesTextValues(candidates, read, key, member.value)
		}
	}
	return candidates
}

// operationsFrame is one open container of the operations walk: whether the
// container is an object and, for an object, whether the next string it
// writes is a member name rather than the value of the member it read, and
// the query or variables member whose value it is reading, if any.
type operationsFrame struct {
	object     bool
	expectName bool
	reading    string
	readStart  int
}

// operationsWalk is one token walk over an operations value: the decoder it
// reads, the value's text the captured members are sliced out of, the
// containers it is inside of, how many query or variables member values it
// is inside of, whether the value's own text has ended, and the query and
// variables members it has surfaced so far.
type operationsWalk struct {
	dec       *json.Decoder
	data      []byte
	frames    []operationsFrame
	capturing int
	complete  bool
	members   []operationsMember
}

// readOperationsValue reads one operations value with a single token walk
// over its whole text, surfacing the query and variables members of every
// object the value holds: the value itself, its array elements at any array
// depth, the member values of its objects at any depth of both container
// kinds, and the objects nested inside the value a query or variables
// member carries — every container the walk reaches is descended in the
// same walk, so the reading work stays proportional to the value's size at
// every nesting depth, inside the JSON decoder's own nesting bound. The
// members are surfaced in the order the JSON writes them, so an object that
// writes a member name more than once contributes every one of its values,
// where a decode into a map would keep only the last. ok is false when the
// value is not one complete JSON object or array the walk can read.
func readOperationsValue(data []byte) (members []operationsMember, ok bool) {
	head := bytes.TrimLeft(data, " 	\r\n")
	if len(head) == 0 {
		return nil, false
	}
	if head[0] != '{' && head[0] != '[' { // the walk opens the value's own container
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(head))
	dec.UseNumber() // numbers are read as written, so no number refuses the walk
	walk := operationsWalk{dec: dec, data: head}
	for !walk.complete {
		token, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if !walk.step(token) {
			return nil, false
		}
	}
	if _, err := dec.Token(); err != io.EOF { // nothing may follow the value
		return nil, false
	}
	return walk.members, true
}

// step reads one token of the walk: a delimiter opens or closes a container,
// and a string in an object is a member name or a member value. ok is false
// when the value's text is not JSON the walk can read.
func (w *operationsWalk) step(token json.Token) bool {
	switch token := token.(type) {
	case json.Delim:
		return w.stepDelimiter(token)
	case string:
		return w.stepString(token)
	default: // a number, bool or null
		w.stepScalar()
		return true
	}
}

// stepDelimiter reads one brace or bracket token of the walk: an opening one
// opens a container frame — descending an array element or member value that
// is a container — and a closing one pops the innermost frame.
func (w *operationsWalk) stepDelimiter(token json.Delim) bool {
	switch token {
	case '{':
		w.frames = append(w.frames, operationsFrame{object: true, expectName: true})
	case '[':
		w.frames = append(w.frames, operationsFrame{})
	default: // the closing brace or bracket of the innermost container
		w.frames = w.frames[:len(w.frames)-1]
		if len(w.frames) == 0 {
			w.complete = true // the value's last container closed
			return true
		}
		w.closeMemberValue()
	}
	return true
}

// stepString reads one string token of the walk: a string array element, or
// the value of a member the walk does not read, is passed over; every other
// string in an object is a member name. A query member, and a variables
// member the walk is not already inside the value of, is read: its value is
// captured raw and descended by the walk's own steps, so the query members
// of objects nested inside it are surfaced too. Inside the value of a query
// or variables member a further variables member is not read again — its
// text values are already read by the pass of the member that encloses it.
func (w *operationsWalk) stepString(text string) bool {
	top := &w.frames[len(w.frames)-1]
	if !top.object {
		return true // a string array element is passed over
	}
	if !top.expectName {
		w.closeMemberValue() // the value of a member the walk does not read
		return true
	}
	top.expectName = false
	if text == "query" || text == "variables" && w.capturing == 0 {
		top.reading = text
		top.readStart = int(w.dec.InputOffset())
		w.capturing++
	}
	return true // the member's value is read by the walk's own steps
}

// stepScalar reads one number, bool or null token of the walk: it is passed
// over, and an object's next string is a member name again.
func (w *operationsWalk) stepScalar() {
	w.closeMemberValue()
}

// closeMemberValue notes that the value the innermost object was reading has
// ended: the query or variables member it belongs to is surfaced, and the
// object's next string is a member name again.
func (w *operationsWalk) closeMemberValue() {
	top := &w.frames[len(w.frames)-1]
	if !top.object {
		return
	}
	if top.reading != "" {
		w.finishMemberValue(top)
	}
	top.expectName = true
}

// finishMemberValue surfaces one query or variables member the innermost
// object finished reading: the member's raw value is sliced out of the
// value's own text, between the end of its name and the end of its value, so
// the capture reads nothing a second time. A query member is surfaced when
// its value is a string, the one shape its document pass reads; a variables
// member is surfaced for its whole value, whose text values its own pass
// reads.
func (w *operationsWalk) finishMemberValue(top *operationsFrame) {
	w.capturing--
	end := int(w.dec.InputOffset())
	value := bytes.TrimLeft(w.data[top.readStart:end], ": 	\r\n")
	if top.reading == "variables" || len(value) > 0 && value[0] == '"' {
		w.members = append(w.members, operationsMember{name: top.reading, value: value})
	}
	top.reading = ""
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
