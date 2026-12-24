package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// GraphQL operator variables (issue #276). The detection pack's database
// operator rules read a variable named $where or $in as an operator. On a
// value that parses as a GraphQL document the name is grammar, so GraphQL
// confirmation leaves these rules out there. In a JSON request the key names
// around the document must also be free of "$": a GraphQL name never holds one,
// so a key that does is an operator, whatever its value is.

// graphqlOperatorRule reports whether a rule is one of the pack's database
// operator rules.
func graphqlOperatorRule(id int) bool {
	return id == 600000 || id == 600001
}

// jsonKeys follows a stream of JSON tokens and tells keys from values. It keeps
// its own stack, so nesting is bounded by the body limit alone.
type jsonKeys struct {
	objects []bool // one entry per open value: true for an object
	key     bool   // the next token is a key, or closes the object
}

// next takes one token and reports whether it is an object key.
func (k *jsonKeys) next(token json.Token) bool {
	if _, text := token.(string); text && k.key {
		k.key = false
		return true
	}
	switch token {
	case json.Delim('{'), json.Delim('['):
		k.objects = append(k.objects, token == json.Delim('{'))
	case json.Delim('}'), json.Delim(']'):
		k.objects = k.objects[:len(k.objects)-1]
	}
	k.key = len(k.objects) > 0 && k.objects[len(k.objects)-1]
	return false
}

// jsonDollarKey reports whether any object key of a JSON text holds a "$". An
// error means the text is not complete, valid JSON.
func jsonDollarKey(body []byte) (bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	keys := jsonKeys{}
	for {
		token, e := decoder.Token()
		if errors.Is(e, io.EOF) && len(keys.objects) == 0 {
			return false, nil
		}
		if e != nil {
			return false, e
		}
		if name, text := token.(string); keys.next(token) && text && strings.Contains(name, "$") {
			return true, nil
		}
	}
}

// operatorVariables is the per-request verdict on the operator rules.
type operatorVariables struct {
	checked, grammar bool
}

// graphqlWaives reports whether a rule's weight on a confirmed document is
// grammar noise in this request.
func (w *waiverContext) graphqlWaives(id int) bool {
	if !graphqlOperatorRule(id) {
		return graphqlConfirmable(id)
	}
	if !w.operators.checked {
		w.operators = operatorVariables{checked: true, grammar: w.documentsOnly()}
	}
	return w.operators.grammar
}

// documentsOnly reports whether no JSON key beside the confirmed documents
// holds a "$". Query and form parameters need no check: their names and values
// all reach the rules as arguments.
func (w *waiverContext) documentsOnly() bool {
	for name := range w.documents {
		if strings.HasPrefix(name, "json.") {
			found, e := jsonDollarKey(w.modes.body)
			return e == nil && !found
		}
	}
	return true
}
