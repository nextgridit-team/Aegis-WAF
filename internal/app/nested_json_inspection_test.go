package app

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// The JSON-document reader (nested_json_inspection.go): a strict parse of a
// carried document, whose object keys and text values join the arguments
// under the bounds the other argument channels keep.

// feederMatch is one recorded argument value.
type feederMatch struct {
	types.MatchData
	key   string
	value string
}

func (m feederMatch) Key() string   { return m.key }
func (m feederMatch) Value() string { return m.value }

// feederMap is a collection.Map that records its values.
type feederMap struct{ values [][2]string }

func (m *feederMap) Add(key, value string) { m.values = append(m.values, [2]string{key, value}) }
func (m *feederMap) Set(string, []string)  {}
func (m *feederMap) SetIndex(key string, _ int, value string) {
	m.values = append(m.values, [2]string{key, value})
}
func (m *feederMap) Remove(string)                              {}
func (m *feederMap) Get(string) []string                        { return nil }
func (m *feederMap) FindRegex(*regexp.Regexp) []types.MatchData { return nil }
func (m *feederMap) FindString(string) []types.MatchData        { return nil }
func (m *feederMap) Name() string                               { return "ARGS_GET" }
func (m *feederMap) FindAll() []types.MatchData {
	out := make([]types.MatchData, 0, len(m.values))
	for _, pair := range m.values {
		out = append(out, feederMatch{key: pair[0], value: pair[1]})
	}
	return out
}

// feederVariables carries only the GET arguments.
type feederVariables struct {
	plugintypes.TransactionVariables
	argsGet collection.Map
}

func (v feederVariables) ArgsGet() collection.Map { return v.argsGet }

// feederTransaction is a transaction whose argument additions the reader
// can read back.
type feederTransaction struct {
	types.Transaction
	plugintypes.TransactionState
	argsGet *feederMap
}

func (t *feederTransaction) Variables() plugintypes.TransactionVariables {
	return feederVariables{argsGet: t.argsGet}
}

func (t *feederTransaction) AddGetRequestArgument(key, value string) { t.argsGet.Add(key, value) }

// DebugLogger and ID resolve the names both embedded interfaces declare.
func (t *feederTransaction) DebugLogger() debuglog.Logger { return nil }
func (t *feederTransaction) ID() string                   { return "feeder" }

// newFeeder builds a feeder over a recording transaction.
func newFeeder(limit int) (*jsonDocumentFeeder, *feederMap) {
	argsGet := &feederMap{}
	tx := &feederTransaction{argsGet: argsGet}
	feeder := &jsonDocumentFeeder{}
	initJSONDocumentFeeder(feeder, tx, limit)
	return feeder, argsGet
}

// feederValues lists the values a feeder added, without the positional names.
func feederValues(added *feederMap) []string {
	out := make([]string, 0, len(added.values))
	for _, pair := range added.values {
		out = append(out, pair[1])
	}
	return out
}

func TestJSONDocumentFeederWalksMembers(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		value string
		want  []string
	}{
		"keys and text values": {
			value: `{"first name":"a","note":"b c","userName":"d"}`,
			want:  []string{"first name", "b c"},
		},
		"nested objects walk within the document": {
			value: `{"a":{"deep key":"x"},"user name":"y"}`,
			want:  []string{"deep key", "user name"},
		},
		"array of objects": {
			value: `[{"first name":"a"},{"user name":"b"}]`,
			want:  []string{"first name", "user name"},
		},
		"scalar members are skipped": {
			value: `{"a":1,"b":true,"c":null}`,
			want:  nil,
		},
		"identifier-shaped document adds nothing": {
			value: `{"userName":"a","address.line1":"b","created-at":"c"}`,
			want:  nil,
		},
		"invalid document is left to the raw pass": {
			value: `{"first name": no quote}`,
			want:  nil,
		},
		"non-document value is left to the raw pass": {
			value: `The "quoted" text: stays`,
			want:  nil,
		},
		"document nested in a string member": {
			value: `{"payload":"{\"first name\":\"a\"}"}`,
			want:  []string{"first name"},
		},
		"document three members deep": {
			value: `{"a":"{\"b\":\"{\\\"first name\\\":\\\"x\\\"}\"}"}`,
			want:  []string{"first name"},
		},
		"document nested past the depth bound is fed as text": {
			value: `{"a":"{\"b\":\"{\\\"c\\\":\\\"{\\\\\\\"first name\\\\\\\":\\\\\\\"x\\\\\\\"}\\\"}\"}"}`,
			want:  []string{`{"first name":"x"}`},
		},
		"over-long member is left to the raw pass": {
			value: `{"` + strings.Repeat("a ", jsonDocumentMaxMemberBytes/2+1) + `":"x"}`,
			want:  nil,
		},
		"leading white space before the document": {
			value: "  	 {\"first name\":\"a\"}",
			want:  []string{"first name"},
		},
		"document behind a byte order mark": {
			value: "\ufeff{\"first name\":\"a\"}",
			want:  []string{"first name"},
		},
		"byte order mark after leading white space": {
			value: "  \t \ufeff{\"first name\":\"a\"}",
			want:  []string{"first name"},
		},
		"document behind a mark nested in a string member": {
			value: `{"payload":"` + "\ufeff" + `{\"first name\":\"a\"}"}`,
			want:  []string{"first name"},
		},
		"marked ordinary document adds nothing": {
			value: "\ufeff{\"userName\":\"a\",\"address.line1\":\"b\",\"created-at\":\"c\"}",
			want:  nil,
		},
		"mark without a document is left to the raw pass": {
			value: "\ufeffThe \"quoted\" text: stays",
			want:  nil,
		},
		"document behind a run of marks": {
			value: "\ufeff\ufeff\ufeff{\"first name\":\"a\"}",
			want:  []string{"first name"},
		},
		"marks interleaved with white space": {
			value: " \ufeff 	\ufeff{\"first name\":\"a\"}",
			want:  []string{"first name"},
		},
		"white space a strict parser refuses before the document": {
			value: "\v\f\u00a0{\"first name\":\"a\"}",
			want:  []string{"first name"},
		},
		"mark after the document": {
			value: "{\"first name\":\"a\"}\u00a0\ufeff",
			want:  []string{"first name"},
		},
		"member key behind a mark is added beside its trim": {
			value: "{\"\ufeff`id`\":\"x\"}",
			want:  []string{"\ufeff`id`", "`id`"},
		},
		"member value behind a mark is added beside its trim": {
			value: "{\"a\":\"\ufeff`id`\"}",
			want:  []string{"\ufeff`id`", "`id`"},
		},
		"member key and value behind marks and white space": {
			value: "{\" \ufeff\\tfirst name \":\" \ufeff b c \"}",
			want:  []string{" \ufeff\tfirst name ", "first name", " \ufeff b c ", "b c"},
		},
		"percent-encoded document": {
			value: url.QueryEscape("\ufeff{\"first name\":\"a\"}"),
			want:  []string{"first name"},
		},
		"twice-percent-encoded document": {
			value: url.QueryEscape(url.QueryEscape("{\"first name\":\"a\"}")),
			want:  []string{"first name"},
		},
		"thrice-percent-encoded document is left to the raw pass": {
			value: url.QueryEscape(url.QueryEscape(url.QueryEscape("{\"first name\":\"a\"}"))),
			want:  nil,
		},
		"document nested behind a percent layer in a member": {
			value: `{"a":"` + url.QueryEscape(`{"first name":"x"}`) + `"}`,
			// The member's encoded reading is added beside the members of
			// the document its decoded reading unwraps to.
			want: []string{"%7B%22first+name%22%3A%22x%22%7D", "first name"},
		},
		"percent-encoded member value beside its raw reading": {
			value: `{"note":"` + url.QueryEscape("run the b c step") + `"}`,
			// The carrier itself decodes to a second document, so the
			// decoded member is added once per document that holds it.
			want: []string{"run+the+b+c+step", "run the b c step", "run the b c step"},
		},
	} {
		feeder, added := newFeeder(1000)
		feeder.carrier(c.value)
		if got := feederValues(added); !slices.Equal(got, c.want) {
			t.Errorf("%s: added %q, want %q", name, got, c.want)
		}
		if feeder.limit {
			t.Errorf("%s: unexpected limit", name)
		}
	}
}

func TestJSONDocumentFeederBounds(t *testing.T) {
	t.Parallel()
	document := func(members int) string {
		body := strings.Builder{}
		body.WriteString("{")
		for i := 0; i < members; i++ {
			if i > 0 {
				body.WriteByte(',')
			}
			body.WriteString(`"a b` + strconv.Itoa(i) + `":"c d` + strconv.Itoa(i) + `"`)
		}
		body.WriteString("}")
		return body.String()
	}
	feeder, added := newFeeder(1000)
	feeder.carrier(document(jsonDocumentMaxValues + 1))
	if !feeder.limit || len(added.values) != jsonDocumentMaxValues {
		t.Fatalf("count bound: limit=%v added=%d, want %d within the bound", feeder.limit, len(added.values), jsonDocumentMaxValues)
	}
	feeder, added = newFeeder(1000)
	feeder.carrier(document(1))
	if feeder.limit || len(added.values) != 2 {
		t.Fatalf("a document inside the bounds: limit=%v added=%v", feeder.limit, added.values)
	}
}

func TestJSONDocumentFeederFeedsPayloadValues(t *testing.T) {
	t.Parallel()
	// A text value that carries syntax is fed even when the key beside it
	// is identifier-shaped: the value is what the application receives.
	feeder, added := newFeeder(1000)
	feeder.carrier(`{"cmd":"` + "`id`" + `"}`)
	if got := feederValues(added); !slices.Equal(got, []string{"`id`"}) {
		t.Fatalf("payload value: added %q, want the code-span value", got)
	}
}

func TestJSONDocumentFeederRespectsArgumentBudget(t *testing.T) {
	t.Parallel()
	// A policy whose argument budget is already full adds no member: the
	// engine refuses a request whose argument count reaches the limit, and
	// this channel must not put one there.
	feeder, added := newFeeder(1)
	feeder.carrier(`{"first name":"a"}`)
	if len(added.values) != 1 {
		t.Fatalf("budget of one: added %v, want one member", added.values)
	}
	feeder, added = newFeeder(1)
	feeder.tx.AddGetRequestArgument("q", "value")
	feeder.recount()
	feeder.carrier(`{"first name":"a"}`)
	if len(added.values) != 1 {
		t.Fatalf("full budget: added %v, want only the request's own argument", added.values)
	}
}

func TestJSONDocumentFeederWalksEachCarrierOnce(t *testing.T) {
	t.Parallel()
	feeder, added := newFeeder(1000)
	document := `{"first name":"a"}`
	feeder.carrier(document)
	feeder.carrier(document)
	if len(added.values) != 1 {
		t.Fatalf("same document twice: added %v, want the members once", added.values)
	}
}

func TestJSONDocumentFeederWalksXMLTextValues(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		value string
		want  []string
	}{
		"document in element text": {
			value: `<r>{"first name":"a"}</r>`,
			want:  []string{"first name"},
		},
		"document in an attribute value": {
			value: `<r a='{"first name":"a"}'/>`,
			want:  []string{"first name"},
		},
		"document in element text of a child element": {
			value: `<r>a<s>{"first name":"a"}</s>b</r>`,
			want:  []string{"first name"},
		},
		"document in the tight join of the root element": {
			value: `<r><s>{"</s><t>first name":"a"}</t></r>`,
			want:  []string{"first name"},
		},
		"element text behind a mark": {
			value: "<r> \ufeff {\"first name\":\"a\"} \ufeff </r>",
			want:  []string{"first name"},
		},
		"percent-encoded document in element text": {
			value: `<r>` + url.QueryEscape(`{"first name":"a"}`) + `</r>`,
			// The reading the carrier's own decode layer produces is the
			// one the element text's decode already produced, so the
			// document is unwrapped once.
			want: []string{"first name"},
		},
		"document in element text spelled with references": {
			value: `<r>&#x7B;"first name":"a"&#x7D;</r>`,
			want:  []string{"first name"},
		},
		"document in an attribute value spelled with references": {
			value: `<r a='&#x7B;"first name":"a"&#x7D;'/>`,
			want:  []string{"first name"},
		},
		"ordinary document in element text adds nothing": {
			value: `<r>{"userName":"a"}</r>`,
			want:  nil,
		},
		"ordinary document in an attribute value adds nothing": {
			value: `<r a='{"userName":"a"}'/>`,
			want:  nil,
		},
		"prose element text is left to the raw scoring": {
			value: `<r>first name</r>`,
			want:  nil,
		},
		"identifier-shaped element text adds nothing": {
			value: `<r>userName</r>`,
			want:  nil,
		},
		"marked element text is added in its trim": {
			value: "<r>\ufeff`id`</r>",
			want:  []string{"`id`"},
		},
		"non-markup value is left to the raw pass": {
			value: `The "quoted" text: stays`,
			want:  nil,
		},
		"document nested in element text past the shared depth": {
			// The XML document spends one shared depth level, so a document
			// nested two members deep inside element text is fed as text,
			// the way a carrier past the depth bound is.
			value: `<r>{"a":"{\"b\":\"{\\\"first name\\\":\\\"x\\\"}\"}"}</r>`,
			want:  []string{`{"first name":"x"}`},
		},
		"xml in a text value is left to the raw scoring": {
			value: `<r><![CDATA[<s>{"first name":"a"}</s>]]></r>`,
			want:  nil,
		},
		"values beside a read error are kept": {
			value: `<r><!DOCTYPE d [<!ENTITY e "x">]><s>{"first name":"a"}</s></r>`,
			want:  []string{"first name"},
		},
	} {
		feeder, added := newFeeder(1000)
		feeder.carrier(c.value)
		if got := feederValues(added); !slices.Equal(got, c.want) {
			t.Errorf("%s: added %q, want %q", name, got, c.want)
		}
		if feeder.limit {
			t.Errorf("%s: unexpected limit", name)
		}
	}
}
