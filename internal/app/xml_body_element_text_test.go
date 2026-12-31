package app

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// xmlBodyMap records what the body processor exposes to the engine.
type xmlBodyMap struct {
	values map[string][]string
}

func (m *xmlBodyMap) Name() string                               { return "REQUEST_XML" }
func (m *xmlBodyMap) Get(string) []string                        { return nil }
func (m *xmlBodyMap) FindRegex(*regexp.Regexp) []types.MatchData { return nil }
func (m *xmlBodyMap) FindString(string) []types.MatchData        { return nil }
func (m *xmlBodyMap) FindAll() []types.MatchData                 { return nil }
func (m *xmlBodyMap) Add(key string, value string)               { m.values[key] = append(m.values[key], value) }
func (m *xmlBodyMap) Set(key string, values []string)            { m.values[key] = values }
func (m *xmlBodyMap) SetIndex(key string, _ int, value string) {
	m.values[key] = append(m.values[key], value)
}
func (m *xmlBodyMap) Remove(key string) { delete(m.values, key) }

// xmlBodySingle is a single-value collection that always reads empty.
type xmlBodySingle struct{}

func (xmlBodySingle) Get() string                { return "" }
func (xmlBodySingle) FindAll() []types.MatchData { return nil }
func (xmlBodySingle) Name() string               { return "INBOUND_DATA_ERROR" }

// xmlBodyVariables carries the recording XML collection.
type xmlBodyVariables struct {
	plugintypes.TransactionVariables
	xml collection.Map
}

func (v xmlBodyVariables) RequestXML() collection.Map          { return v.xml }
func (v xmlBodyVariables) InboundDataError() collection.Single { return xmlBodySingle{} }

// runXMLBodyProcessor runs the engine XML body processor over body and
// returns what it exposed under the XPath selectors.
func runXMLBodyProcessor(t *testing.T, body string) (content, attrs []string) {
	t.Helper()
	xml := &xmlBodyMap{values: map[string][]string{}}
	variables := xmlBodyVariables{xml: xml}
	if err := (aegisXMLBodyProcessor{}).ProcessRequest(strings.NewReader(body), variables, plugintypes.BodyProcessorOptions{}); err != nil &&
		!strings.Contains(err.Error(), "not an XML document") {
		t.Fatalf("process: %v", err)
	}
	return xml.values["/*"], xml.values["//@*"]
}

// TestXMLBodyElementTexts pins which text views of an XML body the engine
// inspects: a kept joined view is one value that carries the element texts it
// joins, so those texts are not exposed again beside it, while element texts
// no kept join carries, and values the reader itself reassembled, keep their
// own values. Attribute values are exposed beside them either way.
func TestXMLBodyElementTexts(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		body       string
		content    []string
		attributes []string
	}{
		"joins carry their element texts": {
			body:    `<r><a>one</a><b>two</b></r>`,
			content: []string{"onetwo"},
		},
		"white space between runs keeps every element text": {
			body:    "<r>\n  <a>one</a>\n  <b>two</b>\n</r>",
			content: []string{"one", "two"},
		},
		"text cut by a comment is one value": {
			body:    `<r>ev<!-- c -->il</r>`,
			content: []string{"evil"},
		},
		"own text beside a child keeps its joined value": {
			body:    `<p>a<i>zz</i>b</p>`,
			content: []string{"ab", "azzb"},
		},
		"element texts outside a kept join keep their values": {
			body:    `<d><i>a</i><i>b</i></d><d>zz</d>`,
			content: []string{"zz", "ab"},
		},
		"attribute values are exposed beside the joined view": {
			body:       `<r a="x"><a>one</a><b>two</b></r>`,
			content:    []string{"onetwo"},
			attributes: []string{"x"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			content, attrs := runXMLBodyProcessor(t, c.body)
			if !slices.Equal(content, c.content) {
				t.Errorf("element content = %q, want %q", content, c.content)
			}
			if !slices.Equal(attrs, c.attributes) {
				t.Errorf("attribute values = %q, want %q", attrs, c.attributes)
			}
		})
	}
}
