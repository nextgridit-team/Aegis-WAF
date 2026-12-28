package app

import (
	"strings"
	"testing"
)

// The JSON object-key reader (json_key_inspection.go): a lexer-only pass
// that reads a body's object keys with their escapes decoded, the way the
// application receives them, under the bounds the other argument channels
// keep.

func TestJSONKeyArgumentsReadsKeys(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		body string
		want []jsonKeyArgument
	}{
		"flat object": {
			body: `{"first name":"a","note":"b","c":1}`,
			want: []jsonKeyArgument{{name: "json_key.0", value: "first name"}},
		},
		"nested keys keep their position": {
			body: `{"a":{"deep key":"x"},"user name":"y"}`,
			want: []jsonKeyArgument{
				{name: "json_key.1", value: "deep key"},
				{name: "json_key.2", value: "user name"},
			},
		},
		"array members are not keys": {
			body: `{"list":["a:b","c:d"],"after wards":1}`,
			want: []jsonKeyArgument{{name: "json_key.1", value: "after wards"}},
		},
		"escaped quote in key": {
			body: `{"a\"b:c":1}`,
			want: []jsonKeyArgument{{name: "json_key.0", value: `a"b:c`}},
		},
		"unicode escape decodes": {
			body: `{"\u0060id\u0060":"x"}`,
			want: []jsonKeyArgument{{name: "json_key.0", value: "`id`"}},
		},
		"surrogate pair decodes": {
			body: "{\"\\ud83d\\ude80 note\":1}",
			want: []jsonKeyArgument{{name: "json_key.0", value: "\U0001f680 note"}},
		},
		"lone surrogate is the replacement character": {
			body: "{\"\\ud800 note\":1}",
			want: []jsonKeyArgument{{name: "json_key.0", value: "\ufffd note"}},
		},
		"standard escapes decode": {
			body: `{"a\nb\tc\\d\/e":1}`,
			want: []jsonKeyArgument{{name: "json_key.0", value: "a\nb\tc\\d/e"}},
		},
		"unknown escape stays as written": {
			body: `{"a\xb":1}`,
			want: []jsonKeyArgument{{name: "json_key.0", value: `a\xb`}},
		},
		"short unicode escape stays as written": {
			body: `{"a\u12":1}`,
			want: []jsonKeyArgument{{name: "json_key.0", value: `a\u12`}},
		},
		"unterminated string ends at its own position": {
			body: `{"first key":"x","second key":"y` + "\n" + `","third key":1}`,
			want: []jsonKeyArgument{
				{name: "json_key.0", value: "first key"},
				{name: "json_key.1", value: "second key"},
				{name: "json_key.2", value: "third key"},
			},
		},
		"colon after whitespace still names a key": {
			body: "{\"a\"  :  1,\"b c\":2}",
			want: []jsonKeyArgument{{name: "json_key.1", value: "b c"}},
		},
		"identifier-shaped keys are skipped": {
			body: `{"userName":"a","address.line1":"b","created-at":"c","x":1}`,
			want: nil,
		},
		"empty key is skipped": {
			body: `{"":"a"}`,
			want: nil,
		},
		"string values are not keys": {
			body: `{"a":"b:c"}`,
			want: nil,
		},
		"scalar document has no keys": {
			body: `"a:b"`,
			want: nil,
		},
		"invalid document still has its keys read": {
			body: "{\"not json at all\" : , \"still a key\":1}",
			want: []jsonKeyArgument{
				{name: "json_key.0", value: "not json at all"},
				{name: "json_key.1", value: "still a key"},
			},
		},
	} {
		got, limit := jsonKeyArguments([]byte(c.body))
		if limit {
			t.Errorf("%s: unexpected limit", name)
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: entry %d got %+v, want %+v", name, i, got[i], c.want[i])
			}
		}
	}
}

func TestJSONKeyArgumentsBounds(t *testing.T) {
	t.Parallel()
	prefix := "{" // every key carries a space, so none is syntax-free
	body := strings.Builder{}
	body.WriteString(prefix)
	for i := 0; i < jsonKeyInspectMaxValues+1; i++ {
		if i > 0 {
			body.WriteByte(',')
		}
		body.WriteString("\"a b" + string(rune('a'+i%26)) + "\":1")
	}
	body.WriteString("}")
	arguments, limit := jsonKeyArguments([]byte(body.String()))
	if !limit || len(arguments) != jsonKeyInspectMaxValues {
		t.Fatalf("count bound: limit=%v arguments=%d, want %d within the bound", limit, len(arguments), jsonKeyInspectMaxValues)
	}
	long := `{"` + strings.Repeat("a ", jsonKeyInspectMaxKeyBytes/2+1) + `":1}`
	if arguments, limit = jsonKeyArguments([]byte(long)); !limit || len(arguments) != 0 {
		t.Fatalf("size bound: limit=%v arguments=%d, want none within the bound", limit, len(arguments))
	}
	within := `{"a b":1}`
	if arguments, limit = jsonKeyArguments([]byte(within)); limit || len(arguments) != 1 {
		t.Fatalf("a body inside the bounds: limit=%v arguments=%v", limit, arguments)
	}
}
