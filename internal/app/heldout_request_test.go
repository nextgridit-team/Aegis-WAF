package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// heldOutTemplateEncoders mirrors the encoders tests/efficacy.py applies to
// {{enc:TEXT}} templates in held-out cases. Only the encoders the pack-owned
// sets use are implemented; any other name fails the test rather than
// sending the template text unexpanded.
var heldOutTemplateEncoders = map[string]func(string) string{
	"url": pythonQuote,
}

// pythonQuote percent-encodes every byte except ASCII letters, digits and
// "_.-~", as Python's urllib.parse.quote(s, safe="") does.
func pythonQuote(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.-~", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// expandHeldOutTemplates expands {{enc1,enc2:TEXT}} templates, applying the
// encoders left to right. As in tests/efficacy.py, the closing "}}" is the
// last of a run of braces, so TEXT may end in "}". It fails on an unknown
// encoder or an unterminated template.
func expandHeldOutTemplates(s string) (string, error) {
	var out strings.Builder
	for {
		start := strings.Index(s, "{{")
		if start < 0 {
			out.WriteString(s)
			return out.String(), nil
		}
		out.WriteString(s[:start])
		rest := s[start+2:]
		colon := strings.IndexByte(rest, ':')
		end := strings.Index(rest, "}}")
		if colon < 0 || end < 0 || end < colon {
			return "", fmt.Errorf("unterminated held-out template in %q", s)
		}
		for end+2 < len(rest) && rest[end+2] == '}' {
			end++
		}
		text := rest[colon+1 : end]
		for _, name := range strings.Split(rest[:colon], ",") {
			encode, ok := heldOutTemplateEncoders[name]
			if !ok {
				return "", fmt.Errorf("held-out template encoder %q is not supported here", name)
			}
			text = encode(text)
		}
		out.WriteString(text)
		s = rest[end+2:]
	}
}

// expandHeldOutValue expands templates in every string of a decoded JSON
// value, as tests/efficacy.py does before it serializes body_json.
func expandHeldOutValue(value any) (any, error) {
	switch v := value.(type) {
	case string:
		return expandHeldOutTemplates(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			expanded, e := expandHeldOutValue(item)
			if e != nil {
				return nil, e
			}
			out[i] = expanded
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			expanded, e := expandHeldOutValue(item)
			if e != nil {
				return nil, e
			}
			out[key] = expanded
		}
		return out, nil
	default:
		return v, nil
	}
}

// heldOutBody returns a case's request body: "body" verbatim after template
// expansion, or "body_json" expanded and serialized. A case with neither has
// an empty body.
func heldOutBody(testCase map[string]any) (string, error) {
	if raw, ok := testCase["body"].(string); ok {
		return expandHeldOutTemplates(raw)
	}
	document, ok := testCase["body_json"]
	if !ok {
		return "", nil
	}
	expanded, e := expandHeldOutValue(document)
	if e != nil {
		return "", e
	}
	raw, e := json.Marshal(expanded)
	if e != nil {
		return "", e
	}
	return string(raw), nil
}

// heldOutRequest builds the request a recorded held-out case describes, as
// tests/efficacy.py sends it: method, expanded path, body and Content-Type.
// Cases that need efficacy.py's multipart builder are not supported here and
// fail the test.
func heldOutRequest(t *testing.T, testCase map[string]any) *http.Request {
	t.Helper()
	if _, ok := testCase["multipart"]; ok {
		t.Fatalf("%s: multipart held-out cases are not supported by the pack test", testCaseString(testCase, "id"))
	}
	method := testCaseString(testCase, "method")
	if method == "" {
		method = "GET"
	}
	path, e := expandHeldOutTemplates(testCaseString(testCase, "path"))
	if e != nil {
		t.Fatal(e)
	}
	if path == "" {
		path = "/"
	}
	body, e := heldOutBody(testCase)
	if e != nil {
		t.Fatal(e)
	}
	var reader io.Reader = strings.NewReader(body)
	r := httptest.NewRequestWithContext(context.Background(), method, "http://heldout.test"+path, reader)
	r.Header.Set("User-Agent", "Aegis-efficacy-heldout/1.0")
	r.Header.Set("Accept", "text/html")
	if headers, ok := testCase["headers"].(map[string]any); ok {
		if contentType, ok := headers["Content-Type"].(string); ok {
			r.Header.Set("Content-Type", contentType)
		}
	} else if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return r
}

// TestExpandHeldOutTemplates pins the expander to tests/efficacy.py's
// behavior: percent-encoding like urllib.parse.quote(safe=""), a closing
// brace run, and failure on unknown encoders or unterminated templates.
func TestExpandHeldOutTemplates(t *testing.T) {
	for in, want := range map[string]string{
		"/q?a={{url:alert.call(null, 1)}}": "/q?a=alert.call%28null%2C%201%29",
		"{{url:a~b_c-d.e}}":                "a~b_c-d.e",
		`x={{url:{"k":"v"}}}`:              `x=%7B%22k%22%3A%22v%22%7D`,
		"plain":                            "plain",
	} {
		if got, e := expandHeldOutTemplates(in); e != nil || got != want {
			t.Errorf("expandHeldOutTemplates(%q) = %q, %v; want %q", in, got, e, want)
		}
	}
	for _, bad := range []string{"{{b64:x}}", "{{url:x", "{{nocolon}}"} {
		if _, e := expandHeldOutTemplates(bad); e == nil {
			t.Errorf("expandHeldOutTemplates(%q) must fail", bad)
		}
	}
}
