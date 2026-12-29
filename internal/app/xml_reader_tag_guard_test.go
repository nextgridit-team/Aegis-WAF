package app

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// aegisXMLCountingReader counts the bytes read through it.
type aegisXMLCountingReader struct {
	r io.Reader
	n int
}

func (c *aegisXMLCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// The start-tag guard of the Aegis XML reader (Coraza v3.9.0 parity): a start
// tag that holds more attributes than the value limit can keep is cut while
// reading, so its attribute list is never built in full, and attributes inside
// text, comments, CDATA sections, processing instructions and directives are
// not counted against the limit.
func TestAegisXMLValueLimitStartTag(t *testing.T) {
	tests := []struct {
		name          string
		body          string
		limit         int
		wantAttrs     []string
		wantContent   []string
		wantTruncated bool
		// wantJoined, when set, is how many joined values the read keeps:
		// the top-level element's join is kept past the value limit, so a
		// run-dense body keeps exactly one.
		wantJoined int
		// maxRead, when set, is the most bytes of the body that may be read.
		maxRead int
	}{
		{
			name:          "one tag with more attributes than the limit",
			body:          `<r a b="2" c=3 d='4' e/>`,
			limit:         3,
			wantAttrs:     []string{"a", "2", "3"},
			wantTruncated: true,
		},
		{
			name:      "one tag with exactly the limit",
			body:      `<r a b="2" c=3/>`,
			limit:     3,
			wantAttrs: []string{"a", "2", "3"},
		},
		{
			name:      "names, spaces and '>' inside a quoted value are not attributes",
			body:      `<r a="b c > d=e f" g = 'h "i" j'/>`,
			limit:     2,
			wantAttrs: []string{"b c > d=e f", `h "i" j`},
		},
		{
			name:        "a tag written inside a comment or a CDATA section is not counted",
			body:        `<r><!-- <x a b c d e f> --><![CDATA[<x a b c d e f>]]></r>`,
			limit:       2,
			wantContent: []string{"<x a b c d e f>"},
		},
		{
			name:        "a processing instruction with attribute-like words is not counted",
			body:        `<r><?p a b c d e?><t>x</t></r>`,
			limit:       1,
			wantContent: []string{"x"},
		},
		{
			name:          "a tag of many attributes is not read to its end",
			body:          "<r" + strings.Repeat(" a", 200000) + "/>",
			limit:         3,
			wantAttrs:     []string{"a", "a", "a"},
			wantTruncated: true,
			maxRead:       8192,
		},
		{
			name:          "a body of many small elements keeps only the limit's values",
			body:          "<r>" + strings.Repeat("<a>1</a>", 50000) + "</r>",
			limit:         3,
			wantContent:   []string{"1", "1", "1"},
			wantTruncated: true,
			wantJoined:    1,
		},
		{
			name:          "a cut inside a later start tag keeps the top-level element's partial join",
			body:          `<r><t>docu</t><t>ment.cookie</t><x a b c d e f/>`,
			limit:         3,
			wantAttrs:     []string{"a"},
			wantContent:   []string{"docu", "ment.cookie"},
			wantTruncated: true,
			wantJoined:    1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := &aegisXMLCountingReader{r: strings.NewReader(tt.body)}
			read, err := readAegisXML(body, aegisXMLLimits{valueLimit: tt.limit})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(read.attrs, tt.wantAttrs) {
				t.Errorf("attribute values: got %q, want %q", read.attrs, tt.wantAttrs)
			}
			if !slices.Equal(read.content, tt.wantContent) {
				t.Errorf("text values: got %q, want %q", read.content, tt.wantContent)
			}
			if tt.wantJoined > 0 && len(read.joined) != tt.wantJoined {
				t.Errorf("joined values: got %d, want %d", len(read.joined), tt.wantJoined)
			}
			if read.truncated != tt.wantTruncated {
				t.Errorf("truncated: got %v, want %v", read.truncated, tt.wantTruncated)
			}
			if tt.maxRead > 0 && body.n > tt.maxRead {
				t.Errorf("read %d bytes of %d, want at most %d", body.n, len(tt.body), tt.maxRead)
			}
		})
	}
}

// The request path carries the same bound: a start tag with more attributes
// than argument_limit is refused as an argument-limit setup denial in Block,
// and a tag with exactly the limit is inspected and accepted.
func TestAegisXMLValueLimitStartTagRequest(t *testing.T) {
	flood := "<r" + strings.Repeat(" a", 200000) + "/>"
	result, blocked, status := inspectAegisXMLRequest(t, flood, func(o *managedSignatureOptions) { o.ArgumentLimit = 3 })
	if !blocked || status != http.StatusBadRequest || !slices.Contains(result.RuleIDs, 200005) {
		t.Errorf("attribute-flood request: blocked=%v status=%d ids=%v", blocked, status, result.RuleIDs)
	}
	if result.RequestBodyError != "argument limit 3 exceeded" {
		t.Errorf("attribute-flood reason: %q", result.RequestBodyError)
	}
	if result, blocked, status := inspectAegisXMLRequest(t, `<r a="1" b="2"/>`, func(o *managedSignatureOptions) { o.ArgumentLimit = 2 }); blocked || status != 0 {
		t.Errorf("tag at the argument limit refused: blocked=%v status=%d ids=%v", blocked, status, result.RuleIDs)
	}
}
