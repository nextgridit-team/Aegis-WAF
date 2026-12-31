package app

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Regression tests for the XML body-processor advisories fixed in Coraza
// v3.8.2 (and the v3.9.0 value bound), exercised through the Aegis XML reader
// that replaces the stock reader for standard XML media types.

func readAegisXMLTest(t *testing.T, body string, limits aegisXMLLimits) (aegisXMLRead, error) {
	t.Helper()
	return readAegisXML(strings.NewReader(body), limits)
}

func inspectAegisXMLRequest(t *testing.T, body string, mutate func(*managedSignatureOptions)) (managedSignatureResult, bool, int) {
	t.Helper()
	a, runtime, options := proseRuntime(t, "block", mutate)
	r := advisoryRequest(http.MethodPost, "/api/xml", "application/xml", body)
	result, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if e := r.Body.Close(); e != nil {
		t.Error(e)
	}
	return result, blocked, status
}

// GHSA-8r4w-h428-g8g3: text split by a comment, CDATA section or processing
// instruction is stored joined as well as in its own parts, and a rule over
// the element content sees the text the application reads.
func TestAegisXMLAdvisoryJoinedText(t *testing.T) {
	for name, body := range map[string]string{
		"comment": `<r><t>al<!-- cut -->ert</t></r>`,
		"cdata":   `<r><t>al<![CDATA[ert]]></t></r>`,
		"pi":      `<r><t>al<?page 1?>ert</t></r>`,
	} {
		t.Run(name, func(t *testing.T) {
			read, err := readAegisXMLTest(t, body, aegisXMLLimits{})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(read.content, "alert") {
				t.Errorf("joined text missing from %q", read.content)
			}
		})
	}
	// Parts separated by white space are not a word the application reads as
	// one, so they are not joined.
	read, err := readAegisXMLTest(t, `<r><t>al <!-- cut --> ert</t></r>`, aegisXMLLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(read.content, "alert") {
		t.Errorf("white-space-separated parts joined: %q", read.content)
	}
	rule := advisoryScoreRule(958010, "XML:/*", "@contains alert", "", "joined xml element text")
	a, runtime, options := advisoryRuntime(t, map[string]string{"REQUEST-905-XML-ADVISORY.conf": rule})
	r := advisoryRequest(http.MethodPost, "/api/notes", "application/xml", `<r><t>al<!-- cut -->ert</t></r>`)
	result, blocked := inspectAdvisory(t, a, runtime, options, r)
	if !blocked || !slices.Contains(result.RuleIDs, 958010) {
		t.Errorf("joined text not inspected by rules: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

// GHSA-2ch7-3w32-hp44: attribute values are also stored with XML 1.0 3.3.3
// white-space normalisation, keeping the decoder's own value.
func TestAegisXMLAdvisoryAttributeWhitespace(t *testing.T) {
	for name, test := range map[string]struct{ body, raw string }{
		"tab":  {"<r a=\"one\ttwo\"/>", "one\ttwo"},
		"crlf": {"<r a=\"one\r\ntwo\"/>", "one\ntwo"},
		"lf":   {"<r a=\"one\ntwo\"/>", "one\ntwo"},
	} {
		t.Run(name, func(t *testing.T) {
			read, err := readAegisXMLTest(t, test.body, aegisXMLLimits{})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(read.attrs, "one two") {
				t.Errorf("normalised attribute value missing from %q", read.attrs)
			}
			if !slices.Contains(read.attrs, test.raw) {
				t.Errorf("raw attribute value missing from %q", read.attrs)
			}
		})
	}
	rule := advisoryScoreRule(958011, "XML://@*", "@contains one two", "", "normalised xml attribute value")
	a, runtime, options := advisoryRuntime(t, map[string]string{"REQUEST-905-XML-ADVISORY.conf": rule})
	r := advisoryRequest(http.MethodPost, "/api/notes", "application/xml", "<r a=\"one\ttwo\"/>")
	result, blocked := inspectAdvisory(t, a, runtime, options, r)
	if !blocked || !slices.Contains(result.RuleIDs, 958011) {
		t.Errorf("normalised attribute value not inspected by rules: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

// GHSA-hr3f-35xh-wv3h: a leading line break in element text is kept as an
// extra value rather than dropped by trimming, so a rule reads it.
func TestAegisXMLAdvisoryLeadingLineBreak(t *testing.T) {
	body := "<r><t>\ncat /tmp/example\n</t></r>"
	read, err := readAegisXMLTest(t, body, aegisXMLLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(read.content, "\ncat /tmp/example") {
		t.Errorf("leading line break value missing from %q", read.content)
	}
	rule := advisoryScoreRule(958012, "XML:/*", `@rx ^\x0a`, "", "xml element text starting with a line break")
	a, runtime, options := advisoryRuntime(t, map[string]string{"REQUEST-905-XML-ADVISORY.conf": rule})
	r := advisoryRequest(http.MethodPost, "/api/notes", "application/xml", body)
	result, blocked := inspectAdvisory(t, a, runtime, options, r)
	if !blocked || !slices.Contains(result.RuleIDs, 958012) {
		t.Errorf("leading line break not inspected by rules: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

// A leading next line (U+0085) in element text is kept the same way: the
// trimming drops it from the value, while a document reader keeps it at the
// start of the text node, so the value carrying it stays inspectable.
func TestAegisXMLElementTextLeadingNextLine(t *testing.T) {
	read, err := readAegisXMLTest(t, "<r><t>\u0085notes and plans</t></r>", aegisXMLLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(read.content, "\u0085notes and plans") {
		t.Errorf("leading next line value missing from %q", read.content)
	}
	if !slices.Contains(read.content, "notes and plans") {
		t.Errorf("trimmed value missing from %q", read.content)
	}
}

// GHSA-cj6x-9248-qp4j: an entity reference XML 1.0 does not declare is a
// parse error, while the predefined and character references and references
// in comments, CDATA sections and processing instructions are accepted.
func TestAegisXMLAdvisoryUndeclaredEntity(t *testing.T) {
	for _, body := range []string{
		`<r>a &bogus; c</r>`,
		`<r>a &nbsp; c</r>`,
		`<r>a &#x; c</r>`,
		`<r>a &; c</r>`,
	} {
		if _, err := readAegisXMLTest(t, body, aegisXMLLimits{}); err == nil {
			t.Errorf("undeclared entity accepted in %s", body)
		}
	}
	for _, body := range []string{
		`<r>a &amp; &lt; &gt; &apos; &quot; &#65; &#x41; c</r>`,
		`<r><![CDATA[&bogus;]]></r>`,
		`<r><!-- &bogus; --></r>`,
		`<r><?p &bogus;?></r>`,
	} {
		if _, err := readAegisXMLTest(t, body, aegisXMLLimits{}); err != nil {
			t.Errorf("valid reference refused in %s: %v", body, err)
		}
	}
	if _, err := readAegisXMLTest(t, `<r>a &bogus c</r>`, aegisXMLLimits{}); err == nil {
		t.Error("unterminated entity reference accepted")
	}
	if _, err := readAegisXMLTest(t, `<r>a &bogus c</r>`, aegisXMLLimits{cutByBodyLimit: true}); err != nil {
		t.Errorf("unterminated reference in a body cut at the limit refused: %v", err)
	}
	result, blocked, status := inspectAegisXMLRequest(t, `<r>a &bogus; c</r>`, nil)
	if !blocked || status != http.StatusBadRequest || !slices.Contains(result.RuleIDs, 200002) {
		t.Errorf("undeclared entity request: blocked=%v status=%d ids=%v", blocked, status, result.RuleIDs)
	}
}

// GHSA-xr5r-w5hm-xvh5: an encoding declaration with blanks around "=" is
// checked, so a declared encoding other than UTF-8 is refused and a UTF-8
// declaration with the same spacing is accepted.
func TestAegisXMLAdvisoryEncodingDeclaration(t *testing.T) {
	for _, body := range []string{
		`<?xml version = "1.0" encoding = "UTF-16"?><r>x</r>`,
		`<?xml version = "1.0" encoding = "utf-16"?><r>x</r>`,
		`<?xml version = "1.0" encoding = "iso-8859-1"?><r>x</r>`,
		`<?xml version = 1.0?><r>x</r>`,
	} {
		if _, err := readAegisXMLTest(t, body, aegisXMLLimits{}); err == nil {
			t.Errorf("bad declaration accepted in %s", body)
		}
	}
	for _, body := range []string{
		`<?xml version = "1.0" encoding = "utf-8"?><r>x</r>`,
		`<?xml version="1.0" encoding="UTF-8"?><r>x</r>`,
		`<?xml version = "1.0"?><r>x</r>`,
	} {
		if _, err := readAegisXMLTest(t, body, aegisXMLLimits{}); err != nil {
			t.Errorf("valid declaration refused in %s: %v", body, err)
		}
	}
	result, blocked, status := inspectAegisXMLRequest(t, `<?xml version = "1.0" encoding = "UTF-16"?><r>x</r>`, nil)
	if !blocked || status != http.StatusBadRequest || !slices.Contains(result.RuleIDs, 200002) {
		t.Errorf("non-UTF-8 declaration request: blocked=%v status=%d ids=%v", blocked, status, result.RuleIDs)
	}
}

// GHSA-x956-5g5f-3c6r: a document that ends before its root element closes is
// a parse error, and is accepted only when the request body was cut at the
// body limit.
func TestAegisXMLAdvisoryTruncatedDocument(t *testing.T) {
	body := `<r><a>hello`
	if _, err := readAegisXMLTest(t, body, aegisXMLLimits{}); err == nil {
		t.Fatal("document ending before its root element closed accepted")
	}
	read, err := readAegisXMLTest(t, body, aegisXMLLimits{cutByBodyLimit: true})
	if err != nil {
		t.Fatalf("body cut at the limit refused: %v", err)
	}
	if !slices.Contains(read.content, "hello") {
		t.Errorf("truncated body content missing: %q", read.content)
	}
	result, blocked, status := inspectAegisXMLRequest(t, body, nil)
	if !blocked || status != http.StatusBadRequest || !slices.Contains(result.RuleIDs, 200002) {
		t.Errorf("truncated document request: blocked=%v status=%d ids=%v", blocked, status, result.RuleIDs)
	}
	// The same cut document is accepted when the policy body limit cuts it.
	cut := `<r><t>` + strings.Repeat("a", 5000)
	result, blocked, status = inspectAegisXMLRequest(t, cut, func(o *managedSignatureOptions) {
		o.BodyLimit, o.BodyLimitAction = 4096, "process_partial"
	})
	if blocked || status != 0 {
		t.Errorf("document cut by the body limit refused: blocked=%v status=%d ids=%v", blocked, status, result.RuleIDs)
	}
}

// The request-body recursion limit (Coraza v3.8.2 release note) makes a
// deeper document a body error at the limit and accepts a document at it.
func TestAegisXMLAdvisoryRecursionLimit(t *testing.T) {
	depth := func(n int) string {
		return strings.Repeat("<a>", n) + strings.Repeat("</a>", n)
	}
	if _, err := readAegisXMLTest(t, depth(4), aegisXMLLimits{maxDepth: 3}); err == nil {
		t.Error("document past the recursion limit accepted")
	}
	if _, err := readAegisXMLTest(t, depth(3), aegisXMLLimits{maxDepth: 3}); err != nil {
		t.Errorf("document at the recursion limit refused: %v", err)
	}
	result, blocked, status := inspectAegisXMLRequest(t, depth(1025), nil)
	if !blocked || status != http.StatusBadRequest || !slices.Contains(result.RuleIDs, 200002) {
		t.Errorf("document past the default recursion limit: blocked=%v status=%d ids=%v", blocked, status, result.RuleIDs)
	}
	if result, blocked, _ := inspectAegisXMLRequest(t, depth(1024), nil); blocked {
		t.Errorf("document at the default recursion limit refused: %+v", result)
	}
}

// The engine value bound of the stock XML reader (v3.9.0) applies to the
// Aegis reader too: values past the argument limit are dropped and the
// request is refused as an argument-limit setup denial.
func TestAegisXMLAdvisoryValueLimit(t *testing.T) {
	body := `<r><a>kept1</a><a>kept2</a><a>dropped3</a></r>`
	read, err := readAegisXMLTest(t, body, aegisXMLLimits{valueLimit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !read.truncated || slices.Contains(read.content, "dropped3") {
		t.Errorf("value limit not applied: truncated=%v content=%q", read.truncated, read.content)
	}
	result, blocked, status := inspectAegisXMLRequest(t, body, func(o *managedSignatureOptions) { o.ArgumentLimit = 2 })
	if !blocked || status != http.StatusBadRequest || !slices.Contains(result.RuleIDs, 200005) {
		t.Errorf("value limit request: blocked=%v status=%d ids=%v", blocked, status, result.RuleIDs)
	}
	if result.RequestBodyError != "argument limit 2 exceeded" {
		t.Errorf("value limit reason: %q", result.RequestBodyError)
	}
}
