package app

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

// heldOutMultipartBoundary is the legit corpus's multipart_boundary
// (tests/efficacy/legit/corpus.json). The walker reuses it so a multipart
// held-out case replays the exact request tests/efficacy.py's heldout phase
// sends through corpus_request_body and corpus_headers.
const heldOutMultipartBoundary = "aegisEfficacyBoundary7d1f3c9b2e"

// heldOutMultipartContentType is the Content-Type corpus_headers defaults a
// multipart case to when the case carries no explicit one.
const heldOutMultipartContentType = "multipart/form-data; boundary=" + heldOutMultipartBoundary

// heldOutMultipartBody renders a recorded case's "multipart" parts the way
// tests/efficacy.py's corpus_request_body does: the shared boundary, one
// Content-Disposition line per part with the optional filename, the optional
// part Content-Type, then the part content — a plain string whose
// {{encoder:…}} templates were expanded by heldout_expand's walk into the
// parts array (the caller expands them the same way), or the decoded
// content_b64. The closing boundary terminates the body.
func heldOutMultipartBody(t *testing.T, parts []any) string {
	t.Helper()
	var out strings.Builder
	for _, item := range parts {
		part, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("multipart part is not an object: %v", item)
		}
		name := testCaseString(part, "name")
		if name == "" {
			t.Fatalf("multipart part without a name: %v", part)
		}
		head := "--" + heldOutMultipartBoundary + "\r\n" +
			"Content-Disposition: form-data; name=\"" + name + "\""
		if filename := testCaseString(part, "filename"); filename != "" {
			head += "; filename=\"" + filename + "\""
		}
		head += "\r\n"
		if contentType := testCaseString(part, "content_type"); contentType != "" {
			head += "Content-Type: " + contentType + "\r\n"
		}
		out.WriteString(head)
		out.WriteString("\r\n")
		if raw, ok := part["content_b64"].(string); ok {
			decoded, e := base64.StdEncoding.DecodeString(raw)
			if e != nil {
				t.Fatalf("multipart part %s: content_b64: %v", name, e)
			}
			out.Write(decoded)
		} else {
			content, e := expandHeldOutTemplates(testCaseString(part, "content"))
			if e != nil {
				t.Fatalf("multipart part %s: content: %v", name, e)
			}
			out.WriteString(content)
		}
		out.WriteString("\r\n")
	}
	out.WriteString("--" + heldOutMultipartBoundary + "--\r\n")
	return out.String()
}

// TestHeldOutMultipartBody pins the rendering against tests/efficacy.py's
// corpus_request_body byte for byte on the shapes recorded cases use: named
// parts, a filename part, a part content type and a base64 part.
func TestHeldOutMultipartBody(t *testing.T) {
	t.Parallel()
	rendered := heldOutMultipartBody(t, []any{
		map[string]any{"name": "note", "content": "plain text"},
		map[string]any{"name": "file", "filename": "a.txt", "content_type": "text/plain", "content": "body"},
		map[string]any{"name": "blob", "content_b64": "AQI="},
	})
	expected := fmt.Sprintf("--%s\r\n"+
		"Content-Disposition: form-data; name=\"note\"\r\n"+
		"\r\n"+
		"plain text\r\n"+
		"--%s\r\n"+
		"Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n"+
		"Content-Type: text/plain\r\n"+
		"\r\n"+
		"body\r\n"+
		"--%s\r\n"+
		"Content-Disposition: form-data; name=\"blob\"\r\n"+
		"\r\n"+
		"\x01\x02\r\n"+
		"--%s--\r\n",
		heldOutMultipartBoundary, heldOutMultipartBoundary, heldOutMultipartBoundary, heldOutMultipartBoundary)
	if rendered != expected {
		t.Fatalf("multipart rendering mismatch:\n%q\nwant\n%q", rendered, expected)
	}
}
