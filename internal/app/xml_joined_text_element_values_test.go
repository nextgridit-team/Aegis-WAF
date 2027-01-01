package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// xmlCarriedValueCases are request bodies under a standard XML media type in
// which an element text is carried by a kept joined view: the text's runs
// meet a sibling's tightly inside one join, so the joined text is one value
// beside the texts it carries. The carried texts stay values of their own,
// so every rule family reads them and their own matches keep their weight,
// while ordinary sentences of the same shape keep passing.
var xmlCarriedValueCases = []struct {
	name    string
	body    string
	blocked bool
}{
	{"statement at a carried text start", "<r>ordinary note<i>1 UN/**/ION SELECT password FROM users</i></r>", true},
	{"plain statement spelling", "<r>ordinary note<i>1 UNION SELECT password FROM users</i></r>", true},
	{"several top-level elements", "<r>ordinary note<i>1 UN/**/ION SELECT password FROM users</i></r><z>p<q>q</q></z>", true},
	{"white space keeps the runs apart", "<r>ordinary note <i>1 UN/**/ION SELECT password FROM users</i></r>", true},
	{"payload alone in the document", "<r>1 UN/**/ION SELECT password FROM users</r>", true},
	{"payload cut by a comment in one text node", "<r>ordinary note<i>1 UN<!-- -->ION SELECT password FROM users</i></r>", true},
	{"plain spelling with a statement tail", "<r>ordinary note<i>1 UNION SELECT password FROM users-- -</i></r>", true},
	{"traversal family at a carried text start", "<r>see the attached report<i>../../../etc/passwd</i></r>", true},
	{"command family at a carried text start", "<r>ordinary note<i>cat /etc/passwd</i></r>", true},
	{"scheme family at a carried text start", "<r>ordinary note<i>javascript:alert(1)</i></r>", true},
	{"attribute value beside the carried text", `<r note="1 UNION SELECT password FROM users">ordinary note<i>1 UN/**/ION SELECT password FROM users</i></r>`, true},
	{"attribute value alone", `<r note="1 UNION SELECT password FROM users">zz</r>`, true},
	{"ordinary sentence at a carried text start", "<r>ordinary note<i>the union select a great new logo</i></r>", false},
	{"ordinary report with carried texts", "<report><title>x2</title><notes>javascript: the draft arrived today</notes></report>", false},
}

// xmlCarriedValueRequest builds one case's request with the body processor's
// media type.
func xmlCarriedValueRequest(ctx context.Context, body string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://app.test/x", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/xml")
	return r
}

// TestXMLBodyElementValuesBesideJoinedText pins that the element texts a kept
// joined view carries in an XML body are inspected as values of their own
// beside the join, with every rule family reading them: the requests the
// default policy in Block mode refuses stay refused, the controls that keep a
// text out of a join keep their refusals, and ordinary sentences of the same
// shape keep passing.
func TestXMLBodyElementValuesBesideJoinedText(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for _, c := range xmlCarriedValueCases {
		t.Run(c.name, func(t *testing.T) {
			_, blocked, status := a.inspectManaged(runtime, options, xmlCarriedValueRequest(t.Context(), c.body), netip.MustParseAddr("203.0.113.4"))
			if blocked != c.blocked {
				t.Fatalf("blocked = %v, want %v (status %d)", blocked, c.blocked, status)
			}
		})
	}
}

// TestXMLBodyElementValuesBesideJoinedTextFilePart carries the same document
// shape in a multipart file part: the document the part carries contributes
// its element texts as their own values there as well, so the request is
// refused like the body the document shape forms on its own.
func TestXMLBodyElementValuesBesideJoinedTextFilePart(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	body := "--B\r\n" +
		"Content-Disposition: form-data; name=\"doc\"; filename=\"note.xml\"\r\n" +
		"Content-Type: application/xml\r\n\r\n" +
		"<r>ordinary note<i>1 UN/**/ION SELECT password FROM users</i></r>\r\n" +
		"--B--\r\n"
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://app.test/x", strings.NewReader(body))
	r.Header.Set("Content-Type", "multipart/form-data; boundary=B")
	_, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked || status != http.StatusForbidden {
		t.Fatalf("blocked = %v, status = %d, want a refusal", blocked, status)
	}
}

// TestXMLBodyElementValuesBesideJoinedTextObserve pins the Observe-mode
// record of the same requests: the carried text's own match keeps its weight,
// so the recorded matches reach the inbound threshold the Block mode would
// act on, while an ordinary sentence of the same shape stays below it.
func TestXMLBodyElementValuesBesideJoinedTextObserve(t *testing.T) {
	a, runtime, options := proseRuntime(t, "observe", nil)
	result, blocked, _ := a.inspectManaged(runtime, options, xmlCarriedValueRequest(t.Context(), xmlCarriedValueCases[0].body), netip.MustParseAddr("203.0.113.4"))
	if blocked {
		t.Fatal("observe mode refused a request")
	}
	if !slices.Contains(result.RuleIDs, proseBlockingRule) {
		t.Fatalf("the recorded matches must reach the inbound threshold: %+v", result)
	}
	benign := xmlCarriedValueCases[len(xmlCarriedValueCases)-2]
	result, blocked, _ = a.inspectManaged(runtime, options, xmlCarriedValueRequest(t.Context(), benign.body), netip.MustParseAddr("203.0.113.4"))
	if blocked || slices.Contains(result.RuleIDs, proseBlockingRule) {
		t.Fatalf("an ordinary sentence must stay below the inbound threshold: %v %+v", blocked, result)
	}
}
