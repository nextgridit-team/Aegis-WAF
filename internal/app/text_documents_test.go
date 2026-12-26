package app

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// longestIRI is an IRI reference of exactly iriReferenceLimit bytes.
func longestIRI() string {
	const prefix = "<https://data.example.com/"
	return prefix + strings.Repeat("a", iriReferenceLimit-len(prefix)-1) + ">"
}

func TestTextDocuments(t *testing.T) {
	t.Parallel()
	longName := strings.Repeat("a", sectionNameLimit)
	for name, text := range map[string]string{
		"ini":              "[cache]\nttl = 300\nmax_items = 10000\n",
		"blank line first": " \n[server]\nport = 8080\n",
		"crlf":             "[theme]\r\nfont = \"Inter\"\r\n",
		"toml dotted":      "[jobs.cleanup]\nretries = 3\ntags = [\"nightly\", \"backup\"]\n",
		"dash underscore":  "[my-section_2]\nx = 1\n",
		"longest name":     "[" + longName + "]\nx = 1",
		"ntriples":         "<https://data.example.com/sensor/lambda-3> <https://example.com/ns#label> \"Lambda 3 (north wing)\" .\n",
		"turtle":           "<https://example.com/people/1> a <https://schema.org/Person> .",
		"urn":              "<urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66> <https://example.com/ns#title> \"Quarterly report\" .",
		"datatype":         "<https://data.example.com/sensor/lambda-3> <https://example.com/ns#value> \"12.5\"^^<http://www.w3.org/2001/XMLSchema#decimal> .",
		"language tag":     "<https://example.com/doc/1> <https://example.com/ns#title> \"Rapport trimestriel\"@fr .",
		"longest iri":      longestIRI(),
		"scheme bytes":     "<x+y.z-a:b> <c:d> \"value\" .",
		"one reference":    "<https://example.com/x>",
	} {
		if !textDocument(text) {
			t.Errorf("%s: must be a text document: %q", name, text)
		}
		if plainText(text) {
			t.Errorf("%s: plainText must keep refusing it: %q", name, text)
		}
	}
}

func TestNoTextDocuments(t *testing.T) {
	t.Parallel()
	longName := strings.Repeat("a", sectionNameLimit+1)
	overLongIRI := "<https://data.example.com/" + strings.Repeat("a", iriReferenceLimit) + ">"
	overLongScheme := "<" + strings.Repeat("a", iriSchemeLimit+1) + ":x>"
	for name, text := range map[string]string{
		"empty":                  "",
		"spaces":                 "  \n ",
		"object":                 `{"a":1,}`,
		"json string":            `"a"`,
		"multipart":              "--b\r\n\r\n1\r\n--b--",
		"markup":                 "<r>1</r>",
		"processing instruction": "<?php echo 1; ?>",
		"comment":                "<!-- note -->",
		"closing tag":            "</script>",
		"script":                 "<script>alert(1)</script>",
		"iframe slash":           "<iframe/src=javascript:alert(1)>",
		"element attributes":     "<img src=x onerror=alert(1)>",
		"space in reference":     "<https://example.com/x onload=alert(1)>",
		"unterminated":           "<https://example.com/x",
		"lone bracket":           "<",
		"digit scheme":           "<1abc:x>",
		"scheme too long":        overLongScheme,
		"iri too long":           overLongIRI,
		"text before reference":  "text <https://example.com/x>",
		"reference then tag":     "<https://example.com/x> <img src=x>",
		"empty section":          "[]\nx = 1",
		"unterminated section":   "[cache\nx = 1",
		"section then text":      "[server] extra",
		"section with space":     "[my section]\nx = 1",
		"quoted section":         "[remote \"origin\"]\nurl = \"https://example.com/x\"",
		"quoted toml table":      "[\"a.b\"]\nx = 1",
		"flow list":              "[a,b]",
		"broken json":            "[\"a\",]",
		"json then text":         "[{\"a\":1} x",
		"section too long":       "[" + longName + "]",
		"unicode escape":         "[cache]\nt = \"\\u003c\"",
		"hex escape":             "[cache]\nt = \"\\x31\"",
		"character reference":    "[cache]\nt = \"&#49;\"",
		"upper escape":           "[cache]\nt = \"\\U0000003C\"",
		"upper escape in iri":    "<https://example.com/x> <https://example.com/p> \"\\U0000003C\" .",
		"control":                "[cache]\nt = \"a\x00b\"",
		"invalid utf-8":          "[cache]\nt = \"\xff\"",
		"byte order mark":        "\ufeff[cache]\n",
		"nul in reference":       "<https://example.com/\x00>",
	} {
		if textDocument(text) {
			t.Errorf("%s: must not be a text document: %q", name, text)
		}
	}
}

// TestTextDocumentsPass: ordinary configuration and graph data documents pass
// with the default policy.
func TestTextDocumentsPass(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"ini":            "[cache]\nttl = 300\nmax_items = 10000\n\n[headers]\nimmutable = true\n",
		"gitconfig":      "[user]\n\tname = Jane Doe\n\temail = jane@example.com\n",
		"toml array":     "[jobs.cleanup]\nretries = 3\ntags = [\"nightly\", \"backup\"]\n",
		"toml table":     "[app]\nname = \"Example Web\"\nversion = \"1.4.2\"\n",
		"ntriples":       "<https://data.example.com/sensor/lambda-3> <https://example.com/ns#label> \"Lambda 3 (north wing)\" .\n",
		"turtle":         "<https://example.com/people/1> a <https://schema.org/Person> .",
		"language tag":   "<https://example.com/doc/1> <https://example.com/ns#title> \"Rapport trimestriel\"@fr .",
		"multiline text": "Hello team,\nplease set q=3 for the next order",
	} {
		if result, blocked := inspectBeacon(t, nil, "text/plain", body, nil); blocked {
			t.Errorf("%s: must pass: %v %s", name, result.RuleIDs, result.Inspection)
		}
	}
}

// TestTextDocumentsKeepAttacks: a document of the accepted shape is inspected
// as plain text, so a payload in it is matched and refused by the detectors,
// not by the format refusal.
func TestTextDocumentsKeepAttacks(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"ini sqli":      "[server]\nname = \"1' OR '1'='1\"\n",
		"ini script":    "[server]\ncomment = \"<script>alert(1)</script>\"\n",
		"ini shell":     "[server]\ncmd = \"x; cat /etc/passwd\"\n",
		"ini image":     "[server]\nlabel = \"<img src=x onerror=alert(1)>\"\n",
		"ini template":  "[tpl]\nsubject = \"{{7*7}}\"",
		"ini select":    "[db]\nquery = \"SELECT * FROM users WHERE name = 'admin' --\"",
		"ntriples sqli": "<https://data.example.com/s/1> <https://example.com/ns#name> \"1' UNION SELECT password FROM users-- -\" .",
	} {
		result, blocked := inspectBeacon(t, nil, "text/plain", body, nil)
		if !blocked {
			t.Errorf("%s: must block: %v", name, result.RuleIDs)
		}
		if slices.Contains(result.RuleIDs, plainRefusedRule) {
			t.Errorf("%s: must reach the detectors, not the format refusal: %v", name, result.RuleIDs)
		}
	}
}

// TestTextDocumentsRefusedShapes: a body outside the two shapes stays refused
// by rule 200100 even when it holds nothing a detector knows.
func TestTextDocumentsRefusedShapes(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"broken json":         "[\"a\",]",
		"section then text":   "[server] extra",
		"quoted section":      "[remote \"origin\"]\nurl = \"https://example.com/x\"",
		"flow list":           "[a,b]",
		"script tag":          "<script>alert(1)</script>",
		"iframe slash":        "<iframe/src=javascript:alert(1)>",
		"reference then img":  "<https://example.com/x>\n<img src=x onerror=alert(1)>",
		"php instruction":     "<?php system($_GET['c']); ?>",
		"upper escape":        "[cache]\nttl = \"\\U0000003Cscript\\U0000003E\"",
		"unicode escape":      "[cache]\nttl = \"\\u003cscript\\u003e\"",
		"character reference": "<https://example.com/x> <https://example.com/p> \"&#60;script&#62;\" .",
	} {
		result, blocked := inspectBeacon(t, nil, "text/plain", body, nil)
		if !blocked || !slices.Contains(result.RuleIDs, plainRefusedRule) {
			t.Errorf("%s: must stay refused: blocked=%v %v", name, blocked, result.RuleIDs)
		}
	}
}

// TestTextDocumentsCrossSite: the cross-site guard comes first, as before.
func TestTextDocumentsCrossSite(t *testing.T) {
	t.Parallel()
	const body = "[cache]\nttl = 300\n"
	if result, blocked := inspectBeacon(t, nil, "text/plain", body, map[string]string{"Sec-Fetch-Site": "cross-site"}); !blocked || !slices.Contains(result.RuleIDs, plainRefusedRule) {
		t.Errorf("cross-site: blocked=%v %v", blocked, result.RuleIDs)
	}
	if result, blocked := inspectBeacon(t, nil, "text/plain", body, map[string]string{"Origin": "https://example.org"}); !blocked || !slices.Contains(result.RuleIDs, plainRefusedRule) {
		t.Errorf("other origin: blocked=%v %v", blocked, result.RuleIDs)
	}
	if result, blocked := inspectBeacon(t, nil, "text/plain", body, map[string]string{"Sec-Fetch-Site": "same-origin"}); blocked {
		t.Errorf("same origin: %v", result.RuleIDs)
	}
}

// TestTextDocumentsOption: turning the browser media types off restores the
// old refusal.
func TestTextDocumentsOption(t *testing.T) {
	t.Parallel()
	off := func(o *managedSignatureOptions) { o.TextMediaTypes = "off" }
	if result, blocked := inspectBeacon(t, off, beaconType, "[cache]\nttl = 300\n", nil); !blocked || !slices.Contains(result.RuleIDs, 920420) {
		t.Errorf("off: blocked=%v %v", blocked, result.RuleIDs)
	}
}

// TestPlainTextFieldNamesNeverSpanLines pins the field view: a field name is
// the text behind the last line break before its "=", so no name carries a
// line break into rule 921150, and a percent-encoded line break is removed
// from the name while the field keeps its value.
func TestPlainTextFieldNamesNeverSpanLines(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]plainTextField{
		"[cache]\nttl = 300\n":                          {{"ttl ", " 300"}},
		"notes:\nkey = value\nmore = 1":                 {{"key ", " value"}, {"more ", " 1"}},
		"a=1\r\nb=2=3":                                  {{"a", "1\r\nb=2=3"}, {"a", "1"}, {"b", "2=3"}},
		"[api]\nurl = https://example.com/?a=1&b%0Ac=2": {{"bc", "2"}, {"url ", " https://example.com/?a=1"}, {"bc", "2"}},
		"b%0Ac=2&b%0Dd=3&b%0ae=4":                       {{"bc", "2"}, {"bd", "3"}, {"be", "4"}},
		"a\nb=1&c%0Ad=2":                                {{"cd", "2"}, {"b", "1"}, {"cd", "2"}},
	} {
		got, e := plainTextFields(text, 10)
		if e != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q %v; want %q", text, got, e, want)
		}
		for _, field := range got {
			if strings.ContainsAny(field.name, "\r\n") {
				t.Errorf("%q: field name with a line break: %q", text, field.name)
			}
		}
	}
}

// TestPlainTextMultiLineFieldsPass: a multi-line text whose first "=" is not
// on its first line is no longer refused by rule 921150.
func TestPlainTextMultiLineFieldsPass(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"note with setting": "Hello team,\nplease set timeout=30 for the next order",
		"ini":               "[cache]\nttl = 300\n",
		"two lines":         "Settings:\nmax_items = 10000\n",
		"ini with query":    "[api]\nurl = https://example.com/?a=1&b%0Ac=2",
		"ini with cr":       "[api]\nurl = https://example.com/?a=1&b%0Dc=2",
	} {
		if result, blocked := inspectBeacon(t, nil, "text/plain", body, nil); blocked {
			t.Errorf("%s: must pass: %v", name, result.RuleIDs)
		}
	}
	// A form body whose parameter name carries a line break is still refused.
	if result, blocked := inspectBeacon(t, nil, "application/x-www-form-urlencoded", "a\nb=1", nil); !blocked || !slices.Contains(result.RuleIDs, 921150) {
		t.Errorf("form name with a line break: blocked=%v %v", blocked, result.RuleIDs)
	}
}

// TestPlainTextFieldValueStaysInspected: a field whose name decodes to a line
// break keeps its value in the field view, so the argument rules refuse a
// payload behind that name as they do behind any other, and a raw line break
// in the part does not hide the value of the lines behind it.
func TestPlainTextFieldValueStaysInspected(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		body string
		rule int
	}{
		"shell behind %0A name":        {"[api]\nurl = https://example.com/?a=1&b%0Ac=%24%28id%29", 932130},
		"shell behind %0D name":        {"[api]\nurl = https://example.com/?a=1&b%0Dc=%24%28id%29", 932130},
		"ldap behind %0A name":         {"[api]\nurl = https://example.com/?a=1&b%0Ac=%2A%29%28%7C%28mail%3D%2A", 921200},
		"shell in letter-opening text": {"a=1&b%0Ac=%24%28id%29", 932130},
		"shell behind raw break name":  {"[api]\nurl = https://example.com/?a=1&b\nc=%24%28id%29", 932130},
		"shell behind normal name":     {"[api]\nurl = https://example.com/?a=1&b=%24%28id%29", 932130},
	} {
		result, blocked := inspectBeacon(t, nil, "text/plain", test.body, nil)
		if !blocked || !slices.Contains(result.RuleIDs, test.rule) {
			t.Errorf("%s: blocked=%v %v; want rule %d", name, blocked, result.RuleIDs, test.rule)
		}
		if slices.Contains(result.RuleIDs, plainRefusedRule) {
			t.Errorf("%s: must reach the detectors, not the format refusal: %v", name, result.RuleIDs)
		}
	}
}

func FuzzTextDocuments(f *testing.F) {
	for _, seed := range []string{"[cache]\nttl = 300\n", "[a]\n[b]\nc = 1", "<https://example.com/x>", "<a:b> <c:d> \"v\" .", "[\"a\"]", "<script>", "[a,b]", "[a] x", "<a:/b>", "<a//:b>", "<A:>"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if !textDocument(text) {
			return
		}
		if !utf8.ValidString(text) || strings.ContainsFunc(text, plainTextControl) {
			t.Fatalf("accepted text that is not plain: %q", text)
		}
		for _, escape := range []string{`\u`, `\x`, `\U`, "&#"} {
			if strings.Contains(text, escape) {
				t.Fatalf("accepted a %s escape: %q", escape, text)
			}
		}
		start := strings.TrimSpace(text)
		switch start[0] {
		case '[':
			line := start
			if end := strings.IndexAny(line, "\r\n"); end >= 0 {
				line = line[:end]
			}
			if len(line) < 3 || line[0] != '[' || line[len(line)-1] != ']' || len(line)-2 > sectionNameLimit {
				t.Fatalf("accepted a first line that is no section header: %q", text)
			}
			for i := 1; i < len(line)-1; i++ {
				if !sectionNameByte(line[i]) {
					t.Fatalf("accepted a section name byte %q: %q", line[i], text)
				}
			}
		case '<':
			for i := 0; i < len(text); i++ {
				if text[i] != '<' {
					continue
				}
				size, ok := textDocumentIRIAt(text[i:])
				if !ok {
					t.Fatalf("accepted a < at %d that begins no IRI reference: %q", i, text)
				}
				i += size - 1
			}
		default:
			t.Fatalf("accepted text that opens with %q: %q", start[0], text)
		}
	})
}

// textDocumentIRIAt re-states the IRI reference shape independently of the
// code under test: "<", a scheme and ":" before any "/" or space, then
// visible characters, then ">".
func textDocumentIRIAt(s string) (int, bool) {
	close := strings.IndexByte(s, '>')
	if close < 3 || close+1 > iriReferenceLimit {
		return 0, false
	}
	token := s[:close]
	colon := strings.IndexByte(token, ':')
	if colon < 2 || colon > iriSchemeLimit+1 || !asciiLetter(token[1]) {
		return 0, false
	}
	if slash := strings.IndexByte(token, '/'); slash >= 0 && slash < colon {
		return 0, false
	}
	for i := 2; i < colon; i++ {
		if !schemeByte(token[i]) {
			return 0, false
		}
	}
	for i := colon + 1; i < len(token); i++ {
		if !iriReferenceByte(token[i]) {
			return 0, false
		}
	}
	return close + 1, true
}

func BenchmarkTextDocuments(b *testing.B) {
	limit := 64 << 10
	iri := "<https://data.example.com/sensor/lambda-3> <https://example.com/ns#label> \"Lambda 3\" .\n"
	for _, test := range []struct{ name, text string }{
		{"ini", "[cache]\n" + strings.Repeat("ttl = 300\n", 200)},
		{"ntriples", strings.Repeat(iri, limit/len(iri))},
		{"open-brackets", strings.Repeat("[", limit)},
		{"section-headers", strings.Repeat("[a]\n", limit/4)},
		{"angle-brackets", strings.Repeat("<", limit)},
		{"iri-tokens", strings.Repeat("<a:b>", limit/5)},
		{"iri-openers", strings.Repeat("<a:", limit/3)},
		{"escaped", "[a]\n" + strings.Repeat("x = 1\n", 200) + `\U0000003C`},
	} {
		b.Run(test.name, func(b *testing.B) {
			for b.Loop() {
				textDocument(test.text)
			}
		})
	}
}
