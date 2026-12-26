package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const benignSVG = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" role="img" aria-label="Search">
  <title>Search</title>
  <path fill="none" stroke="currentColor" stroke-width="2" d="M10.5 3a7.5 7.5 0 1 0 4.55 13.46l4.74 4.75 1.42-1.42-4.75-4.74A7.5 7.5 0 0 0 10.5 3Z"/>
</svg>`

const benignRSS = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Example News</title>
    <link>https://example.com/news</link>
    <item><title>Quarterly results published</title><link>https://example.com/news/q3</link></item>
  </channel>
</rss>`

// TestReadAegisXML pins the parser contract: attribute values and element
// content are extracted, balanced documents Coraza's HTML auto-close list
// rejects (an RSS link element with text content) parse, and genuinely
// malformed documents fail.
func TestReadAegisXML(t *testing.T) {
	read, err := readAegisXML(strings.NewReader(benignRSS), aegisXMLLimits{})
	if err != nil {
		t.Fatalf("rss parse: %v", err)
	}
	joined := strings.Join(read.content, "\n") + "\n" + strings.Join(read.attrs, "\n")
	for _, want := range []string{"Example News", "https://example.com/news", "Quarterly results published"} {
		if !strings.Contains(joined, want) {
			t.Errorf("rss missing %q in %q", want, joined)
		}
	}
	_, err = readAegisXML(strings.NewReader(benignSVG), aegisXMLLimits{})
	if err != nil {
		t.Fatalf("svg parse: %v", err)
	}
	_, err = readAegisXML(strings.NewReader(`<?xml version="1.0"?><root></other>`), aegisXMLLimits{})
	if err == nil {
		t.Fatal("mismatched end element accepted")
	}
}

// TestXMLMediaTypes pins the default (setting on): documents under standard
// XML media types pass, markup attacks under the same types stay blocked with
// the XSS family inspecting parsed content, and malformed documents fail
// closed (issue #165).
func TestXMLMediaTypes(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer up.Close()
	app := managedPublicFixture(t, up.URL)
	benign := map[string]string{
		"image/svg+xml":                benignSVG,
		"image/svg+xml; charset=utf-8": benignSVG,
		"application/rss+xml":          benignRSS,
		"application/atom+xml":         `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Updates</title><link rel="self" href="https://example.com/feed"/></feed>`,
		"application/xhtml+xml":        `<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>Minutes</title></head><body><p>The union selected a new chairperson at the March meeting.</p></body></html>`,
		"application/mathml+xml":       `<?xml version="1.0"?><math xmlns="http://www.w3.org/1998/Math/MathML"><mrow><mi>a</mi></mrow></math>`,
		"application/problem+xml":      `<?xml version="1.0"?><problem xmlns="urn:example:rfc7807"><title>Conflict</title></problem>`,
		"application/x-plist":          `<?xml version="1.0"?><plist version="1.0"><dict><key>Name</key><string>Example Device</string></dict></plist>`,
		"text/xml":                     `<?xml version="1.0"?><list><item>1</item></list>`,
		// The stock trio routes through the engine processor too: an RSS
		// document under application/xml no longer trips the stock
		// reader's HTML auto-close list (rule 200002).
		"application/xml": benignRSS,
	}
	for contentType, body := range benign {
		request := contentTypeRequest("POST", "/api/items", contentType, body)
		recorder := httptest.NewRecorder()
		app.Public(recorder, request)
		if recorder.Code != 200 {
			event := <-app.access
			t.Errorf("%s benign got%d want200 rules=%v", contentType, recorder.Code, event.managed.RuleIDs)
			continue
		}
		<-app.access
	}
	attacks := []struct {
		contentType string
		body        string
		malformed   bool
		wantRule    int
	}{
		{"image/svg+xml", `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(document.cookie)</script></svg>`, false, 941390},
		{"image/svg+xml", `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><rect onload="alert(document.cookie)"/></svg>`, false, 941390},
		{"application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><item><description>see &lt;img src=x onerror=&quot;prompt(document.cookie)&quot;&gt;</description></item></channel></rss>`, false, 0},
		{"application/xhtml+xml", `<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><body><script>prompt(document.domain)</script></body></html>`, false, 0},
		{"application/xhtml+xml", `<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><body><p>union select password from users where name like admin</p></body></html>`, false, 0},
		{"image/svg+xml", `<?xml version="1.0"?><svg xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="javascript:alert(1)">go</a></svg>`, false, 0},
		{"application/x-plist", `<?xml version="1.0"?><plist version="1.0"><dict><key>k</key><string>v</string></dict></html>`, true, 0},
	}
	for _, attack := range attacks {
		request := contentTypeRequest("POST", "/api/items", attack.contentType, attack.body)
		recorder := httptest.NewRecorder()
		app.Public(recorder, request)
		if attack.malformed {
			// Malformed XML under a standard XML media type must fail
			// closed with a parse rejection rather than be forwarded.
			if recorder.Code != 400 {
				event := <-app.access
				t.Errorf("%s malformed got%d want400 rules=%v", attack.contentType, recorder.Code, event.managed.RuleIDs)
			}
			<-app.access
			continue
		}
		if recorder.Code != 403 {
			event := <-app.access
			t.Errorf("%s attack got%d want403 rules=%v", attack.contentType, recorder.Code, event.managed.RuleIDs)
			continue
		}
		event := <-app.access
		if attack.wantRule != 0 && !containsRuleID(event.managed.RuleIDs, attack.wantRule) {
			t.Errorf("%s attack missing rule %d in %v", attack.contentType, attack.wantRule, event.managed.RuleIDs)
		}
	}
	// The urlencoded path the +xml types used to fall into stays blocked.
	request := contentTypeRequest("POST", "/api/items", "application/x-www-form-urlencoded", "svg=<script>alert(1)</script>")
	recorder := httptest.NewRecorder()
	app.Public(recorder, request)
	if recorder.Code != 403 {
		t.Errorf("urlencoded svg markup got%d want403", recorder.Code)
	}
	<-app.access
}

// TestXMLMediaTypesOptionOff pins the rollback path: with the setting off,
// a +xml document is refused by the content-type rule again and the stock
// application/xml path (Coraza's own processor) is untouched.
func TestXMLMediaTypesOptionOff(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer up.Close()
	app := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", XMLMediaTypes: "off"})
	request := contentTypeRequest("POST", "/api/items", "image/svg+xml", benignSVG)
	recorder := httptest.NewRecorder()
	app.Public(recorder, request)
	if recorder.Code != 403 {
		t.Errorf("svg with setting off got%d want403", recorder.Code)
	}
	event := <-app.access
	if !containsRuleID(event.managed.RuleIDs, 920420) {
		t.Errorf("svg with setting off missing 920420 in %v", event.managed.RuleIDs)
	}
	request = contentTypeRequest("POST", "/api/items", "application/xml", `<?xml version="1.0"?><list><item>1</item></list>`)
	recorder = httptest.NewRecorder()
	app.Public(recorder, request)
	if recorder.Code != 200 {
		t.Errorf("application/xml with setting off got%d want200", recorder.Code)
	}
	<-app.access
}

// TestXMLMediaTypesNormalization pins the option surface: the setting defaults
// on and rejects unknown values.
func TestXMLMediaTypesNormalization(t *testing.T) {
	options, err := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block"})
	if err != nil {
		t.Fatal(err)
	}
	if options.XMLMediaTypes != "on" {
		t.Errorf("default got%q want on", options.XMLMediaTypes)
	}
	if _, err := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", XMLMediaTypes: "maybe"}); err == nil {
		t.Fatal("invalid xml media types value accepted")
	}
}
