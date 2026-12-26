package app

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16Bytes(s string, bom, little bool) []byte {
	var out bytes.Buffer
	order := binary.ByteOrder(binary.BigEndian)
	if little {
		order = binary.LittleEndian
	}
	if bom {
		_ = binary.Write(&out, order, uint16(0xFEFF))
	}
	for _, unit := range utf16.Encode([]rune(s)) {
		_ = binary.Write(&out, order, unit)
	}
	return out.Bytes()
}

func TestScanXML(t *testing.T) {
	entity := `<?xml version="1.0"?><!DOCTYPE m [<!ENTITY e SYSTEM "file:///srv/app/secret.txt">]><m>&e;</m>`
	for _, test := range []struct {
		name string
		data []byte
		want string
	}{
		{"external general entity", []byte(entity), "entity_declaration"},
		{"parameter entity", []byte(`<!DOCTYPE m [<!ENTITY % p SYSTEM "https://dtd.example.com/p.dtd"> %p;]><m/>`), "entity_declaration"},
		{"internal entity only", []byte(`<!DOCTYPE m [<!ENTITY n "text">]><m>&n;</m>`), "entity_declaration"},
		{"lower-case keyword", []byte(`<!DOCTYPE m [<!entity e system "file:///srv/x">]><m/>`), "entity_declaration"},
		{"SYSTEM DTD", []byte(`<!DOCTYPE m SYSTEM "https://dtd.example.com/m.dtd"><m/>`), "external_dtd"},
		{"SYSTEM DTD no space before subset", []byte(`<!DOCTYPE m SYSTEM 'm.dtd'[]><m/>`), "external_dtd"},
		{"PUBLIC DTD with subset", []byte(`<!DOCTYPE m PUBLIC "-//Example//EN" "https://dtd.example.com/m.dtd" [<!ATTLIST m a CDATA "1">]><m/>`), "external_dtd"},
		{"PUBLIC DTD", []byte(`<?xml version="1.0"?><!DOCTYPE m PUBLIC "-//Example//DTD M 1.0//EN" "https://dtd.example.com/m.dtd"><m/>`), "public_dtd"},
		{"bracket inside public literal", []byte(`<!DOCTYPE m PUBLIC "-//Example [v2]//EN" "https://dtd.example.com/m.dtd"><m/>`), "public_dtd"},
		{"PUBLIC DTD then XInclude", []byte(`<!DOCTYPE m PUBLIC "-//Example//EN" "m.dtd"><m xmlns:x="http://www.w3.org/2001/XInclude"><x:include href="file:///srv/x"/></m>`), "xinclude"},
		{"identifier-less DOCTYPE", []byte(`<!DOCTYPE html><html><body>ok</body></html>`), ""},
		{"entity text in CDATA", []byte(`<m><![CDATA[write <!ENTITY a SYSTEM "b"> in the DTD]]></m>`), ""},
		{"entity text in comment", []byte(`<m><!-- avoid <!ENTITY declarations --></m>`), ""},
		// The tokenizer-error fallback (#171): a prolog the tokenizer
		// cannot follow leaves the rest of the document unread.
		{"unterminated DOCTYPE then SYSTEM DTD in remains", []byte(`<?xml version="1.0"?><!DOCTYPE m [<!ATTLIST m a (1|2) "x"><!DOCTYPE m SYSTEM "https://dtd.example.com/m.dtd">`), "external_dtd"},
		{"invalid name then SYSTEM DTD in remains", []byte(`<0><?xml version="1.0"?><!DOCTYPE m SYSTEM "https://dtd.example.com/m.dtd"><m/>`), "external_dtd"},
		{"invalid name then PUBLIC DTD in remains", []byte(`<0><!DOCTYPE m PUBLIC "-//Example//EN" "https://dtd.example.com/m.dtd"><m/>`), "public_dtd"},
		{"invalid name alone", []byte(`<0><m/>`), ""},
		{"XInclude prefix", []byte(`<m xmlns:inc="http://www.w3.org/2001/XInclude"><a><inc:include href="part.xml"/></a></m>`), "xinclude"},
		{"XInclude default namespace", []byte(`<m><include xmlns="http://www.w3.org/2001/XInclude" href="part.xml"/></m>`), "xinclude"},
		{"include in another namespace", []byte(`<m xmlns:xi="urn:example:other"><xi:include href="a"/><include/></m>`), ""},
		{"UTF-16LE with BOM", utf16Bytes(entity, true, true), "entity_declaration"},
		{"UTF-16BE without BOM", utf16Bytes(`<!DOCTYPE m [<!ENTITY e SYSTEM "file:///srv/x">]><m/>`, false, false), "entity_declaration"},
		{"unterminated DOCTYPE", []byte(`<?xml version="1.0"?><!DOCTYPE m [<!ENTITY e SYSTEM "file:///srv/x">`), "entity_declaration"},
		{"XInclude namespace in character references", []byte(`<m xmlns:x="http://www.w3.org/2001/XInclud&#101;"><x:include href="a"/></m>`), "xinclude"},
		{"plain document", []byte(`<?xml version="1.0"?><order id="4"><item qty="2">tea &amp; cake</item></order>`), ""},
		{"oversized directive", []byte(`<!DOCTYPE m [` + `<!ATTLIST m a CDATA "` + strings.Repeat("p", xmlMaxDirectiveBytes) + `">` + `]><m/>`), "limit"},
		{"oversized document", append([]byte("<m>"), bytes.Repeat([]byte("a"), xmlMaxBytes)...), "limit"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := scanXML(test.data, false); got != test.want {
				t.Fatalf("scanXML = %q, want %q", got, test.want)
			}
		})
	}
}

func TestXMLMediaTypeAndCandidate(t *testing.T) {
	for contentType, want := range map[string]bool{"application/xml": true, "text/xml": true, "application/soap+xml": true, "image/svg+xml": true, "application/json": false, "text/plain": false, "application/xmlish": false} {
		if xmlMediaType(contentType) != want {
			t.Errorf("xmlMediaType(%q) != %v", contentType, want)
		}
	}
	for value, want := range map[string]bool{"<a><!-- x --></a>": true, " \n<!DOCTYPE a>": true, "<a xmlns:i=\"http://www.w3.org/2001/XInclude\"/>": true, "<b>bold</b>": false, "x <! y": false, "": false} {
		if xmlCandidate([]byte(value)) != want {
			t.Errorf("xmlCandidate(%q) != %v", value, want)
		}
	}
}

const xmlEntityBody = `<?xml version="1.0"?><!DOCTYPE m [<!ENTITY e SYSTEM "https://files.example.com/e">]><m>&e;</m>`

func TestXMLInspectionBlocksDeclarations(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	// A SYSTEM DOCTYPE without an internal subset: the engine XML reader
	// accepts it (an internal subset is now a parse error there), so only
	// this layer refuses it.
	const xmlSystemBody = `<?xml version="1.0"?><!DOCTYPE m SYSTEM "https://dtd.example.com/m.dtd"><m/>`
	off, offRuntime, offOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.XMLInspection = "off" })
	if result, blocked, _ := off.inspectManaged(offRuntime, offOptions, decodeRequest("POST", "/api", "application/xml", xmlSystemBody, nil), ip); blocked || result.XML != nil {
		t.Fatalf("precondition: CRS alone passes the SYSTEM DTD and off skips the layer: %v %+v", blocked, result)
	}
	a, runtime, options := decodeRuntime(t, "block", nil)
	if options.XMLInspection != "on" {
		t.Fatal("XML inspection must default to on")
	}
	observer, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	for _, test := range []struct {
		name, contentType, body, field, kind string
		engineParse                          bool
	}{
		// The engine XML reader refuses an internal subset (and with it
		// the undeclared entity) as an unparseable body in Block, so the
		// layer's own refusal is the SOAP, XInclude and non-XML cases below;
		// Observe still records the declaration evidence for this body.
		{"xml body", "application/xml", xmlEntityBody, "REQUEST_BODY", "entity_declaration", true},
		{"soap body", "application/soap+xml; charset=utf-8", `<!DOCTYPE e SYSTEM "https://dtd.example.com/e.dtd"><e/>`, "REQUEST_BODY", "external_dtd", false},
		{"sniffed text body", "text/plain", xmlEntityBody, "REQUEST_BODY", "entity_declaration", false},
		{"sniffed binary body", "application/octet-stream", xmlEntityBody, "REQUEST_BODY", "entity_declaration", false},
		{"utf-16 body", "text/plain", string(utf16Bytes(xmlEntityBody, true, true)), "REQUEST_BODY", "entity_declaration", false},
		{"xinclude", "text/xml", `<m xmlns:i="http://www.w3.org/2001/XInclude"><i:include href="https://files.example.com/x"/></m>`, "REQUEST_BODY", "xinclude", false},
		{"form field", "application/x-www-form-urlencoded", "kind=a&doc=" + url.QueryEscape(xmlEntityBody), "ARGS:doc", "entity_declaration", false},
		{"json leaf", "application/json", `{"t":{"doc":"<!DOCTYPE m [<!ENTITY e SYSTEM \"https://files.example.com/x\">]><m>&e;</m>"}}`, "ARGS:json.t.doc", "entity_declaration", false},
		// The tokenizer-error fallback (#171): the malformed prolog stops
		// the tokenizer, and the SYSTEM DTD sits in the remaining bytes.
		{"malformed prolog then SYSTEM DTD", "text/plain", `<0><?xml version="1.0"?><!DOCTYPE m SYSTEM "https://dtd.example.com/m.dtd"><m/>`, "REQUEST_BODY", "external_dtd", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Block: refused, by this layer or by CRS first (CRS's
			// libinjection XSS check already flags DOCTYPE markup in
			// fields and raw text bodies; real XML bodies pass it).
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/api", test.contentType, test.body, nil), ip)
			if test.engineParse {
				if !blocked || status != http.StatusBadRequest || len(result.RuleIDs) != 1 || result.RuleIDs[0] != 200002 {
					t.Fatalf("internal-subset body not refused by the XML reader as unparseable: %v %d %+v", blocked, status, result)
				}
			} else {
				if !blocked || status != http.StatusForbidden {
					t.Fatalf("declaration passed: %v %d %+v", blocked, status, result)
				}
				if strings.Contains(test.contentType, "xml") && (result.XML == nil || len(result.RuleIDs) != 0) {
					t.Fatalf("XML body must be refused by this layer alone: %+v", result)
				}
			}
			// Observe runs every layer: the evidence names field and kind.
			result, _, _ = observer.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/api", test.contentType, test.body, nil), ip)
			if result.XML == nil || result.XML.Field != test.field || result.XML.Kind != test.kind {
				t.Fatalf("evidence = %+v, want %s %s", result.XML, test.field, test.kind)
			}
		})
	}
	result, blocked, _ := observer.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/api", "application/xml", xmlEntityBody, nil), ip)
	if blocked || result.XML == nil || result.XML.Kind != "entity_declaration" {
		t.Fatalf("observe must record without blocking: %v %+v", blocked, result)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", XMLInspection: "maybe"}); e == nil {
		t.Fatal("invalid xml_inspection value accepted")
	}
}

func TestXMLInspectionAllowsOrdinaryXML(t *testing.T) {
	a, runtime, options := decodeRuntime(t, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	for name, test := range map[string]struct{ contentType, body, kind string }{
		"soap":       {"text/xml", `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><q:find xmlns:q="urn:example:q"><q:id>9</q:id></q:find></s:Body></s:Envelope>`, ""},
		"public dtd": {"application/xml", `<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Example//DTD PLIST 1.0//EN" "https://dtd.example.com/plist.dtd"><plist version="1.0"><dict><key>a</key><string>b</string></dict></plist>`, "public_dtd"},
		// The reviewer's pinned probe (#171): a file: system literal on a
		// PUBLIC no-subset DOCTYPE — allowed by default, refused only when
		// the strict option is on (see TestXMLInspectionStrictOption).
		"public dtd with file system literal": {"application/xml", `<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Example//DTD PLIST 1.0//EN" "file:///etc/passwd"><plist version="1.0"><dict/></plist>`, "public_dtd"},
		"references":                          {"application/xml", `<p><n>A &amp; B &#169; &lt;3</n></p>`, ""},
		"json prose":                          {"application/json", `{"note":"the export begins with a DOCTYPE and an ENTITY list"}`, ""},
		"form markup":                         {"application/x-www-form-urlencoded", "doc=" + url.QueryEscape("<order><id>4</id></order>"), ""},
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/api", test.contentType, test.body, nil), ip)
		if blocked {
			t.Errorf("%s: ordinary XML blocked: %+v", name, result)
		}
		kind := ""
		if result.XML != nil {
			kind = result.XML.Kind
		}
		if kind != test.kind {
			t.Errorf("%s: recorded kind %q, want %q", name, kind, test.kind)
		}
	}
}

func TestScanXMLStrictPublicDTD(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
		want string
	}{
		// The reviewer's pinned probe: the system literal is what a
		// resolving parser fetches; strict refuses it like SYSTEM.
		{"file system literal", []byte(`<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Example//DTD PLIST 1.0//EN" "file:///etc/passwd"><plist/>`), "external_dtd"},
		{"https system literal", []byte(`<?xml version="1.0"?><!DOCTYPE m PUBLIC "-//Example//EN" "https://dtd.example.com/m.dtd"><m/>`), "external_dtd"},
		{"single-quoted literals", []byte(`<!DOCTYPE m PUBLIC '-//Example//EN' 'https://dtd.example.com/m.dtd'><m/>`), "external_dtd"},
		{"no system literal stays allowed", []byte(`<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Example//DTD PLIST 1.0//EN"><plist/>`), "public_dtd"},
		{"bracket inside public literal", []byte(`<!DOCTYPE m PUBLIC "-//Example [v2]//EN" "https://dtd.example.com/m.dtd"><m/>`), "external_dtd"},
		{"PUBLIC with subset still refused", []byte(`<!DOCTYPE m PUBLIC "-//Example//EN" "https://dtd.example.com/m.dtd" [<!ATTLIST m a CDATA "1">]><m/>`), "external_dtd"},
		{"SYSTEM unchanged", []byte(`<!DOCTYPE m SYSTEM "https://dtd.example.com/m.dtd"><m/>`), "external_dtd"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := scanXML(test.data, true); got != test.want {
				t.Fatalf("scanXML(strict) = %q, want %q", got, test.want)
			}
			// Default (strict off) keeps the recorded-not-blocked behavior.
			if test.want == "public_dtd" {
				if got := scanXML(test.data, false); got != "public_dtd" {
					t.Fatalf("scanXML(default) = %q, want public_dtd", got)
				}
			}
		})
	}
}

func TestXMLInspectionStrictOption(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	probe := `<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Example//DTD PLIST 1.0//EN" "file:///etc/passwd"><plist version="1.0"><dict/></plist>`
	// Default off: the current behavior — recorded, not blocked.
	a, runtime, options := decodeRuntime(t, "block", nil)
	if options.XMLInspectionStrict != "off" {
		t.Fatal("xml_inspection_strict must default to off")
	}
	if result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/api", "application/xml", probe, nil), ip); blocked || result.XML == nil || result.XML.Kind != "public_dtd" {
		t.Fatalf("default must keep the recorded-not-blocked behavior: %v %+v", blocked, result)
	}
	// Strict on: refused by this layer alone, evidence preserved.
	s, sRuntime, sOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.XMLInspectionStrict = "on" })
	result, blocked, status := s.inspectManaged(sRuntime, sOptions, decodeRequest("POST", "/api", "application/xml", probe, nil), ip)
	if !blocked || status != http.StatusForbidden || result.XML == nil || result.XML.Kind != "external_dtd" || len(result.RuleIDs) != 0 {
		t.Fatalf("strict must refuse the system literal by this layer alone: %v %d %+v", blocked, status, result)
	}
	observer, observeRuntime, observeOptions := decodeRuntime(t, "observe", func(o *managedSignatureOptions) { o.XMLInspectionStrict = "on" })
	if result, blocked, _ := observer.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/api", "application/xml", probe, nil), ip); blocked || result.XML == nil || result.XML.Kind != "external_dtd" {
		t.Fatalf("observe must record the strict refusal: %v %+v", blocked, result)
	}
	// The xml_public_dtd log entry is preserved in strict mode for PUBLIC
	// DOCTYPEs without a system literal (plist/XHTML compatibility).
	benign := `<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Example//DTD PLIST 1.0//EN"><plist version="1.0"><dict/></plist>`
	if result, blocked, _ := s.inspectManaged(sRuntime, sOptions, decodeRequest("POST", "/api", "application/xml", benign, nil), ip); blocked || result.XML == nil || result.XML.Kind != "public_dtd" {
		t.Fatalf("strict must keep PUBLIC DOCTYPEs without a system literal allowed and logged: %v %+v", blocked, result)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", XMLInspectionStrict: "maybe"}); e == nil {
		t.Fatal("invalid xml_inspection_strict value accepted")
	}
}

func TestXMLInspectionBoundsFailClosed(t *testing.T) {
	a, runtime, options := decodeRuntime(t, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	// A directive without an internal subset: the engine XML reader refuses
	// an internal subset as a parse error before this layer runs, so the
	// oversized directive is a DOCTYPE the reader accepts.
	long := `<!DOCTYPE m SYSTEM "` + strings.Repeat("p", xmlMaxDirectiveBytes) + `"><m/>`
	many := make([]string, xmlMaxValues+1)
	for i := range many {
		many[i] = fmt.Sprintf("f%03d=%s", i, url.QueryEscape("<a><![CDATA[n]]></a>"))
	}
	result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/api", "application/xml", long, nil), ip)
	if !blocked || status != http.StatusForbidden || result.Inspection != "xml_limit" {
		t.Errorf("directive bound must fail closed: %v %d %+v", blocked, status, result)
	}
	// CRS already refuses CDATA in fields (941180) in Block, so the value
	// bound is checked where every layer runs: Observe records the limit.
	observer, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	result, _, _ = observer.inspectManaged(observeRuntime, observeOptions, decodeRequest("POST", "/api", "application/x-www-form-urlencoded", strings.Join(many, "&"), nil), ip)
	if result.Inspection != "xml_limit" {
		t.Errorf("value bound must be recorded: %+v", result)
	}
}

const xmlBenchmarkBody = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><q:orders xmlns:q="urn:example:q">`

// BenchmarkScanXML measures the layer alone on a 100 KiB document.
func BenchmarkScanXML(b *testing.B) {
	data := []byte(xmlBenchmarkBody + strings.Repeat(`<q:order><q:id>4411</q:id><q:note>leave at the side door</q:note></q:order>`, 1300) + `</q:orders></s:Body></s:Envelope>`)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if scanXML(data, false) != "" {
			b.Fatal("unexpected finding")
		}
	}
}

func BenchmarkXMLInspection(b *testing.B) {
	body := xmlBenchmarkBody + strings.Repeat(`<q:order><q:id>4411</q:id><q:note>leave at the side door</q:note></q:order>`, 50) + `</q:orders></s:Body></s:Envelope>`
	for _, mode := range []string{"on", "off"} {
		b.Run("xml="+mode, func(b *testing.B) {
			a, runtime, options := decodeRuntime(b, "block", func(o *managedSignatureOptions) { o.XMLInspection = mode })
			if result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/api", "text/xml", body, nil), netip.MustParseAddr("203.0.113.4")); blocked || result.XML != nil {
				b.Fatalf("benchmark body must be allowed with no finding: %+v", result)
			}
			b.ReportAllocs()
			for b.Loop() {
				a.inspectManaged(runtime, options, decodeRequest("POST", "/api", "text/xml", body, nil), netip.MustParseAddr("203.0.113.4"))
			}
		})
	}
}
