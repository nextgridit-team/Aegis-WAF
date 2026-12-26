package app

import (
	"encoding/base64"
	"encoding/xml"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func samlNamedAttribute(attributes, value string) string {
	return `<saml:Assertion><saml:AttributeStatement><saml:Attribute ` + attributes + `><saml:AttributeValue>` + value +
		`</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`
}

// TestSAMLOrdinaryValuesPass: names and values that only the markup around
// them turns into a command.
func TestSAMLOrdinaryValuesPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, message := range map[string]string{
		"attribute mail":       samlMessage("", samlNamedAttribute(`Name="mail"`, "dana@example.com")),
		"friendly name":        samlMessage("", samlNamedAttribute(`Name="urn:oid:0.9.2342.19200300.100.1.3" FriendlyName="mail"`, "dana@example.com")),
		"attribute service":    samlMessage("", samlNamedAttribute(`Name='service'`, "portal")),
		"escaped ampersand":    samlMessage("", samlAttributeValue("Sales &amp; Service")),
		"numeric reference":    samlMessage("", samlAttributeValue("Parts &#38; service")),
		"address of a network": samlMessage(` Destination="https://192.0.2.7/saml/acs?"`, samlAttributeValue("https://192.0.2.7/idp?")),
	} {
		if result, blocked := samlInspectWith(a, runtime, options, message); blocked || len(result.SAMLConfirmed) == 0 {
			t.Errorf("%s: blocked=%v confirmed=%v ids=%v", name, blocked, result.SAMLConfirmed, result.RuleIDs)
		}
	}
}

// TestSAMLValuesAreInspected puts one attack in every place that is taken out
// of the markup, and others in the markup that stays.
func TestSAMLValuesAreInspected(t *testing.T) {
	t.Parallel()
	messages := map[string]string{
		"value":                samlMessage("", samlAttributeValue("Sales &amp; cat /etc/passwd")),
		"value after ordinary": samlMessage("", samlAttributeValue("Sales &amp; Service")+samlAttributeValue("Sales &amp; mail bob@example.org")),
		"numeric reference":    samlMessage("", samlAttributeValue("x &#x26; cat /etc/passwd")),
		"Windows command":      samlMessage("", samlAttributeValue("Sales &amp; Whoami")),
		"markup attribute":     samlMessage(` Consent="x; cat /etc/passwd"`, ""),
		"unknown attribute":    samlMessage(` onclick="alert(1)"`, ""),
		"text beside elements": samlMessage("", "x; cat /etc/passwd"+samlAttributeValue("Dana")+"y"),
		"URL":                  samlMessage("", samlAttributeValue("https://example.org/;cat /etc/passwd")),
	}
	for attribute := range samlValueAttributes {
		messages[attribute] = samlMessage("", `<saml:Attribute `+attribute+`="x; cat /etc/passwd"/>`)
	}
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, message := range messages {
		if result, blocked := samlInspectWith(a, runtime, options, message); !blocked || len(result.SAMLConfirmed) == 0 || len(result.Decoded) == 0 {
			t.Errorf("%s: blocked=%v confirmed=%v decoded=%v", name, blocked, result.SAMLConfirmed, result.Decoded)
		}
	}
}

// TestSAMLValuesBeyondTheBounds: a message with too many values, for the
// message or for the argument limit, is inspected as one text and an attack
// in its last value still blocks.
func TestSAMLValuesBeyondTheBounds(t *testing.T) {
	t.Parallel()
	groups := func(n int, last string) string {
		content := strings.Builder{}
		for i := range n {
			content.WriteString("<saml:Audience>group " + strconv.Itoa(i) + "</saml:Audience>")
		}
		return samlMessage("", content.String()+samlAttributeValue(last))
	}
	low := func(o *managedSignatureOptions) { o.ArgumentLimit = 10 }
	a, runtime, options := proseRuntime(t, "block", nil)
	lowA, lowRuntime, lowOptions := proseRuntime(t, "block", low)
	for name, tc := range map[string]struct {
		values int
		low    bool
	}{"within": {20, false}, "many values": {samlMaxValues, false}, "argument limit": {20, true}} {
		inspector, inspectorRuntime, inspectorOptions := a, runtime, options
		if tc.low {
			inspector, inspectorRuntime, inspectorOptions = lowA, lowRuntime, lowOptions
		}
		if result, blocked := samlInspectWith(inspector, inspectorRuntime, inspectorOptions, groups(tc.values, "Dana")); blocked {
			t.Errorf("%s: an ordinary message was blocked: %v", name, result.RuleIDs)
		}
		if _, blocked := samlInspectWith(inspector, inspectorRuntime, inspectorOptions, groups(tc.values, "x; cat /etc/passwd")); !blocked {
			t.Errorf("%s: the attack in the last value passed", name)
		}
	}
}

func TestSeparateSAMLValues(t *testing.T) {
	t.Parallel()
	message := decodeCandidate{name: "s", field: "ARGS:s", chain: []string{"base64"}, saml: true,
		value: `<p:Response ID="_1" Destination="https://a.example.com"><i:Issuer>idp</i:Issuer><i:Issuer> idp </i:Issuer></p:Response>`}
	other := decodeCandidate{name: "o", field: "ARGS:o", value: "<a>text</a>"}
	want := []string{"<a>text</a>", `<p:Response ID="_1"><i:Issuer></i:Issuer><i:Issuer></i:Issuer></p:Response>`, ">https://a.example.com", "idp", "<a>text</a>"}
	got := separateSAMLValues([]decodeCandidate{other, message, other}, 5)
	values := []string{}
	for _, candidate := range got {
		values = append(values, candidate.value)
	}
	if !slices.Equal(values, want) {
		t.Errorf("values = %q, want %q", values, want)
	}
	if got[3].name != "s" || got[3].field != "ARGS:s" || !slices.Equal(got[3].chain, message.chain) {
		t.Errorf("a value lost its field: %+v", got[3])
	}
	if whole := separateSAMLValues([]decodeCandidate{other, message, other}, 4); len(whole) != 3 || whole[1].value != message.value {
		t.Errorf("over the limit the message must stay whole: %+v", whole)
	}
}

func TestSplitSAMLBoundsTheValues(t *testing.T) {
	t.Parallel()
	message := strings.Builder{}
	for i := range samlMaxValues {
		message.WriteString("<a>v" + strconv.Itoa(i) + "</a><a>v0</a>")
	}
	if parts, ok := splitSAML(message.String()); !ok || len(parts) != samlMaxValues+1 {
		t.Errorf("at the bound: ok=%v, %d parts", ok, len(parts))
	}
	if _, ok := splitSAML(message.String() + "<a>one more</a>"); ok {
		t.Error("a message with too many values was split")
	}
}

// BenchmarkSAMLManyValues compares a message at the bound with one just over
// it, which is inspected as one text.
func BenchmarkSAMLManyValues(b *testing.B) {
	a, runtime, options := proseRuntime(b, "observe", nil)
	for _, values := range []int{samlMaxValues - 10, samlMaxValues} {
		content := strings.Builder{}
		for i := range values {
			content.WriteString("<saml:Audience>CN=Team " + strconv.Itoa(i) + ",OU=Groups,DC=example,DC=com</saml:Audience>")
		}
		form := "SAMLResponse=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(samlMessage("", content.String()))))
		b.Run(strconv.Itoa(values), func(b *testing.B) {
			for range b.N {
				r := proseRequest("POST", "/saml/acs", form)
				if result, _, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); len(result.SAMLConfirmed) == 0 {
					b.Fatal("the message was not confirmed")
				}
				_ = r.Body.Close()
			}
		})
	}
}

// FuzzSplitSAML checks that no text and no attribute of a confirmed message is
// missing from the inspected parts.
func FuzzSplitSAML(f *testing.F) {
	for _, seed := range []string{samlMessage("", samlSignature("#a", "")), samlMessage(` onload="x"`, samlNamedAttribute(`Name="mail"`, "a &amp; b")), `<Response xmlns="` + samlProtocol + `"/>`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		content, ok := samlContent(value)
		if !ok {
			return
		}
		parts, ok := splitSAML(content)
		if !ok {
			return
		}
		decoder := xml.NewDecoder(strings.NewReader(content))
		for token, e := decoder.RawToken(); e == nil; token, e = decoder.RawToken() {
			texts := []string{}
			switch element := token.(type) {
			case xml.CharData:
				texts = append(texts, string(element))
			case xml.StartElement:
				texts = append(texts, element.Name.Local)
				for _, attribute := range element.Attr {
					texts = append(texts, attribute.Value)
				}
			}
			for _, text := range texts {
				if !slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(part, strings.TrimSpace(text)) }) {
					t.Fatalf("%q is not inspected: %q", text, parts)
				}
			}
		}
	})
}
