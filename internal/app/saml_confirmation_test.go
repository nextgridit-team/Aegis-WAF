package app

import (
	"encoding/base64"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const samlNames = ` xmlns:samlp="` + samlProtocol + `" xmlns:saml="` + samlAssertion + `"`

// samlMessage wraps content in a protocol response with an XML declaration.
func samlMessage(attributes, content string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><samlp:Response` + samlNames + ` ID="_r1" Version="2.0"` + attributes + `>` +
		`<saml:Issuer>https://login.example.net/idp</saml:Issuer>` + content + `</samlp:Response>`
}

// samlSignature is a signature with one reference and one extra child of its
// Transforms element.
func samlSignature(uri, transform string) string {
	return `<ds:Signature xmlns:ds="` + xmlSignature + `"><ds:SignedInfo>` +
		`<ds:CanonicalizationMethod Algorithm="` + xmlExclusive + `"/><ds:Reference URI="` + uri + `"><ds:Transforms>` +
		`<ds:Transform Algorithm="` + xmlSignature + `enveloped-signature"/>` + transform +
		`</ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature>`
}

func samlAttributeValue(content string) string {
	return `<saml:Assertion><saml:AttributeStatement><saml:Attribute Name="displayName"><saml:AttributeValue xmlns:xs="` + xmlSchema +
		`" xmlns:xsi="` + xmlInstance + `" xsi:type="xs:string">` + content + `</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`
}

func TestSAMLContent(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"plain":             samlMessage("", ""),
		"signed":            samlMessage("", samlSignature("#_r1", `<ds:Transform Algorithm="`+xmlExclusive+`"/>`)),
		"whole document":    samlMessage("", samlSignature("", "")),
		"typed value":       samlMessage("", samlAttributeValue("Dana &amp; Co")),
		"single quotes":     strings.ReplaceAll(samlMessage("", ""), `"`, `'`),
		"default namespace": `<Response xmlns="` + samlProtocol + `"><Issuer xmlns="` + samlAssertion + `">idp</Issuer></Response>`,
		"surrounding space": "\n" + samlMessage("", "") + "\n",
	} {
		content, ok := samlContent(value)
		if !ok || strings.Contains(content, "xmlns") || strings.Contains(content, "<?") || !strings.Contains(content, "Issuer") {
			t.Errorf("%s: confirmed=%v content=%q", name, ok, content)
		}
	}
	body := samlMessage("", "")
	for name, value := range map[string]string{
		"other root":                     strings.ReplaceAll(body, "samlp:Response", "saml:Response"),
		"other document":                 `<order xmlns="urn:example:order"/>`,
		"document type":                  strings.Replace(body, "?>", `?><!DOCTYPE r SYSTEM "http://dtd.example.org/r.dtd">`, 1),
		"comment":                        samlMessage("", "<!-- x -->"),
		"CDATA":                          samlMessage("", "<![CDATA[x]]>"),
		"instruction":                    samlMessage("", "<?php x ?>"),
		"other encoding":                 strings.Replace(body, "UTF-8", "UTF-7", 1),
		"foreign element":                samlMessage("", `<h:b xmlns:h="http://www.w3.org/1999/xhtml">x</h:b>`),
		"foreign declaration":            samlMessage(` xmlns:h="http://www.w3.org/1999/xhtml"`, ""),
		"undeclared prefix":              samlMessage("", "<h:b>x</h:b>"),
		"no namespace":                   samlMessage("", "<b>x</b>"),
		"schema element":                 samlMessage("", `<xs:schema xmlns:xs="`+xmlSchema+`"/>`),
		"schema location":                samlMessage(` xmlns:xsi="`+xmlInstance+`" xsi:schemaLocation="a http://files.example.org/a.xsd"`, ""),
		"base address":                   samlMessage(` xml:base="http://files.example.org/"`, ""),
		"remote reference":               samlMessage("", samlSignature("http://internal.example.org/", "")),
		"file reference":                 samlMessage("", samlSignature("file:///etc/hostname", "")),
		"pointer reference":              samlMessage("", samlSignature("#xpointer(/)", "")),
		"XSLT transform":                 samlMessage("", samlSignature("#_r1", `<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"/>`)),
		"XPath transform":                samlMessage("", samlSignature("#_r1", `<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"/>`)),
		"XPointer transform":             samlMessage("", samlSignature("#_r1", `<ds:Transform Algorithm="http://www.w3.org/2001/04/xmldsig-more#xptr"/>`)),
		"unknown algorithm":              samlMessage("", `<ds:DigestMethod xmlns:ds="`+xmlSignature+`" Algorithm="urn:example:digest"/>`),
		"attribute with a leading colon": samlMessage(` :URI="http://internal.example.org/"`, ""),
		"element with two colons":        samlMessage("", "<saml:a:b/>"),
		"element with a leading colon":   `<Response xmlns="` + samlProtocol + `"><:b/></Response>`,
		"two roots":                      body + strings.TrimPrefix(body, `<?xml version="1.0" encoding="UTF-8"?>`),
		"text after the root":            body + "x",
		"text before the root":           "x" + body,
		"unclosed":                       strings.TrimSuffix(body, "</samlp:Response>"),
		"attribute unquoted":             strings.Replace(body, `ID="_r1"`, "ID=_r1", 1),
		"nested too deep":                samlMessage("", strings.Repeat("<saml:A>", samlMaxDepth)+strings.Repeat("</saml:A>", samlMaxDepth)),
		"too many tokens":                samlMessage("", strings.Repeat("<saml:A/>", samlMaxTokens/2)),
		"empty":                          "",
		"only text":                      "Hello",
		"undefined entity":               samlMessage("", "&x;"),
		"namespace as an entity":         strings.Replace(body, "urn:oasis", "&#117;rn:oasis", 1) + "x",
	} {
		if content, ok := samlContent(value); ok {
			t.Errorf("%s: must not be confirmed: %q", name, content)
		}
	}
}

// TestSAMLContentKeepsUnusualDeclarations: a namespace spelled with character
// references is still the SAML namespace to a parser, but it is not one of the
// fixed strings, so it stays in the inspected text.
func TestSAMLContentKeepsUnusualDeclarations(t *testing.T) {
	t.Parallel()
	content, ok := samlContent(`<p:Response xmlns:p="&#117;rn:oasis:names:tc:SAML:2.0:protocol"/>`)
	if !ok || !strings.Contains(content, "xmlns:p=") {
		t.Errorf("confirmed=%v content=%q", ok, content)
	}
}

// samlInspect posts a message the way a browser does in the POST binding.
func samlInspect(t testing.TB, message string, mutate func(*managedSignatureOptions)) (managedSignatureResult, bool) {
	t.Helper()
	a, runtime, options := proseRuntime(t, "block", mutate)
	return samlInspectWith(a, runtime, options, message)
}

// samlInspectWith posts one message through a runtime the caller compiled.
func samlInspectWith(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, message string) (managedSignatureResult, bool) {
	r := proseRequest("POST", "/saml/acs", "SAMLResponse="+url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(message))))
	defer func() { _ = r.Body.Close() }()
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

func TestSAMLSignInPassesWithEvidence(t *testing.T) {
	t.Parallel()
	message := samlMessage("", samlSignature("#_r1", "")+samlAttributeValue("Dana Moss"))
	result, blocked := samlInspect(t, message, nil)
	if blocked || !slices.Equal(result.SAMLConfirmed, []string{"ARGS:SAMLResponse"}) {
		t.Errorf("blocked=%v confirmed=%v ids=%v", blocked, result.SAMLConfirmed, result.RuleIDs)
	}
	result, blocked = samlInspect(t, message, func(o *managedSignatureOptions) { o.SAMLConfirmation = "off" })
	if !blocked || len(result.SAMLConfirmed) != 0 {
		t.Errorf("off: blocked=%v confirmed=%v", blocked, result.SAMLConfirmed)
	}
}

// TestSAMLContentIsStillInspected sends attacks in messages that are confirmed
// as SAML, so only the detectors can stop them.
func TestSAMLContentIsStillInspected(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, message := range map[string]string{
		"escaped markup": samlMessage("", samlAttributeValue("&lt;img src=x onerror=alert(1)&gt;")),
		"script":         samlMessage("", `<script xmlns="`+samlAssertion+`">alert(1)</script>`),
		"handler":        samlMessage(` onload="alert(1)"`, ""),
		"SQL":            samlMessage("", samlAttributeValue("x' UNION SELECT login, secret FROM staff-- -")),
		"shell":          samlMessage("", samlAttributeValue("ops; cat /etc/passwd")),
		"script URL":     samlMessage(` Destination="javascript:alert(1)"`, ""),
		"traversal":      samlMessage("", samlAttributeValue("../../../../etc/passwd")),
	} {
		result, blocked := samlInspectWith(a, runtime, options, message)
		if !blocked || len(result.SAMLConfirmed) == 0 || len(result.Decoded) == 0 {
			t.Errorf("%s: blocked=%v confirmed=%v decoded=%v", name, blocked, result.SAMLConfirmed, result.Decoded)
		}
	}
}

// TestSAMLUnconfirmedKeepsBlocking sends messages that the parser refuses.
func TestSAMLUnconfirmedKeepsBlocking(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, message := range map[string]string{
		"external entity":  strings.Replace(samlMessage("", "&f;"), "?>", `?><!DOCTYPE r [<!ENTITY f SYSTEM "file:///etc/hostname">]>`, 1),
		"remote reference": samlMessage("", samlSignature("http://internal.example.org/", "")),
		"XSLT transform":   samlMessage("", samlSignature("#_r1", `<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"/>`)),
		"comment":          samlMessage("", "<saml:NameID>admin<!-- -->.example.org</saml:NameID>"),
	} {
		if result, blocked := samlInspectWith(a, runtime, options, message); !blocked || len(result.SAMLConfirmed) != 0 {
			t.Errorf("%s: blocked=%v confirmed=%v", name, blocked, result.SAMLConfirmed)
		}
	}
}

func TestSAMLOnlyInArguments(t *testing.T) {
	t.Parallel()
	candidates := []decodeCandidate{{field: "REQUEST_COOKIES:s", value: samlMessage("", "")}, {field: "ARGS:s", value: samlMessage("", "")}}
	if fields := confirmSAML(candidates); !slices.Equal(fields, []string{"ARGS:s"}) || candidates[0].value != samlMessage("", "") {
		t.Errorf("fields=%v cookie=%q", fields, candidates[0].value)
	}
}

// TestSAMLEvidenceIsBounded: every message is confirmed, but only the first
// fields are named.
func TestSAMLEvidenceIsBounded(t *testing.T) {
	t.Parallel()
	candidates := make([]decodeCandidate, samlMaxEvidence+1)
	for i := range candidates {
		candidates[i] = decodeCandidate{field: "ARGS:s" + strconv.Itoa(i), value: samlMessage("", "")}
	}
	if fields := confirmSAML(candidates); len(fields) != samlMaxEvidence {
		t.Errorf("%d fields named, want %d", len(fields), samlMaxEvidence)
	}
	if last := candidates[samlMaxEvidence].value; strings.Contains(last, "xmlns") {
		t.Errorf("the last message was not confirmed: %q", last)
	}
}

func TestSAMLConfirmationSetting(t *testing.T) {
	t.Parallel()
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block"})
	if e != nil || options.SAMLConfirmation != "on" {
		t.Errorf("default = %q, %v", options.SAMLConfirmation, e)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", SAMLConfirmation: "maybe"}); e == nil {
		t.Error("an unknown value must be rejected")
	}
	member := func(value string) scopeMember {
		return scopeMember{managed: managedSignatureOptions{SetID: "x", Mode: "block", SAMLConfirmation: value}}
	}
	out, e := composeManagedOptions([]scopeMember{member("on"), member("off"), member("on")})
	if e != nil || out.SAMLConfirmation != "off" {
		t.Errorf("stacked = %q, %v; want off", out.SAMLConfirmation, e)
	}
}

// FuzzSAMLContent checks that only the fixed envelope strings can disappear
// from the inspected text and that nothing active is confirmed.
func FuzzSAMLContent(f *testing.F) {
	for _, seed := range []string{samlMessage("", ""), samlMessage("", samlSignature("#a", "")), samlMessage("", samlAttributeValue("x")), `<Response xmlns="` + samlProtocol + `"/>`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		content, ok := samlContent(value)
		if !ok {
			return
		}
		if strings.Contains(content, "<!") || strings.Contains(content, "<?") {
			t.Fatalf("confirmed a declaration or instruction: %q", value)
		}
		rest := strings.TrimSpace(value)
		rest = rest[len(samlDeclaration.FindString(rest)):]
		if removed := samlNamespaceDecl.FindAllString(rest, -1); len(rest)-len(content) != len(strings.Join(removed, ""))-len(removed) {
			t.Fatalf("more than the envelope was removed: %q -> %q", value, content)
		}
	})
}

func BenchmarkSAMLConfirmation(b *testing.B) {
	large := samlMessage("", strings.Repeat(samlAttributeValue("Release Managers"), 100))
	if _, ok := samlContent(large); !ok || len(large) > decodeMaxValueBytes {
		b.Fatalf("the large message must be confirmed: %d bytes", len(large))
	}
	b.Run("parse large", func(b *testing.B) {
		b.SetBytes(int64(len(large)))
		for range b.N {
			samlContent(large)
		}
	})
	form := "SAMLResponse=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(samlMessage("", samlSignature("#_r1", "")+samlAttributeValue("Dana")))))
	for _, mode := range []string{"on", "off"} {
		a, runtime, options := proseRuntime(b, "observe", func(o *managedSignatureOptions) { o.SAMLConfirmation = mode })
		b.Run("sign-in "+mode, func(b *testing.B) {
			for range b.N {
				r := proseRequest("POST", "/saml/acs", form)
				if result, _, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); len(result.SAMLConfirmed) == 0 == (mode == "on") {
					b.Fatalf("SAML confirmation %s: %v", mode, result.SAMLConfirmed)
				}
				_ = r.Body.Close()
			}
		})
	}
}
