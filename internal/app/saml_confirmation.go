package app

import (
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
)

// SAML confirmation (issue #233). A SAML message in the POST binding is a
// Base64 XML document. The decode layer (issue #147) unwraps it, and CRS then
// scores the XML envelope as XSS: 941130 matches the word "xmlns", and
// libinjection (941100) reports the XML declaration and an unprefixed xmlns
// attribute. Every SAML sign-in was blocked for that reason alone.
//
// No rule is waived. When a strict parser confirms the decoded value as a SAML
// message, the XML declaration and the declarations of known namespaces are
// left out of the text that the decode engine inspects. Those are fixed
// strings, so nothing can hide in them, and every detector still runs on
// everything else. A value that is not confirmed is inspected unchanged, so
// document types, comments, processing instructions, foreign namespaces,
// references outside the message and active transforms keep blocking.
const (
	samlMaxTokens   = 8192 // XML tokens in one message
	samlMaxDepth    = 32   // element nesting
	samlMaxEvidence = 16   // fields named in evidence
)

// Namespaces of a SAML message.
const (
	samlProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	xmlSignature  = "http://www.w3.org/2000/09/xmldsig#"
	xmlEncryption = "http://www.w3.org/2001/04/xmlenc#"
	xmlEncrypt11  = "http://www.w3.org/2009/xmlenc11#"
	xmlExclusive  = "http://www.w3.org/2001/10/xml-exc-c14n#"
	xmlSchema     = "http://www.w3.org/2001/XMLSchema"
	xmlInstance   = "http://www.w3.org/2001/XMLSchema-instance"
	xmlNamespace  = "http://www.w3.org/XML/1998/namespace"
)

// samlElementNamespaces holds the namespaces an element may be in.
var samlElementNamespaces = map[string]bool{
	samlProtocol: true, samlAssertion: true, xmlSignature: true,
	xmlEncryption: true, xmlEncrypt11: true, xmlExclusive: true,
}

// samlAlgorithms holds the canonicalization algorithms a message may name in
// full; samlAlgorithmFamilies the specifications whose algorithms only sign,
// digest or encrypt. XSLT and XPath transforms run code from the message and
// are in neither; samlTransform limits transforms further.
var samlAlgorithms = map[string]bool{
	xmlExclusive: true, xmlExclusive + "WithComments": true,
	"http://www.w3.org/TR/2001/REC-xml-c14n-20010315":              true,
	"http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments": true,
	"http://www.w3.org/2006/12/xml-c14n11":                         true,
	"http://www.w3.org/2006/12/xml-c14n11#WithComments":            true,
}

var samlAlgorithmFamilies = []string{
	xmlSignature, xmlEncryption, xmlEncrypt11,
	"http://www.w3.org/2001/04/xmldsig-more#", "http://www.w3.org/2007/05/xmldsig-more#",
}

var (
	samlDeclaration = regexp.MustCompile(`^<\?xml\s+version=(?:"1\.0"|'1\.0')` +
		`(?:\s+encoding=(?:"(?i:utf-8)"|'(?i:utf-8)'))?(?:\s+standalone=(?:"(?:yes|no)"|'(?:yes|no)'))?\s*\?>`)
	samlLocalReference = regexp.MustCompile(`^(?:#[A-Za-z_][A-Za-z0-9._-]*)?$`)
	samlNamespaceDecl  = samlNamespacePattern()
)

// samlNamespacePattern matches the declaration of a namespace that a SAML
// message may declare, written without character references.
func samlNamespacePattern() *regexp.Regexp {
	names := []string{}
	for _, name := range []string{samlProtocol, samlAssertion, xmlSignature, xmlEncryption, xmlEncrypt11, xmlExclusive, xmlSchema, xmlInstance} {
		names = append(names, regexp.QuoteMeta(name))
	}
	uri := "(?:" + strings.Join(names, "|") + ")"
	return regexp.MustCompile(`\s+xmlns(?::[A-Za-z_][A-Za-z0-9._-]{0,31})?=(?:"` + uri + `"|'` + uri + `')`)
}

// samlContent returns the text of a SAML message without its XML declaration
// and known namespace declarations, and whether the value is a SAML message.
func samlContent(value string) (string, bool) {
	value = strings.TrimSpace(value)
	value = value[len(samlDeclaration.FindString(value)):]
	// Document types, comments and CDATA sections all start with this. XML
	// parsers read them in different ways. isSAML refuses processing
	// instructions.
	if strings.Contains(value, "<!") || !isSAML(value) {
		return "", false
	}
	return samlNamespaceDecl.ReplaceAllLiteralString(value, " "), true
}

// samlDocument is the state of the walk through one document.
type samlDocument struct {
	depth, roots int
}

// isSAML reports whether a value is one well-formed element of the SAML
// protocol namespace that holds only what samlElement accepts.
func isSAML(value string) bool {
	decoder := xml.NewDecoder(strings.NewReader(value))
	document := samlDocument{}
	for range samlMaxTokens {
		token, e := decoder.Token()
		if e != nil {
			return errors.Is(e, io.EOF) && document.roots == 1 && document.depth == 0
		}
		if !document.next(token) {
			return false
		}
	}
	return false
}

// next takes one token and reports whether a SAML message may hold it there.
func (d *samlDocument) next(token xml.Token) bool {
	switch t := token.(type) {
	case xml.StartElement:
		return d.open(t)
	case xml.EndElement:
		d.depth--
		return true
	case xml.CharData:
		return d.depth > 0 || strings.TrimSpace(string(t)) == ""
	}
	return false
}

// open takes the start of an element. The root is in the protocol namespace.
func (d *samlDocument) open(element xml.StartElement) bool {
	if d.depth == 0 {
		d.roots++
		if element.Name.Space != samlProtocol {
			return false
		}
	}
	d.depth++
	return d.depth <= samlMaxDepth && samlElement(element)
}

// samlElement reports whether an element and its attributes may be part of a
// confirmed message. A stray colon in a name is read differently by different
// parsers, so such names are refused.
func samlElement(element xml.StartElement) bool {
	if !samlElementNamespaces[element.Name.Space] || strings.Contains(element.Name.Local, ":") {
		return false
	}
	for _, attribute := range element.Attr {
		if strings.Contains(attribute.Name.Local, ":") || !samlAttribute(attribute) {
			return false
		}
		if element.Name.Local == "Transform" && attribute.Name.Local == "Algorithm" && !samlTransform(attribute.Value) {
			return false
		}
	}
	return true
}

// samlTransform reports whether a signature transform only canonicalizes the
// message or leaves out the signature itself.
func samlTransform(value string) bool {
	return samlAlgorithms[value] || value == xmlSignature+"enveloped-signature"
}

// samlAttribute reports whether an attribute may be part of a confirmed
// message. References must stay inside the message, because a signature library
// fetches the others, and algorithms must not run code from the message.
func samlAttribute(attribute xml.Attr) bool {
	name, value := attribute.Name.Local, attribute.Value
	switch attribute.Name.Space {
	case "xmlns":
		return samlDeclarable(value)
	case xmlInstance:
		return name == "type" || name == "nil"
	case xmlNamespace:
		return name == "lang"
	case "":
	default:
		return false
	}
	switch name {
	case "xmlns":
		return samlDeclarable(value)
	case "URI":
		return samlLocalReference.MatchString(value)
	case "Algorithm":
		return samlAlgorithm(value)
	}
	return true
}

// samlDeclarable reports whether a message may declare a namespace.
func samlDeclarable(namespace string) bool {
	return samlElementNamespaces[namespace] || namespace == xmlSchema || namespace == xmlInstance
}

// samlAlgorithm reports whether a signature or encryption algorithm is one
// that does not run code from the message.
func samlAlgorithm(value string) bool {
	if samlAlgorithms[value] {
		return true
	}
	for _, family := range samlAlgorithmFamilies {
		if strings.HasPrefix(value, family) {
			return true
		}
	}
	return false
}

// confirmSAML replaces each decoded argument that is a SAML message by its
// content and returns the fields it confirmed.
func confirmSAML(candidates []decodeCandidate) []string {
	var fields []string
	for i, candidate := range candidates {
		if !strings.HasPrefix(candidate.field, "ARGS:") {
			continue
		}
		content, ok := samlContent(candidate.value)
		if !ok {
			continue
		}
		candidates[i].value, candidates[i].saml = content, true
		if len(fields) < samlMaxEvidence && !slices.Contains(fields, candidate.field) {
			fields = append(fields, candidate.field)
		}
	}
	return fields
}

// normalizeSAMLConfirmation defaults the option to on and rejects values other
// than on and off.
func normalizeSAMLConfirmation(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, refused("SAML confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.saml_confirmation", Received: value, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
}

// SAML confirmation options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeSAMLOptions(o *managedSignatureOptions) error {
	v, e := normalizeSAMLConfirmation(o.SAMLConfirmation)
	if e != nil {
		return e
	}
	o.SAMLConfirmation = v
	return nil
}

func init() { registerOptionNormaliser(normalizeSAMLOptions) }
