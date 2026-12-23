package app

import (
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
)

// Values of a SAML message (issue #255). In the text of a document, CRS reads
// markup as shell syntax: the "<" that ends the value "Sales &amp; Service",
// or the quotes around Name="mail", make it a command (932235). So the values
// of a confirmed message are taken out of the markup, decoded and inspected
// one by one, like form fields. The markup that is left is inspected as well.
// Nothing is dropped and no rule is waived.

// samlMaxValues bounds the values taken from one message. A message with more
// is inspected as one text.
const samlMaxValues = 256

// samlValueAttributes holds the attributes that carry names, addresses or free
// text. All others, known or not, stay in the markup together with their name,
// because an event handler can only be recognized by its name.
var samlValueAttributes = map[string]bool{
	"Name": true, "FriendlyName": true, "ProviderName": true, "Reason": true,
	"NameQualifier": true, "SPNameQualifier": true, "SPProvidedID": true,
	"SessionIndex": true, "Address": true, "DNSName": true,
	"Destination": true, "Recipient": true, "Location": true, "AssertionConsumerServiceURL": true,
}

// samlParts collects the markup and the distinct values of one message.
type samlParts struct {
	markup strings.Builder
	values []string
	seen   map[string]bool
}

// value keeps a value once. A URL is inspected behind the ">" that a document
// puts there: the remote file inclusion rules only look at the start of a
// field, and the address of an identity provider is not a file to include.
func (p *samlParts) value(text string) {
	text = strings.TrimSpace(text)
	if text == "" || p.seen[text] {
		return
	}
	p.seen[text] = true
	if lower := strings.ToLower(text); strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		text = ">" + text
	}
	p.values = append(p.values, text)
}

// open adds the start of an element.
func (p *samlParts) open(element xml.StartElement) {
	p.markup.WriteString("<" + samlRawName(element.Name))
	for _, attribute := range element.Attr {
		if attribute.Name.Space == "" && samlValueAttributes[attribute.Name.Local] {
			p.value(attribute.Value)
			continue
		}
		p.markup.WriteString(" " + samlRawName(attribute.Name) + `="` + attribute.Value + `"`)
	}
	p.markup.WriteString(">")
}

func samlRawName(name xml.Name) string {
	if name.Space == "" {
		return name.Local
	}
	return name.Space + ":" + name.Local
}

// splitSAML returns the markup of a confirmed message without its values,
// followed by the values. It reports false for a message with too many values
// or with a token that a confirmed message cannot hold.
func splitSAML(content string) ([]string, bool) {
	decoder := xml.NewDecoder(strings.NewReader(content))
	parts := samlParts{seen: map[string]bool{}}
	for len(parts.values) <= samlMaxValues {
		token, e := decoder.RawToken()
		if e != nil {
			return append([]string{parts.markup.String()}, parts.values...), errors.Is(e, io.EOF)
		}
		switch t := token.(type) {
		case xml.StartElement:
			parts.open(t)
		case xml.EndElement:
			parts.markup.WriteString("</" + samlRawName(t.Name) + ">")
		case xml.CharData:
			parts.value(string(t))
		default:
			return nil, false
		}
	}
	return nil, false
}

// separateSAMLValues replaces each confirmed message by its markup and values,
// as long as the request stays within the bound for decoded values. The engine
// ignores arguments beyond the policy's argument limit, so that bounds it too.
func separateSAMLValues(candidates []decodeCandidate, argumentLimit int) []decodeCandidate {
	limit := min(decodeMaxValues, argumentLimit)
	for i := len(candidates) - 1; i >= 0; i-- {
		if !candidates[i].saml {
			continue
		}
		parts, ok := splitSAML(candidates[i].value)
		if !ok || len(candidates)-1+len(parts) > limit {
			continue
		}
		separate := make([]decodeCandidate, len(parts))
		for n, part := range parts {
			separate[n] = candidates[i]
			separate[n].value = part
		}
		candidates = slices.Replace(candidates, i, i+1, separate...)
	}
	return candidates
}
