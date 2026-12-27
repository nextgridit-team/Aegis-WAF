package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Plain-text bodies (issue #286). navigator.sendBeacon sends a string as
// text/plain, whatever the string holds, so the media type says nothing about
// the format and the body has to:
//   - a JSON object or array is read by the JSON body processor, like
//     application/json, and so are several of them, one per line
//     (json_lines.go);
//   - other text is exposed whole as text_document and, when it holds a "=",
//     also as form fields, because the receiver may read it either way; a
//     field name never spans lines, so no argument name carries the line
//     break that rule 921150 reads as header injection; a percent sign not
//     followed by two hex digits is literal text, because no form parser
//     applies to the declared media type (issue #734);
//   - an INI or TOML document that opens with a bracketed section header and
//     an N-Triples or Turtle document whose "<" characters begin IRI
//     references are such text documents (text_documents.go, issue #665);
//   - text that looks like another format, or holds escapes that only another
//     format decodes, is refused by plainRefusedRule.
//
// Browsers send text/plain to other sites without asking the receiver first
// (no CORS preflight). A cross-site body is therefore refused too, so that an
// application that reads JSON under any media type gains no new exposure to
// cross-site request forgery.

const (
	// plainRefusedRule denies a body still marked with plainRefusedProcessor.
	// Its ID is in the engine band, so it is reported like the engine's own
	// body refusals.
	plainRefusedRule = 200100
	// plainRefusedProcessor is what the media-type rule selects, so a request
	// that skips selectPlainTextProcessor is refused.
	plainRefusedProcessor = "AEGIS_PLAIN_REFUSED"
	plainTextProcessor    = "AEGIS_PLAIN"
	jsonProcessor         = "JSON"
)

// browserMediaTypesDirectives defines the engine rules for the two media types
// browsers send on their own, installed with the text_media_types setting. CSP
// reports are JSON. text/plain is refused (plainRefusedRule) unless
// selectPlainTextProcessor recognizes the body; parameters other than charset
// keep the type off the list. A media-type list set by the operator is final,
// so with one the rules are left out.
func browserMediaTypesDirectives(options managedSignatureOptions) string {
	if options.TextMediaTypes != "on" || len(options.AllowedContentTypes) > 0 {
		return ""
	}
	return fmt.Sprintf(`
SecRule REQUEST_HEADERS:Content-Type "@rx ^(application/csp-report)(?:\s*;.*)?$" "id:100004,phase:1,pass,capture,t:none,t:lowercase,nolog,noauditlog,msg:'Enabling JSON body processor for CSP reports',ctl:requestBodyProcessor=%[1]s,setvar:'tx.allowed_request_content_type=%%{tx.allowed_request_content_type} |%%{tx.1}|'"
SecRule REQUEST_HEADERS:Content-Type "@rx ^(text/plain)(?:\s*;\s*charset=[a-z0-9_-]+)?$" "id:100005,phase:1,pass,capture,t:none,t:lowercase,nolog,noauditlog,msg:'Accepting text/plain for inspection by content',ctl:requestBodyProcessor=%[2]s,setvar:'tx.allowed_request_content_type=%%{tx.allowed_request_content_type} |%%{tx.1}|'"
SecRule REQBODY_PROCESSOR "@streq %[2]s" "id:%[3]d,phase:2,deny,status:403,t:none,log,msg:'text/plain body is cross-site or not plain text'"`,
		jsonProcessor, plainRefusedProcessor, plainRefusedRule)
}

var errPlainTextFields = errors.New("text/plain body holds too many fields")

// selectPlainTextProcessor picks the body processor for a text/plain request
// from its body, and returns the body in the form the processor reads, of at
// most limit bytes. Other requests, and bodies that must be refused, are left
// as the rules set them. It has to run before the body is written.
func selectPlainTextProcessor(tx types.Transaction, r *http.Request, body []byte, limit int) []byte {
	accessor, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
	})
	if !ok {
		return body
	}
	processor := accessor.Variables().RequestBodyProcessor()
	if processor.Get() != plainRefusedProcessor || crossSiteRequest(r) {
		return body
	}
	setter, ok := processor.(interface{ Set(string) })
	if !ok {
		return body
	}
	if jsonContainer(body) {
		setter.Set(jsonProcessor)
		return body
	}
	if array, valid := jsonLines(body, limit); valid {
		setter.Set(jsonProcessor)
		return array
	}
	if plainText(string(body)) || textDocument(string(body)) {
		setter.Set(plainTextProcessor)
	}
	return body
}

// crossSiteRequest reports whether a browser sent the request from another
// site. Without fetch metadata, the Origin header has to name this host.
// Clients that send neither are not browsers acting for another page.
func crossSiteRequest(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "same-site", "none":
		return false
	case "":
	default:
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	parsed, e := url.Parse(origin)
	return e != nil || parsed.Hostname() == "" || !strings.EqualFold(parsed.Hostname(), requestHost(r.Host))
}

// jsonContainer reports whether a body is one complete JSON object or array.
func jsonContainer(body []byte) bool {
	text := strings.TrimLeft(string(body[:min(len(body), 64)]), " \t\r\n")
	return text != "" && (text[0] == '{' || text[0] == '[') && json.Valid(body)
}

// plainText reports whether a body is text and nothing else: valid UTF-8
// without control characters, no opening of markup, JSON or multipart, and no
// JSON or markup escape, which would hide characters from the detectors.
func plainText(text string) bool {
	if !plainTextText(text) {
		return false
	}
	start := strings.TrimSpace(text)
	if start != "" && strings.ContainsRune("<{[\"", rune(start[0])) || strings.HasPrefix(start, "--") {
		return false
	}
	return true
}

// plainTextText checks what plainText asks of the whole text, whatever it
// opens with: valid UTF-8, no control character but tab and line breaks, and
// no JSON or markup escape.
func plainTextText(text string) bool {
	if !utf8.ValidString(text) || strings.ContainsFunc(text, plainTextControl) {
		return false
	}
	return !strings.Contains(text, `\u`) && !strings.Contains(text, `\x`) && !strings.Contains(text, "&#")
}

// plainTextControl reports control characters other than tab and line breaks,
// and the byte order mark.
func plainTextControl(r rune) bool {
	return unicode.IsControl(r) && r != '\t' && r != '\r' && r != '\n' || r == '\ufeff'
}

// plainTextBodyProcessor exposes a text body whole and as form fields.
type plainTextBodyProcessor struct{}

func (plainTextBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	body, e := io.ReadAll(reader)
	if e != nil {
		return e
	}
	text := string(body)
	fields, e := plainTextFields(text, options.ArgumentLimit)
	if e != nil {
		return e
	}
	arguments := v.ArgsPost()
	arguments.Add(textDocumentArgument, text)
	for _, field := range fields {
		arguments.Add(field.name, field.value)
	}
	return nil
}

func (plainTextBodyProcessor) ProcessResponse(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
}

type plainTextField struct{ name, value string }

// plainTextFields reads a text as form fields in both forms a page can send:
// split at "&" only, where a value may span lines, and with one field per line.
// More fields than the limit is an error. Parts without a "=" are only
// inspected as part of the whole text. A field name never spans lines: the
// text before the first "=" of the "&" view can hold earlier lines and then
// reads as a name with a line break in it, so such a part is skipped (its
// lines are fields of the one-per-line view as well, and the whole text stays
// in text_document). A percent-encoded name can decode to a line break too;
// its line breaks are removed from the name, which rule 921150 would otherwise
// read as header injection, and the part keeps its value so the argument
// rules still inspect it. A percent sign not followed by two hexadecimal
// digits is literal text (issue #734): the body declares text/plain, so no
// form parser downstream reads it as an escape, and the field view is only an
// inspection aid beside the whole-text view.
func plainTextFields(text string, limit int) ([]plainTextField, error) {
	if !strings.Contains(text, "=") {
		return nil, nil
	}
	if strings.Count(text, "=") > limit {
		return nil, errPlainTextFields
	}
	parts := strings.Split(text, "&")
	if strings.ContainsAny(text, "\r\n") {
		parts = append(parts, strings.FieldsFunc(text, func(r rune) bool { return r == '&' || r == '\r' || r == '\n' })...)
	}
	var fields []plainTextField
	for _, part := range parts {
		name, value, found := strings.Cut(part, "=")
		if !found || strings.ContainsAny(name, "\r\n") {
			continue
		}
		name = plainTextFieldName(decodePlainTextField(name))
		fields = append(fields, plainTextField{name, decodePlainTextField(value)})
	}
	return fields, nil
}

// decodePlainTextField decodes the form-style escapes of one text/plain field:
// "+" becomes a space and "%" followed by two hexadecimal digits becomes that
// byte. A percent sign not followed by two hexadecimal digits is literal text
// (issue #734), because no downstream form parser applies to text/plain. On
// input url.QueryUnescape accepts, both produce the same bytes.
func decodePlainTextField(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 < len(s) {
				high, highOK := hexDigit(s[i+1])
				low, lowOK := hexDigit(s[i+2])
				if highOK && lowOK {
					b.WriteByte(high<<4 | low)
					i += 2
					continue
				}
			}
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// plainTextFieldName removes line breaks from a decoded field name. Rule
// 921150 reads a line break in an argument name as header injection, so no
// field name carries one, and the field keeps its value under the name that
// remains so the argument rules still inspect it.
func plainTextFieldName(name string) string {
	if !strings.ContainsAny(name, "\r\n") {
		return name
	}
	return strings.ReplaceAll(strings.ReplaceAll(name, "\r", ""), "\n", "")
}

func init() {
	plugins.RegisterBodyProcessor("aegis_plain_refused", func() plugintypes.BodyProcessor {
		// The rule decides; the text is exposed for the evidence in Observe.
		return aegisTextBodyProcessor{}
	})
	plugins.RegisterBodyProcessor("aegis_plain", func() plugintypes.BodyProcessor {
		return plainTextBodyProcessor{}
	})
}
