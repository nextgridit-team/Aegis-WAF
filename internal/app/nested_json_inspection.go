package app

import (
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// JSON documents carried inside the text values of other formats (issue #965).
// A request value can hold a complete JSON document: a form field, a query
// parameter, a JSON string member, the content of a multipart part, a header
// or cookie value, a path segment. The signature engine scores the carrier
// text raw, and a whole-value detector anchored on the carrier cannot match
// the members the document carries, while an application that parses the
// value receives them. This channel unwraps every such value — read with any
// run of leading byte order marks and white space skipped, the way a text
// reader reads the value, and parsed strictly, so a value a JSON decoder
// refuses is left to the raw scoring it already has — and adds the
// document's object keys and text values to the main signature transaction
// as arguments named json_doc.<n>, like the object keys of a JSON body
// (json_key_inspection.go) and the header and path values: the same
// detectors, threshold, confirmations and exclusions apply, at no extra
// transaction. Routine documents add nothing: identifier-shaped members
// are skipped (syntaxFree, header_inspection.go).
//
// The name a value travels under can carry a document the same way — a query
// parameter's, form field's, header's or cookie's name — so each name is
// walked like the values of its own placement. A carrier that arrives still
// percent-encoded, in a placement no parser decodes (a cookie or header
// value, a multipart part's content, a JSON string value, a body no parser
// reads), is also walked as one URL-decoding reads it: the reading the
// detection pack's rules match after their URL-decoding transformation.
//
// Nothing is confirmed and no weight is waived: the raw carrier keeps
// scoring exactly as before, and the unwrapped members are inspected on
// their own. A document nested inside a string member of another document
// is unwrapped too, up to jsonDocumentMaxDepth documents deep. A carrier
// over the carrier bound and a member over the member bound are left to the
// raw scoring of the value they travel in, the same shape everywhere else.
// More members than jsonDocumentMaxValues records inspection
// "json_document_limit" and, in Block mode, rejects the request — the same
// bound the header, path and JSON-key channels keep. The members within the
// bound are still added, so Observe mode inspects them.
const (
	jsonDocumentArgumentPrefix  = "json_doc."
	jsonDocumentMaxValues       = 64
	jsonDocumentMaxMemberBytes  = 4 << 10
	jsonDocumentMaxCarrierBytes = 64 << 10
	jsonDocumentMaxDepth        = 3
	jsonDocumentLimitInspection = "json_document_limit"
)

// jsonDocumentText returns a carrier's text with leading white space and any
// run of leading byte order marks skipped, the two interleaved: the same
// text a consumer that reads past the marks receives. The strict parse
// still decides whether the value is a document.
func jsonDocumentText(value string) string {
	return strings.TrimLeft(value, " 	\r\n\ufeff")
}

// jsonDocumentCandidate reports whether a value can be a JSON document:
// after leading white space and a byte order mark it opens with an object
// or array brace. The parse itself decides; this keeps the common
// non-document value out of it.
func jsonDocumentCandidate(value string) bool {
	trimmed := jsonDocumentText(value)
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}

// jsonDocumentFeeder adds the members of unwrapped JSON documents to one
// transaction. seen holds the carrier values already unwrapped, so two
// carriers holding the same document feed its members once. One feeder
// serves a request's whole inspection pass, so its bound covers every
// carrier the pass walks. argumentLimit is the policy's argument limit: the
// engine counts an added argument against it, so the channel adds members
// only while the transaction's argument budget has room — a policy with a
// tight limit keeps the requests it admitted before, with the carriers
// scored raw as they always were.
type jsonDocumentFeeder struct {
	tx            types.Transaction
	variables     plugintypes.TransactionVariables
	argumentLimit int
	// arguments is the argument count the room check started from: the
	// values the transaction held when it was last counted, plus the
	// members this feeder added since.
	arguments int
	fed       int
	limit     bool
	seen      map[string]bool
}

// newJSONDocumentFeeder starts a feeder over one transaction, bounded by
// the policy's argument limit.
func newJSONDocumentFeeder(tx types.Transaction, argumentLimit int) *jsonDocumentFeeder {
	feeder := &jsonDocumentFeeder{tx: tx, argumentLimit: argumentLimit, seen: map[string]bool{}}
	if state, ok := tx.(plugintypes.TransactionState); ok {
		feeder.variables = state.Variables()
		feeder.arguments = len(feeder.variables.ArgsGet().FindAll())
	}
	return feeder
}

// recount re-reads the transaction's argument count, for a walk that starts
// after another channel added arguments of its own.
func (f *jsonDocumentFeeder) recount() {
	if f.variables != nil {
		f.arguments = len(f.variables.ArgsGet().FindAll())
	}
}

// room reports whether the transaction's argument budget holds another
// argument: the engine refuses a request whose argument count reaches the
// policy's limit, and this channel must not put one there.
func (f *jsonDocumentFeeder) room() bool {
	return f.variables != nil && f.arguments < f.argumentLimit
}

// value walks one carrier value: a JSON document the strict parser accepts
// is unwrapped and its members added. A value over the carrier bound, or one
// the parser refuses, keeps the raw scoring the carrier already has.
func (f *jsonDocumentFeeder) value(value string) {
	if f.limit || len(value) == 0 || len(value) > jsonDocumentMaxCarrierBytes || f.seen[value] {
		return
	}
	f.seen[value] = true
	text := jsonDocumentText(value)
	if !jsonDocumentCandidate(text) {
		return
	}
	var document any
	if json.Unmarshal([]byte(text), &document) != nil {
		return
	}
	f.document(document, 1)
}

// decoded walks the percent-decoded reading of a carrier that arrives still
// percent-encoded — a cookie value or name, a header value or name, a
// multipart part's content, a JSON string value, a body no parser reads —
// beside the raw text: the reading the detection pack's rules match after
// their URL-decoding transformation, in the placements no parser decodes.
// One decoding only, and the parse still decides, so a value that does not
// decode cleanly keeps the raw scoring it already has.
func (f *jsonDocumentFeeder) decoded(value string) {
	if !strings.ContainsAny(value, "%+") {
		return
	}
	if text, err := url.QueryUnescape(value); err == nil && text != value {
		f.value(text)
	}
}

// document walks one unwrapped JSON document at depth: every object key and
// text value is added as an argument, and a string member that is itself a
// JSON document is unwrapped while depth allows. Object keys are walked in
// text order, so the walk and its bound are deterministic.
func (f *jsonDocumentFeeder) document(node any, depth int) {
	switch typed := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			f.member(key)
			f.memberValue(typed[key], depth)
		}
	case []any:
		for _, item := range typed {
			f.memberValue(item, depth)
		}
	}
}

// memberValue walks one member of a document: a string is added as an
// argument unless it is itself an unwrapped document, and a nested object
// or array is walked within the same document.
func (f *jsonDocumentFeeder) memberValue(node any, depth int) {
	switch typed := node.(type) {
	case string:
		text := jsonDocumentText(typed)
		if depth < jsonDocumentMaxDepth && jsonDocumentCandidate(text) {
			var nested any
			if json.Unmarshal([]byte(text), &nested) == nil {
				f.document(nested, depth+1)
				return
			}
		}
		f.member(typed)
	case map[string]any, []any:
		f.document(node, depth)
	}
}

// member adds one document member as an argument. Empty, identifier-shaped
// and over-long members are left to the raw scoring of the carrier; past the
// value bound the channel records its limit, and without room in the
// transaction's argument budget it adds no more, the way the carrier's own
// values are capped by that budget.
func (f *jsonDocumentFeeder) member(text string) {
	if strings.TrimSpace(text) == "" || syntaxFree(text) || len(text) > jsonDocumentMaxMemberBytes {
		return
	}
	if f.fed >= jsonDocumentMaxValues {
		f.limit = true
		return
	}
	if !f.room() {
		return
	}
	f.arguments++
	f.fed++
	f.tx.AddGetRequestArgument(jsonDocumentArgumentPrefix+strconv.Itoa(f.fed-1), text)
}

// feedRequestJSONDocuments walks the request-side carriers of the channel:
// the query values and names, the header values and names, and the path
// segments the argument channels added or carry raw. It runs before the
// header phase, beside the header and path channels, and starts the
// pass-wide feeder the later walks continue.
func (d *managedInspection) feedRequestJSONDocuments(tx types.Transaction) (bool, int) {
	feeder := newJSONDocumentFeeder(tx, d.options.ArgumentLimit)
	d.jsonDocuments = feeder
	walked := map[string]bool{}
	if state, ok := tx.(plugintypes.TransactionState); ok {
		for _, match := range state.Variables().ArgsGet().FindAll() {
			value := match.Value()
			switch {
			case strings.HasPrefix(match.Key(), headerArgumentPrefix):
				// A header value inspected as an argument keeps the walk
				// the raw header loop gives its kind: raw text and one
				// percent-decoded reading.
				walked[match.Key()+"\x00"+value] = true
				feeder.value(value)
				feeder.decoded(value)
			case strings.HasPrefix(match.Key(), pathArgumentPrefix):
				walked[match.Key()+"\x00"+value] = true
				feeder.value(value)
			default:
				// A query parameter's name is walked the way its value is:
				// a document carried as a name is unwrapped like any other.
				feeder.value(match.Key())
				feeder.value(value)
			}
		}
	}
	for _, name := range sortedHeaderNames(d.request.Header) {
		// A header's name is walked the way its value is, decoded reading
		// beside the raw text; the name itself carries no credential.
		feeder.value(name)
		feeder.decoded(name)
		lower := strings.ToLower(name)
		if decodeSkippedHeaders[lower] {
			continue
		}
		for _, value := range d.request.Header[name] {
			if !walked[headerArgumentPrefix+lower+"\x00"+value] {
				feeder.value(value)
				feeder.decoded(value)
			}
		}
	}
	d.walkPathJSONDocuments(feeder, walked)
	return d.noteJSONDocumentLimit(feeder)
}

// feedCookieJSONDocuments walks the cookie values and names the engine
// parsed from the Cookie header, before the header phase reads them, each
// the way a value is walked: raw text and one percent-decoded reading. It
// continues the pass-wide feeder.
func (d *managedInspection) feedCookieJSONDocuments(tx types.Transaction) (bool, int) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok || d.jsonDocuments == nil {
		return false, 0
	}
	for _, match := range state.Variables().RequestCookies().FindAll() {
		d.jsonDocuments.value(match.Key())
		d.jsonDocuments.decoded(match.Key())
		d.jsonDocuments.value(match.Value())
		d.jsonDocuments.decoded(match.Value())
	}
	return d.noteJSONDocumentLimit(d.jsonDocuments)
}

// walkPathJSONDocuments walks the path segments that were not added as
// arguments by the path channel: the escaped path is split before decoding,
// so an encoded slash stays inside its segment, the way a router binds it.
func (d *managedInspection) walkPathJSONDocuments(feeder *jsonDocumentFeeder, walked map[string]bool) {
	for n, raw := range strings.Split(d.request.URL.EscapedPath(), "/") {
		if raw == "" {
			continue
		}
		value, err := url.PathUnescape(raw)
		if err != nil {
			value = raw
		}
		if !walked[pathArgumentPrefix+strconv.Itoa(n)+"\x00"+value] {
			feeder.value(value)
		}
	}
}

// sortedHeaderNames returns the request's header names in text order.
func sortedHeaderNames(header http.Header) []string {
	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// feedBodyJSONDocuments walks the body-side carriers of the channel: the
// values of an urlencoded form, the string members of a JSON body, the
// content of multipart field parts, the fields of a plain-text body, and a
// body no parser reads as one value. It runs beside the JSON-key channel,
// before the body is written. The json_key arguments that channel added are
// walked too: an object key can itself carry a document.
func (d *managedInspection) feedBodyJSONDocuments(tx types.Transaction, inspected []byte) (bool, int) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return false, 0
	}
	feeder := d.jsonDocuments
	if feeder == nil {
		feeder = newJSONDocumentFeeder(tx, d.options.ArgumentLimit)
		d.jsonDocuments = feeder
	}
	// The JSON-key channel added arguments of its own since this pass's
	// request-side walk: re-read the budget before the body carriers.
	feeder.recount()
	multipartReader, multipartBody := xmlMultipartReader(d.request, inspected)
	processor := state.Variables().RequestBodyProcessor().Get()
	switch {
	case isURLEncodedForm(d.request):
		walkFormJSONDocuments(feeder, inspected)
	case multipartBody:
		walkMultipartJSONDocuments(feeder, multipartReader)
	case processor == jsonProcessor:
		walkJSONStringValues(feeder, inspected)
	case processor == plainTextProcessor:
		d.walkPlainJSONDocuments(feeder, inspected)
	default:
		feeder.value(string(inspected))
		feeder.decoded(string(inspected))
	}
	for _, match := range state.Variables().ArgsGet().FindAll() {
		if strings.HasPrefix(match.Key(), jsonKeyArgumentPrefix) {
			feeder.value(match.Value())
		}
	}
	return d.noteJSONDocumentLimit(feeder)
}

// walkFormJSONDocuments walks the values and names of an urlencoded form
// body, each name the way its values are. Go's parser rejects a body with a
// raw semicolon or an invalid percent escape, which Block mode refuses
// before this walk; the values it read beside the error are walked.
func walkFormJSONDocuments(feeder *jsonDocumentFeeder, inspected []byte) {
	values, err := url.ParseQuery(string(inspected))
	if err != nil && len(values) == 0 {
		return
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		feeder.value(name)
		for _, value := range values[name] {
			feeder.value(value)
		}
	}
}

// walkMultipartJSONDocuments walks the content of every part of a multipart
// body the engine itself reads as a form field: a field part's content is an
// argument value, so its document is unwrapped like any other. A part that
// carries a file is left alone — its bytes are a file the application
// stores, not a value its parsers hand it, and the engine files them the
// same way. A read that ends with an error still returned the part's bytes
// inside the inspected prefix, so that prefix is walked like the prefix of
// any other partial body value.
func walkMultipartJSONDocuments(feeder *jsonDocumentFeeder, reader *multipart.Reader) {
	for {
		part, err := reader.NextPart()
		if err != nil {
			return
		}
		if multipartFilePart(part) {
			// Discard this part's bytes so the next call reaches its
			// boundary.
			if err = part.Close(); err != nil {
				return
			}
			continue
		}
		content, err := io.ReadAll(part)
		if len(content) > 0 {
			feeder.value(string(content))
			feeder.decoded(string(content))
		}
		if err != nil {
			return
		}
	}
}

// walkPlainJSONDocuments walks the field values of a plain-text body the
// plain processor reads: the whole text stays scored as the text_document
// argument, so only the fields are walked here.
func (d *managedInspection) walkPlainJSONDocuments(feeder *jsonDocumentFeeder, inspected []byte) {
	fields, err := plainTextFields(string(inspected), d.options.ArgumentLimit)
	if err != nil {
		return
	}
	for _, field := range fields {
		feeder.value(field.value)
	}
}

// walkJSONStringValues walks the string values of a JSON body: every string
// a colon does not follow is a value, read with the same lenient string
// reader the JSON-key channel uses, so a body the strict parser refuses
// still has its values walked in Observe mode. A value's decoded text is
// what the application receives.
func walkJSONStringValues(feeder *jsonDocumentFeeder, body []byte) {
	for i := 0; i < len(body); {
		if body[i] != '"' {
			i++
			continue
		}
		text, next := jsonBodyString(body, i)
		i = next
		if !jsonObjectKeyAt(body, i) {
			feeder.value(text)
			feeder.decoded(text)
		}
	}
}

// noteJSONDocumentLimit records the channel's bound: the inspection marker
// names the limit, and Block mode rejects the request. Observe keeps the
// marker and lets the request continue.
func (d *managedInspection) noteJSONDocumentLimit(feeder *jsonDocumentFeeder) (bool, int) {
	if feeder == nil || !feeder.limit {
		return false, 0
	}
	d.result.Inspection = jsonDocumentLimitInspection
	if d.options.Mode == "block" {
		return true, http.StatusForbidden
	}
	return false, 0
}
