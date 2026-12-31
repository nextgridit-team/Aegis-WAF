package app

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// JSON documents carried inside the text values of other formats (issue #965).
// A request value can hold a complete JSON document: a form field, a query
// parameter, a JSON string member, the content of a multipart part, a header
// or cookie value, a path segment. The signature engine scores the carrier
// text raw, and a whole-value detector anchored on the carrier cannot match
// the members the document carries, while an application that parses the
// value receives them. This channel unwraps every such value and adds the
// document's object keys and text values to the main signature transaction
// as arguments named json_doc.<n>, like the object keys of a JSON body
// (json_key_inspection.go) and the header and path values: the same
// detectors, threshold, confirmations and exclusions apply, at no extra
// transaction. Routine documents add nothing: identifier-shaped members
// are skipped (syntaxFree, header_inspection.go).
//
// One reader normalises every text the channel walks — a carrier, the name
// a value travels under, a member key, a member value — with the same limits
// everywhere (issue #1154). Each text is read as up to three readings: the
// text as it arrives and, while it still holds percent or plus escapes, up
// to jsonDocumentMaxPercentLayers further URL-decoded layers, the reading a
// consumer that decodes the text again receives. Every reading is read with
// leading and trailing runs of byte order marks and white space skipped, the
// way a text reader reads the value, and parsed strictly, so a reading a
// JSON decoder refuses is left to the raw scoring the text already has. A
// document nested inside a string member of another document is unwrapped
// too, up to jsonDocumentMaxDepth documents deep; the depth is shared by
// every nested walk of one carrier. A reading that is an XML document is
// read through its own text values — every element text run and attribute
// value is read the way a carrier reading is, one XML layer per text, within
// the same shared depth — and the name and the file name of a multipart
// part are walked the way its content is. The reader's work is bounded by
// the same budget at every placement: each text yields at most three
// readings, each reading is trimmed and parsed at most once, and the
// carrier, member, count and depth bounds below cap the rest, so the walk
// stays linear in the carrier's bytes whatever it carries.
//
// Nothing is confirmed and no weight is waived: the raw carrier keeps
// scoring exactly as before, and the unwrapped members are inspected on
// their own. A carrier over the carrier bound and a member over the member
// bound are left to the raw scoring of the value they travel in, the same
// shape everywhere else. More members than jsonDocumentMaxValues records
// inspection "json_document_limit" and, in Block mode, rejects the request
// — the same bound the header, path and JSON-key channels keep. The members
// within the bound are still added, so Observe mode inspects them.
const (
	jsonDocumentArgumentPrefix  = "json_doc."
	jsonDocumentMaxValues       = 64
	jsonDocumentMaxMemberBytes  = 4 << 10
	jsonDocumentMaxCarrierBytes = 64 << 10
	jsonDocumentMaxDepth        = 3
	// jsonDocumentMaxPercentLayers is how many times the reader follows a
	// percent-encoded layer of one text beyond the text as it arrives.
	jsonDocumentMaxPercentLayers = 2
	jsonDocumentLimitInspection  = "json_document_limit"
)

// jsonDocumentSkippable reports whether a rune is a byte order mark or
// white space a text reader skips: the marks and blank runes a consumer
// reads past before a document it still parses.
func jsonDocumentSkippable(r rune) bool {
	return r == '\ufeff' || unicode.IsSpace(r)
}

// jsonDocumentTrim returns a reading with leading and trailing runs of
// byte order marks and white space skipped, the two interleaved: the same
// text a consumer that reads past the marks receives. The strict parse
// still decides whether the reading is a document.
func jsonDocumentTrim(value string) string {
	return strings.TrimFunc(value, jsonDocumentSkippable)
}

// jsonDocumentCandidate reports whether a trimmed reading can be a JSON
// document: it opens with an object or array brace. The parse itself
// decides; this keeps the common non-document reading out of it.
func jsonDocumentCandidate(trimmed string) bool {
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}

// jsonDocumentReadings walks the readings of one text the channel reads:
// the text as it arrives, then up to jsonDocumentMaxPercentLayers further
// percent-decoded layers, stopping at the first layer that does not decode
// or does not change the text. A text holds at most three readings, so the
// reader's work stays linear in the text's length whatever it carries.
func jsonDocumentReadings(value string, read func(reading string)) {
	read(value)
	text := value
	for layer := 0; layer < jsonDocumentMaxPercentLayers; layer++ {
		if !strings.ContainsAny(text, "%+") {
			return
		}
		decoded, err := url.QueryUnescape(text)
		if err != nil || decoded == text {
			return
		}
		text = decoded
		read(text)
	}
}

// jsonDocumentFeeder adds the members of unwrapped JSON documents to one
// transaction. seen holds the readings already unwrapped, so two texts
// holding the same document feed its members once. One feeder serves a
// request's whole inspection pass, so its bound covers every carrier the
// pass walks. argumentLimit is the policy's argument limit: the engine
// counts an added argument against it, so the channel adds members only
// while the transaction's argument budget has room — a policy with a tight
// limit keeps the requests it admitted before, with the carriers scored
// raw as they always were.
type jsonDocumentFeeder struct {
	tx            types.Transaction
	variables     plugintypes.TransactionVariables
	argumentLimit int
	// arguments is the argument count the room check started from: the
	// values the transaction held when it was last counted, plus the
	// members this feeder added since. counted is false until the first
	// room check, so a request that carries no document never reads the
	// transaction's argument slice.
	arguments int
	counted   bool
	fed       int
	limit     bool
	seen      map[string]bool
}

// jsonDocumentMarkers are the bytes a text must hold somewhere to carry a
// JSON or XML document in any reading the channel reads: a JSON document
// opens with a brace, an XML document holds markup, and a percent- or
// backslash-encoded spelling of either holds the escape character. A text
// without one of them carries no document in any reading, so the cheap test
// keeps ordinary values out of the walking and the seen map.
const jsonDocumentMarkers = "{[<%\\"

// carriesDocumentText reports whether a text can hold a document in one of
// its readings.
func carriesDocumentText(value string) bool {
	return strings.ContainsAny(value, jsonDocumentMarkers)
}

// initJSONDocumentFeeder starts f over one transaction, bounded by the
// policy's argument limit.
func initJSONDocumentFeeder(f *jsonDocumentFeeder, tx types.Transaction, argumentLimit int) {
	*f = jsonDocumentFeeder{tx: tx, argumentLimit: argumentLimit}
	if state, ok := tx.(plugintypes.TransactionState); ok {
		f.variables = state.Variables()
	}
}

// newJSONDocumentFeeder starts a feeder over one transaction, bounded by
// the policy's argument limit.
func newJSONDocumentFeeder(tx types.Transaction, argumentLimit int) *jsonDocumentFeeder {
	feeder := &jsonDocumentFeeder{}
	initJSONDocumentFeeder(feeder, tx, argumentLimit)
	return feeder
}

// countArguments reads the transaction's current argument count.
func (f *jsonDocumentFeeder) countArguments() int {
	if f.variables == nil {
		return 0
	}
	return len(f.variables.ArgsGet().FindAll())
}

// recount re-reads the transaction's argument count, for a walk that starts
// after another channel added arguments of its own.
func (f *jsonDocumentFeeder) recount() {
	if f.variables != nil {
		f.arguments = f.countArguments()
		f.counted = true
	}
}

// room reports whether the transaction's argument budget holds another
// argument: the engine refuses a request whose argument count reaches the
// policy's limit, and this channel must not put one there.
func (f *jsonDocumentFeeder) room() bool {
	if f.variables == nil {
		return false
	}
	if !f.counted {
		f.arguments = f.countArguments()
		f.counted = true
	}
	return f.arguments < f.argumentLimit
}

// carrier walks one text a value or name travels under: every reading is
// parsed as a document — a JSON document directly, an XML document through
// its text values — and one the strict parser accepts is unwrapped. A
// reading over the carrier bound, or one the parser refuses, keeps the raw
// scoring the text it came from already has.
func (f *jsonDocumentFeeder) carrier(value string) {
	if f.limit || len(value) == 0 || len(value) > jsonDocumentMaxCarrierBytes || !carriesDocumentText(value) {
		return
	}
	jsonDocumentReadings(value, func(reading string) {
		if f.limit || len(reading) == 0 || f.seen[reading] {
			return
		}
		if !jsonDocumentCandidate(jsonDocumentTrim(reading)) && !xmlTextCandidateString(reading) {
			return
		}
		if f.seen == nil {
			f.seen = map[string]bool{}
		}
		f.seen[reading] = true
		if !f.document(reading, 1) {
			f.xmlTextValues(reading, 1)
		}
	})
}

// document parses one reading as a JSON document and walks its members at
// depth. The parse decides: a reading a JSON decoder refuses keeps the raw
// scoring of the text it came from, and the caller may read it as XML
// instead. It reports whether the reading was unwrapped.
func (f *jsonDocumentFeeder) document(reading string, depth int) bool {
	trimmed := jsonDocumentTrim(reading)
	if !jsonDocumentCandidate(trimmed) {
		return false
	}
	var node any
	if json.Unmarshal([]byte(trimmed), &node) != nil {
		return false
	}
	f.walk(node, depth)
	return true
}

// xmlTextValues walks one reading that is an XML document: every element
// text run and attribute value is read the way a carrier reading is — a
// document carried in it is unwrapped while the shared depth allows, and
// a reading written behind marks is added in its trimmed spelling, the
// reading a consumer that reads past the marks receives, which the raw
// scoring of the value does not carry. The reading as it arrives is left
// to that scoring, which the joined-text channel already reads. The
// reading is transcoded from a byte order mark or UTF-16 first — the same
// text a DOM reader parses — and the read follows the per-read value
// bound that channel keeps, the policy's argument limit. A read past the
// depth bound is left to the channels that already refuse it; a read that
// ends with an error still returned values keeps them, and one that
// returned nothing is left to the raw scoring of the text it came from.
// A text value is never parsed as XML again: one XML layer per text, so
// the walk of one carrier stays linear in its bytes.
func (f *jsonDocumentFeeder) xmlTextValues(reading string, depth int) {
	if depth >= jsonDocumentMaxDepth || !xmlTextCandidateString(reading) {
		return
	}
	data := utf8Text([]byte(reading))
	if !xmlTextCandidate(data) {
		return
	}
	read, err := readAegisXML(bytes.NewReader(data), aegisXMLLimits{
		maxDepth:   xmlTextMaxDepth,
		valueLimit: max(f.argumentLimit, 1),
	})
	if err != nil {
		if len(read.joined) == 0 && len(read.content) == 0 && len(read.attrs) == 0 {
			return
		}
	}
	for _, text := range read.joined {
		f.textValue(text, depth)
	}
	for _, text := range read.content {
		f.textValue(text, depth)
	}
	for _, value := range read.attrs {
		f.textValue(value, depth)
	}
}

// textValue walks one text value of an XML document at depth: every
// reading is parsed as a JSON document and unwrapped while the shared
// depth allows, and a reading written behind marks is added in its
// trimmed spelling beside the raw scoring the value already has. A
// reading whose trim removes only white space is left to that scoring,
// which the joined-text channel already reads as it arrives.
func (f *jsonDocumentFeeder) textValue(text string, depth int) {
	jsonDocumentReadings(text, func(reading string) {
		if f.limit || len(reading) == 0 || f.seen[reading] {
			return
		}
		if f.seen == nil {
			f.seen = map[string]bool{}
		}
		f.seen[reading] = true
		if f.document(reading, depth+1) {
			return
		}
		if strings.ContainsRune(reading, '\ufeff') {
			if trimmed := jsonDocumentTrim(reading); trimmed != reading {
				f.addMember(trimmed)
			}
		}
	})
}

// walk visits one unwrapped JSON document at depth: every object key and
// text value is read as a member, and a nested object or array is walked
// within the same document. Object keys are walked in text order, so the
// walk and its bound are deterministic.
func (f *jsonDocumentFeeder) walk(node any, depth int) {
	switch typed := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			f.member(key, depth)
			f.memberValue(typed[key], depth)
		}
	case []any:
		for _, item := range typed {
			f.memberValue(item, depth)
		}
	}
}

// memberValue walks one member value of a document: a string is read as a
// member, and a nested object or array is walked within the same document.
func (f *jsonDocumentFeeder) memberValue(node any, depth int) {
	switch typed := node.(type) {
	case string:
		f.member(typed, depth)
	case map[string]any, []any:
		f.walk(node, depth)
	}
}

// member walks one member key or value at depth: every reading of the
// text is read like a carrier — a reading that parses as a JSON document is
// unwrapped while depth allows, a reading that parses as an XML document is
// read through its text values the same way, and a reading that is neither
// is added as an argument the way a member of the outer document is, beside
// its trimmed spelling: the reading a consumer that reads past marks and
// white space receives is what the whole-value detectors are anchored on,
// and the reading as it arrives keeps its own spelling, which a detector
// can itself be anchored on, so neither replaces the other.
func (f *jsonDocumentFeeder) member(text string, depth int) {
	jsonDocumentReadings(text, func(reading string) {
		trimmed := jsonDocumentTrim(reading)
		if depth < jsonDocumentMaxDepth && jsonDocumentCandidate(trimmed) {
			var nested any
			if json.Unmarshal([]byte(trimmed), &nested) == nil {
				f.walk(nested, depth+1)
				return
			}
		}
		f.xmlTextValues(reading, depth+1)
		f.addMember(reading)
		if trimmed != reading {
			f.addMember(trimmed)
		}
	})
}

// addMember adds one document member as an argument. Empty, identifier-
// shaped and over-long members are left to the raw scoring of the carrier;
// past the value bound the channel records its limit, and without room in
// the transaction's argument budget it adds no more, the way the carrier's
// own values are capped by that budget.
func (f *jsonDocumentFeeder) addMember(text string) {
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
	initJSONDocumentFeeder(&d.jsonDocuments, tx, d.options.ArgumentLimit)
	d.hasJSONDocuments = true
	feeder := &d.jsonDocuments
	var walked map[string]bool
	if state, ok := tx.(plugintypes.TransactionState); ok {
		for _, match := range state.Variables().ArgsGet().FindAll() {
			value := match.Value()
			switch {
			case strings.HasPrefix(match.Key(), headerArgumentPrefix), strings.HasPrefix(match.Key(), pathArgumentPrefix):
				// A header or path value inspected as an argument keeps
				// the walk the raw loop of its own placement gives it.
				if walked == nil {
					walked = map[string]bool{}
				}
				walked[match.Key()+"\x00"+value] = true
				feeder.carrier(value)
			default:
				// A query parameter's name is walked the way its value is:
				// a document carried as a name is unwrapped like any other.
				feeder.carrier(match.Key())
				feeder.carrier(value)
			}
		}
	}
	if headerCarriesDocument(d.request.Header) {
		for _, name := range sortedHeaderNames(d.request.Header) {
			// A header's name is walked the way its value is; the name itself
			// carries no credential.
			feeder.carrier(name)
			if decodeSkippedHeader(name) {
				continue
			}
			for _, value := range d.request.Header[name] {
				if walked == nil || !walked[headerArgumentPrefix+strings.ToLower(name)+"\x00"+value] {
					feeder.carrier(value)
				}
			}
		}
	}
	d.walkPathJSONDocuments(feeder, walked)
	return d.noteJSONDocumentLimit(feeder)
}

// headerCarriesDocument reports whether a header name or value holds a byte
// that can spell a JSON or XML document: when none does, walking the header
// map reaches no carrier.
func headerCarriesDocument(header http.Header) bool {
	for name, values := range header {
		if carriesDocumentText(name) {
			return true
		}
		for _, value := range values {
			if carriesDocumentText(value) {
				return true
			}
		}
	}
	return false
}

// feedCookieJSONDocuments walks the cookie values and names the engine
// parsed from the Cookie header, before the header phase reads them, each
// the way a value is walked. It continues the pass-wide feeder.
func (d *managedInspection) feedCookieJSONDocuments(tx types.Transaction) (bool, int) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok || !d.hasJSONDocuments {
		return false, 0
	}
	feeder := &d.jsonDocuments
	for _, match := range state.Variables().RequestCookies().FindAll() {
		feeder.carrier(match.Key())
		feeder.carrier(match.Value())
	}
	return d.noteJSONDocumentLimit(feeder)
}

// walkPathJSONDocuments walks the path segments that were not added as
// arguments by the path channel: the escaped path is split before decoding,
// so an encoded slash stays inside its segment, the way a router binds it.
func (d *managedInspection) walkPathJSONDocuments(feeder *jsonDocumentFeeder, walked map[string]bool) {
	escaped := d.request.URL.EscapedPath()
	if !carriesDocumentText(escaped) {
		return
	}
	n := -1
	for raw := range strings.SplitSeq(escaped, "/") {
		n++
		if raw == "" {
			continue
		}
		value, err := url.PathUnescape(raw)
		if err != nil {
			value = raw
		}
		if walked == nil || !walked[pathArgumentPrefix+strconv.Itoa(n)+"\x00"+value] {
			feeder.carrier(value)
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
// values and names of an urlencoded form, the string members of a JSON
// body, the content of multipart field parts, the fields of a plain-text
// body, and a body no parser reads as one value. It runs beside the
// JSON-key channel, before the body is written. The json_key arguments
// that channel added are walked too, as the member keys of the body's
// document: an object key can itself carry a document, and its trimmed
// reading is what the whole-value detectors are anchored on.
func (d *managedInspection) feedBodyJSONDocuments(tx types.Transaction, inspected []byte) (bool, int) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return false, 0
	}
	feeder := &d.jsonDocuments
	if !d.hasJSONDocuments {
		initJSONDocumentFeeder(feeder, tx, d.options.ArgumentLimit)
		d.hasJSONDocuments = true
	}
	// The JSON-key channel added arguments of its own since this pass's
	// request-side walk: re-read the budget before the body carriers.
	feeder.recount()
	multipartReader, multipartBody := xmlMultipartReader(d.request, inspected)
	processor := state.Variables().RequestBodyProcessor().Get()
	if bytes.ContainsAny(inspected, jsonDocumentMarkers) {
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
			feeder.carrier(string(inspected))
		}
	}
	for _, match := range state.Variables().ArgsGet().FindAll() {
		if strings.HasPrefix(match.Key(), jsonKeyArgumentPrefix) {
			// A body key is a member of the body's own document, which the
			// engine itself parses: its nested documents are unwrapped from
			// depth one, the same budget a carrier gets.
			feeder.member(match.Value(), 0)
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
		feeder.carrier(name)
		for _, value := range values[name] {
			feeder.carrier(value)
		}
	}
}

// walkMultipartJSONDocuments walks the name, the file name and the content
// of every part of a multipart body the engine itself reads as a form
// field: a field part's content is an argument value, its name an argument
// name the engine scores raw, and a file part's name and file name the
// names its collections carry — each is read the way the content is, so a
// document carried in any of them is unwrapped like any other. A part that
// carries a file is left alone beyond its names — its bytes are a file the
// application stores, not a value its parsers hand it, and the engine files
// them the same way. A read that ends with an error still returned the
// part's bytes inside the inspected prefix, so that prefix is walked like
// the prefix of any other partial body value.
func walkMultipartJSONDocuments(feeder *jsonDocumentFeeder, reader *multipart.Reader) {
	for {
		part, err := reader.NextPart()
		if err != nil {
			return
		}
		feeder.carrier(part.FormName())
		feeder.carrier(part.FileName())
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
			feeder.carrier(string(content))
		}
		if err != nil {
			return
		}
	}
}

// walkPlainJSONDocuments walks the field names and values of a plain-text
// body the plain processor reads: the whole text stays scored as the
// text_document argument, so the fields are walked here, each name the way
// its value is.
func (d *managedInspection) walkPlainJSONDocuments(feeder *jsonDocumentFeeder, inspected []byte) {
	fields, err := plainTextFields(string(inspected), d.options.ArgumentLimit)
	if err != nil {
		return
	}
	for _, field := range fields {
		feeder.carrier(field.name)
		feeder.carrier(field.value)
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
		next := jsonStringEnd(body, i)
		if !jsonObjectKeyAt(body, next) && bytes.ContainsAny(body[i:next], jsonDocumentMarkers) {
			text, _ := jsonBodyString(body, i)
			feeder.carrier(text)
		}
		i = next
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
