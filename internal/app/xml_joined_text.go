package app

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Joined element text of request values (issues #738, #747, #755 and #756).
// A value that is one XML document is read by an application behind the
// gateway either as the raw string or through a DOM, and a DOM reader
// concatenates, for each element, every descendant text run. The signature
// engine inspects the raw string; this layer adds the joined text the DOM
// reader sees, as values of their own for the decode engine's detectors,
// with evidence in the decoded list under the chain name below. It follows
// the decode-inspection switch: the joined text is a derived value, like a
// Base64 layer, and a policy that turns the derived-value inspection off
// restores the previous behavior.
//
// The layer also contributes the element text runs and attribute values
// whose raw spelling holds an XML reference (#969): the decoder resolves the
// reference into the text a DOM reader sees, so that text is not a spelling
// the raw value carries and the pass that scores the raw value cannot see
// it. A multipart file part contributes every text run of its document,
// whatever the raw content holds, because no pass scores the part's content
// at all.
//
// One read contributes at most the policy's argument limit values — the
// same per-value bound the document confirmation reader follows — beside
// the top-level element's join, which is always kept, from the runs read so
// far when a bound ends the input before the root element closes; a
// document with many distinct text runs keeps the values read so far and
// the request keeps flowing.

// xmlJoinedTextChain names the transformation from a raw request value to
// its joined element text in the decoded evidence.
const xmlJoinedTextChain = "xml_joined_text"

// xmlTextMaxDepth bounds the nesting of one request value parsed for its
// joined element text, the same order of magnitude as the engine's XML body
// recursion limit. A document nested past it is not one the inspection can
// read completely: the request is recorded as inspection "xml_limit" and
// Block mode refuses it, as the XML structure inspection does over its bounds.
const xmlTextMaxDepth = 1024

// xmlTextCandidate reports whether a value can be an XML document: after a
// byte-order mark and UTF-16 transcoding, markup begins with "<" after
// leading white space. The parse itself decides; this only keeps the common
// non-markup value out of it. data is the value already transcoded by
// utf8Text, the same bytes the parse reads.
func xmlTextCandidate(data []byte) bool {
	trimmed := strings.TrimLeft(string(data), " 	\r\n")
	return strings.HasPrefix(trimmed, "<")
}

// xmlTextWalk accumulates the joined-text candidates of one request: the
// candidates found so far, the values already walked and whether a bound was
// hit before a value could be read completely.
type xmlTextWalk struct {
	out        []decodeCandidate
	seen       map[string]bool
	limit      bool
	chain      []string
	valueLimit int
}

// newXMLTextWalk starts a walk over the plain request values. valueLimit is
// the per-read value bound, the same per-value bound the document
// confirmation reader follows; a zero value is treated as the tightest
// bound, never as no bound.
func newXMLTextWalk(valueLimit int) *xmlTextWalk {
	return &xmlTextWalk{seen: map[string]bool{}, chain: []string{xmlJoinedTextChain}, valueLimit: max(valueLimit, 1)}
}

// value walks one request value under the plain joined-text chain: the
// tight joins of cut text, and the element text runs and attribute values
// the raw value spells with an XML reference.
func (w *xmlTextWalk) value(name, field, value string) {
	w.document(name, field, value, w.chain, xmlReferenceValues)
}

// fileValue walks one file part's content under the part's field: no pass
// scores the part's raw content, so every text run of its document is
// inspected as a value of its own, whatever the raw content holds.
func (w *xmlTextWalk) fileValue(name, field, value string) {
	w.document(name, field, value, w.chain, xmlFilePartValues)
}

// derived walks one decode candidate's value under its own decoding chain
// followed by the joined-text chain. Confirmed SAML messages are left to the
// separated values the decode engine already inspects.
func (w *xmlTextWalk) derived(candidate decodeCandidate) {
	if candidate.saml {
		return
	}
	chain := append(slices.Clone(candidate.chain), xmlJoinedTextChain)
	w.document(candidate.name, candidate.field, candidate.value, chain, xmlReferenceValues)
}

// xmlReferenceValues returns the element text runs and attribute values of
// one read whose raw spelling holds an XML reference: the decoder resolved
// it, so the text a DOM reader sees is not a spelling the raw value
// carries, and the pass that scores the raw value cannot see it.
func xmlReferenceValues(read aegisXMLRead) []string {
	return read.escaped
}

// xmlFilePartValues returns every text run of one read beside the
// reference-spelled values: no pass scores a file part's raw content, so a
// run spelled plainly is as unread as one spelled with references.
func xmlFilePartValues(read aegisXMLRead) []string {
	return append(slices.Clone(read.escaped), read.content...)
}

// document parses one request value as an XML document and appends the
// values it yields as decode-engine candidates under name and field,
// reached through chain, recording whether a bound was hit before the value
// could be read completely: the tight joins of cut text, and the further
// values extra selects from the same read. The value is transcoded from a
// byte-order mark or UTF-16 first — the same text a DOM reader parses — and
// the parse reads the transcoded bytes. The read follows the walk's
// per-read value bound: a document past it keeps the values read so far —
// the top-level element's join among them, which is always kept — from
// the runs read so far when a bound ends the input before the root element
// closes — and only
// the depth bound below records an incomplete inspection.
func (w *xmlTextWalk) document(name, field, value string, chain []string, extra func(aegisXMLRead) []string) {
	data := utf8Text([]byte(value))
	if !xmlTextCandidate(data) {
		return
	}
	read, err := readAegisXML(bytes.NewReader(data), aegisXMLLimits{maxDepth: xmlTextMaxDepth, valueLimit: w.valueLimit})
	further := extra(read)
	if err != nil {
		if errors.Is(err, errAegisXMLDepth) {
			w.limit = true
			return
		}
		// A read that still produced values stands beside a policy error,
		// most often an entity reference beyond the XML 1.0 set: the decoder
		// reads it the way a lenient DOM reader does, so that text is what
		// the application joins and it is kept. A read that produced nothing
		// cannot be joined and is left to the raw value's own inspection.
		if !errors.Is(err, errAegisXMLNotDocument) && len(read.joined) == 0 && len(further) == 0 {
			return
		}
	}
	for _, text := range append(slices.Clone(read.joined), further...) {
		key := name + "\x00" + text
		if w.seen[key] {
			continue
		}
		w.seen[key] = true
		w.out = append(w.out, decodeCandidate{name: name, field: field, chain: chain, value: text})
	}
}

// xmlTextCandidates returns the joined element text of every request value
// that parses as an XML document, as decode-engine candidates: the argument,
// cookie, header and path values and the unparsed raw body the decode
// inspection names, the content of multipart file parts, and the values the
// decode pass itself unwrapped (a Base64 layer produces a value an
// application can read through a DOM like any other). The reference-spelled
// element text and attribute values of every value are contributed as well,
// and a file part's document contributes every text run. Each read
// contributes at most valueLimit values, the policy's argument limit,
// beside the top-level element's join, which is always kept, from the runs
// read so far when a bound ends the input before the root element closes.
// limit is true when a bound was hit before the values could be read
// completely.
func xmlTextCandidates(tx types.Transaction, r *http.Request, body []byte, decoded []decodeCandidate, valueLimit int) (out []decodeCandidate, limit bool) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil, true
	}
	w := newXMLTextWalk(valueLimit)
	walkedArgs := xmlArgumentValues(w, state.Variables())
	xmlCookieValues(w, state.Variables())
	xmlHeaderValues(w, state.Variables(), walkedArgs)
	xmlPathValues(w, state.Variables(), r, walkedArgs)
	for _, candidate := range decoded {
		w.derived(candidate)
	}
	fileOut, fileLimit := xmlFileTextCandidates(r, body, valueLimit)
	return append(w.out, fileOut...), w.limit || fileLimit
}

// xmlArgumentValues walks the argument values. Header values inspected as
// arguments (header_inspection.go) and path segments inspected as arguments
// (path_inspection.go) are arguments: walking them here keeps the argument's
// field and the parameter-scoped exclusions that name it, and the header and
// path walks skip what this loop walked. It returns the argument names and
// values walked, keyed "name\x00value".
func xmlArgumentValues(w *xmlTextWalk, variables plugintypes.TransactionVariables) map[string]bool {
	walkedArgs := map[string]bool{}
	for _, match := range variables.Args().FindAll() {
		name, value := match.Key(), match.Value()
		if strings.HasPrefix(name, headerArgumentPrefix) || strings.HasPrefix(name, pathArgumentPrefix) {
			walkedArgs[name+"\x00"+value] = true
		}
		w.value(name, "ARGS:"+name, value)
	}
	return walkedArgs
}

// xmlCookieValues walks the plain values of every cookie.
func xmlCookieValues(w *xmlTextWalk, variables plugintypes.TransactionVariables) {
	for _, match := range variables.RequestCookies().FindAll() {
		name := "REQUEST_COOKIES:" + match.Key()
		w.value(name, name, match.Value())
	}
}

// xmlHeaderValues walks the raw values of the headers the argument inspection
// never carries: credentials are excluded with the decode pass's own skip
// list, and Cookie is walked as its own values.
func xmlHeaderValues(w *xmlTextWalk, variables plugintypes.TransactionVariables, walkedArgs map[string]bool) {
	for _, match := range variables.RequestHeaders().FindAll() {
		name := strings.ToLower(match.Key())
		if decodeSkippedHeaders[name] || walkedArgs[headerArgumentPrefix+name+"\x00"+match.Value()] {
			continue
		}
		w.value("REQUEST_HEADERS:"+name, "REQUEST_HEADERS:"+name, match.Value())
	}
}

// xmlPathValues walks the path segments that are not inspected as arguments
// and, when the body was not parsed into arguments, the unparsed raw body —
// the same values and condition the decode inspection names.
func xmlPathValues(w *xmlTextWalk, variables plugintypes.TransactionVariables, r *http.Request, walkedArgs map[string]bool) {
	for n, segment := range strings.Split(r.URL.Path, "/") {
		key := pathArgumentPrefix + strconv.Itoa(n) + "\x00" + segment
		if segment == "" || walkedArgs[key] {
			continue
		}
		w.value("REQUEST_FILENAME:"+strconv.Itoa(n), "REQUEST_FILENAME:segment "+strconv.Itoa(n), segment)
	}
	if len(variables.ArgsPost().FindAll()) == 0 {
		if raw := variables.RequestBody().Get(); raw != "" {
			w.value("REQUEST_BODY", "REQUEST_BODY", raw)
		}
	}
}

// xmlFileTextCandidates returns the joined element text of the content of
// every multipart file part, as decode-engine candidates under the field
// FILES:<part name>. body is the inspected body prefix, already bounded by
// the request body limit and the part count the multipart layer enforces;
// each part's read follows the walk's per-read value bound, the policy's
// argument limit. A part the engine reads as a form field is an argument
// already and is walked with the arguments. limit is true when a bound was
// hit before the values could be read completely.
func xmlFileTextCandidates(r *http.Request, body []byte, valueLimit int) (out []decodeCandidate, limit bool) {
	reader, ok := xmlMultipartReader(r, body)
	if !ok {
		return nil, false
	}
	w := newXMLTextWalk(valueLimit)
	for {
		part, err := reader.NextRawPart()
		if err != nil {
			return w.out, w.limit
		}
		if !multipartFilePart(part) {
			// Discard this part's bytes so the next call reaches its
			// boundary.
			if err = part.Close(); err != nil {
				return w.out, w.limit
			}
			continue
		}
		xmlFilePartText(w, part)
	}
}

// xmlMultipartReader returns a raw-part reader over the inspected body when
// the request is a multipart type the multipart layer parses.
func xmlMultipartReader(r *http.Request, body []byte) (*multipart.Reader, bool) {
	value := r.Header.Get("Content-Type")
	lower := strings.TrimSpace(strings.ToLower(value))
	if !strings.HasPrefix(lower, "multipart/form-data") && !strings.HasPrefix(lower, "multipart/mixed") {
		return nil, false
	}
	_, params, err := mime.ParseMediaType(value)
	if err != nil || params["boundary"] == "" {
		return nil, false
	}
	return multipart.NewReader(bytes.NewReader(body), params["boundary"]), true
}

// xmlFilePartText walks one file part's content under the part's field. A
// read that ends with an error still returned the part's bytes inside the
// inspected prefix — a body cut by the limit ends the read inside the part's
// content or its terminating boundary — and that prefix is what a tolerant
// multipart reader hands the application, so it is walked like the prefix
// of any other partial body value.
func xmlFilePartText(w *xmlTextWalk, part *multipart.Part) {
	data, err := io.ReadAll(part)
	if err != nil && len(data) == 0 {
		return
	}
	name := "FILES:" + part.FormName()
	w.fileValue(name, name, string(data))
}

// multipartFilePart reports whether a multipart part carries a file: a
// filename or filename* parameter in its Content-Disposition. The engine
// reads such a part's bytes as a file, not as an argument, so its content is
// walked here; a part whose disposition cannot be read is walked too, since
// the engine flags that body and refuses it in Block mode.
func multipartFilePart(part *multipart.Part) bool {
	disposition := part.Header.Get("Content-Disposition")
	if disposition == "" {
		return false
	}
	_, params, err := mime.ParseMediaType(disposition)
	if err != nil {
		return true
	}
	_, plain := params["filename"]
	_, extended := params["filename*"]
	return plain || extended
}
