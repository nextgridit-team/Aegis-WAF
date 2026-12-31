package app

import (
	"bytes"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Form honeypot submission handling (issue #373): when the selected policy
// enables the honeypot field, a POST form submission carrying the
// per-installation field name has the field removed before the request reaches
// the application, and a non-empty value records the honeypot_field risk
// signal. Bodies of other requests pass through byte for byte.

// honeypotRequestBodyLimit bounds the request body a form submission may
// carry for the field to be recognized and removed; larger bodies pass
// through unmodified.
const honeypotRequestBodyLimit = 1 << 20

// evaluateHoneypotField inspects a POST form submission for this
// installation's honeypot field, removes it from the forwarded body, and
// records the honeypot_field client-risk signal when it was filled. The
// signal never blocks on its own.
func (f *requestFlow) evaluateHoneypotField() {
	if !f.honeypotSubmissionApplies() {
		return
	}
	if stripHoneypotRequestBody(f.r, f.app.honeypotFieldName()) {
		f.signals = append(f.signals, "honeypot_field")
	}
}

// honeypotSubmissionApplies reports whether this request is a form submission
// eligible for honeypot field inspection.
func (f *requestFlow) honeypotSubmissionApplies() bool {
	if f.policy == nil || f.policy.honeypotField == nil || f.app == nil {
		return false
	}
	if f.r.Method != http.MethodPost {
		return false
	}
	return !f.network.BypassWAF && !f.network.Blocked && !f.temporaryBlocked
}

// stripHoneypotRequestBody removes the honeypot field from a urlencoded or
// multipart form body and reports whether the honeypot_field signal applies:
// the field was recognized carrying a value, or the body was left untouched
// and still visibly carries the field with a value. Any other body is left
// byte-identical and reports false.
func stripHoneypotRequestBody(r *http.Request, field string) (signalled bool) {
	contentType, applies := honeypotBodyApplies(r)
	if !applies {
		return false
	}
	body, complete := readHoneypotRequestPrefix(r)
	if !complete {
		return honeypotFieldVisiblyFilled(body, field)
	}
	if contentType == "application/x-www-form-urlencoded" {
		updated, present, filled := stripURLEncodedField(body, field)
		if !present {
			restoreHoneypotBody(r, body)
			return false
		}
		replaceHoneypotBody(r, updated)
		return filled
	}
	updated, present, filled, parsed := stripMultipartField(body, r.Header.Get("Content-Type"), field)
	if !parsed {
		restoreHoneypotBody(r, body)
		return honeypotFieldVisiblyFilled(body, field)
	}
	if !present {
		restoreHoneypotBody(r, body)
		return false
	}
	replaceHoneypotBody(r, updated)
	return filled
}

// honeypotBodyApplies reports whether a request body is a form body type
// whose honeypot field can be removed safely.
func honeypotBodyApplies(r *http.Request) (string, bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return "", false
	}
	contentType := requestContentType(r)
	if contentType != "application/x-www-form-urlencoded" && contentType != "multipart/form-data" {
		return "", false
	}
	return contentType, true
}

// readHoneypotRequestPrefix reads the request body within the limit, wrapping
// the unconsumed remainder for pass-through when reading fails or the body
// exceeds the limit. The bytes read so far are returned even then, so a caller
// can still inspect them.
func readHoneypotRequestPrefix(r *http.Request) ([]byte, bool) {
	original := r.Body
	body, e := io.ReadAll(io.LimitReader(original, honeypotRequestBodyLimit+1))
	if e != nil || len(body) > honeypotRequestBodyLimit {
		r.Body = &replayResponseBody{prefix: bytes.NewReader(body), rest: original}
		return body, false
	}
	if closeErr := original.Close(); closeErr != nil {
		slog.Debug("closing request body", "error", closeErr)
	}
	return body, true
}

// restoreHoneypotBody puts the original bytes back without changing the
// request's content length or headers.
func restoreHoneypotBody(r *http.Request, body []byte) {
	r.Body = io.NopCloser(bytes.NewReader(body))
}

// replaceHoneypotBody installs the stripped body and updates Content-Length
// when the request declared one.
func replaceHoneypotBody(r *http.Request, body []byte) {
	r.Body = io.NopCloser(bytes.NewReader(body))
	if r.ContentLength >= 0 {
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
}

// stripURLEncodedField removes every pair whose decoded name equals field from
// an urlencoded body, preserving the raw bytes of every other pair. It reports
// whether the field was present and whether any of its values was non-empty.
func stripURLEncodedField(body []byte, field string) (out []byte, present, filled bool) {
	if len(body) == 0 {
		return body, false, false
	}
	parts := bytes.Split(body, []byte("&"))
	kept := make([][]byte, 0, len(parts))
	for _, part := range parts {
		name, value, hasValue := splitFormPair(part)
		if lenientQueryUnescape(name) == field {
			present = true
			if hasValue && len(value) > 0 {
				filled = true
			}
			continue
		}
		kept = append(kept, part)
	}
	if !present {
		return body, false, false
	}
	return bytes.Join(kept, []byte("&")), true, filled
}

// splitFormPair splits one urlencoded pair at its first '='.
func splitFormPair(pair []byte) (name, value []byte, hasValue bool) {
	if at := bytes.IndexByte(pair, '='); at >= 0 {
		return pair[:at], pair[at+1:], true
	}
	return pair, nil, false
}

// lenientQueryUnescape decodes a urlencoded component, falling back to the raw
// text on a malformed escape so a valid plain field name still matches.
func lenientQueryUnescape(raw []byte) string {
	text := string(raw)
	if decoded, e := url.QueryUnescape(text); e == nil {
		return decoded
	}
	return strings.ReplaceAll(text, "+", " ")
}

// multipartMarker is one boundary delimiter found in a multipart body.
type multipartMarker struct {
	start  int
	after  int
	closer bool
}

// stripMultipartField removes every multipart part whose Content-Disposition
// name equals field, preserving the raw bytes of every other part and boundary.
func stripMultipartField(body []byte, contentType, field string) (out []byte, present, filled, ok bool) {
	boundary, ok := multipartBoundary(contentType)
	if !ok {
		return nil, false, false, false
	}
	markers, ok := scanMultipartMarkers(body, boundary)
	if !ok {
		return nil, false, false, false
	}
	remove := make([]bool, len(markers)-1)
	for i := 0; i+1 < len(markers); i++ {
		name, content, partOK := honeypotMultipartPart(body, markers[i], markers[i+1])
		if !partOK {
			return nil, false, false, false
		}
		if name == field {
			present = true
			remove[i] = true
			if len(content) > 0 {
				filled = true
			}
		}
	}
	if !present {
		return body, false, false, true
	}
	return removeMultipartParts(body, markers, remove), true, filled, true
}

// multipartBoundary parses the multipart/form-data boundary parameter.
func multipartBoundary(contentType string) (string, bool) {
	mediaType, params, e := mime.ParseMediaType(contentType)
	if e != nil || !strings.EqualFold(mediaType, "multipart/form-data") {
		return "", false
	}
	boundary := params["boundary"]
	if boundary == "" || len(boundary) > 200 {
		return "", false
	}
	return boundary, true
}

// scanMultipartMarkers finds the boundary delimiter lines of a multipart body
// and requires a closing delimiter. It reports false for malformed framing.
func scanMultipartMarkers(body []byte, boundary string) ([]multipartMarker, bool) {
	marker := []byte("--" + boundary)
	var markers []multipartMarker
	for search := 0; search < len(body); {
		idx := bytes.Index(body[search:], marker)
		if idx < 0 {
			break
		}
		at := search + idx
		parsed, ok := multipartMarkerAt(body, at, len(marker))
		if !ok {
			search = at + 1
			continue
		}
		markers = append(markers, parsed)
		if parsed.closer {
			break
		}
		search = parsed.after
	}
	if len(markers) < 2 || !markers[len(markers)-1].closer {
		return nil, false
	}
	return markers, true
}

// multipartMarkerAt parses one boundary delimiter at at and reports false
// when the bytes are not a delimiter line.
func multipartMarkerAt(body []byte, at, markerLen int) (multipartMarker, bool) {
	if !validMultipartLeading(body, at) {
		return multipartMarker{}, false
	}
	after := at + markerLen
	closer := after+1 < len(body) && body[after] == '-' && body[after+1] == '-'
	if !closer && !validMultipartLineEnd(body, after) {
		return multipartMarker{}, false
	}
	return multipartMarker{start: at, after: after, closer: closer}, true
}

// validMultipartLeading reports whether a boundary starts at the body start or
// right after a CRLF line break.
func validMultipartLeading(body []byte, at int) bool {
	if at == 0 {
		return true
	}
	return at >= 2 && body[at-2] == '\r' && body[at-1] == '\n'
}

// validMultipartLineEnd reports whether a boundary line ends with optional
// transport padding followed by CRLF.
func validMultipartLineEnd(body []byte, after int) bool {
	pos := after
	for pos < len(body) && (body[pos] == ' ' || body[pos] == '\t') {
		pos++
	}
	return pos+1 < len(body) && body[pos] == '\r' && body[pos+1] == '\n'
}

// multipartPart extracts one part's field name and raw content between two
// markers. It reports false when the part's headers are malformed.
func honeypotMultipartPart(body []byte, marker, next multipartMarker) (string, []byte, bool) {
	headersStart, headersEnd, contentStart, ok := honeypotMultipartPartBounds(body, marker, next)
	if !ok {
		return "", nil, false
	}
	name, ok := honeypotMultipartDispositionName(body[headersStart:headersEnd])
	if !ok {
		return "", nil, false
	}
	contentEnd := next.start
	if contentEnd >= contentStart+2 && body[contentEnd-2] == '\r' && body[contentEnd-1] == '\n' {
		contentEnd -= 2
	} else if contentEnd != contentStart {
		return "", nil, false
	}
	return name, body[contentStart:contentEnd], true
}

// honeypotMultipartPartBounds locates one part's header block and content start.
func honeypotMultipartPartBounds(body []byte, marker, next multipartMarker) (headersStart, headersEnd, contentStart int, ok bool) {
	if marker.after+1 >= len(body) {
		return 0, 0, 0, false
	}
	lineEnd := bytes.Index(body[marker.after:next.start], []byte("\r\n"))
	if lineEnd < 0 {
		return 0, 0, 0, false
	}
	headersStart = marker.after + lineEnd + 2
	headerEnd := bytes.Index(body[headersStart:next.start], []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return 0, 0, 0, false
	}
	return headersStart, headersStart + headerEnd, headersStart + headerEnd + 4, true
}

// honeypotMultipartDispositionName extracts the form-data field name from a
// part's Content-Disposition header. Continuation lines are unfolded first,
// so a header written over several lines reads as one.
func honeypotMultipartDispositionName(headers []byte) (string, bool) {
	value := ""
	for _, line := range bytes.Split(unfoldHeaderLines(headers), []byte("\r\n")) {
		key, rest, found := bytes.Cut(line, []byte(":"))
		if !found || !strings.EqualFold(strings.TrimSpace(string(key)), "Content-Disposition") {
			continue
		}
		value = strings.TrimSpace(string(rest))
		break
	}
	if value == "" {
		return "", false
	}
	mediaType, params, e := mime.ParseMediaType(value)
	if e != nil || !strings.EqualFold(mediaType, "form-data") {
		return "", false
	}
	name, ok := params["name"]
	return name, ok
}

// unfoldHeaderLines joins each continuation line (a line starting with a
// space or tab) onto the previous line, dropping the line break, so a header
// folded over several lines reads as one logical line.
func unfoldHeaderLines(headers []byte) []byte {
	if !bytes.Contains(headers, []byte("\r\n ")) && !bytes.Contains(headers, []byte("\r\n	")) {
		return headers
	}
	out := make([]byte, 0, len(headers))
	for _, line := range bytes.Split(headers, []byte("\r\n")) {
		if len(out) > 0 {
			if len(line) > 0 && (line[0] == ' ' || line[0] == '	') {
				out = append(out, line...)
				continue
			}
			out = append(out, '\r', '\n')
		}
		out = append(out, line...)
	}
	return out
}

// removeMultipartParts rebuilds the body without the matched part spans,
// dropping each matched part's own boundary marker and keeping the closer.
func removeMultipartParts(body []byte, markers []multipartMarker, remove []bool) []byte {
	out := make([]byte, 0, len(body))
	cursor := 0
	for i := 0; i < len(markers)-1; i++ {
		if !remove[i] {
			continue
		}
		out = append(out, body[cursor:markers[i].start]...)
		cursor = markers[i+1].start
	}
	return append(out, body[cursor:]...)
}

// honeypotFieldVisiblyFilled reports whether raw bytes the rewriter leaves
// untouched visibly carry the honeypot field with a value: an urlencoded pair
// with a non-empty value, or a form-data part name whose part carries at
// least one content byte. It keeps a submission that cannot be rewritten
// scoring when its bytes still show the filled field.
func honeypotFieldVisiblyFilled(body []byte, field string) bool {
	if len(body) == 0 || len(field) == 0 {
		return false
	}
	return urlencodedNameVisiblyFilled(body, field) || formdataNameVisiblyFilled(body, field, nil)
}

// urlencodedNameVisiblyFilled reports whether the raw bytes carry the field
// as an urlencoded pair with a non-empty value run.
func urlencodedNameVisiblyFilled(body []byte, field string) bool {
	pair := []byte(field + "=")
	search := 0
	for {
		idx := bytes.Index(body[search:], pair)
		if idx < 0 {
			return false
		}
		at := search + idx
		search = at + len(pair)
		if at > 0 && body[at-1] != '&' {
			continue
		}
		if search < len(body) && body[search] != '&' {
			return true
		}
	}
}

// formdataNameVisiblyFilled reports whether the raw bytes carry the field as
// a form-data part name whose part holds at least one content byte. Part
// headers are found line by line and each Content-Disposition is read with
// the same parameter reader as the parsed path, so every parameter spelling
// that reader accepts is recognized here as well. The walk keeps one forward
// cursor and resumes past each part it reads, so the whole scan stays linear
// in the body size. steps, when non-nil, counts the lines the scan examines,
// so tests can bound the work.
func formdataNameVisiblyFilled(body []byte, field string, steps *int) bool {
	pos := 0
	for pos < len(body) {
		lineEnd, next := nextBodyLine(body, pos)
		line := body[pos:lineEnd]
		if steps != nil {
			*steps++
		}
		if formdataBoundaryLine(line) {
			pos = next
			continue
		}
		name, isDisposition := formdataDispositionLineName(line)
		if !isDisposition {
			pos = next
			continue
		}
		filled, resume := readFormdataPart(body, next, steps)
		if name == field && filled {
			return true
		}
		pos = resume
	}
	return false
}

// formdataBoundaryLine reports whether a line starts a boundary delimiter,
// so it ends the part in front of it.
func formdataBoundaryLine(line []byte) bool {
	return len(line) >= 2 && line[0] == '-' && line[1] == '-'
}

// nextBodyLine splits the line starting at pos, reading CRLF and LF line
// endings alike. It returns the line without its line break and the position
// of the next line.
func nextBodyLine(body []byte, pos int) (lineEnd, next int) {
	if at := bytes.IndexByte(body[pos:], '\n'); at >= 0 {
		lineEnd = pos + at
		next = lineEnd + 1
		if lineEnd > pos && body[lineEnd-1] == '\r' {
			lineEnd--
		}
		return lineEnd, next
	}
	return len(body), len(body)
}

// formdataDispositionLineName reads one raw body line as a form-data
// Content-Disposition header and returns the field name it carries; a line
// that is not such a header, or whose value does not parse as one, reports
// isDisposition false.
func formdataDispositionLineName(line []byte) (name string, isDisposition bool) {
	key, rest, found := bytes.Cut(line, []byte(":"))
	if !found || !strings.EqualFold(strings.TrimSpace(string(key)), "Content-Disposition") {
		return "", false
	}
	mediaType, params, e := mime.ParseMediaType(strings.TrimSpace(string(rest)))
	if e != nil || !strings.EqualFold(mediaType, "form-data") {
		return "", false
	}
	return params["name"], true
}

// readFormdataPart reads one form-data part whose Content-Disposition line
// ends at at: it locates the blank line ending the part's header block and
// reports whether the part's content holds at least one byte, together with
// the position the caller's walk resumes at (the next boundary line, or the
// end of the body).
func readFormdataPart(body []byte, at int, steps *int) (filled bool, resume int) {
	pos := at
	for pos < len(body) {
		lineEnd, next := nextBodyLine(body, pos)
		line := body[pos:lineEnd]
		if steps != nil {
			*steps++
		}
		if formdataBoundaryLine(line) {
			return false, pos
		}
		if len(line) == 0 {
			return formdataContentFilled(body, next, steps)
		}
		pos = next
	}
	return false, len(body)
}

// formdataContentFilled reports whether the content region starting at at
// holds at least one byte before the next boundary line or the end of the
// body; the line break in front of a boundary line belongs to the boundary.
// It returns the position the caller's walk resumes at.
func formdataContentFilled(body []byte, at int, steps *int) (filled bool, resume int) {
	pos := at
	for pos < len(body) {
		lineEnd, next := nextBodyLine(body, pos)
		line := body[pos:lineEnd]
		if steps != nil {
			*steps++
		}
		if formdataBoundaryLine(line) {
			end := pos
			if end > at && body[end-1] == '\n' {
				end--
				if end > at && body[end-1] == '\r' {
					end--
				}
			}
			return end > at, pos
		}
		pos = next
	}
	return len(body) > at, len(body)
}
