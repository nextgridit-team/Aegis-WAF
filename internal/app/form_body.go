package app

import "net/http"

// A urlencoded form body that Go's form parser rejects is refused before
// forwarding (issue #511). Go's url.ParseQuery rejects the whole form when a
// pair holds a raw ";" separator or a "%" not followed by two hex digits, while
// a WHATWG/Node parser keeps the text as a literal value. Aegis's engine
// reader is lenient, so it would expose arguments a Go backend never receives
// while a Node application acts on the same bytes differently. Refusing the
// body removes the differential, following the ambiguous-framing precedent.
const (
	unparseableFormRule       = 200002
	unparseableFormInspection = "unparseable_form"
	unparseableFormReason     = "urlencoded form body has a raw semicolon or an invalid percent escape"
)

// isURLEncodedForm reports whether the request declares the urlencoded form
// media type. Content-Type parameters such as charset do not change the type.
func isURLEncodedForm(r *http.Request) bool {
	return requestContentType(r) == "application/x-www-form-urlencoded"
}

// unparseableFormBody reports whether a urlencoded form body is one Go's
// url.ParseQuery rejects: a raw semicolon anywhere in the body, or a percent
// sign not followed by two hexadecimal digits. An escaped "%3B" or "%25" is a
// valid value and passes.
func unparseableFormBody(body []byte) bool {
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case ';':
			return true
		case '%':
			if i+2 >= len(body) {
				return true
			}
			if _, ok := hexDigit(body[i+1]); !ok {
				return true
			}
			if _, ok := hexDigit(body[i+2]); !ok {
				return true
			}
			i += 2
		}
	}
	return false
}

// trimPartialEscape removes a trailing percent escape that the body limit cut
// after its "%" or after one hex digit. Any other trailing shape is left for
// the scan to judge.
func trimPartialEscape(body []byte) []byte {
	n := len(body)
	if n >= 1 && body[n-1] == '%' {
		return body[:n-1]
	}
	if n >= 2 && body[n-2] == '%' {
		if _, ok := hexDigit(body[n-1]); ok {
			return body[:n-2]
		}
	}
	return body
}

// unparseableInspectedForm reports whether the inspected urlencoded body is
// one Go's parser rejects. When the body was cut at the policy's body limit
// (prefix is longer than inspected), a percent escape the limit cuts in half
// at the end of the inspected prefix is dropped first: the escape can
// complete in the uninspected tail, so the truncation must not manufacture an
// invalid one.
func (d *managedInspection) unparseableInspectedForm(prefix, inspected []byte) bool {
	if len(prefix) > d.options.BodyLimit {
		inspected = trimPartialEscape(inspected)
	}
	return unparseableFormBody(inspected)
}

// noteUnparseableForm records the engine setup denial on the inspection
// result. Block answers 400 without forwarding; Observe keeps the recorded
// denial and lets the inspection continue so the body is still scored.
func (d *managedInspection) noteUnparseableForm() (bool, int) {
	d.result.Inspection = unparseableFormInspection
	d.result.RequestBodyError = unparseableFormReason
	d.result.RuleIDs = append(d.result.RuleIDs, unparseableFormRule)
	if d.options.Mode == "block" {
		return true, http.StatusBadRequest
	}
	return false, 0
}
