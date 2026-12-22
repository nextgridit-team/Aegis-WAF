package app

import "bytes"

// JSON lines in text/plain bodies (issue #304). Error-tracking SDKs send an
// envelope of several JSON documents, one per line, and give it the type
// text/plain to avoid a CORS preflight. The JSON body processor reads a single
// document, so the lines are handed to it as one array. All its limits, on
// values, nesting and size, then apply to the body as a whole. The application
// receives the original bytes.

// jsonLines joins the lines of a body to a JSON array. It reports false when a
// line that is not blank is anything but a complete JSON object or array, or
// when the array is longer than limit, because the engine would cut it off.
func jsonLines(body []byte, limit int) ([]byte, bool) {
	array := make([]byte, 0, len(body)+len("[]"))
	for line := range bytes.Lines(body) {
		line = bytes.Trim(line, " \t\r\n") // the white space of JSON
		if len(line) == 0 {
			continue
		}
		if !jsonContainer(line) {
			return nil, false
		}
		separator := byte(',')
		if len(array) == 0 {
			separator = '['
		}
		array = append(append(array, separator), line...)
	}
	array = append(array, ']')
	return array, len(array) > 1 && len(array) <= limit
}
