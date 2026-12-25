package app

import (
	"bytes"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
)

// Multipart body part limit (issue #516). The engine's multipart parser
// materialises a collection entry for every part header and every part name
// before the argument limit is applied, so a 1 MiB body with thousands of
// small parts allocated tens of MiB per request. Count the parts in a
// streaming pass first and reject past the policy's argument limit without
// handing the body to the parser.
//
// The count covers every part, field or file: the engine tracks a name and
// the part headers for both. The limit is the policy's configured argument
// limit (default 1,000, at most 10,000), so it does not scale with the
// request body and operators can tune it together with the argument limit.
const multipartLimitRule = 200005

// multipartPartLimitExceeded reports whether a multipart body has more parts
// than limit. It parses no part body and stops at part limit+1, so its memory
// is bounded by one part header, not by the number of parts. ok is false when
// the request is not a multipart type the engine parses or when its boundary
// cannot be read; callers then leave the body to the engine unchanged.
func multipartPartLimitExceeded(r *http.Request, body []byte, limit int) (exceeded, ok bool) {
	value := r.Header.Get("Content-Type")
	lower := strings.TrimSpace(strings.ToLower(value))
	if !strings.HasPrefix(lower, "multipart/form-data") && !strings.HasPrefix(lower, "multipart/mixed") {
		return false, false
	}
	_, params, err := mime.ParseMediaType(value)
	if err != nil || params["boundary"] == "" {
		return false, false
	}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	parts := 0
	for {
		part, err := reader.NextRawPart()
		if err != nil {
			return parts > limit, true
		}
		parts++
		if parts > limit {
			_ = part.Close() // best-effort drain; the body is being rejected
			return true, true
		}
		// Discard this part's bytes so the next call reaches its boundary.
		if err = part.Close(); err != nil {
			return parts > limit, true
		}
	}
}
