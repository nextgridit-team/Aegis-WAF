package app

import (
	"io"
	"net/http"

	"github.com/corazawaf/coraza/v3/types"
)

// managedInspectionBody is the bounded request body prefix one inspection pass
// read. A pass that re-inspects the request after declining an exclusion
// reuses it instead of consuming the request body a second time.
type managedInspectionBody struct {
	read      bool
	partial   bool
	prefix    []byte
	inspected []byte
}

// rejectMultipartLimit handles a multipart body with more parts than the
// policy's argument limit: the engine never parses it. Block rejects with the
// argument-limit setup denial; Observe records the denial and forwards the
// unparsed body without the collections the engine parser would allocate.
// The inspection marker is recorded even when the body was cut at the body
// limit, matching header_limit, path_limit and xml_limit.
func (d *managedInspection) rejectMultipartLimit(prefix []byte) ([]byte, []byte, bool, int) {
	d.result.Inspection = "multipart_limit"
	d.result.RequestBodyError = engineRuleReason(multipartLimitRule, d.options.ArgumentLimit)
	d.result.RuleIDs = append(d.result.RuleIDs, multipartLimitRule)
	if d.options.Mode == "block" {
		return prefix, nil, true, http.StatusBadRequest
	}
	return prefix, nil, false, 0
}

// inspectedBody returns the bounded body prefix to inspect. An inspection pass
// that re-inspects the request after declining an exclusion reuses the bytes
// the earlier pass read, so the request body is consumed exactly once; the
// partial marker the read recorded is restored for the second pass.
func (d *managedInspection) inspectedBody() (prefix, inspected []byte, status int, failed bool) {
	if d.body == nil || !d.body.read {
		prefix, inspected, status, failed = d.readInspectedBody()
		if failed {
			return prefix, nil, status, true
		}
		if d.body != nil {
			d.body.read, d.body.prefix, d.body.inspected = true, prefix, inspected
			d.body.partial = len(prefix) > d.options.BodyLimit
		}
		return prefix, inspected, 0, false
	}
	if d.body.partial {
		d.result.Inspection = "partial"
	}
	return d.body.prefix, d.body.inspected, 0, false
}

// readInspectedBody reads up to the policy's body limit plus one byte: the
// extra byte detects oversize bodies without treating an exactly-at-limit
// body as partial. A read failure rejects with 400; an oversize body
// rejects with 413 when the policy pins reject, otherwise the inspection
// continues on the truncated prefix.
func (d *managedInspection) readInspectedBody() (prefix, inspected []byte, status int, failed bool) {
	prefix, e := io.ReadAll(io.LimitReader(d.request.Body, int64(d.options.BodyLimit)+1))
	if e != nil {
		d.result.Inspection = "invalid_request"
		return prefix, nil, http.StatusBadRequest, true
	}
	inspected = prefix
	if len(prefix) > d.options.BodyLimit {
		d.result.Inspection = "partial"
		if d.options.Mode == "block" && d.options.BodyLimitAction == "reject" {
			d.result.Inspection = "body_limit"
			return prefix, nil, http.StatusRequestEntityTooLarge, true
		}
		inspected = prefix[:d.options.BodyLimit]
	}
	return prefix, inspected, 0, false
}

// finishBody processes the request body through phase 2 and applies the
// body-phase engine deny rules (200002/200003/200005) in the order the
// compiled engine interrupted with them.
func (d *managedInspection) finishBody(tx types.Transaction) (bool, int) {
	interruption, e := tx.ProcessRequestBody()
	if e != nil {
		if d.result.Inspection != "partial" {
			d.result.Inspection = "invalid_request"
		}
		if d.options.Mode == "block" {
			return true, http.StatusBadRequest
		}
	}
	if reject, code := managedInterruption(interruption); reject {
		return true, code
	}
	if d.options.Mode == "block" {
		if id := matchedEngineDeny(tx); id != 0 {
			// The plain-text and gRPC-Web text refusals are security denials
			// the rules themselves answer with 403; the setup denials
			// (unparseable bodies, multipart strictness, argument limits)
			// stay 400.
			if id == plainRefusedRule || id == grpcWebTextRefusedRule {
				return true, http.StatusForbidden
			}
			return true, http.StatusBadRequest
		}
	}
	return false, 0
}
