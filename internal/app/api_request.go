package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

type apiError struct {
	status  int
	message string
}

func (e apiError) Error() string { return e.message }
func invalid(s string) error     { return apiError{400, s} }

// respondOperatorError answers with a sentence Aegis wrote for the operator.
// The additive operator_message field marks it so the dashboard shows the
// sentence on any status, while a proxy page or an unexpected internal
// failure (which never carries the field) keeps the general message.
func respondOperatorError(w http.ResponseWriter, status int, message string) {
	respond(w, status, map[string]any{"error": message, "operator_message": true})
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		return refusedAt(415, "Content-Type must be application/json", refusalProblem{Code: codeInvalidValue, Field: "content_type", Hint: "send the request body as application/json"})
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return refused("invalid JSON request: "+decodeFailure(e), decodeProblem(e))
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return refused("provide one JSON object", refusalProblem{Code: codeInvalidValue, Field: "body", Hint: "send one JSON object"})
	}
	return nil
}

// decodeFailure names a JSON decoding problem without echoing request
// values: the unknown field name, the field path and types for a wrong
// type, or the byte offset of malformed JSON. Names, paths, JSON type
// words and offsets are the only request-derived content it reports.
func decodeFailure(e error) string {
	var syntax *json.SyntaxError
	if errors.As(e, &syntax) {
		return fmt.Sprintf("malformed JSON at byte offset %d: %s", syntax.Offset, syntax.Error())
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(e, &typeErr) {
		field := typeErr.Field
		if field == "" {
			field = "the request body"
		}
		return fmt.Sprintf("field %q has the wrong type: expected %s, got %s", field, jsonTypeName(typeErr.Type), typeErr.Value)
	}
	var maxBytes *http.MaxBytesError
	if errors.As(e, &maxBytes) {
		return "request body exceeds the size limit"
	}
	if errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) {
		return "request body is empty or truncated"
	}
	if field, ok := unknownJSONField(e); ok {
		return fmt.Sprintf("unknown field %q", field)
	}
	return "provide a single JSON object of the expected shape"
}

// unknownJSONField extracts the field name Go's decoder reports for
// DisallowUnknownFields rejections (`json: unknown field "x"`).
func unknownJSONField(e error) (string, bool) {
	quoted, ok := strings.CutPrefix(e.Error(), "json: unknown field ")
	if !ok {
		return "", false
	}
	name, err := strconv.Unquote(quoted)
	if err != nil {
		return "", false
	}
	return name, true
}

func hash(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }

type identity struct {
	ID                   int64
	Username, CSRF, Role string
	MFAEnabled           bool
	// ApplicationScope is the administrator's per-application authority set.
	// nil means "all applications" — the default for every administrator
	// unless an explicit scope is recorded. Agent-key invocations also carry
	// nil: they are not administrator sessions and keep their own scope
	// model in agentAccess.
	ApplicationScope []int64
	// TightenOnly and AgentCaps carry an agent key's boundary (#224) onto
	// the shared handlers, which enforce ownership, TTLs, caps and policy
	// deltas. Both stay zero for administrator sessions.
	TightenOnly bool
	AgentCaps   agentCaps
}
type endpoint func(http.ResponseWriter, *http.Request, identity) error
