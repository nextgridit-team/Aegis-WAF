package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Stable refusal codes (#873). A client branches on the code, reads the
// offending field and received value, and takes the fix from the hint; the
// human sentence stays in "error". The catalog and the extra fields each code
// can carry are documented in docs/management-api/30-refusals.md.
const (
	codeUnknownField       = "unknown_field"
	codeInvalidType        = "invalid_type"
	codeInvalidValue       = "invalid_value"
	codeOutOfRange         = "out_of_range"
	codeTooMany            = "too_many"
	codeTooLarge           = "too_large"
	codeMissingField       = "missing_field"
	codeDuplicate          = "duplicate"
	codeNotFound           = "not_found"
	codeConflict           = "conflict"
	codeNotInSet           = "not_in_set"
	codePrecondition       = "precondition_failed"
	codePermission         = "permission_denied"
	codeNotPermitted       = "not_permitted"
	codeNotGuardedMutation = "not_a_guarded_mutation"
	codeOutOfScope         = "out_of_scope"
	codeTightenOnly        = "tighten_only_refused"
	codeReceiptMissing     = "receipt_required"
	codeReceiptStale       = "receipt_stale"
	codeMalformedJSON      = "malformed_json"
	codeCandidateInvalid   = "candidate_invalid"
	codeSimulationBusy     = "busy"
	codeCapExceeded        = "cap_exceeded"
	codeReceiptWithheld    = "no_evaluable_evidence"
	codeReceiptFailedTest  = "failed_tests"
)

// refusalLimit names the bound that was broken. Minimum and Maximum are any so
// a count, a duration or a byte size all serialize as plain numbers.
type refusalLimit struct {
	Minimum any    `json:"minimum,omitempty"`
	Maximum any    `json:"maximum,omitempty"`
	Unit    string `json:"unit,omitempty"`
}

func rangeLimit(minimum, maximum int) *refusalLimit {
	return &refusalLimit{Minimum: minimum, Maximum: maximum}
}

func maxLimit(maximum int, unit string) *refusalLimit {
	return &refusalLimit{Maximum: maximum, Unit: unit}
}

// refusalLimitForField gives the bound a tighten-only comparison holds a
// managed field to: a paranoia level may only rise, every other bounded
// managed field may only fall.
func refusalLimitForField(field string, stored int) *refusalLimit {
	if field == "paranoia_level" {
		return &refusalLimit{Minimum: stored}
	}
	return &refusalLimit{Maximum: stored}
}

// refusalProblem is the machine-readable description of one refused input
// value: a stable code, the offending field, the value received, the limit or
// the allowed values, and a hint for the fix.
type refusalProblem struct {
	Code     string        `json:"code"`
	Field    string        `json:"field,omitempty"`
	Received any           `json:"received,omitempty"`
	Limit    *refusalLimit `json:"limit,omitempty"`
	Allowed  []string      `json:"allowed,omitempty"`
	Hint     string        `json:"hint,omitempty"`
}

// refusal is one refusal's structured detail: the first problem's fields at
// the top level and, when a request carried more than one problem, every
// problem in Problems so one answer lists them all.
type refusal struct {
	refusalProblem
	Problems []refusalProblem `json:"problems,omitempty"`
}

// refusalResponse is the JSON answer both the management API and MCP tool
// errors carry: today's sentence in "error" next to the structured detail.
type refusalResponse struct {
	Error string `json:"error"`
	refusalProblem
	Problems []refusalProblem `json:"problems,omitempty"`
}

// refusalError is an apiError with structured refusal detail. Its As method
// lets existing apiError handling keep matching it, so every caller that only
// reads the sentence still works.
type refusalError struct {
	apiError
	refusal refusal
}

func (e *refusalError) As(target any) bool {
	p, ok := target.(*apiError)
	if ok {
		*p = e.apiError
	}
	return ok
}

func (e *refusalError) payload() refusalResponse {
	return refusalResponse{Error: e.message, refusalProblem: e.refusal.refusalProblem, Problems: e.refusal.Problems}
}

// refused builds a 400 refusal carrying the given problems. The first problem
// fills the top-level fields and any further problems ride in Problems.
func refused(message string, problems ...refusalProblem) error {
	return newRefusalAt(http.StatusBadRequest, message, problems...)
}

// refusedAt builds a refusal with an explicit HTTP status.
func refusedAt(status int, message string, problems ...refusalProblem) error {
	return newRefusalAt(status, message, problems...)
}

// newRefusal builds a 400 refusal for call sites that need the concrete type.
func newRefusal(message string, problems ...refusalProblem) *refusalError {
	return newRefusalAt(http.StatusBadRequest, message, problems...)
}

// newRefusalAt builds one refusal value with an explicit HTTP status.
func newRefusalAt(status int, message string, problems ...refusalProblem) *refusalError {
	if len(problems) == 0 {
		problems = []refusalProblem{{Code: codeInvalidValue}}
	}
	r := refusal{refusalProblem: problems[0]}
	if len(problems) > 1 {
		r.Problems = problems
	}
	return &refusalError{apiError: apiError{status, message}, refusal: r}
}

// refusalDetail renders one problem into the sentence suffix a refusal
// message carries, so a reader without the structured fields still sees the
// field, value and bound (#873).
func refusalDetail(problem refusalProblem) string {
	field := problem.Field
	if field == "" {
		field = "input"
	}
	if problem.Limit != nil {
		return refusalLimitDetail(field, problem)
	}
	if len(problem.Allowed) > 0 {
		return fmt.Sprintf("%s must be one of %s", field, strings.Join(problem.Allowed, ", "))
	}
	if problem.Received != nil {
		return fmt.Sprintf("%s received %v", field, problem.Received)
	}
	return field
}

// refusalLimitDetail renders the bound part of one refusal problem.
func refusalLimitDetail(field string, problem refusalProblem) string {
	if problem.Limit.Minimum != nil && problem.Limit.Maximum != nil {
		return fmt.Sprintf("%s %v is outside %v–%v", field, problem.Received, problem.Limit.Minimum, problem.Limit.Maximum)
	}
	unit := ""
	if problem.Limit.Unit != "" {
		unit = " " + problem.Limit.Unit
	}
	if problem.Limit.Maximum != nil {
		return fmt.Sprintf("%s %v exceeds the maximum %v%s", field, problem.Received, problem.Limit.Maximum, unit)
	}
	return fmt.Sprintf("%s %v is below the minimum %v%s", field, problem.Received, problem.Limit.Minimum, unit)
}

// refusalDetailMessage joins a base sentence with each problem's detail.
func refusalDetailMessage(base string, problems []refusalProblem) string {
	details := make([]string, 0, len(problems))
	for _, problem := range problems {
		details = append(details, refusalDetail(problem))
	}
	return base + ": " + strings.Join(details, "; ")
}

// agentRefusalResult renders a refusal as an MCP tool error whose text is the
// same JSON object the management API sends, today's sentence included.
func agentRefusalResult(e *refusalError) *mcp.CallToolResult {
	return refusalResponseResult(e.payload(), e.message)
}

// refusalResponseResult renders one structured refusal answer as MCP tool
// error text, falling back to the sentence if it cannot be marshaled.
func refusalResponseResult(response refusalResponse, fallback string) *mcp.CallToolResult {
	raw, err := json.Marshal(response)
	if err != nil {
		return agentError(fallback)
	}
	return agentError(string(raw))
}

// agentFailure renders one handler error as an MCP tool error result: a
// structured refusal becomes the JSON object, any other api error keeps its
// sentence and an unknown error answers the fallback.
func agentFailure(e error, fallback string) *mcp.CallToolResult {
	var re *refusalError
	if errors.As(e, &re) {
		return agentRefusalResult(re)
	}
	var boundary agentRefusedError
	if errors.As(e, &boundary) {
		return refusalResponseResult(boundary.payload(), boundary.message)
	}
	var ae apiError
	if errors.As(e, &ae) {
		return agentError(ae.message)
	}
	return agentError(fallback)
}

// agentRefusalError renders any error as an MCP tool error, preferring the
// structured refusal and otherwise keeping the error's own sentence.
func agentRefusalError(e error) *mcp.CallToolResult {
	return agentFailure(e, e.Error())
}

// decodeProblem turns a JSON decode failure into a refusal problem without
// echoing request values.
func decodeProblem(e error) refusalProblem {
	var syntax *json.SyntaxError
	if errors.As(e, &syntax) {
		return refusalProblem{Code: codeMalformedJSON, Field: "body", Hint: "send one well-formed JSON object"}
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(e, &typeErr) {
		field := typeErr.Field
		if field == "" {
			field = "body"
		}
		return refusalProblem{Code: codeInvalidType, Field: field, Received: typeErr.Value, Hint: "provide " + jsonTypeName(typeErr.Type)}
	}
	var maxBytes *http.MaxBytesError
	if errors.As(e, &maxBytes) {
		return refusalProblem{Code: codeTooLarge, Field: "body", Limit: maxLimit(int(maxBytes.Limit), "bytes"), Hint: "reduce the request body"}
	}
	if errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) {
		return refusalProblem{Code: codeMissingField, Field: "body", Hint: "send one JSON object"}
	}
	if field, ok := unknownJSONField(e); ok {
		return refusalProblem{Code: codeUnknownField, Field: field, Hint: "remove the unknown field"}
	}
	return refusalProblem{Code: codeInvalidValue, Field: "body"}
}

// unknownObjectFields returns the top-level keys of a JSON object that are
// not in allowed, in the order they appear, without decoding into a struct.
// A non-object or malformed body returns nil: the strict decode that follows
// reports it.
func unknownObjectFields(raw json.RawMessage, allowed map[string]bool) []string {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return nil
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil
	}
	seen := map[string]bool{}
	var unknown []string
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			break
		}
		key, ok := token.(string)
		if !ok {
			break
		}
		var discard json.RawMessage
		if err = decoder.Decode(&discard); err != nil {
			break
		}
		if !allowed[key] && !seen[key] {
			seen[key] = true
			unknown = append(unknown, key)
		}
	}
	return unknown
}

// stringSet turns a list of keys into the membership map the field scanners
// and schema helpers read.
func stringSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}

// schemaProperties returns the property names published by one JSON schema
// object, sorted so messages and allowed lists stay deterministic.
func schemaProperties(schema map[string]any) []string {
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		return nil
	}
	return propertyNames(properties)
}

// propertyNames returns a property map's keys, sorted.
func propertyNames(properties map[string]any) []string {
	names := make([]string, 0, len(properties))
	for name := range properties {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// sortedSetKeys returns a membership map's keys, sorted.
func sortedSetKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// unknownFieldMessage names one or more unknown fields the way the existing
// decode errors do.
func unknownFieldMessage(fields []string) string {
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		parts = append(parts, "unknown field \""+field+"\"")
	}
	return strings.Join(parts, ", ")
}

// unknownFieldProblems builds one unknown_field problem per key, with a hint
// that names where the field does belong when it is a known input key.
func unknownFieldProblems(fields []string, allowed []string, inputProperties []string) []refusalProblem {
	inputSet := stringSet(inputProperties)
	problems := make([]refusalProblem, 0, len(fields))
	for _, field := range fields {
		hint := "remove the field; accepted fields: " + strings.Join(allowed, ", ")
		if inputSet[field] {
			hint = "field \"" + field + "\" belongs inside \"input\""
		}
		problems = append(problems, refusalProblem{Code: codeUnknownField, Field: field, Allowed: allowed, Hint: hint})
	}
	return problems
}

// prefixedRefusal renames a refusal's field path when a shared normalizer
// validates a nested object of the request (for example a site's protection
// settings under "protection"); other errors pass through unchanged.
func prefixedRefusal(e error, prefix string) error {
	var re *refusalError
	if !errors.As(e, &re) {
		return e
	}
	out := *re
	if out.refusal.Field != "" {
		out.refusal.Field = prefix + "." + out.refusal.Field
	}
	if len(re.refusal.Problems) > 0 {
		out.refusal.Problems = make([]refusalProblem, len(re.refusal.Problems))
		for i, p := range re.refusal.Problems {
			if p.Field != "" {
				p.Field = prefix + "." + p.Field
			}
			out.refusal.Problems[i] = p
		}
	}
	return &out
}

// contractDocumentRefusal reports one OpenAPI document parse refusal; the
// document is the whole request payload, so the field path is "document".
func contractDocumentRefusal(message string) error {
	return refused(message, refusalProblem{Code: codeInvalidValue, Field: "document", Hint: "correct the OpenAPI document: " + message})
}
