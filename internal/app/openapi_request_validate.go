package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Request validation in Observe (#237 stage 2). The validator matches one
// request to a declared operation, checks parameters and the request body
// against the compiled schemas, and returns every recorded violation. It never
// changes the response; the only mutation is restoring a bounded request body
// so the rest of the pipeline still forwards the complete body.

var (
	errContractJSONLimit     = errors.New("contract JSON validation limit")
	errContractJSONDuplicate = errors.New("contract JSON duplicate key")
)

// contractMatchResult describes how a request's method and path matched the
// compiled path-template trie.
type contractMatchResult struct {
	op       *contractOperation
	captured map[string]string
	template string
	limited  bool
}

type contractWalkStep struct {
	node     *contractRouteNode
	index    int
	captured map[string]string
}

// contractEndpointObservation is the endpoint identity one request matched
// against the contract, together with the violations recorded for it.
// Declared is true only when the method and path template are a declared
// operation; an undeclared method keeps the matched path template and an
// undeclared path keeps its bounded observed path.
type contractEndpointObservation struct {
	Method   string
	Path     string
	Declared bool
	// PathCanonical is true when the request path is already the canonical
	// endpoint spelling: dot segments removed and duplicate slashes merged
	// (see matchPath). Any other spelling can resolve to a different path at
	// a normalizing upstream, so enforcement that can block treats it as a
	// fail-closed anomaly.
	PathCanonical bool
	Violations    []contractViolation
}

// observeRequest matches one request to the contract and returns both its
// endpoint identity (for the observed-traffic inventory) and the recorded
// violations.
func (v *apiContractValidator) observeRequest(r *http.Request) contractEndpointObservation {
	method := contractObservedMethod(r.Method)
	canonical := contractPathCanonical(r.URL.Path)
	match := v.match(strings.ToUpper(r.Method), r.URL.Path)
	if match.limited {
		path := contractObservedPath(r.URL.Path)
		cv := newContractValidation(method + " " + path)
		cv.failAnomaly("", "path match step limit")
		return contractEndpointObservation{Method: method, Path: path, PathCanonical: canonical, Violations: cv.violations}
	}
	if match.op == nil {
		endpointPath := match.template
		if endpointPath == "" {
			endpointPath = contractObservedPath(r.URL.Path)
		}
		cv := newContractValidation(method + " " + endpointPath)
		cv.record("", "undeclared_endpoint", "")
		return contractEndpointObservation{Method: method, Path: endpointPath, PathCanonical: canonical, Violations: cv.violations}
	}
	cv := newContractValidation(match.op.Method + " " + match.op.Path)
	cv.validateOperation(r, match.op, match.captured)
	return contractEndpointObservation{Method: match.op.Method, Path: match.op.Path, Declared: true, PathCanonical: canonical, Violations: cv.violations}
}

// contractPathCanonical reports whether a request path is already the
// canonical endpoint spelling that a normalizing upstream routes on: RFC 3986
// dot segments removed and duplicate slashes merged (see matchPath).
func contractPathCanonical(path string) bool {
	return matchPath(path) == path
}

// validateRequest evaluates one request and returns the recorded violations.
func (v *apiContractValidator) validateRequest(r *http.Request) []contractViolation {
	return v.observeRequest(r).Violations
}

// match walks the path-template trie with literal segments preferred, bounded
// by a step count and by the longest path template the import parser accepts.
func (v *apiContractValidator) match(method, path string) contractMatchResult {
	if len(path) > contractMaxPathBytes {
		return contractMatchResult{}
	}
	segments := strings.Split(path, "/")
	stack := []contractWalkStep{{node: v.root, index: 0}}
	steps := 0
	fallbackTemplate := ""
	for len(stack) > 0 {
		steps++
		if steps > contractValidateMatchSteps {
			return contractMatchResult{limited: true}
		}
		step := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		next, result, done := contractAdvanceStep(step, segments, method, &fallbackTemplate)
		if done {
			return result
		}
		if next != nil {
			stack = append(stack, next...)
		}
	}
	if fallbackTemplate != "" {
		return contractMatchResult{template: fallbackTemplate}
	}
	return contractMatchResult{}
}

// contractAdvanceStep expands one trie step, pushing literal and parameter
// branches in reverse so the literal branch is explored first. done is true
// when a terminal node matched the request method.
func contractAdvanceStep(step contractWalkStep, segments []string, method string, fallback *string) ([]contractWalkStep, contractMatchResult, bool) {
	if step.index == len(segments) {
		return contractTerminal(step, method, fallback)
	}
	segment := segments[step.index]
	var next []contractWalkStep
	for i := len(step.node.params) - 1; i >= 0; i-- {
		param := step.node.params[i]
		if segment == "" {
			continue
		}
		captured := make(map[string]string, len(step.captured)+1)
		for key, value := range step.captured {
			captured[key] = value
		}
		captured[param.name] = segment
		next = append(next, contractWalkStep{node: param.node, index: step.index + 1, captured: captured})
	}
	if child := step.node.literal[segment]; child != nil {
		next = append(next, contractWalkStep{node: child, index: step.index + 1, captured: step.captured})
	}
	return next, contractMatchResult{}, false
}

func contractTerminal(step contractWalkStep, method string, fallback *string) ([]contractWalkStep, contractMatchResult, bool) {
	if len(step.node.ops) == 0 {
		return nil, contractMatchResult{}, false
	}
	if *fallback == "" {
		*fallback = step.node.path
	}
	if op := step.node.ops[method]; op != nil {
		return nil, contractMatchResult{op: op, captured: step.captured, template: step.node.path}, true
	}
	return nil, contractMatchResult{}, false
}

// contractObservedMethod bounds and cleans the observed method used to
// identify an undeclared endpoint. A request method is an arbitrary token from
// the wire; the identity is statistics only, so it is capped like the observed
// path.
func contractObservedMethod(method string) string {
	return contractCleanText(strings.ToUpper(method), contractValidateMethodBytes)
}

// contractObservedPath bounds and cleans the observed path used to identify
// an undeclared endpoint; no query string is included.
func contractObservedPath(path string) string {
	if path == "" {
		return "/"
	}
	return contractCleanText(path, contractValidatePathBytes)
}

func (cv *contractValidation) validateOperation(r *http.Request, op *contractOperation, captured map[string]string) {
	query, ok := cv.parseQuery(r)
	if !ok {
		return
	}
	for _, param := range op.Params {
		if cv.halted() {
			return
		}
		cv.validateParameter(r, param, captured, query)
	}
	if !cv.halted() {
		cv.validateBody(r, op.Body)
	}
}

func (cv *contractValidation) parseQuery(r *http.Request) (url.Values, bool) {
	if r.URL.RawQuery == "" {
		return url.Values{}, true
	}
	if len(r.URL.RawQuery) > contractValidateQueryBytes {
		cv.failAnomaly("query", "query length limit")
		return nil, false
	}
	query, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		cv.failAnomaly("query", "invalid query string")
		return nil, false
	}
	values := 0
	for _, list := range query {
		values += len(list)
	}
	if values > contractValidateQueryValues {
		cv.failAnomaly("query", "query value limit")
		return nil, false
	}
	return query, true
}

func (cv *contractValidation) validateParameter(r *http.Request, param contractParamValidator, captured map[string]string, query url.Values) {
	field := param.In + "." + param.Name
	raw, present := contractParameterRaw(r, param, captured, query)
	if !present {
		if param.Required {
			cv.record(field, "required", "")
		}
		return
	}
	if param.Problem != "" {
		cv.failAnomaly(field, param.Problem)
		return
	}
	if param.Schema == nil {
		return
	}
	cv.validateParameterValues(field, param, raw)
}

func (cv *contractValidation) validateParameterValues(field string, param contractParamValidator, raw []string) {
	role := contractTypeRole(contractSchemaTypes(param.Schema))
	if role == "object" {
		cv.failAnomaly(field, "object parameters are not supported")
		return
	}
	if role == "array" {
		value, ok := cv.coerceArrayParameter(field, param, raw)
		if !ok {
			return
		}
		cv.validateValue(field, value, param.Schema)
		return
	}
	// Every serialized value is inspected on its own: readers differ on
	// whether they take the first line, the last or the comma join, so each
	// value must satisfy the schema by itself. A path parameter is always a
	// single captured segment.
	for _, text := range raw {
		if !cv.validateScalarParameterValue(field, role, text, param.Schema) {
			return
		}
	}
}

func (cv *contractValidation) validateScalarParameterValue(field, role, text string, schema *contractSchema) bool {
	value, ok := contractParseScalar(text, role)
	if !ok {
		cv.record(field, "type", role)
		return false
	}
	before := len(cv.violations)
	cv.validateValue(field, value, schema)
	return len(cv.violations) == before && !cv.halted()
}

func contractParameterRaw(r *http.Request, param contractParamValidator, captured map[string]string, query url.Values) ([]string, bool) {
	switch param.In {
	case "path":
		value, ok := captured[param.Name]
		if !ok {
			return nil, false
		}
		return []string{value}, true
	case "query":
		return contractQueryParameter(param, query)
	case "header":
		values := r.Header.Values(param.Name)
		return values, len(values) > 0
	case "cookie":
		values := contractCookieValues(r, param.Name)
		return values, len(values) > 0
	}
	return nil, false
}

// contractCookieValues collects every cookie value sent under one name, from
// one header or several. Cookie array parameters repeat the name, so reading
// only the first would leave later values uninspected.
func contractCookieValues(r *http.Request, name string) []string {
	var values []string
	for _, cookie := range r.Cookies() {
		if cookie.Name == name {
			values = append(values, cookie.Value)
		}
	}
	return values
}

// contractQueryParameter finds a query parameter under its exact name. The
// bracket (name[...]) and dotted (name.key) forms used by serializations this
// validator refuses to decode are still surfaced so the parameter's anomaly is
// recorded instead of ignored; for a supported scalar or flat array parameter
// they are just undeclared query keys and never satisfy presence.
func contractQueryParameter(param contractParamValidator, query url.Values) ([]string, bool) {
	if values := query[param.Name]; len(values) > 0 {
		return values, true
	}
	if !contractParameterExtendedForm(param) {
		return nil, false
	}
	for key := range query {
		if strings.HasPrefix(key, param.Name+"[") || strings.HasPrefix(key, param.Name+".") {
			return []string{""}, true
		}
	}
	return nil, false
}

// contractParameterExtendedForm reports whether a parameter's declared shape
// is one this validator refuses to decode.
func contractParameterExtendedForm(param contractParamValidator) bool {
	if param.Problem != "" {
		return true
	}
	role := contractTypeRole(contractSchemaTypes(param.Schema))
	if role == "object" {
		return true
	}
	if role != "array" {
		return false
	}
	itemRole := contractTypeRole(contractSchemaTypes(contractArrayItemSchema(param.Schema)))
	return itemRole == "object" || itemRole == "array"
}

func (cv *contractValidation) coerceArrayParameter(field string, param contractParamValidator, raw []string) (any, bool) {
	values := contractArrayRaw(param, raw)
	itemSchema := contractArrayItemSchema(param.Schema)
	itemRole := contractTypeRole(contractSchemaTypes(itemSchema))
	if itemRole == "object" || itemRole == "array" {
		cv.failAnomaly(field, "nested array parameters are not supported")
		return nil, false
	}
	out := make([]any, 0, len(values))
	for _, text := range values {
		value, ok := contractParseScalar(text, itemRole)
		if !ok {
			cv.record(field, "type", itemRole)
			return nil, false
		}
		out = append(out, value)
	}
	return out, true
}

func contractArrayRaw(param contractParamValidator, raw []string) []string {
	if param.In == "query" && param.Explode {
		return raw
	}
	return strings.Split(strings.Join(raw, ","), ",")
}

func contractSchemaTypes(schema *contractSchema) []string {
	for depth := 0; schema != nil && depth < 16; depth++ {
		if len(schema.Types) > 0 {
			return schema.Types
		}
		if schema.Ref != nil {
			schema = schema.Ref
			continue
		}
		if len(schema.AllOf) == 1 {
			schema = schema.AllOf[0]
			continue
		}
		return nil
	}
	return nil
}

func contractArrayItemSchema(schema *contractSchema) *contractSchema {
	for depth := 0; schema != nil && depth < 16; depth++ {
		if schema.Items != nil {
			return schema.Items
		}
		if len(schema.PrefixItems) > 0 {
			return schema.PrefixItems[0]
		}
		if schema.Ref != nil {
			schema = schema.Ref
			continue
		}
		if len(schema.AllOf) == 1 {
			schema = schema.AllOf[0]
			continue
		}
		return nil
	}
	return nil
}

func contractTypeRole(types []string) string {
	has := func(name string) bool {
		for _, entry := range types {
			if entry == name {
				return true
			}
		}
		return false
	}
	if len(types) == 0 || has("string") {
		return "string"
	}
	if has("array") {
		return "array"
	}
	if has("object") {
		return "object"
	}
	if has("integer") {
		return "integer"
	}
	if has("number") {
		return "number"
	}
	if has("boolean") {
		return "boolean"
	}
	return "string"
}

func contractParseScalar(text, role string) (any, bool) {
	switch role {
	case "integer":
		return contractParseInteger(text)
	case "number":
		return contractParseNumber(text)
	case "boolean":
		return contractParseBoolean(text)
	default:
		return text, true
	}
}

func contractParseInteger(text string) (any, bool) {
	value, e := strconv.ParseInt(text, 10, 64)
	if e != nil {
		return nil, false
	}
	return value, true
}

// contractParseNumber keeps the exact text of a serialized number, so the
// validator judges values the float64 conversion cannot represent the same
// way JSON body numbers are judged.
func contractParseNumber(text string) (any, bool) {
	value, e := strconv.ParseFloat(text, 64)
	if e != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return nil, false
	}
	return json.Number(text), true
}

func contractParseBoolean(text string) (any, bool) {
	switch text {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return nil, false
}

// validateBody checks content type, required body and body schema. The body is
// read through a bounded replay wrapper so forwarding still sees every byte.
func (cv *contractValidation) validateBody(r *http.Request, body *contractBody) {
	hasBody := requestHasBody(r)
	if body == nil {
		if hasBody {
			cv.record("body", "unexpected_body", "")
		}
		return
	}
	if !hasBody {
		if body.Required {
			cv.record("body", "required", "")
		}
		return
	}
	if len(body.Media) == 0 {
		cv.failAnomaly("body", "request body has no declared media type")
		return
	}
	mediaType, ok := cv.requestMediaType(r)
	if !ok {
		return
	}
	media, matched := contractMatchMedia(body.Media, mediaType)
	if !matched {
		cv.record("header.content-type", "content_type", "")
		return
	}
	if media.Problem != "" {
		cv.failAnomaly("body", media.Problem)
		return
	}
	if !media.HasSchema {
		return
	}
	cv.validateBodySchema(r, mediaType, media, body)
}

func requestHasBody(r *http.Request) bool {
	if r.ContentLength > 0 || r.ContentLength < 0 || len(r.TransferEncoding) > 0 {
		return true
	}
	return r.Body != nil && r.Body != http.NoBody
}

func (cv *contractValidation) requestMediaType(r *http.Request) (string, bool) {
	raw := r.Header.Get("Content-Type")
	if raw == "" {
		cv.record("header.content-type", "content_type", "missing")
		return "", false
	}
	mediaType, _, e := mime.ParseMediaType(raw)
	if e != nil || mediaType == "" {
		cv.record("header.content-type", "content_type", "invalid")
		return "", false
	}
	return strings.ToLower(mediaType), true
}

func contractMatchMedia(media []contractMedia, actual string) (contractMedia, bool) {
	for _, entry := range media {
		if entry.Type == actual {
			return entry, true
		}
	}
	if matched, ok := contractMatchWildcardMedia(media, actual); ok {
		return matched, true
	}
	return contractMedia{}, false
}

func contractMatchWildcardMedia(media []contractMedia, actual string) (contractMedia, bool) {
	kind := actual
	if slash := strings.IndexByte(actual, '/'); slash > 0 {
		kind = actual[:slash]
	}
	for _, entry := range media {
		if entry.Type == kind+"/*" || entry.Type == "*/*" {
			return entry, true
		}
	}
	return contractMedia{}, false
}

func (cv *contractValidation) validateBodySchema(r *http.Request, mediaType string, media contractMedia, body *contractBody) {
	payload, limited, e := readContractBody(r, contractValidateBodyBytes)
	if e != nil {
		cv.failAnomaly("body", "request body read failed")
		return
	}
	if limited {
		cv.failAnomaly("body", "request body size limit")
		return
	}
	if len(payload) == 0 {
		if body.Required {
			cv.record("body", "required", "")
		}
		return
	}
	if contractJSONMedia(mediaType) {
		cv.validateJSONBody(payload, media.Schema)
		return
	}
	if mediaType == "application/x-www-form-urlencoded" {
		cv.validateFormBody(payload, media.Schema)
		return
	}
	cv.failAnomaly("body", "unsupported media type validation")
}

func contractJSONMedia(mediaType string) bool {
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

// readContractBody reads at most limit+1 bytes for validation and restores the
// request body as a replay of those bytes followed by the unread original.
func readContractBody(r *http.Request, limit int64) ([]byte, bool, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, false, nil
	}
	original := r.Body
	prefix, e := io.ReadAll(io.LimitReader(original, limit+1))
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(prefix), original), original: original}
	if e != nil {
		return prefix, false, e
	}
	if int64(len(prefix)) > limit {
		return prefix[:limit], true, nil
	}
	return prefix, false, nil
}

func (cv *contractValidation) validateJSONBody(payload []byte, schema *contractSchema) {
	value, problem := contractDecodeJSON(payload)
	if problem != "" {
		if strings.HasPrefix(problem, errContractJSONLimit.Error()) {
			cv.failAnomaly("body", problem)
			return
		}
		if problem == errContractJSONDuplicate.Error() {
			cv.record("body", "invalid_json", "duplicate key")
			return
		}
		cv.record("body", "invalid_json", "")
		return
	}
	cv.validateValue("body", value, schema)
}

func contractDecodeJSON(payload []byte) (any, string) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	nodes := 0
	value, e := contractDecodeJSONValue(decoder, 0, &nodes)
	if e != nil {
		if errors.Is(e, errContractJSONLimit) {
			return nil, e.Error()
		}
		if errors.Is(e, errContractJSONDuplicate) {
			return nil, errContractJSONDuplicate.Error()
		}
		return nil, "invalid JSON"
	}
	if _, e = decoder.Token(); !errors.Is(e, io.EOF) {
		return nil, "invalid JSON"
	}
	return value, ""
}

func contractDecodeJSONValue(decoder *json.Decoder, depth int, nodes *int) (any, error) {
	if depth > contractValidateJSONDepth {
		return nil, fmt.Errorf("%w: JSON depth limit", errContractJSONLimit)
	}
	*nodes++
	if *nodes > contractValidateJSONNodes {
		return nil, fmt.Errorf("%w: JSON value limit", errContractJSONLimit)
	}
	token, e := decoder.Token()
	if e != nil {
		return nil, e
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		return contractDecodeJSONObject(decoder, depth, nodes)
	case '[':
		return contractDecodeJSONArray(decoder, depth, nodes)
	}
	return nil, errors.New("unexpected JSON delimiter")
}

func contractDecodeJSONObject(decoder *json.Decoder, depth int, nodes *int) (any, error) {
	object := map[string]any{}
	for decoder.More() {
		keyToken, e := decoder.Token()
		if e != nil {
			return nil, e
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, errors.New("invalid JSON object key")
		}
		if _, duplicate := object[key]; duplicate {
			return nil, errContractJSONDuplicate
		}
		value, e := contractDecodeJSONValue(decoder, depth+1, nodes)
		if e != nil {
			return nil, e
		}
		object[key] = value
	}
	if _, e := decoder.Token(); e != nil {
		return nil, e
	}
	return object, nil
}

func contractDecodeJSONArray(decoder *json.Decoder, depth int, nodes *int) (any, error) {
	items := []any{}
	for decoder.More() {
		value, e := contractDecodeJSONValue(decoder, depth+1, nodes)
		if e != nil {
			return nil, e
		}
		items = append(items, value)
	}
	if _, e := decoder.Token(); e != nil {
		return nil, e
	}
	return items, nil
}

func (cv *contractValidation) validateFormBody(payload []byte, schema *contractSchema) {
	values, e := url.ParseQuery(string(payload))
	if e != nil {
		cv.record("body", "invalid_form", "")
		return
	}
	count := 0
	for _, list := range values {
		count += len(list)
	}
	if count > contractValidateQueryValues {
		cv.failAnomaly("body", "form value limit")
		return
	}
	for key, list := range values {
		if len(list) > 1 && !contractFormFieldIsArray(schema, key) {
			cv.record("body", "invalid_form", "duplicate key")
			return
		}
	}
	object := make(map[string]any, len(values))
	for key, list := range values {
		object[key] = contractFormFieldValue(schema, key, list)
	}
	cv.validateValue("body", object, schema)
}

// contractFormFieldIsArray reports whether a repeated form key is the declared
// encoding of an array property rather than a duplicate scalar key.
func contractFormFieldIsArray(schema *contractSchema, key string) bool {
	property := contractPropertySchema(schema, key)
	return contractTypeRole(contractSchemaTypes(property)) == "array"
}

func contractFormFieldValue(schema *contractSchema, key string, values []string) any {
	property := contractPropertySchema(schema, key)
	role := contractTypeRole(contractSchemaTypes(property))
	if role == "array" {
		raw := contractArrayRaw(contractParamValidator{In: "query", Explode: true}, values)
		itemRole := contractTypeRole(contractSchemaTypes(contractArrayItemSchema(property)))
		out := make([]any, 0, len(raw))
		for _, text := range raw {
			value, ok := contractParseScalar(text, itemRole)
			if !ok {
				value = text
			}
			out = append(out, value)
		}
		return out
	}
	text := ""
	if len(values) > 0 {
		text = values[0]
	}
	value, ok := contractParseScalar(text, role)
	if !ok {
		return text
	}
	return value
}

func contractPropertySchema(schema *contractSchema, key string) *contractSchema {
	for depth := 0; schema != nil && depth < 16; depth++ {
		if property, ok := schema.Properties[key]; ok {
			return property
		}
		if schema.Ref != nil {
			schema = schema.Ref
			continue
		}
		if len(schema.AllOf) == 1 {
			schema = schema.AllOf[0]
			continue
		}
		return nil
	}
	return nil
}
