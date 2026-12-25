package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Compilation of a stored OpenAPI document into the bounded request validator.
// The parser in openapi_contract.go accepted the document at import time; this
// pass reads the request-relevant parts of the stored JSON (parameters and
// request bodies) and compiles them into schemas. Problems found in a schema
// do not reject the document here: they travel with the schema so a request
// that reaches it is recorded as an anomaly instead of being treated as valid.

type contractSchemaCompiler struct {
	root  map[string]any
	cache map[string]*contractSchema
	nodes int
}

type contractOperationCompiler struct {
	doc      map[string]any
	resolver *contractRefResolver
	schemas  *contractSchemaCompiler
}

// compileAPIContract reads the stored JSON document and derives its request
// validator. An error means the stored bytes are not a JSON OpenAPI object
// with a paths object (database corruption), not an unsupported keyword.
func compileAPIContract(stored []byte) (*apiContractValidator, error) {
	decoder := json.NewDecoder(bytes.NewReader(stored))
	decoder.UseNumber()
	var raw any
	if e := decoder.Decode(&raw); e != nil {
		return nil, fmt.Errorf("decode stored API contract: %w", e)
	}
	document, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("stored API contract is not an object")
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return nil, errors.New("stored API contract has no paths object")
	}
	compiler := &contractOperationCompiler{
		doc:      document,
		resolver: &contractRefResolver{root: document},
		schemas:  &contractSchemaCompiler{root: document, cache: map[string]*contractSchema{}},
	}
	validator, e := compiler.compilePaths(paths)
	if e != nil {
		return nil, e
	}
	validator.document = append([]byte(nil), stored...)
	return validator, nil
}

func (c *contractOperationCompiler) compilePaths(paths map[string]any) (*apiContractValidator, error) {
	validator := &apiContractValidator{root: &contractRouteNode{}}
	names := sortedStringKeys(paths)
	for _, name := range names {
		ops, e := c.compilePath(name, paths[name])
		if e != nil {
			return nil, e
		}
		for _, op := range ops {
			validator.root.insert(op)
		}
	}
	return validator, nil
}

// compilePath compiles every operation of one path item, merging the path
// item's shared parameters under each operation's own parameters.
func (c *contractOperationCompiler) compilePath(name string, raw any) ([]*contractOperation, error) {
	pathItem, ok := raw.(map[string]any)
	if !ok {
		return nil, invalid("stored API contract has a path item that is not an object")
	}
	item, e := contractPathItem(c.resolver, pathItem, 0)
	if e != nil {
		return nil, fmt.Errorf("stored API contract path %q: %w", name, e)
	}
	shared, e := c.compileParameterList(item["parameters"])
	if e != nil {
		return nil, e
	}
	segments := contractCompileSegments(name)
	methods := contractPathMethods(item)
	ops := make([]*contractOperation, 0, len(methods))
	for _, method := range methods {
		operation, ok := item[method].(map[string]any)
		if !ok {
			return nil, invalid("stored API contract has an operation that is not an object")
		}
		op, e := c.compileOperation(name, method, operation, shared, segments)
		if e != nil {
			return nil, e
		}
		ops = append(ops, op)
	}
	return ops, nil
}

func (c *contractOperationCompiler) compileOperation(name, method string, operation map[string]any, shared []contractParamValidator, segments []contractPathSegment) (*contractOperation, error) {
	params, e := c.compileParameterList(operation["parameters"])
	if e != nil {
		return nil, e
	}
	merged := contractMergeParams(shared, params)
	merged = contractTemplateParams(segments, merged)
	body, e := c.compileBody(operation["requestBody"])
	if e != nil {
		return nil, e
	}
	return &contractOperation{Method: strings.ToUpper(method), Path: name, Params: merged, Body: body, Template: segments}, nil
}

// compileParameterList compiles a parameters array, dropping the headers the
// OpenAPI specification says parameter objects cannot describe.
func (c *contractOperationCompiler) compileParameterList(raw any) ([]contractParamValidator, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, invalid("stored API contract parameters must be an array")
	}
	out := make([]contractParamValidator, 0, len(list))
	for _, entry := range list {
		param, skip, e := c.compileParameter(entry, 0)
		if e != nil {
			return nil, e
		}
		if skip {
			continue
		}
		out = append(out, param)
	}
	return out, nil
}

// compileParameter follows $ref chains and compiles one parameter object. A
// declared Accept, Content-Type or Authorization header is skipped, as
// OpenAPI 3.0 requires.
func (c *contractOperationCompiler) compileParameter(raw any, depth int) (contractParamValidator, bool, error) {
	m, e := c.parameterObject(raw, depth)
	if e != nil {
		return contractParamValidator{}, false, e
	}
	return c.compileParameterObject(m)
}

func (c *contractOperationCompiler) parameterObject(raw any, depth int) (map[string]any, error) {
	if depth > contractMaxRefDepth {
		return nil, invalid("stored API contract parameter references are too deep")
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, invalid("stored API contract parameter must be an object")
	}
	ref, ok := m["$ref"].(string)
	if !ok {
		return m, nil
	}
	resolved, e := c.resolver.resolve(ref, depth)
	if e != nil {
		return nil, e
	}
	return c.parameterObject(resolved, depth+1)
}

func (c *contractOperationCompiler) compileParameterObject(m map[string]any) (contractParamValidator, bool, error) {
	name, ok := m["name"].(string)
	if !ok || name == "" || len(name) > contractMaxNameBytes {
		return contractParamValidator{}, false, invalid("stored API contract parameter name is invalid")
	}
	in, ok := m["in"].(string)
	if !ok || !contractParamIn[in] {
		return contractParamValidator{}, false, invalid("stored API contract parameter location is invalid")
	}
	if in == "header" && contractIgnoredHeader(name) {
		return contractParamValidator{}, true, nil
	}
	param := contractParamValidator{Name: name, In: in, Required: contractParameterRequired(m, in)}
	c.applyParameterSerialization(m, &param)
	if rawSchema, ok := m["schema"]; ok {
		param.Schema = c.schemas.compile(rawSchema, 0)
	}
	if _, ok := m["content"]; ok {
		param.Problem = "parameter content schemas are not supported"
	}
	return param, false, nil
}

func contractParameterRequired(m map[string]any, in string) bool {
	if in == "path" {
		return true
	}
	required, ok := m["required"].(bool)
	return ok && required
}

func contractIgnoredHeader(name string) bool {
	switch strings.ToLower(name) {
	case "accept", "content-type", "authorization":
		return true
	}
	return false
}

// applyParameterSerialization resolves the parameter's style and explode
// defaults and marks styles this validator cannot decode.
func (c *contractOperationCompiler) applyParameterSerialization(m map[string]any, param *contractParamValidator) {
	param.Style, param.Explode = contractDefaultSerialization(param.In)
	if style, ok := m["style"].(string); ok {
		param.Style = style
	}
	if explode, ok := m["explode"].(bool); ok {
		param.Explode = explode
	}
	if !contractSupportedStyle(param.In, param.Style) {
		param.Problem = "parameter style " + param.Style + " is not supported"
	}
}

func contractDefaultSerialization(in string) (string, bool) {
	switch in {
	case "query", "cookie":
		return "form", true
	case "path", "header":
		return "simple", false
	}
	return "simple", false
}

func contractSupportedStyle(in, style string) bool {
	switch in {
	case "query", "cookie":
		return style == "form"
	case "path", "header":
		return style == "simple"
	}
	return false
}

// contractMergeParams merges operation parameters over the path item's shared
// ones: a same name and location entry is replaced.
func contractMergeParams(shared, own []contractParamValidator) []contractParamValidator {
	merged := append([]contractParamValidator{}, shared...)
	for _, param := range own {
		replaced := false
		for i := range merged {
			if merged[i].Name == param.Name && merged[i].In == param.In {
				merged[i] = param
				replaced = true
				break
			}
		}
		if !replaced {
			merged = append(merged, param)
		}
	}
	return merged
}

// contractTemplateParams adds the path-template parameters the document did
// not declare as required path parameters without a schema, matching the
// inventory's rule.
func contractTemplateParams(segments []contractPathSegment, params []contractParamValidator) []contractParamValidator {
	merged := append([]contractParamValidator{}, params...)
	for _, segment := range segments {
		if !segment.IsParam || contractHasPathParam(merged, segment.Param) {
			continue
		}
		merged = append(merged, contractParamValidator{Name: segment.Param, In: "path", Required: true, Style: "simple"})
	}
	return merged
}

func contractHasPathParam(params []contractParamValidator, name string) bool {
	for i := range params {
		if params[i].In == "path" && params[i].Name == name {
			return true
		}
	}
	return false
}

// contractCompileSegments splits a path template into literal and parameter
// segments using the same simple {name} rule the import parser enforces.
func contractCompileSegments(path string) []contractPathSegment {
	parts := strings.Split(path, "/")
	segments := make([]contractPathSegment, 0, len(parts))
	for _, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") && len(part) >= 3 {
			segments = append(segments, contractPathSegment{Param: part[1 : len(part)-1], IsParam: true})
			continue
		}
		segments = append(segments, contractPathSegment{Literal: part})
	}
	return segments
}

// compileBody resolves and compiles an operation's request body declaration.
func (c *contractOperationCompiler) compileBody(raw any) (*contractBody, error) {
	if raw == nil {
		return nil, nil
	}
	object, ok := raw.(map[string]any)
	if !ok {
		return nil, invalid("stored API contract requestBody must be an object")
	}
	if ref, ok := object["$ref"].(string); ok {
		resolved, e := c.resolver.resolve(ref, 0)
		if e != nil {
			return nil, e
		}
		if object, ok = resolved.(map[string]any); !ok {
			return nil, invalid("stored API contract requestBody reference is not an object")
		}
	}
	body := &contractBody{}
	if required, ok := object["required"].(bool); ok {
		body.Required = required
	}
	content, ok := object["content"].(map[string]any)
	if !ok {
		return body, nil
	}
	body.Media = c.compileMedia(content)
	return body, nil
}

func (c *contractOperationCompiler) compileMedia(content map[string]any) []contractMedia {
	names := sortedStringKeys(content)
	out := make([]contractMedia, 0, len(names))
	for _, name := range names {
		m, ok := content[name].(map[string]any)
		if !ok {
			out = append(out, contractMedia{Type: contractNormalizeMedia(name), Problem: "media type definition is not an object"})
			continue
		}
		media := contractMedia{Type: contractNormalizeMedia(name)}
		if rawSchema, ok := m["schema"]; ok {
			media.Schema = c.schemas.compile(rawSchema, 0)
			media.HasSchema = true
		}
		if _, ok := m["encoding"]; ok {
			media.Problem = "media type encoding is not supported"
		}
		out = append(out, media)
	}
	return out
}

// contractNormalizeMedia lower-cases a declared media type and drops any
// parameter list, matching the request side's parsed media type.
func contractNormalizeMedia(name string) string {
	if index := strings.IndexByte(name, ';'); index >= 0 {
		name = name[:index]
	}
	return strings.ToLower(strings.TrimSpace(name))
}

// insert adds one operation to the path-template trie: literal segments are
// keyed children, parameter segments are ordered branches.
func (n *contractRouteNode) insert(op *contractOperation) {
	node := n
	for _, segment := range op.Template {
		if segment.IsParam {
			node = node.paramChild(segment.Param)
			continue
		}
		if node.literal == nil {
			node.literal = map[string]*contractRouteNode{}
		}
		next := node.literal[segment.Literal]
		if next == nil {
			next = &contractRouteNode{}
			node.literal[segment.Literal] = next
		}
		node = next
	}
	if node.ops == nil {
		node.ops = map[string]*contractOperation{}
	}
	node.ops[op.Method] = op
	node.path = op.Path
}

func (n *contractRouteNode) paramChild(name string) *contractRouteNode {
	for _, child := range n.params {
		if child.name == name {
			return child.node
		}
	}
	next := &contractRouteNode{}
	n.params = append(n.params, contractParamRoute{name: name, node: next})
	return next
}

func sortedStringKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// compile compiles one schema node, caching $ref targets so recursive schemas
// terminate while remaining usable at validation time.
func (c *contractSchemaCompiler) compile(raw any, depth int) *contractSchema {
	if depth > contractValidateSchemaDepth {
		return &contractSchema{Problem: "schema nested too deeply"}
	}
	if raw == nil {
		return &contractSchema{}
	}
	if m, ok := raw.(map[string]any); ok {
		return c.compileObject(m, depth)
	}
	if b, ok := raw.(bool); ok {
		if b {
			return &contractSchema{}
		}
		return &contractSchema{Problem: "boolean schema false is not supported"}
	}
	return &contractSchema{Problem: "schema must be an object"}
}

func (c *contractSchemaCompiler) compileObject(m map[string]any, depth int) *contractSchema {
	if ref, ok := m["$ref"].(string); ok {
		target := c.resolveRef(ref, depth)
		if !contractSchemaHasSiblings(m) {
			return target
		}
		wrapper := &contractSchema{Ref: target}
		c.fillSchema(wrapper, m, depth)
		return wrapper
	}
	schema := &contractSchema{}
	c.fillSchema(schema, m, depth)
	return schema
}

func contractSchemaHasSiblings(m map[string]any) bool {
	for key := range m {
		switch key {
		case "$ref", "title", "description", "default", "example", "examples", "deprecated", "readOnly", "writeOnly", "$comment":
		default:
			return true
		}
	}
	return false
}

func (c *contractSchemaCompiler) resolveRef(ref string, depth int) *contractSchema {
	if !strings.HasPrefix(ref, "#/") {
		return &contractSchema{Problem: "external schema references are not supported"}
	}
	if cached, ok := c.cache[ref]; ok {
		return cached
	}
	if depth > contractValidateSchemaDepth {
		return &contractSchema{Problem: "schema reference chain is too deep"}
	}
	schema := &contractSchema{}
	c.cache[ref] = schema
	target, ok := contractPointerValue(c.root, ref)
	if !ok {
		schema.Problem = "schema reference target does not exist"
		return schema
	}
	if m, ok := target.(map[string]any); ok {
		if nested, ok := m["$ref"].(string); ok {
			c.fillRef(schema, nested, depth)
			if !contractSchemaHasSiblings(m) {
				return schema
			}
		}
		c.fillSchema(schema, m, depth)
		return schema
	}
	c.fillSchemaFromValue(schema, target, depth)
	return schema
}

func (c *contractSchemaCompiler) fillRef(schema *contractSchema, ref string, depth int) {
	if depth+1 > contractValidateSchemaDepth {
		schema.Problem = "schema reference chain is too deep"
		return
	}
	schema.Ref = c.resolveRef(ref, depth+1)
}

func (c *contractSchemaCompiler) fillSchemaFromValue(schema *contractSchema, target any, depth int) {
	if b, ok := target.(bool); ok {
		if !b {
			schema.Problem = "boolean schema false is not supported"
		}
		return
	}
	if m, ok := target.(map[string]any); ok {
		c.fillSchema(schema, m, depth)
		return
	}
	schema.Problem = "schema must be an object"
}

func contractPointerValue(root map[string]any, ref string) (any, bool) {
	var node any = root
	for _, token := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		token = strings.ReplaceAll(token, "~1", "/")
		token = strings.ReplaceAll(token, "~0", "~")
		m, ok := node.(map[string]any)
		if !ok {
			return nil, false
		}
		next, ok := m[token]
		if !ok {
			return nil, false
		}
		node = next
	}
	return node, true
}

// fillSchema compiles every keyword of a schema object into an existing node.
// Unknown assertion keywords go to Unsupported; annotations and x- extensions
// are ignored.
func (c *contractSchemaCompiler) fillSchema(schema *contractSchema, m map[string]any, depth int) {
	c.nodes++
	if c.nodes > contractValidateSchemaNodes {
		schema.Problem = "schema has too many nodes"
		return
	}
	for _, key := range sortedStringKeys(m) {
		if key == "$ref" {
			continue
		}
		c.compileKeyword(schema, key, m[key], depth)
	}
}

func (c *contractSchemaCompiler) compileKeyword(schema *contractSchema, key string, value any, depth int) {
	if contractSchemaAnnotation(key) || strings.HasPrefix(key, "x-") {
		return
	}
	if c.compileCoreKeyword(schema, key, value) {
		return
	}
	if c.compileNumericKeyword(schema, key, value) {
		return
	}
	if c.compileStringKeyword(schema, key, value) {
		return
	}
	if c.compileArrayKeyword(schema, key, value, depth) {
		return
	}
	if c.compileObjectKeyword(schema, key, value, depth) {
		return
	}
	if c.compileCombinatorKeyword(schema, key, value, depth) {
		return
	}
	schema.Unsupported = append(schema.Unsupported, key)
}

func (c *contractSchemaCompiler) compileCoreKeyword(schema *contractSchema, key string, value any) bool {
	switch key {
	case "type":
		c.compileType(schema, value)
	case "nullable":
		if v, ok := value.(bool); ok {
			schema.Nullable = v
		}
	case "enum":
		c.compileEnum(schema, value)
	case "const":
		schema.Const, schema.HasConst = value, true
	default:
		return false
	}
	return true
}

func (c *contractSchemaCompiler) compileNumericKeyword(schema *contractSchema, key string, value any) bool {
	switch key {
	case "minimum":
		schema.Minimum = contractNumberPtr(value, schema)
	case "maximum":
		schema.Maximum = contractNumberPtr(value, schema)
	case "exclusiveMinimum", "exclusiveMaximum":
		c.compileExclusive(schema, value, key)
	case "multipleOf":
		c.compileMultipleOf(schema, value)
	default:
		return false
	}
	return true
}

func (c *contractSchemaCompiler) compileStringKeyword(schema *contractSchema, key string, value any) bool {
	switch key {
	case "minLength":
		schema.MinLength = contractIntPtr(value, schema, key)
	case "maxLength":
		schema.MaxLength = contractIntPtr(value, schema, key)
	case "pattern":
		c.compilePattern(schema, value)
	case "format":
		c.compileFormat(schema, value)
	default:
		return false
	}
	return true
}

func (c *contractSchemaCompiler) compileFormat(schema *contractSchema, value any) {
	if v, ok := value.(string); ok && len(v) <= 64 {
		schema.Format = v
		return
	}
	schema.Problem = "format must be a short string"
}

func (c *contractSchemaCompiler) compileArrayKeyword(schema *contractSchema, key string, value any, depth int) bool {
	switch key {
	case "items":
		c.compileItems(schema, value, depth)
	case "prefixItems":
		c.compilePrefixItems(schema, value, depth)
	case "minItems":
		schema.MinItems = contractIntPtr(value, schema, key)
	case "maxItems":
		schema.MaxItems = contractIntPtr(value, schema, key)
	case "uniqueItems":
		if v, ok := value.(bool); ok {
			schema.UniqueItems = v
		}
	default:
		return false
	}
	return true
}

func (c *contractSchemaCompiler) compileObjectKeyword(schema *contractSchema, key string, value any, depth int) bool {
	switch key {
	case "properties":
		c.compileProperties(schema, value, depth)
	case "required":
		c.compileRequired(schema, value)
	case "additionalProperties":
		c.compileAdditional(schema, value, depth)
	case "minProperties":
		schema.MinProperties = contractIntPtr(value, schema, key)
	case "maxProperties":
		schema.MaxProperties = contractIntPtr(value, schema, key)
	default:
		return false
	}
	return true
}

func (c *contractSchemaCompiler) compileCombinatorKeyword(schema *contractSchema, key string, value any, depth int) bool {
	switch key {
	case "allOf":
		schema.AllOf = c.compileSchemaList(value, depth, schema, key)
	case "anyOf":
		schema.AnyOf = c.compileSchemaList(value, depth, schema, key)
	case "oneOf":
		schema.OneOf = c.compileSchemaList(value, depth, schema, key)
	case "not":
		schema.Not = c.compile(value, depth+1)
	default:
		return false
	}
	return true
}

var contractSchemaAnnotations = map[string]bool{
	"title": true, "description": true, "default": true, "example": true, "examples": true,
	"deprecated": true, "readOnly": true, "writeOnly": true, "xml": true,
	"externalDocs": true, "discriminator": true, "$schema": true, "$id": true,
	"$anchor": true, "$comment": true, "$defs": true, "definitions": true,
}

func contractSchemaAnnotation(key string) bool {
	return contractSchemaAnnotations[key]
}

func (c *contractSchemaCompiler) compileType(schema *contractSchema, value any) {
	switch v := value.(type) {
	case string:
		if contractKnownType(v) {
			schema.Types = []string{v}
			return
		}
	case []any:
		if len(v) > 8 {
			schema.Problem = "too many schema types"
			return
		}
		types := make([]string, 0, len(v))
		for _, entry := range v {
			name, ok := entry.(string)
			if !ok || !contractKnownType(name) {
				schema.Problem = "unsupported schema type"
				return
			}
			types = append(types, name)
		}
		if len(types) > 0 {
			schema.Types = types
			return
		}
	}
	schema.Problem = "unsupported schema type"
}

func contractKnownType(name string) bool {
	switch name {
	case "string", "number", "integer", "boolean", "object", "array", "null":
		return true
	}
	return false
}

func (c *contractSchemaCompiler) compileEnum(schema *contractSchema, value any) {
	list, ok := value.([]any)
	if !ok || len(list) == 0 || len(list) > contractValidateEnumValues {
		schema.Problem = "enum must contain 1-256 values"
		return
	}
	schema.Enum = list
	schema.HasEnum = true
}

func (c *contractSchemaCompiler) compileExclusive(schema *contractSchema, value any, key string) {
	minimum := key == "exclusiveMinimum"
	if b, ok := value.(bool); ok {
		if minimum {
			schema.MinimumExclusive = b
		} else {
			schema.MaximumExclusive = b
		}
		return
	}
	number, ok := contractJSONFloat(value)
	if !ok {
		schema.Problem = "exclusive bound must be a number or boolean"
		return
	}
	if minimum {
		schema.ExclusiveMinimum = &number
	} else {
		schema.ExclusiveMaximum = &number
	}
}

func (c *contractSchemaCompiler) compileMultipleOf(schema *contractSchema, value any) {
	number, ok := contractJSONFloat(value)
	if !ok || number <= 0 {
		schema.Problem = "multipleOf must be a positive number"
		return
	}
	schema.MultipleOf = &number
}

func (c *contractSchemaCompiler) compilePattern(schema *contractSchema, value any) {
	text, ok := value.(string)
	if !ok || len(text) > contractValidatePatternBytes {
		schema.Problem = "pattern must be at most 512 bytes"
		return
	}
	compiled, e := regexp.Compile(text)
	if e != nil {
		schema.Problem = "pattern does not compile in RE2"
		return
	}
	schema.PatternText = text
	schema.Pattern = compiled
}

func (c *contractSchemaCompiler) compileItems(schema *contractSchema, value any, depth int) {
	switch v := value.(type) {
	case map[string]any:
		schema.Items = c.compile(v, depth+1)
	case []any:
		schema.PrefixItems = c.compileSchemaArray(v, depth+1, schema, "items")
	case bool:
		if !v {
			schema.ItemsFalse = true
		}
	default:
		schema.Problem = "items must be a schema"
	}
}

func (c *contractSchemaCompiler) compilePrefixItems(schema *contractSchema, value any, depth int) {
	list, ok := value.([]any)
	if !ok {
		schema.Problem = "prefixItems must be an array of schemas"
		return
	}
	schema.PrefixItems = c.compileSchemaArray(list, depth+1, schema, "prefixItems")
}

func (c *contractSchemaCompiler) compileProperties(schema *contractSchema, value any, depth int) {
	properties, ok := value.(map[string]any)
	if !ok {
		schema.Problem = "properties must be an object"
		return
	}
	if len(properties) > contractValidateListItems {
		schema.Problem = "too many properties"
		return
	}
	schema.Properties = make(map[string]*contractSchema, len(properties))
	for _, name := range sortedStringKeys(properties) {
		schema.Properties[name] = c.compile(properties[name], depth+1)
	}
}

func (c *contractSchemaCompiler) compileRequired(schema *contractSchema, value any) {
	list, ok := value.([]any)
	if !ok || len(list) > contractValidateListItems {
		schema.Problem = "required must be an array of property names"
		return
	}
	for _, entry := range list {
		name, ok := entry.(string)
		if !ok || name == "" || len(name) > contractMaxNameBytes {
			schema.Problem = "required must contain property names"
			return
		}
		schema.Required = append(schema.Required, name)
	}
}

func (c *contractSchemaCompiler) compileAdditional(schema *contractSchema, value any, depth int) {
	switch v := value.(type) {
	case bool:
		schema.AdditionalFalse = !v
	case map[string]any:
		schema.Additional = c.compile(v, depth+1)
	default:
		schema.Problem = "additionalProperties must be a boolean or schema"
	}
}

func (c *contractSchemaCompiler) compileSchemaList(value any, depth int, schema *contractSchema, key string) []*contractSchema {
	list, ok := value.([]any)
	if !ok {
		schema.Problem = key + " must be an array of schemas"
		return nil
	}
	return c.compileSchemaArray(list, depth+1, schema, key)
}

func (c *contractSchemaCompiler) compileSchemaArray(list []any, depth int, schema *contractSchema, key string) []*contractSchema {
	if len(list) == 0 || len(list) > 32 {
		schema.Problem = key + " must contain 1-32 schemas"
		return nil
	}
	out := make([]*contractSchema, 0, len(list))
	for _, entry := range list {
		out = append(out, c.compile(entry, depth))
	}
	return out
}

// contractFloat reads a JSON number from a UseNumber-decoded document.
func contractJSONFloat(raw any) (float64, bool) {
	switch v := raw.(type) {
	case json.Number:
		f, e := v.Float64()
		return f, e == nil
	case float64:
		return v, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	}
	return 0, false
}

func contractNumberPtr(raw any, schema *contractSchema) *float64 {
	number, ok := contractJSONFloat(raw)
	if !ok {
		schema.Problem = "numeric bound must be a number"
		return nil
	}
	return &number
}

func contractIntPtr(raw any, schema *contractSchema, key string) *int {
	number, ok := contractNonNegativeInt(raw)
	if !ok {
		schema.Problem = key + " must be a non-negative integer"
		return nil
	}
	return &number
}

func contractNonNegativeInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case json.Number:
		n, e := strconv.ParseInt(v.String(), 10, 64)
		if e != nil || n < 0 || n > int64(contractValidateListItems)<<20 {
			return 0, false
		}
		return int(n), true
	case float64:
		if v < 0 || v != float64(int(v)) {
			return 0, false
		}
		return int(v), true
	case int:
		if v < 0 {
			return 0, false
		}
		return v, true
	}
	return 0, false
}
