package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
)

// API contract import (#237 stage 1). This file is the strict, bounded parse
// of an untrusted OpenAPI document into an endpoint inventory: no network
// access, no execution, no speculative parsing, and a hard ceiling on every
// count an attacker could inflate. The routes and storage that use it live in
// api_contract.go.

const (
	contractMaxPaths          = 2000
	contractMaxEndpoints      = 16000
	contractMaxParameters     = 64
	contractMaxContentTypes   = 32
	contractMaxRefDepth       = 32
	contractMaxRefResolutions = 10000
	contractMaxPathBytes      = 1024
	contractMaxNameBytes      = 128
	contractMaxMediaBytes     = 128

	// contractMaxStoredBytes caps the JSON encoding of an imported
	// contract. Management request bodies are limited to 2 MiB (api_request.go),
	// and a JSON-compatible document marshals to roughly its input size,
	// so the cap cannot refuse a document the route accepted. It
	// backstops the stored document against any decode path that lets
	// small inputs expand at storage time.
	contractMaxStoredBytes = 16 << 20
)

// contractMethods are the OpenAPI path-item operation keys, lowercased.
var contractMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true,
	"options": true, "head": true, "patch": true, "trace": true,
}

// contractParamIn is the closed set of OpenAPI parameter locations.
var contractParamIn = map[string]bool{"path": true, "query": true, "header": true, "cookie": true}

// contractParam is one inventoried request parameter: where it is read from
// and whether the document marks it required.
type contractParam struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
}

// contractEndpoint is one inventoried operation: method plus path template,
// the merged parameter list, and the request body's media types.
type contractEndpoint struct {
	Method       string          `json:"method"`
	Path         string          `json:"path"`
	Parameters   []contractParam `json:"parameters"`
	ContentTypes []string        `json:"request_content_types"`
}

// parseContractDocument validates an untrusted OpenAPI 3.0 or 3.1 document
// and derives its endpoint inventory. raw is either the document object
// (already decoded from the JSON request) or YAML text. It returns the
// document as JSON for storage — normalized, and NUL-free because
// PostgreSQL jsonb cannot store NUL — plus the inventory ordered by path
// then method.
func parseContractDocument(raw any) ([]byte, []contractEndpoint, error) {
	document, e := contractDocumentObject(raw)
	if e != nil {
		return nil, nil, e
	}
	if e = contractVersion(document); e != nil {
		return nil, nil, e
	}
	paths, e := contractPaths(document)
	if e != nil {
		return nil, nil, e
	}
	stored, e := json.Marshal(document)
	if e != nil {
		return nil, nil, contractDocumentRefusal("the document must contain only JSON-compatible values")
	}
	if len(stored) > contractMaxStoredBytes {
		return nil, nil, contractDocumentRefusal(fmt.Sprintf("the document is too large to store (limit %d bytes)", contractMaxStoredBytes))
	}
	if bytes.Contains(stored, []byte(`\u0000`)) {
		return nil, nil, contractDocumentRefusal("the document must not contain NUL bytes")
	}
	resolver := &contractRefResolver{root: document}
	endpoints, e := contractInventory(resolver, paths)
	if e != nil {
		return nil, nil, e
	}
	return stored, endpoints, nil
}

// contractDocumentObject accepts the document as a decoded JSON value or as
// YAML text, and returns it as a plain object.
func contractDocumentObject(raw any) (map[string]any, error) {
	switch v := raw.(type) {
	case nil:
		return nil, contractDocumentRefusal("document is required")
	case string:
		if e := contractRejectYAMLAliases(v); e != nil {
			return nil, e
		}
		var parsed any
		if e := yaml.Unmarshal([]byte(v), &parsed); e != nil {
			return nil, contractDocumentRefusal("document is not valid YAML")
		}
		m, ok := parsed.(map[string]any)
		if !ok {
			return nil, contractDocumentRefusal("document must be an object")
		}
		return m, nil
	case map[string]any:
		return v, nil
	default:
		return nil, contractDocumentRefusal("document must be an OpenAPI object or YAML text")
	}
}

// contractVersion checks the document names a supported OpenAPI version.
func contractVersion(document map[string]any) error {
	version, ok := document["openapi"]
	if !ok {
		if _, swagger := document["swagger"]; swagger {
			return contractDocumentRefusal("only OpenAPI 3.0 and 3.1 documents are supported; Swagger 2.0 must be converted first")
		}
		return contractDocumentRefusal("the openapi field is required and must name version 3.0 or 3.1")
	}
	s, ok := version.(string)
	if !ok {
		return contractDocumentRefusal("the openapi field must be a string naming version 3.0 or 3.1")
	}
	if !strings.HasPrefix(s, "3.0.") && !strings.HasPrefix(s, "3.1.") && s != "3.0" && s != "3.1" {
		return contractDocumentRefusal("only OpenAPI 3.0 and 3.1 documents are supported")
	}
	return nil
}

// contractPaths returns the required paths object, bounded in count.
func contractPaths(document map[string]any) (map[string]any, error) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return nil, contractDocumentRefusal("the paths object is required")
	}
	if len(paths) > contractMaxPaths {
		return nil, contractDocumentRefusal(fmt.Sprintf("too many paths (limit %d)", contractMaxPaths))
	}
	return paths, nil
}

// contractInventory walks the paths object in sorted order and derives the
// endpoint inventory.
func contractInventory(resolver *contractRefResolver, paths map[string]any) ([]contractEndpoint, error) {
	names := make([]string, 0, len(paths))
	for name := range paths {
		names = append(names, name)
	}
	sort.Strings(names)
	var endpoints []contractEndpoint
	for _, name := range names {
		derived, e := contractPathEndpoints(resolver, name, paths[name])
		if e != nil {
			return nil, e
		}
		endpoints = append(endpoints, derived...)
		if len(endpoints) > contractMaxEndpoints {
			return nil, contractDocumentRefusal(fmt.Sprintf("too many endpoints (limit %d)", contractMaxEndpoints))
		}
	}
	return endpoints, nil
}

// contractPathEndpoints inventories one path item: its shared parameters,
// then each operation's merged parameters, content types and
// template-derived parameters, in sorted method order.
func contractPathEndpoints(resolver *contractRefResolver, name string, raw any) ([]contractEndpoint, error) {
	if name == "" || !strings.HasPrefix(name, "/") || len(name) > contractMaxPathBytes {
		return nil, contractDocumentRefusal("every path template must start with a slash and stay within 1024 bytes")
	}
	pathItem, ok := raw.(map[string]any)
	if !ok {
		return nil, contractDocumentRefusal("every path item must be an object")
	}
	item, e := contractPathItem(resolver, pathItem, 0)
	if e != nil {
		return nil, e
	}
	pathParams, e := contractPathParameters(resolver, item)
	if e != nil {
		return nil, e
	}
	methods := contractPathMethods(item)
	endpoints := make([]contractEndpoint, 0, len(methods))
	for _, method := range methods {
		operation, ok := item[method].(map[string]any)
		if !ok {
			return nil, contractDocumentRefusal("every operation must be an object")
		}
		endpoint, e := contractOperationEndpoint(resolver, name, method, operation, pathParams)
		if e != nil {
			return nil, e
		}
		endpoints = append(endpoints, endpoint)
	}
	return endpoints, nil
}

// contractPathMethods lists a path item's operation keys, sorted.
func contractPathMethods(item map[string]any) []string {
	methods := make([]string, 0, len(item))
	for method := range item {
		if contractMethods[method] {
			methods = append(methods, method)
		}
	}
	sort.Strings(methods)
	return methods
}

// contractOperationEndpoint inventories one operation: its merged parameters
// (operation over shared path item), the template-derived parameters and the
// request body's content types.
func contractOperationEndpoint(resolver *contractRefResolver, name, method string, operation map[string]any, pathParams []contractParam) (contractEndpoint, error) {
	parameters, e := contractOperationParameters(resolver, operation, pathParams)
	if e != nil {
		return contractEndpoint{}, e
	}
	if parameters, e = contractTemplateParameters(name, parameters); e != nil {
		return contractEndpoint{}, e
	}
	types, e := contractContentTypes(resolver, operation)
	if e != nil {
		return contractEndpoint{}, e
	}
	return contractEndpoint{
		Method: strings.ToUpper(method), Path: name, Parameters: parameters, ContentTypes: types,
	}, nil
}

// contractTemplateParameters inventories the path-template parameters of a
// path the document forgot to declare: every {token} in the template is a
// path parameter of that operation, and OpenAPI requires such parameters to
// be required. Declared parameters win; derived ones append in template
// order so the inventory stays deterministic.
func contractTemplateParameters(path string, declared []contractParam) ([]contractParam, error) {
	tokens, e := contractTemplateTokens(path)
	if e != nil {
		return nil, e
	}
	for _, name := range tokens {
		if contractCoversPathParam(declared, name) {
			continue
		}
		if len(declared)+1 > contractMaxParameters {
			return nil, contractDocumentRefusal(fmt.Sprintf("too many parameters on one operation (limit %d)", contractMaxParameters))
		}
		declared = append(declared, contractParam{Name: name, In: "path", Required: true})
	}
	return declared, nil
}

// contractTemplateTokens extracts the {name} parameters a path template
// declares, rejecting anything but simple names.
func contractTemplateTokens(path string) ([]string, error) {
	var tokens []string
	for _, token := range strings.Split(path, "/") {
		if !strings.HasPrefix(token, "{") || !strings.HasSuffix(token, "}") || len(token) < 3 {
			continue
		}
		name := token[1 : len(token)-1]
		if name == "" || len(name) > contractMaxNameBytes || strings.ContainsAny(name, "{}/") {
			return nil, contractDocumentRefusal("path templates must use simple {name} parameters")
		}
		tokens = append(tokens, name)
	}
	return tokens, nil
}

// contractCoversPathParam reports whether a declared parameter already
// inventories this template name as a path parameter.
func contractCoversPathParam(declared []contractParam, name string) bool {
	for i := range declared {
		if declared[i].Name == name && declared[i].In == "path" {
			return true
		}
	}
	return false
}

// contractRefResolver resolves in-document JSON pointers, refusing external
// targets and bounding both depth and total resolutions so a hostile document
// cannot loop or inflate the work.
type contractRefResolver struct {
	root        map[string]any
	resolutions int
}

func (rs *contractRefResolver) resolve(ref string, depth int) (any, error) {
	if depth > contractMaxRefDepth {
		return nil, contractDocumentRefusal("references are nested too deeply or cyclic")
	}
	if !strings.HasPrefix(ref, "#/") {
		return nil, contractDocumentRefusal("external references are not allowed; only in-document references resolve")
	}
	rs.resolutions++
	if rs.resolutions > contractMaxRefResolutions {
		return nil, contractDocumentRefusal("too many reference resolutions")
	}
	var node any = rs.root
	for _, token := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		token = strings.ReplaceAll(token, "~1", "/")
		token = strings.ReplaceAll(token, "~0", "~")
		m, ok := node.(map[string]any)
		if !ok {
			return nil, contractDocumentRefusal("a reference target does not exist in the document")
		}
		next, ok := m[token]
		if !ok {
			return nil, contractDocumentRefusal("a reference target does not exist in the document")
		}
		node = next
	}
	return node, nil
}

// contractPathItem follows a path item's own $ref chain (OpenAPI 3.1 path
// items are referencable), bounded by the resolver's depth cap.
func contractPathItem(resolver *contractRefResolver, raw map[string]any, depth int) (map[string]any, error) {
	ref, ok := raw["$ref"].(string)
	if !ok {
		return raw, nil
	}
	resolved, e := resolver.resolve(ref, depth)
	if e != nil {
		return nil, e
	}
	m, ok := resolved.(map[string]any)
	if !ok {
		return nil, contractDocumentRefusal("a reference target does not exist in the document")
	}
	return contractPathItem(resolver, m, depth+1)
}

// contractPathParameters parses the path item's shared parameters.
func contractPathParameters(resolver *contractRefResolver, item map[string]any) ([]contractParam, error) {
	raw, ok := item["parameters"]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, contractDocumentRefusal("parameters must be an array of objects")
	}
	var merged []contractParam
	for _, entry := range list {
		p, e := contractParameter(resolver, entry, 0)
		if e != nil {
			return nil, e
		}
		if merged, e = contractMergeParameter(merged, p); e != nil {
			return nil, e
		}
	}
	return merged, nil
}

// contractOperationParameters merges an operation's parameters over the path
// item's shared ones: same name and location means the operation wins.
func contractOperationParameters(resolver *contractRefResolver, operation map[string]any, pathParams []contractParam) ([]contractParam, error) {
	raw, ok := operation["parameters"]
	if !ok {
		return pathParams, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, contractDocumentRefusal("parameters must be an array of objects")
	}
	merged := make([]contractParam, len(pathParams))
	copy(merged, pathParams)
	for _, entry := range list {
		p, e := contractParameter(resolver, entry, 0)
		if e != nil {
			return nil, e
		}
		if merged, e = contractMergeParameter(merged, p); e != nil {
			return nil, e
		}
	}
	return merged, nil
}

// contractParameter parses one parameter object, following its $ref.
func contractParameter(resolver *contractRefResolver, raw any, depth int) (contractParam, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return contractParam{}, contractDocumentRefusal("each parameter must be an object")
	}
	if ref, ok := m["$ref"].(string); ok {
		resolved, e := resolver.resolve(ref, depth)
		if e != nil {
			return contractParam{}, e
		}
		return contractParameter(resolver, resolved, depth+1)
	}
	name, ok := m["name"].(string)
	if !ok || name == "" || len(name) > contractMaxNameBytes {
		return contractParam{}, contractDocumentRefusal("parameter names must be 1-128 bytes")
	}
	in, ok := m["in"].(string)
	if !ok || !contractParamIn[in] {
		return contractParam{}, contractDocumentRefusal(`parameter location must be one of "path", "query", "header" or "cookie"`)
	}
	required := false
	if v, ok := m["required"].(bool); ok {
		required = v
	}
	return contractParam{Name: name, In: in, Required: required}, nil
}

// contractMergeParameter replaces a same name and location entry, or appends,
// enforcing the per-operation parameter cap.
func contractMergeParameter(into []contractParam, p contractParam) ([]contractParam, error) {
	for i := range into {
		if into[i].Name == p.Name && into[i].In == p.In {
			into[i] = p
			return into, nil
		}
	}
	if len(into)+1 > contractMaxParameters {
		return nil, contractDocumentRefusal(fmt.Sprintf("too many parameters on one operation (limit %d)", contractMaxParameters))
	}
	return append(into, p), nil
}

// contractContentTypes lists the request body's media types, sorted, bounded
// in count and length.
func contractContentTypes(resolver *contractRefResolver, operation map[string]any) ([]string, error) {
	m, e := contractRequestBody(resolver, operation)
	if e != nil {
		return nil, e
	}
	if m == nil {
		return nil, nil
	}
	content, ok := m["content"].(map[string]any)
	if !ok {
		return nil, nil
	}
	types := make([]string, 0, len(content))
	for media := range content {
		if media == "" || len(media) > contractMaxMediaBytes {
			return nil, contractDocumentRefusal("request body media types must be 1-128 bytes")
		}
		types = append(types, media)
	}
	if len(types) > contractMaxContentTypes {
		return nil, contractDocumentRefusal(fmt.Sprintf("too many content types (limit %d)", contractMaxContentTypes))
	}
	sort.Strings(types)
	return types, nil
}

// contractRequestBody resolves an operation's request body object, following
// its $ref; nil means the operation declares no request body.
func contractRequestBody(resolver *contractRefResolver, operation map[string]any) (map[string]any, error) {
	raw, ok := operation["requestBody"]
	if !ok {
		return nil, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, contractDocumentRefusal("requestBody must be an object")
	}
	if ref, ok := m["$ref"].(string); ok {
		resolved, e := resolver.resolve(ref, 0)
		if e != nil {
			return nil, e
		}
		if m, ok = resolved.(map[string]any); !ok {
			return nil, contractDocumentRefusal("a reference target does not exist in the document")
		}
	}
	return m, nil
}
