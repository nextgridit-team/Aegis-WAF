package app

import (
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
)

// YAML syntax guards for the API contract import (#237 round 1). The parse
// in openapi_contract.go is bounded on every count, but YAML anchors and
// aliases decode to shared values: json.Marshal expands every alias into a
// full copy, so a ~900-byte document of nested anchors marshals to
// gigabytes before any count is inspected. These guards refuse the syntax
// before a value tree exists.

// contractRejectYAMLAliases refuses YAML documents that use anchors or
// aliases. The refusal is at the syntax level, on the parsed node types,
// because anchored scalars — one large string referenced from many alias
// positions — are invisible to any check on the decoded value tree.
// Anchors are refused even when no alias references them: real OpenAPI
// documents express reuse with $ref, which contractResolveRefs bounds
// separately.
func contractRejectYAMLAliases(text string) error {
	file, e := parser.ParseBytes([]byte(text), 0)
	if e != nil {
		return contractDocumentRefusal("document is not valid YAML")
	}
	if len(ast.FilterFile(ast.AnchorType, file)) > 0 || len(ast.FilterFile(ast.AliasType, file)) > 0 {
		return contractDocumentRefusal("the document must not use YAML anchors or aliases; express reuse with $ref")
	}
	return nil
}
