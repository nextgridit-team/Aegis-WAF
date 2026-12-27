package app

import "regexp"

// API contract validation in Observe (#237 stage 2). An imported OpenAPI
// document is compiled into a bounded validator that matches a request to an
// endpoint and checks its parameters and request body against the declared
// schemas. Validation never changes the response; every mismatch is recorded
// on the access row with its endpoint, field and rule. All work is bounded:
// a limit that is hit is recorded as an anomaly instead of quietly passing.
const (
	contractValidateBodyBytes      = 1 << 20
	contractValidateQueryBytes     = 64 << 10
	contractValidateQueryValues    = 256
	contractValidateJSONDepth      = 32
	contractValidateJSONNodes      = 4096
	contractValidateSchemaDepth    = 32
	contractValidateRefResolutions = 64
	contractValidateSteps          = 4096
	contractValidateViolations     = 32
	contractValidatePatternBytes   = 512
	contractValidateEnumValues     = 256
	contractValidateMatchSteps     = 256
	contractValidateFieldBytes     = 128
	contractValidateDetailBytes    = 128
	contractValidateMethodBytes    = 32
	contractValidatePathBytes      = 512
	contractValidateListItems      = 256
	contractValidateSchemaNodes    = 8192
)

// contractViolation is one observed contract mismatch: the matched endpoint
// (method and path template, or the bounded observed path when undeclared),
// the field location, the failed rule and an optional fixed detail word.
type contractViolation struct {
	Endpoint string `json:"endpoint"`
	Field    string `json:"field"`
	Rule     string `json:"rule"`
	Detail   string `json:"detail,omitempty"`
}

// apiContractValidator is the compiled request validator for one application.
type apiContractValidator struct {
	root     *contractRouteNode
	document []byte
}

// contractRouteNode is one segment of the path-template trie. Literal
// children win over parameter children; a node carries the operations whose
// path template ends there.
type contractRouteNode struct {
	literal map[string]*contractRouteNode
	params  []contractParamRoute
	ops     map[string]*contractOperation
	path    string
}

// contractParamRoute is one parameter branch of a path-template segment.
type contractParamRoute struct {
	name string
	node *contractRouteNode
}

// contractOperation is one inventoried method and path template with its
// compiled request contract.
type contractOperation struct {
	Method   string
	Path     string
	Params   []contractParamValidator
	Body     *contractBody
	Template []contractPathSegment
}

// contractPathSegment is one literal or parameter segment of a path template.
type contractPathSegment struct {
	Literal string
	Param   string
	IsParam bool
}

// contractParamValidator is one declared request parameter.
type contractParamValidator struct {
	Name     string
	In       string
	Required bool
	Schema   *contractSchema
	Style    string
	Explode  bool
	Problem  string
}

// contractBody is an operation's request body declaration.
type contractBody struct {
	Required bool
	Media    []contractMedia
}

// contractMedia is one declared request media type and its optional schema.
type contractMedia struct {
	Type      string
	Schema    *contractSchema
	Problem   string
	HasSchema bool
}

// contractSchema is the compiled subset of JSON Schema supported by request
// validation. Keywords outside the subset are kept in Unsupported so a
// request reaching that schema is recorded as an anomaly, never treated as
// valid; Problem carries a compile-time schema fault with the same effect.
type contractSchema struct {
	Ref              *contractSchema
	Properties       map[string]*contractSchema
	Items            *contractSchema
	Additional       *contractSchema
	Not              *contractSchema
	Format           string
	PatternText      string
	Problem          string
	Const            any
	Types            []string
	Required         []string
	Unsupported      []string
	PrefixItems      []*contractSchema
	AllOf            []*contractSchema
	AnyOf            []*contractSchema
	OneOf            []*contractSchema
	Enum             []any
	Pattern          *regexp.Regexp
	Minimum          *float64
	Maximum          *float64
	ExclusiveMinimum *float64
	ExclusiveMaximum *float64
	MultipleOf       *float64
	MinLength        *int
	MaxLength        *int
	MinItems         *int
	MaxItems         *int
	MinProperties    *int
	MaxProperties    *int
	Nullable         bool
	HasEnum          bool
	HasConst         bool
	UniqueItems      bool
	AdditionalFalse  bool
	ItemsFalse       bool
	MinimumExclusive bool
	MaximumExclusive bool
}
