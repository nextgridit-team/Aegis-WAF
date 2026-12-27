package app

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"math/big"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Bounded schema evaluation for request validation. Every value check spends
// from a shared step/ref budget; a limit hit or an unsupported schema keyword
// records an anomaly and stops validation instead of passing the request as
// valid. Violations carry only field locations and fixed rule names, never
// request values.

type contractBudget struct {
	steps int
	refs  int
}

type contractValidation struct {
	endpoint   string
	violations []contractViolation
	root       *contractValidation
	budget     *contractBudget
	stopped    bool
	anomaly    bool
}

func newContractValidation(endpoint string) *contractValidation {
	return &contractValidation{endpoint: endpoint, budget: &contractBudget{}}
}

func (v *contractValidation) primary() *contractValidation {
	if v.root != nil {
		return v.root
	}
	return v
}

func (v *contractValidation) halted() bool {
	if v.stopped {
		return true
	}
	return v.root != nil && v.root.stopped
}

func (v *contractValidation) violation(field, rule, detail string) contractViolation {
	return contractViolation{Endpoint: contractCleanText(v.endpoint, contractValidatePathBytes), Field: contractCleanText(field, contractValidateFieldBytes), Rule: contractCleanText(rule, 32), Detail: contractCleanText(detail, contractValidateDetailBytes)}
}

// record appends a normal mismatch, honouring the per-request violation cap.
func (v *contractValidation) record(field, rule, detail string) {
	if v.halted() {
		return
	}
	if v.root == nil {
		v.recordPrimary(field, rule, detail)
		return
	}
	if len(v.violations) >= contractValidateViolations {
		v.root.failAnomaly(field, "violation limit exceeded")
		return
	}
	v.violations = append(v.violations, v.violation(field, rule, detail))
}

func (v *contractValidation) recordPrimary(field, rule, detail string) {
	if len(v.violations) >= contractValidateViolations {
		v.violations[contractValidateViolations-1] = v.violation(field, "anomaly", "violation limit exceeded")
		v.anomaly, v.stopped = true, true
		return
	}
	v.violations = append(v.violations, v.violation(field, rule, detail))
}

// failAnomaly records the fail-closed anomaly entry and stops validation.
func (v *contractValidation) failAnomaly(field, detail string) {
	main := v.primary()
	if main.stopped {
		return
	}
	main.anomaly, main.stopped = true, true
	main.replaceOrAppend(main.violation(field, "anomaly", detail))
}

// failUnsupported records an unsupported schema keyword as an anomaly.
func (v *contractValidation) failUnsupported(field, keyword string) {
	main := v.primary()
	if main.stopped {
		return
	}
	main.anomaly, main.stopped = true, true
	main.replaceOrAppend(main.violation(field, "unsupported_keyword", keyword))
}

func (v *contractValidation) replaceOrAppend(entry contractViolation) {
	if len(v.violations) >= contractValidateViolations {
		v.violations[contractValidateViolations-1] = entry
		return
	}
	v.violations = append(v.violations, entry)
}

func (v *contractValidation) spendStep(field string) bool {
	v.budget.steps++
	if v.budget.steps > contractValidateSteps {
		v.failAnomaly(field, "validation step limit")
		return false
	}
	return true
}

func (v *contractValidation) spendRef(field string) bool {
	v.budget.refs++
	if v.budget.refs > contractValidateRefResolutions {
		v.failAnomaly(field, "schema reference limit")
		return false
	}
	return true
}

// validateValue checks one decoded value against a compiled schema.
func (v *contractValidation) validateValue(field string, value any, schema *contractSchema) {
	v.validateAt(field, value, schema, 0)
}

func (v *contractValidation) validateAt(field string, value any, schema *contractSchema, depth int) {
	if v.halted() || schema == nil {
		return
	}
	if depth > contractValidateSchemaDepth {
		v.failAnomaly(field, "schema depth limit")
		return
	}
	if !v.spendStep(field) {
		return
	}
	if schema.Problem != "" {
		v.failAnomaly(field, schema.Problem)
		return
	}
	if len(schema.Unsupported) > 0 {
		v.failUnsupported(field, schema.Unsupported[0])
		return
	}
	if schema.Ref != nil && !v.validateRef(field, value, schema, depth) {
		return
	}
	v.validateTyped(field, value, schema, depth)
}

func (v *contractValidation) validateRef(field string, value any, schema *contractSchema, depth int) bool {
	if !v.spendRef(field) {
		return false
	}
	v.validateAt(field, value, schema.Ref, depth+1)
	return !v.halted()
}

func (v *contractValidation) validateTyped(field string, value any, schema *contractSchema, depth int) {
	if len(schema.Types) > 0 && !contractTypeMatches(value, schema) {
		v.record(field, "type", strings.Join(schema.Types, "|"))
		return
	}
	if !v.validateConst(field, value, schema) {
		return
	}
	if !v.validateNumber(field, value, schema) {
		return
	}
	if !v.validateString(field, value, schema) {
		return
	}
	if !v.validateArray(field, value, schema, depth) {
		return
	}
	if !v.validateObject(field, value, schema, depth) {
		return
	}
	v.validateCombinators(field, value, schema, depth)
}

func contractTypeMatches(value any, schema *contractSchema) bool {
	for _, name := range schema.Types {
		if name == "integer" && contractIntegerFormat(schema.Format) {
			if contractIsIntegral(value) {
				return true
			}
			continue
		}
		if contractIsType(value, name) {
			return true
		}
	}
	if value == nil && schema.Nullable {
		return true
	}
	return false
}

// contractIntegerFormat reports whether the schema's format enforces the
// integer range itself (int32 or int64), so type matching accepts any exact
// integer and the format check records the range violation.
func contractIntegerFormat(format string) bool {
	return format == "int32" || format == "int64"
}

func contractIsIntegral(value any) bool {
	switch v := value.(type) {
	case json.Number:
		return contractNumberIntegral(v)
	case int, int64:
		return true
	case float64:
		return contractFloatInteger(v)
	}
	return false
}

func contractIsType(value any, name string) bool {
	switch name {
	case "null":
		return value == nil
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "number":
		_, ok := contractNumericValue(value)
		return ok
	case "integer":
		return contractIsInteger(value)
	}
	return false
}

func (v *contractValidation) validateConst(field string, value any, schema *contractSchema) bool {
	if schema.HasEnum {
		for _, allowed := range schema.Enum {
			if contractEqual(value, allowed) {
				return v.validateConstOnly(field, value, schema)
			}
		}
		v.record(field, "enum", "")
		return false
	}
	return v.validateConstOnly(field, value, schema)
}

func (v *contractValidation) validateConstOnly(field string, value any, schema *contractSchema) bool {
	if schema.HasConst && !contractEqual(value, schema.Const) {
		v.record(field, "const", "")
		return false
	}
	return true
}

func (v *contractValidation) validateNumber(field string, value any, schema *contractSchema) bool {
	number, ok := contractNumericValue(value)
	if !ok {
		return true
	}
	if !v.validateBounds(field, number, schema) {
		return false
	}
	if schema.MultipleOf != nil && !contractMultiple(number, *schema.MultipleOf) {
		v.record(field, "multipleOf", "")
		return false
	}
	return v.validateNumberFormat(field, value, number, schema)
}

func (v *contractValidation) validateBounds(field string, number float64, schema *contractSchema) bool {
	if schema.Minimum != nil && !v.validateMinimum(field, number, schema) {
		return false
	}
	if schema.Maximum != nil && !v.validateMaximum(field, number, schema) {
		return false
	}
	if schema.ExclusiveMinimum != nil && number <= *schema.ExclusiveMinimum {
		v.record(field, "exclusiveMinimum", "")
		return false
	}
	if schema.ExclusiveMaximum != nil && number >= *schema.ExclusiveMaximum {
		v.record(field, "exclusiveMaximum", "")
		return false
	}
	return true
}

func (v *contractValidation) validateMinimum(field string, number float64, schema *contractSchema) bool {
	minimum := *schema.Minimum
	if number < minimum {
		v.record(field, "minimum", "")
		return false
	}
	if schema.MinimumExclusive && number == minimum {
		v.record(field, "exclusiveMinimum", "")
		return false
	}
	return true
}

func (v *contractValidation) validateMaximum(field string, number float64, schema *contractSchema) bool {
	maximum := *schema.Maximum
	if number > maximum {
		v.record(field, "maximum", "")
		return false
	}
	if schema.MaximumExclusive && number == maximum {
		v.record(field, "exclusiveMaximum", "")
		return false
	}
	return true
}

func contractMultiple(number, multiple float64) bool {
	quotient := number / multiple
	return math.Abs(quotient-math.Round(quotient)) <= 1e-9*math.Max(1, math.Abs(quotient))
}

func (v *contractValidation) validateNumberFormat(field string, value any, number float64, schema *contractSchema) bool {
	switch schema.Format {
	case "int32":
		if number < math.MinInt32 || number > math.MaxInt32 {
			v.record(field, "format", "int32")
			return false
		}
	case "int64":
		if !contractInt64Format(value) {
			v.record(field, "format", "int64")
			return false
		}
	}
	return true
}

func contractInt64Format(value any) bool {
	switch v := value.(type) {
	case json.Number:
		if _, e := v.Int64(); e == nil {
			return true
		}
		rational, ok := new(big.Rat).SetString(v.String())
		return ok && rational.IsInt() && rational.Num().IsInt64()
	case int64:
		return true
	}
	number, ok := contractNumericValue(value)
	if !ok {
		return true
	}
	return number >= -9223372036854775808 && number < 9223372036854775808
}

func (v *contractValidation) validateString(field string, value any, schema *contractSchema) bool {
	text, ok := value.(string)
	if !ok {
		return true
	}
	length := utf8.RuneCountInString(text)
	if schema.MinLength != nil && length < *schema.MinLength {
		v.record(field, "minLength", "")
		return false
	}
	if schema.MaxLength != nil && length > *schema.MaxLength {
		v.record(field, "maxLength", "")
		return false
	}
	if schema.Pattern != nil && !schema.Pattern.MatchString(text) {
		v.record(field, "pattern", "")
		return false
	}
	if schema.Format != "" && !contractFormatMatches(text, schema.Format) {
		v.record(field, "format", schema.Format)
		return false
	}
	return true
}

var (
	contractEmailPattern = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	contractUUIDPattern  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	contractHostPattern  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// contractFormatMatches applies the supported string formats; unknown formats
// are open per OpenAPI and impose no constraint.
func contractFormatMatches(text, format string) bool {
	check, ok := contractStringFormats[format]
	if !ok {
		return true
	}
	return check(text)
}

func contractDateTimeFormat(text string) bool {
	_, e := time.Parse(time.RFC3339Nano, text)
	return e == nil
}

func contractDateFormat(text string) bool {
	_, e := time.Parse("2006-01-02", text)
	return e == nil
}

func contractTimeFormat(text string) bool {
	if _, e := time.Parse("15:04:05Z07:00", text); e == nil {
		return true
	}
	_, e := time.Parse("15:04:05.999999999Z07:00", text)
	return e == nil
}

func contractEmailFormat(text string) bool {
	return len(text) <= 254 && contractEmailPattern.MatchString(text)
}

func contractUUIDFormat(text string) bool {
	return contractUUIDPattern.MatchString(text)
}

func contractIPv4Format(text string) bool {
	addr, e := netip.ParseAddr(text)
	return e == nil && addr.Is4()
}

func contractIPv6Format(text string) bool {
	addr, e := netip.ParseAddr(text)
	return e == nil && addr.Is6() && !addr.Is4In6()
}

func contractHostnameFormat(text string) bool {
	return len(text) <= 253 && contractHostPattern.MatchString(text)
}

func contractURIFormat(text string) bool {
	parsed, e := url.Parse(text)
	return e == nil && parsed.Scheme != ""
}

func contractByteFormat(text string) bool {
	if _, e := base64.StdEncoding.DecodeString(text); e == nil {
		return true
	}
	_, e := base64.RawStdEncoding.DecodeString(text)
	return e == nil
}

var contractStringFormats = map[string]func(string) bool{
	"date-time": contractDateTimeFormat,
	"date":      contractDateFormat,
	"time":      contractTimeFormat,
	"email":     contractEmailFormat,
	"uuid":      contractUUIDFormat,
	"ipv4":      contractIPv4Format,
	"ipv6":      contractIPv6Format,
	"hostname":  contractHostnameFormat,
	"uri":       contractURIFormat,
	"byte":      contractByteFormat,
}

func (v *contractValidation) validateArray(field string, value any, schema *contractSchema, depth int) bool {
	items, ok := value.([]any)
	if !ok {
		return true
	}
	if schema.MinItems != nil && len(items) < *schema.MinItems {
		v.record(field, "minItems", "")
		return false
	}
	if schema.MaxItems != nil && len(items) > *schema.MaxItems {
		v.record(field, "maxItems", "")
		return false
	}
	if schema.UniqueItems && !v.validateUniqueItems(field, items) {
		return false
	}
	return v.validateArrayItems(field, items, schema, depth)
}

func (v *contractValidation) validateUniqueItems(field string, items []any) bool {
	if len(items) > contractValidateListItems {
		v.failAnomaly(field, "uniqueItems item limit")
		return false
	}
	for i := 0; i < len(items); i++ {
		for j := i + 1; j < len(items); j++ {
			if contractEqual(items[i], items[j]) {
				v.record(field, "uniqueItems", "")
				return false
			}
		}
	}
	return true
}

func (v *contractValidation) validateArrayItems(field string, items []any, schema *contractSchema, depth int) bool {
	for i, item := range items {
		if v.halted() {
			return false
		}
		itemField := field + "[" + strconv.Itoa(i) + "]"
		if i < len(schema.PrefixItems) {
			v.validateAt(itemField, item, schema.PrefixItems[i], depth+1)
			continue
		}
		if schema.ItemsFalse {
			v.record(itemField, "items", "")
			return false
		}
		if schema.Items != nil {
			v.validateAt(itemField, item, schema.Items, depth+1)
		}
	}
	return !v.halted()
}

func (v *contractValidation) validateObject(field string, value any, schema *contractSchema, depth int) bool {
	object, ok := value.(map[string]any)
	if !ok {
		return true
	}
	if schema.MinProperties != nil && len(object) < *schema.MinProperties {
		v.record(field, "minProperties", "")
		return false
	}
	if schema.MaxProperties != nil && len(object) > *schema.MaxProperties {
		v.record(field, "maxProperties", "")
		return false
	}
	if !v.validateRequired(field, object, schema) {
		return false
	}
	return v.validateProperties(field, object, schema, depth)
}

func (v *contractValidation) validateRequired(field string, object map[string]any, schema *contractSchema) bool {
	missing := false
	for _, name := range schema.Required {
		if _, ok := object[name]; !ok {
			v.record(contractField(field, name), "required", "")
			missing = true
		}
	}
	return !missing
}

func (v *contractValidation) validateProperties(field string, object map[string]any, schema *contractSchema, depth int) bool {
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if v.halted() {
			return false
		}
		value := object[key]
		child := contractField(field, key)
		if property, ok := schema.Properties[key]; ok {
			v.validateAt(child, value, property, depth+1)
			continue
		}
		if schema.AdditionalFalse {
			v.record(child, "additionalProperties", "")
			return false
		}
		if schema.Additional != nil {
			v.validateAt(child, value, schema.Additional, depth+1)
		}
	}
	return !v.halted()
}

func (v *contractValidation) validateCombinators(field string, value any, schema *contractSchema, depth int) {
	for _, branch := range schema.AllOf {
		v.validateAt(field, value, branch, depth+1)
		if v.halted() {
			return
		}
	}
	if len(schema.AnyOf) > 0 && !v.anyBranchMatches(field, value, schema.AnyOf, depth) {
		v.record(field, "anyOf", "")
		return
	}
	if len(schema.OneOf) > 0 && !v.oneBranchMatches(field, value, schema.OneOf, depth) {
		v.record(field, "oneOf", "")
		return
	}
	if schema.Not != nil && v.branchMatches(field, value, schema.Not, depth) {
		v.record(field, "not", "")
	}
}

func (v *contractValidation) anyBranchMatches(field string, value any, branches []*contractSchema, depth int) bool {
	for _, branch := range branches {
		if v.branchMatches(field, value, branch, depth) {
			return true
		}
		if v.halted() {
			return false
		}
	}
	return false
}

func (v *contractValidation) oneBranchMatches(field string, value any, branches []*contractSchema, depth int) bool {
	matches := 0
	for _, branch := range branches {
		if v.branchMatches(field, value, branch, depth) {
			matches++
		}
		if v.halted() {
			return false
		}
	}
	return matches == 1
}

// branchMatches evaluates one combinator branch in an isolated violation list
// while sharing the request's step and reference budget.
func (v *contractValidation) branchMatches(field string, value any, branch *contractSchema, depth int) bool {
	probe := &contractValidation{endpoint: v.endpoint, root: v.primary(), budget: v.budget}
	probe.validateAt(field, value, branch, depth+1)
	return !probe.halted() && len(probe.violations) == 0
}

func contractNumericValue(value any) (float64, bool) {
	switch v := value.(type) {
	case json.Number:
		number, e := v.Float64()
		return number, e == nil
	case float64:
		return v, !math.IsNaN(v) && !math.IsInf(v, 0)
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	}
	return 0, false
}

func contractIsInteger(value any) bool {
	switch v := value.(type) {
	case json.Number:
		return contractNumberInteger(v)
	case int, int64:
		return true
	case float64:
		return contractFloatInteger(v)
	}
	return false
}

func contractNumberInteger(number json.Number) bool {
	if _, e := number.Int64(); e == nil {
		return true
	}
	value, ok := new(big.Rat).SetString(number.String())
	if !ok || !value.IsInt() {
		return false
	}
	return value.Num().IsInt64()
}

func contractNumberIntegral(number json.Number) bool {
	if _, e := number.Int64(); e == nil {
		return true
	}
	value, ok := new(big.Rat).SetString(number.String())
	return ok && value.IsInt()
}

func contractFloatInteger(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value == math.Trunc(value)
}

func contractEqual(left, right any) bool {
	switch value := left.(type) {
	case []any:
		other, ok := right.([]any)
		return ok && contractEqualLists(value, other)
	case map[string]any:
		other, ok := right.(map[string]any)
		return ok && contractEqualMaps(value, other)
	default:
		return contractScalarEqual(left, right)
	}
}

func contractScalarEqual(left, right any) bool {
	if leftNumber, ok := contractNumericValue(left); ok {
		rightNumber, rightOK := contractNumericValue(right)
		return rightOK && leftNumber == rightNumber
	}
	if left == nil {
		return right == nil
	}
	return reflect.DeepEqual(left, right)
}

func contractEqualLists(left, right []any) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if !contractEqual(left[i], right[i]) {
			return false
		}
	}
	return true
}

func contractEqualMaps(left, right map[string]any) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		other, ok := right[key]
		if !ok || !contractEqual(value, other) {
			return false
		}
	}
	return true
}

func contractField(parent, key string) string {
	return parent + "." + contractCleanText(key, contractValidateFieldBytes)
}

// contractCleanText bounds stored strings and removes NUL and control bytes:
// PostgreSQL jsonb rejects NUL, and request-derived field keys can carry any
// bytes.
func contractCleanText(text string, limit int) string {
	var out []byte
	for _, r := range text {
		if r == 0 || r < 0x20 || r == 0x7f {
			r = '?'
		}
		if len(out)+utf8.RuneLen(r) > limit {
			break
		}
		out = utf8.AppendRune(out, r)
	}
	return string(out)
}
