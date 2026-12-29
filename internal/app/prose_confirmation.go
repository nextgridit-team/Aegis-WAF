package app

import (
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	libinjection "github.com/corazawaf/libinjection-go"
)

// Prose confirmation (issue #148). CRS's SQLi (942) and XSS (941) regex rules
// score keywords such as "union ... select" or "javascript:" even in ordinary
// sentences, and one critical hit blocks at the default threshold. With prose
// confirmation on, CRS still scores and logs every hit, but the blocking
// decision (rule 949110) is taken here: the weight of a regex-only SQLi/XSS
// hit is not counted when every value it matched is plain prose — words and
// numbers separated by spaces and sentence punctuation, with no quote,
// operator, bracket or markup — and libinjection finds neither SQLi nor XSS in
// it. Request arguments and the element content of parsed XML documents
// (issue #165) qualify; XML attribute values never do. libinjection's own
// rules (941100, 941101, 942100) and every other family (RCE, LFI,
// protocol, ...) always count, except 921130 on text that mentions an HTTP
// version (issue #314, version_confirmation.go) and 932120 on text that
// mentions PowerShell (issue #325, command_confirmation.go), and the command
// rules on ordinary sentences (sentence_confirmation.go).
// The detection pack's 600020 does not count on text that quotes the headers
// of a mail (issue #355, mail_confirmation.go), and its 600010 not on text whose
// parentheses only look like an LDAP filter (issue #415, filter_lookalikes.go).
// 932130, 932280 and 933180 do not count on formulas in LaTeX notation (issue
// #434, math_notation.go).
//
// The same threshold application also removes the weight of the field
// declaration waiver set (issues #192, #230) on arguments the operator
// declared with a content type: rich-text keeps the original 941100, 941160,
// 932235 and 932370 set; markdown adds the CRS 930 and 932 command/file
// families; shell and code cover the same CRS 930 and 932 command/file families;
// and sql covers the 942 family. A content type never waives a rule outside
// its fixed mapping, and undeclared fields count as before. Markup
// confirmation (issue #231, markup_confirmation.go) removes HTML-tag weight
// on inert markup. XML document confirmation (issue #664, xml_document.go)
// removes HTML-shape weight from a request argument that is one complete,
// well-formed XML document and inspects its element text and attribute values
// on their own. 930120 does not count on text that mentions a file (issue
// #371, file_mentions.go), and 932280 not on the counts of regular
// expressions (issue #397, regex_counts.go). 600010 and the Unix command rules
// 932230, 932235 and 932250 do not count on a directory distinguished name or
// configurable filter (issue #570, directory_settings.go). 942100, 942151 and 933160 do not
// count on calculations (issue #432, calculation_confirmation.go), 942100
// not on a percentage in front of a bracket (issue #483,
// percentage_confirmation.go), and 942100 and 942151 not on ordinary function
// calls in automation expressions (issue #484, function_call_confirmation.go).
// 942151 does not count on a well-known-text geometry literal (issue #485,
// geometry_confirmation.go). No SQLi rule of the family is left out on a
// statement behind a number unless no verb at a place the rule matches can
// begin a statement (issue #518, statement_waiver.go). 600010 and 932130 do
// not count on route path patterns in configuration fields (issue #499,
// route_path_confirmation.go). 932260 does not count on a plain URL path
// whose segment names a Unix command (issue #701,
// path_command_confirmation.go). 932235 does not count on restaurant menu
// allergen legends whose whole field is a menu document (issue #568,
// menu_legends.go). 944130 does not count on a Java exception report in a
// request argument or a form or text request body (issue #492,
// java_exceptions.go). 941170 does not count on a theme custom CSS stylesheet
// with a font or theme import (issue #569, css_stylesheet.go).

// proseBlockingRule is CRS's inbound anomaly evaluation; it runs as "pass" and
// Aegis applies the threshold after removing unconfirmed prose weight.
const proseBlockingRule = 949110

// outboundBlockingRule is CRS's outbound anomaly evaluation; like the inbound
// evaluation it cannot disrupt on the shared DetectionOnly engines, and the
// response paths apply the outbound threshold themselves.
const outboundBlockingRule = 959100

// proseMaxBytes bounds the values considered prose; longer values always count.
const proseMaxBytes = 4096

var proseValue = regexp.MustCompile(`^[\p{L}\p{N}]+(?:[ ,.!?:]+[\p{L}\p{N}]+)+[.!?]?$`)

var proseSeverityWeight = map[string]int{"critical": 5, "error": 4, "warning": 3, "notice": 2}

// proseConfirmable reports whether a rule is a regex-only SQLi or XSS rule.
func proseConfirmable(id int) bool {
	switch {
	case id == 941100 || id == 941101 || id == 942100:
		return false
	case id >= 941000 && id < 942000, id >= 942000 && id < 943000:
		return true
	}
	return false
}

// isProse reports whether a value is plain prose that libinjection does not
// classify as SQLi or XSS.
func isProse(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > proseMaxBytes || !proseValue.MatchString(value) {
		return false
	}
	if sqli, _ := libinjection.IsSQLi(value); sqli {
		return false
	}
	return !libinjection.IsXSS(value)
}

// isElementProse reports whether joined element text is plain prose. A DOM
// reader joins text runs with the line breaks and indentation the document
// carries, so white space separates words there like a single space does.
func isElementProse(value string) bool {
	if len(value) > proseMaxBytes {
		return false
	}
	return isProse(strings.Join(strings.Fields(value), " "))
}

// isDecodedProse reports whether a value that still carries percent or plus
// encoding (a multipart part, or a JSON string from a client that encoded the
// text) is plain prose after exactly one decoding. Query and urlencoded form
// values arrive decoded, but these do not, while CRS's urlDecodeUni
// transformation decodes them before its regex rules match the words. One
// decoding only: a value that still contains "%" afterwards (double encoding)
// or does not decode cleanly is not prose. isProse then applies the same
// shape, size and libinjection checks to the decoded text. The raw value is
// bounded by the same limit as prose itself.
func isDecodedProse(value string) bool {
	if len(value) > proseMaxBytes || !strings.ContainsAny(value, "%+") {
		return false
	}
	decoded, err := url.QueryUnescape(value)
	if err != nil || strings.Contains(decoded, "%") {
		return false
	}
	return isProse(decoded)
}

// allProse reports whether there is at least one value and every value is
// prose, raw or (with modes.decoded) after one percent-decoding (issue #217).
func allProse(values []string, modes waiverModes) bool {
	if len(values) == 0 {
		return false
	}
	for _, value := range values {
		if !isProse(value) && (!modes.decoded || !isDecodedProse(value)) {
			return false
		}
	}
	return true
}

// xmlMatchVariable reports the variable names a parsed XML match can carry.
// Coraza reports a match through XML as "XML" since v3.8.2 (GHSA-27h8-q3p9-wx4g),
// where it used the REQUEST_XML collection's name; a rule that targets
// REQUEST_XML directly still reports that name, so both are recognised.
func xmlMatchVariable(name string) bool {
	return name == "XML" || name == "REQUEST_XML"
}

// proseArgument reports whether a matched variable is a request argument whose
// raw values (before CRS transformations) are all prose (or, with
// modes.decoded, prose after one percent-decoding), or an XML element
// content match (issue #165: parsed documents carry prose too, and the same
// regex-only SQLi/XSS families score it). XML content values share one
// collection key, so the waiver is per matched value; a document whose other
// elements are not prose keeps their weight. Attribute values are never
// waived.
func proseArgument(state plugintypes.TransactionState, data types.MatchData, modes waiverModes) bool {
	name := data.Variable().Name()
	if xmlMatchVariable(name) {
		// Element content only: the matched value itself must be plain
		// prose. isProse includes the libinjection checks, so a
		// transformation that happens to reveal prose-looking text from a
		// SQLi or XSS payload still counts.
		return data.Key() == "/*" && isElementProse(data.Value())
	}
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return false
	}
	keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
	if !ok {
		return false
	}
	return allProse(literalArgumentValues(keyed, data.Key()), modes)
}

// waiverModes is the set of waiver families the operator enabled: prose
// confirmation (#156), GraphQL confirmation (#166), inert-markup confirmation
// (#231), upload-name confirmation (#252), image confirmation (#296), OData
// confirmation (#297), domain confirmation (#319) and operator-declared
// rich-text fields (#192).
type waiverModes struct {
	prose bool
	// unixCommands are the patterns of 932230, 932235, 932250 and 932340, for
	// sentence confirmation (#334, #500, #600); nil without prose confirmation.
	unixCommands map[int]*regexp.Regexp
	// mailHeaders is the pattern of 600020, for mail confirmation (#355); nil
	// without prose confirmation or without the detection pack.
	mailHeaders *regexp.Regexp
	// decoded: prose confirmation also accepts values that are prose once
	// percent-decoded (#217); only with prose.
	decoded bool
	// structured: also lists and Boolean searches (#232); only with prose.
	structured bool
	// graphql: the grammar-weight waiver of GraphQL confirmation (#166),
	// on the setting alone.
	graphql bool
	// graphqlLiterals: the GraphQL documents are read for the literal pass
	// whatever the graphql_confirmation setting decided about the waiver,
	// because a document's escapes are decoded by no other pass; the read
	// runs whenever the runtime carries the inbound blocking evaluation
	// the literal pass hangs from.
	graphqlLiterals bool
	// body is the request body as inspected, for the operator check (#276).
	body []byte
	// files is the rule set in use, for the list of 930120 (#371).
	files signatureFS
	// declarations carries the application's field declarations for this
	// request, per placement and content type (#301, #230); empty when the
	// policy does not honour declarations.
	declarations declarationWaivers
	markup       bool
	// xmlDocuments: a request argument that is one complete, well-formed XML
	// document (issue #664).
	xmlDocuments bool
	// xmlDocumentLiterals: the confirmed XML documents are read for the
	// literal pass whatever the xml_document_confirmation setting decided
	// about the waiver, because a document's element text is decoded by
	// no other pass; the read runs whenever the runtime carries the
	// inbound blocking evaluation the literal pass hangs from.
	xmlDocumentLiterals bool
	uploads             bool
	images              bool
	// templates: the ${name} text waiver (#305).
	templates bool
	// odata bounds the literals of OData confirmation; 0 is off.
	odata int
	// domains: 920440 on paths that end in a domain name or e-mail address.
	domains bool
	// windowsCommands holds the patterns of the rules for Windows commands by
	// rule id (#364); nil without prose confirmation.
	windowsCommands map[int]*regexp.Regexp
	// jsonSQL is the stored rule 942550 expression for placeholder
	// confirmation; nil falls back to the bundled expression.
	jsonSQL *regexp.Regexp
}

// waiverOutcome carries the decision's evidence: the rule ids whose weight
// was not counted, per family, and the parsed GraphQL documents for the
// literal pass.
type waiverOutcome struct {
	waived             []int
	searchWaived       []int
	graphqlWaived      []int
	richTextWaived     []int
	declarationWaivers []declarationWaiver
	markupWaived       []int
	xmlDocumentWaived  []int
	xmlDocumentValues  []decodeCandidate
	uploadNames        []string
	imageWaived        []int
	quotedWaived       []int // part of prose confirmation (#308)
	templateWaived     []int
	odataWaived        []int
	domainWaived       []int
	odataStrings       []decodeCandidate
	documents          map[string]*graphqlDocument
}

// waiverFamily remembers which rule ids of one family had weight removed.
type waiverFamily struct {
	ids  []int
	seen map[int]bool
}

// add records that the rule had one value's weight removed.
func (f *waiverFamily) add(id int) {
	if !f.seen[id] {
		f.seen[id] = true
		f.ids = append(f.ids, id)
	}
}

// proseVerdict identifies one check of prose confirmation: the argument, and
// the rule it was checked for, or 0 for the SQL and XSS rules.
type proseVerdict struct {
	rule      int
	name, key string
}

// waiverContext walks the matched rules and removes the weight of the
// values a waiver family claims. CRS adds a rule's weight once per matched
// value, so the weight is removed per waived value; any other value of the
// same rule still counts.
type waiverContext struct {
	proseVerdicts map[proseVerdict]bool

	modes     waiverModes
	documents map[string]*graphqlDocument
	removed   int
	prose     waiverFamily
	graphql   waiverFamily
	richText  waiverFamily
	// declarationRules maps each declaration that waived a match to the rule
	// ids it claimed, so the evidence names the declaration.
	declarationRules map[declarationKey]*waiverFamily
	search           waiverFamily
	// structured is the per-argument memo of structured_text.go.
	structured structuredArguments
	// percentages is the per-argument memo of percentage_confirmation.go.
	percentages percentageArguments
	// stylesheets is the per-argument memo of css_stylesheet.go.
	stylesheets stylesheetArguments
	// expressions is the per-argument memo of function_call_confirmation.go.
	expressions expressionArguments
	markup      waiverFamily
	arguments   markupArguments
	// xmlDocuments: the confirmed XML documents of the request (issue
	// #664), read for the literal pass whatever the setting decided about
	// the waiver.
	xmlDocument  waiverFamily
	xmlDocuments map[string]*xmlDocument
	operators    operatorVariables
	uploads      uploadNames
	quoted       waiverFamily
	// quotedArgs is the per-argument memo of placeholder_confirmation.go.
	quotedArgs placeholderArguments
	sentences  sentenceArguments
	// javaExceptions is the per-argument memo of java_exceptions.go.
	javaExceptions javaArguments
	image          waiverFamily
	images         imageArguments
	// template: the ${name} text waiver's rule ids (#305).
	template   waiverFamily
	templates  templateArguments
	odata      odataArguments
	odataRules waiverFamily
	domain     waiverFamily
}

// proseClaims reports whether prose confirmation claims a match of the rule.
// A repeated parameter has one match per value, so the verdict on an argument
// is remembered instead of checking all its values again for every match.
func (w *waiverContext) proseClaims(state plugintypes.TransactionState, id int, data types.MatchData) bool {
	check := func() bool { return proseArgument(state, data, w.modes) }
	switch {
	case directorySettingRule(id) && directorySetting(state, data):
		return true
	case w.calculationArgument(state, id, data):
		return true
	case w.geometryArgument(state, id, data):
		return true
	case w.expressionArgument(state, id, data):
		return true
	case id == sqlDetectorRule && w.percentages.confirmed(state, data):
		return true
	case (id == filterRule || id == shellExpressionRule) && onlyRoutePathPatterns(argumentValues(state, data)):
		return true
	case id == pathCommandRule && pathCommandConfirmed(state, data):
		return true
	case id == shellExpressionRule && w.modes.unixCommands[unixCommandRule] != nil:
		commands := w.modes.unixCommands[unixCommandRule]
		check = func() bool {
			values := argumentValues(state, data)
			return onlyTagParenthesesFiles(commands, w.modes.files, values) || onlyMathNotation(id, values)
		}
	case id == phpVariableCallRule:
		check = func() bool { return onlyMathNotation(id, argumentValues(state, data)) }
	case id == splittingRule:
		check = func() bool { return onlyMentionsVersion(argumentValues(state, data)) }
	case id == fileNameRule:
		check = func() bool { return onlyMentionsFiles(listedFileNames(w.modes.files), argumentValues(state, data)) }
	case id == braceRule:
		check = func() bool {
			values := argumentValues(state, data)
			return onlyRegexCounts(values) || onlyMathNotation(id, values)
		}
	case id == powershellRule:
		check = func() bool { return onlyMentionsCommands(argumentValues(state, data)) }
	case id == mailHeaderRule && w.modes.mailHeaders != nil:
		check = func() bool { return onlyQuotesMail(w.modes.mailHeaders, argumentValues(state, data)) }
	case id == filterRule:
		check = func() bool { return onlyFilterLookalikes(argumentValues(state, data)) }
	case id == cssImportRule && w.cssStylesheetClaimed(state, data):
		return true
	case !proseConfirmable(id):
		return false
	case xmlMatchVariable(data.Variable().Name()):
		// XML values share one key and are judged one by one.
		return check()
	case (id == conditionalRule || id == sqlFunctionRule) && w.formulaArgument(state, data):
		return true
	}
	argument := proseVerdict{name: data.Variable().Name(), key: data.Key()}
	if !proseConfirmable(id) {
		argument.rule = id
	}
	verdict, known := w.proseVerdicts[argument]
	if !known {
		verdict = check()
		w.proseVerdicts[argument] = verdict
	}
	return verdict
}

// declarationKey identifies one waiving declaration in the request evidence.
// It carries the four placement fields only: the import host list belongs to
// theme-css declarations, which waive no rule through the fixed mapping, so
// every declaration that can appear here is identified exactly.
type declarationKey struct {
	pathPrefix, location, fieldName, contentType string
}

// key returns the evidence identity of one declaration.
func (d fieldDeclaration) key() declarationKey {
	return declarationKey{pathPrefix: d.PathPrefix, location: d.Location, fieldName: d.FieldName, contentType: d.ContentType}
}

// less orders two declaration keys by every field.
func (k declarationKey) less(o declarationKey) bool {
	if k.pathPrefix != o.pathPrefix {
		return k.pathPrefix < o.pathPrefix
	}
	if k.location != o.location {
		return k.location < o.location
	}
	if k.fieldName != o.fieldName {
		return k.fieldName < o.fieldName
	}
	return k.contentType < o.contentType
}

// waiveDeclaration removes the weight of one matched value when an operator
// field declaration claims it under its content type's fixed rule mapping,
// and records the declaration and rule for the evidence.
func (w *waiverContext) waiveDeclaration(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if w.modes.declarations.empty() {
		return false
	}
	declaration, ok := declarationArgument(state, w.modes.declarations, id, data)
	if !ok {
		return false
	}
	w.removed += weight
	if declaration.ContentType == "rich-text" {
		w.richText.add(id)
	}
	if w.declarationRules == nil {
		w.declarationRules = map[declarationKey]*waiverFamily{}
	}
	family := w.declarationRules[declaration.key()]
	if family == nil {
		family = &waiverFamily{seen: map[int]bool{}}
		w.declarationRules[declaration.key()] = family
	}
	family.add(id)
	return true
}

// declarationWaiverEvidence orders the declarations that waived matches for
// the access-log evidence, with each declaration's waived rule ids sorted.
func declarationWaiverEvidence(rules map[declarationKey]*waiverFamily) []declarationWaiver {
	if len(rules) == 0 {
		return nil
	}
	ordered := make([]declarationKey, 0, len(rules))
	for key := range rules {
		ordered = append(ordered, key)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].less(ordered[j]) })
	out := make([]declarationWaiver, 0, len(ordered))
	for _, key := range ordered {
		ids := append([]int(nil), rules[key].ids...)
		sort.Ints(ids)
		out = append(out, declarationWaiver{
			PathPrefix:    key.pathPrefix,
			Location:      key.location,
			FieldName:     key.fieldName,
			ContentType:   key.contentType,
			WaivedRuleIDs: ids,
		})
	}
	return out
}

// waiveData removes the weight of one matched value under the first family
// that claims it. The families are mutually exclusive per value, matching
// the single-pass decision they replaced: a data point waived by one
// family's condition is not counted again for another.
func (w *waiverContext) waiveData(state plugintypes.TransactionState, id int, data types.MatchData, weight int) {
	switch {
	case w.modes.graphql && graphqlArgument(w.documents, data) && w.graphqlWaives(id):
		w.removed += weight
		w.graphql.add(id)
	case w.modes.prose && w.proseClaims(state, id, data):
		w.removed += weight
		w.prose.add(id)
	default:
		w.waiveStructured(state, id, data, weight)
	}
}

// scan walks every matched rule and waives the weight of the values the
// enabled families claim. A field the operator declared with a content type is
// asked first, so a declared field keeps its content type's waiver whatever
// the other exceptions would decide; then statementWaivable (#518) decides
// whether any other exception may leave out the weight of a value that holds
// a statement behind a number; then the remaining families as before.
func (w *waiverContext) scan(tx types.Transaction, state plugintypes.TransactionState) {
	for _, match := range tx.MatchedRules() {
		weight := proseSeverityWeight[strings.ToLower(match.Rule().Severity().String())]
		if weight == 0 {
			continue
		}
		id := match.Rule().ID()
		for _, data := range match.MatchedDatas() {
			w.waiveMatch(state, id, data, weight)
		}
	}
}

// waiveMatch removes the weight of one matched value under the first family
// that claims it, reporting whether any family did. A declaration is asked
// first, so a declared field keeps its content type's waiver whatever the
// other exceptions would decide; then statementWaivable (#518) decides whether
// any other exception may leave out the weight of a value that holds a
// statement behind a number; then the remaining families as before.
func (w *waiverContext) waiveMatch(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if w.waiveDeclaration(state, id, data, weight) {
		return true
	}
	if !w.statementWaivable(state, id, data) {
		return false
	}
	if w.waiveOtherFamilies(state, id, data, weight) {
		return true
	}
	before := w.removed
	w.waiveData(state, id, data, weight)
	return w.removed != before
}

// waiveOtherFamilies asks the value-level confirmation families in order.
func (w *waiverContext) waiveOtherFamilies(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if w.waiveDomain(state, id, data, weight) || w.waiveImage(state, id, data, weight) || w.waiveOData(state, id, data, weight) || w.waiveMarkup(state, id, data, weight) || w.waiveXMLDocument(state, id, data, weight) {
		return true
	}
	if w.waiveUploadName(state, id, data, weight) || w.waivePlaceholder(state, id, data, weight) || w.waiveTemplate(state, id, data, weight) {
		return true
	}
	return w.waiveSentence(state, id, data, weight) || w.waiveJavaException(state, id, data, weight)
}

// newWaiverContext builds the per-decision confirmation state with empty
// memos and family evidence.
func newWaiverContext(modes waiverModes) waiverContext {
	return waiverContext{
		proseVerdicts:  map[proseVerdict]bool{},
		modes:          modes,
		prose:          waiverFamily{seen: map[int]bool{}},
		graphql:        waiverFamily{seen: map[int]bool{}},
		richText:       waiverFamily{seen: map[int]bool{}},
		search:         waiverFamily{seen: map[int]bool{}},
		structured:     structuredArguments{},
		percentages:    percentageArguments{},
		stylesheets:    stylesheetArguments{},
		expressions:    expressionArguments{},
		quoted:         waiverFamily{seen: map[int]bool{}},
		quotedArgs:     placeholderArguments{},
		sentences:      sentenceArguments{},
		javaExceptions: javaArguments{},
		arguments:      markupArguments{},
		markup:         waiverFamily{seen: map[int]bool{}},
		xmlDocument:    waiverFamily{seen: map[int]bool{}},
		image:          waiverFamily{seen: map[int]bool{}},
		images:         imageArguments{},
		odata:          odataArguments{limit: modes.odata, verdicts: map[string]bool{}},
		odataRules:     waiverFamily{seen: map[int]bool{}},
		domain:         waiverFamily{seen: map[int]bool{}},
		template:       waiverFamily{seen: map[int]bool{}},
		templates:      templateArguments{},
	}
}

// inboundAnomalyScore reads CRS's inbound anomaly score from the transaction
// state when the engine exposes it. The live threshold decision and the
// explanation both report this one value.
func inboundAnomalyScore(tx types.Transaction) (int, bool) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return 0, false
	}
	score, e := strconv.Atoi(strings.Join(state.Variables().TX().Get("blocking_inbound_anomaly_score"), ""))
	if e != nil {
		return 0, false
	}
	return score, true
}

// proseDecision applies the anomaly threshold with unconfirmed weight
// removed: prose weight and 942550 weight on quoted placeholders (issue #308)
// when prose confirmation is set, grammar weight on
// the arguments that parse as GraphQL documents when GraphQL confirmation
// is set (issue #166; the documents are read for every request the literal
// pass runs on, whatever the setting decided about the waiver, and
// returned for that pass, which inspects the literals of every document
// with or without a waiver), HTML-tag
// weight on inert markup when markup
// confirmation is set (issue #231), the HTML-shape rules' weight on
// arguments that are one confirmed XML document when XML document
// confirmation is set (issue #664; the documents are read for every
// request the literal pass runs on, whatever the setting decided about
// the waiver, and returned for that pass, which inspects the element
// text and attribute values of every document with or without a waiver),
// 920120 weight on ordinary upload file
// names (issue #252; returned for the detectors), the attack rules' weight on
// image data URLs (issue #296), SQL weight on OData query options (issue #297;
// their strings are returned for the detectors), 920440 weight on paths that end
// in a domain name (issue #319), and the field declaration waiver set's
// weight on arguments declared with a content type (issues #192, #230).
// evaluated reports that CRS found the threshold reached (949110 matched);
// block reports that it is still reached; the outcome lists the rule ids
// whose weight was not counted. Anything it cannot read fails closed
// (block).
func proseDecision(tx types.Transaction, threshold int, modes waiverModes) (evaluated, block bool, outcome waiverOutcome) {
	// The GraphQL documents are read before the decision's early returns:
	// their literals are inspected on their own (#863), whether or not the
	// threshold was reached and weight waived, so the parse happens exactly
	// once per request, here.
	var confirmed map[string]*graphqlDocument
	if modes.graphqlLiterals {
		outcome.documents, confirmed = graphqlArguments(tx)
	}
	// The XML documents are read before the decision's early returns as
	// well: their element text is inspected on its own (#952), whether or
	// not the threshold was reached and weight waived, so the parse happens
	// exactly once per request, here.
	var confirmedDocuments map[string]*xmlDocument
	if modes.xmlDocumentLiterals {
		confirmedDocuments = xmlDocumentArguments(tx)
		outcome.xmlDocumentValues = xmlDocumentCandidates(confirmedDocuments)
	}
	for _, match := range tx.MatchedRules() {
		if match.Rule().ID() == proseBlockingRule {
			evaluated = true
		}
	}
	if !evaluated {
		return false, false, outcome
	}
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return true, true, outcome
	}
	score, ok := inboundAnomalyScore(tx)
	if !ok {
		return true, true, outcome
	}
	ctx := waiverContext{
		proseVerdicts: map[proseVerdict]bool{},

		modes:          modes,
		prose:          waiverFamily{seen: map[int]bool{}},
		graphql:        waiverFamily{seen: map[int]bool{}},
		richText:       waiverFamily{seen: map[int]bool{}},
		search:         waiverFamily{seen: map[int]bool{}},
		structured:     structuredArguments{},
		percentages:    percentageArguments{},
		stylesheets:    stylesheetArguments{},
		expressions:    expressionArguments{},
		quoted:         waiverFamily{seen: map[int]bool{}},
		quotedArgs:     placeholderArguments{},
		sentences:      sentenceArguments{},
		javaExceptions: javaArguments{},
		arguments:      markupArguments{},
		markup:         waiverFamily{seen: map[int]bool{}},
		xmlDocument:    waiverFamily{seen: map[int]bool{}},
		image:          waiverFamily{seen: map[int]bool{}},
		images:         imageArguments{},
		odata:          odataArguments{limit: modes.odata, verdicts: map[string]bool{}},
		odataRules:     waiverFamily{seen: map[int]bool{}},
		domain:         waiverFamily{seen: map[int]bool{}},
		template:       waiverFamily{seen: map[int]bool{}},
		templates:      templateArguments{},
	}
	if modes.graphqlLiterals {
		ctx.documents = confirmed
	}
	if modes.xmlDocumentLiterals {
		ctx.xmlDocuments = confirmedDocuments
	}
	ctx.scan(tx, state)
	sort.Ints(ctx.prose.ids)
	sort.Ints(ctx.search.ids)
	sort.Ints(ctx.graphql.ids)
	sort.Ints(ctx.richText.ids)
	sort.Ints(ctx.markup.ids)
	sort.Ints(ctx.xmlDocument.ids)
	sort.Ints(ctx.image.ids)
	sort.Ints(ctx.odataRules.ids)
	sort.Ints(ctx.template.ids)
	return true, score-ctx.removed >= threshold, waiverOutcome{
		waived:             ctx.prose.ids,
		searchWaived:       ctx.search.ids,
		graphqlWaived:      ctx.graphql.ids,
		richTextWaived:     ctx.richText.ids,
		declarationWaivers: declarationWaiverEvidence(ctx.declarationRules),
		markupWaived:       ctx.markup.ids,
		xmlDocumentWaived:  ctx.xmlDocument.ids,
		xmlDocumentValues:  outcome.xmlDocumentValues,
		uploadNames:        ctx.uploads.confirmed,
		quotedWaived:       ctx.quoted.ids,
		templateWaived:     ctx.template.ids,
		imageWaived:        ctx.image.ids,
		odataWaived:        ctx.odataRules.ids,
		domainWaived:       ctx.domain.ids,
		odataStrings:       ctx.odata.literals,
		documents:          outcome.documents,
	}
}

// prose confirmation options: the switch, decoded values and structured text (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeProseOptions(o *managedSignatureOptions) error {
	if o.ProseConfirmation == "" {
		o.ProseConfirmation = "on"
	}
	if o.ProseConfirmation != "on" && o.ProseConfirmation != "off" {
		return refused("prose confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.prose_confirmation", Received: o.ProseConfirmation, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	if o.ProseDecoded == "" {
		o.ProseDecoded = "on"
	}
	if o.ProseDecoded != "on" && o.ProseDecoded != "off" {
		return refused("prose confirmation of decoded values must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.prose_confirmation_decoded", Received: o.ProseDecoded, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	v, e := normalizeStructuredText(o.ProseStructured)
	if e != nil {
		return e
	}
	o.ProseStructured = v
	return nil
}

func init() { registerOptionNormaliser(normalizeProseOptions) }
