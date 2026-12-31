package app

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Decode-and-inspect layer (issue #147). CRS does not decode Base64, so an
// injection wrapped in Base64 reaches the application uninspected. After the
// normal signature pass, request values that decode from Base64 into text are
// run through a second engine that holds only the CRS attack
// detectors (LFI, RFI, RCE, PHP, generic, XSS, SQLi, Java) with the policy's
// paranoia, threshold and exclusions. Every bound below is explicit; a request
// that exceeds one is recorded as inspection "decode_limit" and, in block mode,
// rejected instead of being forwarded partly inspected.
const (
	decodeMinLength     = 8         // shortest encoded value considered
	decodeMaxValueBytes = 64 << 10  // longest encoded value decoded in full
	decodeMaxTotalBytes = 256 << 10 // decoded text inspected per request
	decodeMaxValues     = 512       // decoded values inspected per request
	decodeMaxDepth      = 2         // nested Base64 layers unwrapped
	decodeProbeBytes    = 4096      // prefix probed on an over-long value
	decodeMaxEvidence   = 16        // decoded fields named in evidence
)

// decodeDetectorFiles are the CRS families run on decoded values. Protocol,
// method, scanner and multipart families describe the HTTP envelope, which a
// decoded value does not have.
var decodeDetectorFiles = []string{
	"@owasp_crs/REQUEST-901-*.conf", "@owasp_crs/REQUEST-905-*.conf",
	"@owasp_crs/REQUEST-930-*.conf", "@owasp_crs/REQUEST-931-*.conf", "@owasp_crs/REQUEST-932-*.conf",
	"@owasp_crs/REQUEST-933-*.conf", "@owasp_crs/REQUEST-934-*.conf", "@owasp_crs/REQUEST-941-*.conf",
	"@owasp_crs/REQUEST-942-*.conf", "@owasp_crs/REQUEST-944-*.conf", "@owasp_crs/REQUEST-949-*.conf",
	"@owasp_crs/REQUEST-999-*.conf",
}

// decodeSkippedHeaders carry credentials or connection secrets: they are never
// decoded, inspected or named in evidence.
var decodeSkippedHeaders = map[string]bool{"authorization": true, "proxy-authorization": true, "cookie": true, "sec-websocket-key": true, "sec-websocket-accept": true}

// decodeSkippedHeadersCanonical is decodeSkippedHeaders keyed by the canonical
// MIME header spelling, so a header name from the request is tested without
// lowercasing it into a fresh string. textproto.CanonicalMIMEHeaderKey returns
// an already-canonical name unchanged.
var decodeSkippedHeadersCanonical = canonicalHeaderNames(decodeSkippedHeaders)

// canonicalHeaderNames keys a header-name set by its canonical MIME spelling.
func canonicalHeaderNames(names map[string]bool) map[string]bool {
	canonical := make(map[string]bool, len(names))
	for name := range names {
		canonical[textproto.CanonicalMIMEHeaderKey(name)] = true
	}
	return canonical
}

// decodeSkippedHeader reports whether a header name, in any case, is one the
// decode pass never inspects.
func decodeSkippedHeader(name string) bool {
	return decodeSkippedHeadersCanonical[textproto.CanonicalMIMEHeaderKey(name)]
}

// decodedField names a request value whose decoded form matched, the
// transformation chain that produced it and the rules it matched. The decoded
// text itself is never recorded.
type decodedField struct {
	Field   string   `json:"field"`
	Chain   []string `json:"chain"`
	RuleIDs []int    `json:"rule_ids,omitempty"`
}

type decodeCandidate struct {
	name  string // argument name used in the decode transaction
	field string // operator-facing location, e.g. ARGS:token
	chain []string
	value string
	saml  bool // a confirmed SAML message (saml_confirmation.go)
}

func compileDecodeWAF(configuration coraza.WAFConfig, exclusions string) (coraza.WAF, error) {
	for _, file := range decodeDetectorFiles {
		configuration = configuration.WithDirectivesFromFile(file)
	}
	if exclusions != "" {
		configuration = configuration.WithDirectives(exclusions)
	}
	return coraza.NewWAF(configuration)
}

// decodeBase64Text returns the printable text a value decodes to. Values in
// either Base64 alphabet, padded or not, qualify; a space is read as '+' since
// unescaped Base64 in a query string loses its plus signs. The decoded bytes
// are read as text: a byte-order mark that names UTF-8 or UTF-16 is
// transcoded first, the way a text reader reads them.
func decodeBase64Text(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	trimmed := strings.TrimRight(s, "=")
	if len(s)-len(trimmed) > 2 || len(trimmed) < decodeMinLength {
		return "", false
	}
	standard, urlSafe, spaced := false, false, false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '+' || c == '/':
			standard = true
		case c == '-' || c == '_':
			urlSafe = true
		case c == ' ':
			// A space is read as '+' since unescaped Base64 in a query
			// string loses its plus signs; the replaced string is built
			// only for a value that reaches the decoder.
			spaced, standard = true, true
		default:
			return "", false
		}
	}
	if (standard && urlSafe) || len(trimmed)%4 == 1 {
		return "", false
	}
	encoding := base64.RawStdEncoding
	if urlSafe {
		encoding = base64.RawURLEncoding
	}
	if spaced {
		trimmed = strings.ReplaceAll(trimmed, " ", "+")
	}
	out, e := encoding.DecodeString(trimmed)
	if e != nil {
		return "", false
	}
	out = bomText(out)
	if !printableText(out) {
		return "", false
	}
	return string(out), true
}

// printableText reports whether decoded bytes are text. Encoded binary
// (digests, random tokens, images) is almost never valid UTF-8, so validity is
// the test; control characters inside text are kept, because an attacker can
// insert a NUL or other control byte precisely to make a payload look binary.
// Text needs at least one printable, non-space character.
func printableText(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// unwrapEncoded peels up to decodeMaxDepth Base64 layers, URL-decoding a layer
// that carries percent escapes. overDepth reports a further printable layer
// beyond the bound.
func unwrapEncoded(raw string) (value string, chain []string, overDepth bool) {
	value = raw
	for layer := 0; ; layer++ {
		next, ok := decodeBase64Text(value)
		if !ok {
			return value, chain, false
		}
		if layer == decodeMaxDepth {
			return value, chain, true
		}
		value, chain = next, append(chain, "base64")
		if strings.Contains(value, "%") {
			if unescaped, e := url.PathUnescape(value); e == nil && unescaped != value && utf8.ValidString(unescaped) {
				value, chain = unescaped, append(chain, "url")
			}
		}
	}
}

// overlongPrintable reports whether a value too long to decode in full looks
// like encoded text (its decoded prefix is printable). Encoded binary such as
// an image is not an injection vector for these detectors and is skipped.
func overlongPrintable(raw string) bool {
	probe := strings.TrimSpace(raw)
	if len(probe) > decodeProbeBytes {
		probe = probe[:decodeProbeBytes]
	}
	_, ok := decodeBase64Text(probe)
	return ok
}

// decodeCandidates collects decoded values from the arguments, cookies and
// headers the signature engine parsed, the path segments and an unparsed raw
// body. limit is true when a bound was exceeded.
func decodeCandidates(tx types.Transaction, r *http.Request) (out []decodeCandidate, limit bool) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil, true
	}
	variables := state.Variables()
	total := 0
	var seen map[string]bool
	add := func(place xmlTextPlace, key, raw string) {
		if limit || len(strings.TrimSpace(raw)) < decodeMinLength {
			return
		}
		if len(raw) > decodeMaxValueBytes {
			if overlongPrintable(raw) {
				limit = true
			}
			return
		}
		value, chain, overDepth := unwrapEncoded(raw)
		if overDepth {
			limit = true
			return
		}
		if len(chain) == 0 {
			return
		}
		if seen == nil {
			seen = map[string]bool{}
		}
		name, field := place.name(key)
		dedupe := name + "\x00" + value
		if seen[dedupe] {
			return
		}
		seen[dedupe] = true
		total += len(value)
		if len(out) >= decodeMaxValues || total > decodeMaxTotalBytes {
			limit = true
			return
		}
		out = append(out, decodeCandidate{name: name, field: field, chain: chain, value: value})
	}
	for _, match := range variables.Args().FindAll() {
		// Header values inspected as arguments (header_inspection.go) are
		// decoded once, from the headers below.
		if name, ok := strings.CutPrefix(match.Key(), headerArgumentPrefix); ok && r.Header.Get(name) == match.Value() {
			continue
		}
		// Path segments inspected as arguments (path_inspection.go) are
		// decoded once, from the path segments below.
		if strings.HasPrefix(match.Key(), pathArgumentPrefix) && strings.Contains(r.URL.Path, match.Value()) {
			continue
		}
		add(xmlTextArgument, match.Key(), match.Value())
	}
	for _, match := range variables.RequestCookies().FindAll() {
		add(xmlTextCookie, match.Key(), match.Value())
	}
	for _, match := range variables.RequestHeaders().FindAll() {
		if decodeSkippedHeader(match.Key()) {
			continue
		}
		add(xmlTextHeader, match.Key(), match.Value())
	}
	n := -1
	for segment := range strings.SplitSeq(r.URL.Path, "/") {
		n++
		if segment != "" {
			add(xmlTextPathSegment, strconv.Itoa(n), segment)
		}
	}
	if len(variables.ArgsPost().FindAll()) == 0 {
		if body := variables.RequestBody().Get(); body != "" {
			add(xmlTextBody, "REQUEST_BODY", body)
		}
	}
	return out, limit
}

func decodeQueryEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// inspectDecodedValues runs the decoded values through the decode engine.
// It returns whether the request must be rejected and the status to use.
func (d *managedInspection) inspectDecodedValues(main types.Transaction, inspected []byte) (bool, int) {
	candidates, limit := decodeCandidates(main, d.request)
	if limit {
		d.result.Inspection = "decode_limit"
		if d.options.Mode == "block" {
			return true, http.StatusForbidden
		}
	}
	// SAML confirmation separates the signed values the decode engine must
	// not judge; the shared engine is unaffected, so this stays a
	// per-transaction step (issue #313).
	if d.options.SAMLConfirmation == "on" {
		d.result.SAMLConfirmed = confirmSAML(candidates)
		candidates = separateSAMLValues(candidates, d.options.ArgumentLimit)
	}
	// The joined element text of XML request values (issues #738, #747,
	// #755 and #756) is a derived value like a decoded layer: it rides the
	// same inspection, including the values the decode pass unwrapped.
	// Both readings of such a value stay — the raw spelling the main pass
	// reads and this joined text — because each finds matches the other
	// does not: the raw spelling carries the document as sent, while the
	// joined text reassembles what a DOM reader concatenates across the
	// markup. The values a kept top-level join carries — the nested joins
	// of a request value, whatever carrier it arrived through — are read
	// inside the join the decode engine inspects; the anchored-rule engine
	// reads them once more, as their own values, so the rules whose pattern
	// anchors at a value start keep matching at their start.
	joined, carried, xmlLimit := xmlTextCandidates(main, d.request, inspected, candidates, d.options.ArgumentLimit)
	if xmlLimit {
		d.result.Inspection = "xml_limit"
		if d.options.Mode == "block" {
			return true, http.StatusForbidden
		}
	}
	if len(carried) > 0 && d.runtime.AnchoredTextWAF == nil {
		// No anchored-rule engine beside the decode engine: the
		// carried values stay with the decode engine's own scan.
		joined = append(joined, carried...)
	}
	candidates = append(candidates, joined...)
	// The anchored-rule engine reads the carried values beside the decode
	// engine's own scan, and neither pass ends the request before the other
	// has run: a refusal keeps the record of both passes, the way the one
	// decode batch held every value's matches before the split.
	carriedMatched := false
	if len(carried) > 0 && d.runtime.AnchoredTextWAF != nil {
		var ok bool
		carriedMatched, ok = d.inspectCarriedJoinedValues(carried)
		if !ok {
			return true, http.StatusServiceUnavailable
		}
	}
	reject, code := d.inspectCandidates(d.runtime.DecodeWAF, candidates)
	if reject {
		return true, code
	}
	if carriedMatched && d.options.Mode == "block" {
		return true, http.StatusForbidden
	}
	return false, 0
}

// literalEnvelopeBatches bounds how many envelope transactions one candidate
// pass may open. Each batch stays under the policy's argument limit because
// the engine caps the argument collection there; a pass that would need more
// batches than this is recorded and refused rather than run.
const literalEnvelopeBatches = 16

// inspectCandidates runs values through the decode engine (the CRS attack
// detectors with their own threshold) on a neutral envelope, recording the
// field, chain and rule ids of every match in result.Decoded. The candidates
// are inspected in batches that each stay under the policy's argument limit,
// the engine's argument bound for one envelope transaction; a pass that would
// need more batches than the hard bound is recorded and refused.
func (d *managedInspection) inspectCandidates(engine coraza.WAF, candidates []decodeCandidate) (bool, int) {
	if len(candidates) == 0 {
		return false, 0
	}
	batch := max(d.options.ArgumentLimit, 1)
	if len(candidates) > literalEnvelopeBatches*batch {
		d.result.Inspection = "literal_limit"
		if d.options.Mode == "block" {
			return true, http.StatusForbidden
		}
		return false, 0
	}
	modes := d.waiverModes(nil)
	for start := 0; start < len(candidates); start += batch {
		end := min(start+batch, len(candidates))
		tx, e := d.newDecodeTransaction(engine)
		if e != nil {
			d.result.Inspection = "error"
			return true, http.StatusServiceUnavailable
		}
		if !d.runDecodeEnvelope(tx, candidates[start:end]) {
			closeDecodeTransaction(tx)
			return true, http.StatusServiceUnavailable
		}
		// The shared engine is DetectionOnly: the inbound blocking
		// evaluation's match against the per-transaction threshold above
		// replaces the deny interruption the per-config engine took here
		// (plain deny = 403, only under Block -- Observe records the decoded
		// matches without blocking). Joined element text is judged by its
		// own text, so its confirmations may remove the weight of a match on
		// that text before the threshold is applied.
		hadBlocking := containsInt(d.result.RuleIDs, proseBlockingRule)
		d.collectDecodeMatches(tx, candidates[start:end])
		matched := matchedInboundThreshold(tx)
		if matched && hasJoinedTextCandidate(candidates[start:end]) {
			matched = d.joinedTextThreshold(tx, candidates[start:end], modes)
		}
		if !matched && !hadBlocking {
			d.result.RuleIDs = withoutRuleID(d.result.RuleIDs, proseBlockingRule)
		}
		closeDecodeTransaction(tx)
		if matched && d.options.Mode == "block" {
			return true, http.StatusForbidden
		}
	}
	return false, 0
}

// hasJoinedTextCandidate reports whether a batch carries a value from the
// joined element text walk.
func hasJoinedTextCandidate(candidates []decodeCandidate) bool {
	for _, candidate := range candidates {
		if joinedTextCandidate(candidate) {
			return true
		}
	}
	return false
}

// withoutRuleID returns ids without target, keeping the other ids in order.
func withoutRuleID(ids []int, target int) []int {
	kept := make([]int, 0, len(ids))
	for _, id := range ids {
		if id != target {
			kept = append(kept, id)
		}
	}
	return kept
}

// newDecodeTransaction opens the decode transaction and applies this
// policy's per-transaction tuning and whole-rule scoped exclusions before any
// rule runs: the shared decode engine is DetectionOnly. The parameter-scoped
// exclusions are applied by runDecodeEnvelope once the envelope's query
// arguments are in place, so a folded argument name is declined there.
func (d *managedInspection) newDecodeTransaction(engine coraza.WAF) (types.Transaction, error) {
	var tx types.Transaction
	if withOptions, ok := engine.(experimental.WAFWithOptions); ok {
		tx = withOptions.NewTransactionWithOptions(experimental.Options{Context: d.request.Context()})
	} else {
		tx = engine.NewTransaction()
	}
	tx.ProcessConnection(d.ip.String(), 0, "", 0)
	if e := applyManagedTuning(tx, d.options); e != nil {
		closeDecodeTransaction(tx)
		return nil, e
	}
	if e := applySignatureExceptions(tx, d.options.ScopedExclusions, d.exceptionScope()); e != nil {
		closeDecodeTransaction(tx)
		return nil, e
	}
	return tx, nil
}

// closeDecodeTransaction closes a decode transaction on every path: after a
// failed setup, after a failed envelope and after each inspected batch. A
// close failure is only logged; it is never the reported error.
func closeDecodeTransaction(tx types.Transaction) {
	if e := tx.Close(); e != nil {
		slog.Debug("decode transaction close", "error", e)
	}
}

// runDecodeEnvelope feeds the candidate values as a neutral GET query. Only
// the decoded values are new evidence; the original path, headers and body
// were inspected by the main pass. It reports whether the envelope was
// processed without an engine failure.
func (d *managedInspection) runDecodeEnvelope(tx types.Transaction, candidates []decodeCandidate) bool {
	query := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		query = append(query, decodeQueryEscape(candidate.name)+"="+decodeQueryEscape(candidate.value))
	}
	tx.ProcessURI("/?"+strings.Join(query, "&"), http.MethodGet, "HTTP/1.1")
	if _, e := applySignatureParameterExceptions(tx, d.runtime.ParameterRuleHelpers, d.options.ScopedExclusions, d.exceptionScope(), nil); e != nil {
		return false
	}
	tx.AddRequestHeader("Host", requestHost(d.request.Host))
	if tx.ProcessRequestHeaders() != nil {
		return true
	}
	if _, e := tx.ProcessRequestBody(); e != nil {
		// The neutral envelope carries no body, so a failure here is an
		// engine failure, not evidence about the request: fail closed.
		d.result.Inspection = "error"
		return false
	}
	return true
}

// collectDecodeMatches records the field, chain and rule ids of every
// reportable decode match into result.Decoded and result.RuleIDs.
func (d *managedInspection) collectDecodeMatches(tx types.Transaction, candidates []decodeCandidate) {
	byName := map[string][]decodeCandidate{}
	for _, candidate := range candidates {
		byName[candidate.name] = append(byName[candidate.name], candidate)
	}
	fields := map[string]*decodedField{}
	ids := map[int]bool{}
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if !d.runtime.Reportable[id] || (id >= 200000 && id < 201000) {
			continue
		}
		ids[id] = true
		d.recordDecodeEvidence(id, match, byName, fields)
	}
	d.recordDecodeFields(ids, fields)
}

// recordDecodeEvidence attributes one match's data to the decoded fields it
// came from, up to the evidence bound. Several candidates can share one
// name (a value and its joined element text, or a repeated parameter), so
// the candidate whose value the rule saw is preferred.
func (d *managedInspection) recordDecodeEvidence(id int, match types.MatchedRule, byName map[string][]decodeCandidate, fields map[string]*decodedField) {
	for _, data := range match.MatchedDatas() {
		named := byName[data.Key()]
		if len(named) == 0 {
			continue
		}
		candidate := named[0]
		for _, option := range named {
			if option.value == data.Value() {
				candidate = option
				break
			}
		}
		field := fields[candidate.field]
		if field == nil {
			if len(fields) >= decodeMaxEvidence {
				continue
			}
			field = &decodedField{Field: candidate.field, Chain: candidate.chain}
			fields[candidate.field] = field
		}
		if !containsInt(field.RuleIDs, id) {
			field.RuleIDs = append(field.RuleIDs, id)
		}
	}
}

// recordDecodeFields folds the recorded evidence into the result: new rule
// ids appended, per-field chains sorted, fields sorted by name.
func (d *managedInspection) recordDecodeFields(ids map[int]bool, fields map[string]*decodedField) {
	for id := range ids {
		if !containsInt(d.result.RuleIDs, id) {
			d.result.RuleIDs = append(d.result.RuleIDs, id)
		}
	}
	for _, field := range fields {
		sort.Ints(field.RuleIDs)
		d.result.Decoded = append(d.result.Decoded, *field)
	}
	sort.Slice(d.result.Decoded, func(i, j int) bool { return d.result.Decoded[i].Field < d.result.Decoded[j].Field })
}

func containsInt(values []int, value int) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// decode inspection options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeDecodeOptions(o *managedSignatureOptions) error {
	if o.DecodeInspection == "" {
		o.DecodeInspection = "on"
	}
	if o.DecodeInspection != "on" && o.DecodeInspection != "off" {
		return refused("decode inspection must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures." + "decode_inspection", Received: o.DecodeInspection, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return nil
}

func init() { registerOptionNormaliser(normalizeDecodeOptions) }
