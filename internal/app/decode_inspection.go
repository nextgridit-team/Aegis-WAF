package app

import (
	"encoding/base64"
	"net/http"
	"net/netip"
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
// unescaped Base64 in a query string loses its plus signs.
func decodeBase64Text(raw string) (string, bool) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), " ", "+")
	trimmed := strings.TrimRight(s, "=")
	if len(s)-len(trimmed) > 2 || len(trimmed) < decodeMinLength {
		return "", false
	}
	standard, urlSafe := false, false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '+' || c == '/':
			standard = true
		case c == '-' || c == '_':
			urlSafe = true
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
	out, e := encoding.DecodeString(trimmed)
	if e != nil || !printableText(out) {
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
	seen := map[string]bool{}
	add := func(name, field, raw string) {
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
		key := name + "\x00" + value
		if seen[key] {
			return
		}
		seen[key] = true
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
		add(match.Key(), "ARGS:"+match.Key(), match.Value())
	}
	for _, match := range variables.RequestCookies().FindAll() {
		add("REQUEST_COOKIES:"+match.Key(), "REQUEST_COOKIES:"+match.Key(), match.Value())
	}
	for _, match := range variables.RequestHeaders().FindAll() {
		name := strings.ToLower(match.Key())
		if decodeSkippedHeaders[name] {
			continue
		}
		add("REQUEST_HEADERS:"+name, "REQUEST_HEADERS:"+name, match.Value())
	}
	for n, segment := range strings.Split(r.URL.Path, "/") {
		if segment != "" {
			add("REQUEST_FILENAME:"+strconv.Itoa(n), "REQUEST_FILENAME:segment "+strconv.Itoa(n), segment)
		}
	}
	if len(variables.ArgsPost().FindAll()) == 0 {
		if body := variables.RequestBody().Get(); body != "" {
			add("REQUEST_BODY", "REQUEST_BODY", body)
		}
	}
	return out, limit
}

func decodeQueryEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// inspectDecoded runs the decoded values through the decode engine. It
// returns whether the request must be rejected and the status to use.
func (a *App) inspectDecoded(runtime *managedSignatureRuntime, main types.Transaction, r *http.Request, ip netip.Addr, reliable bool, result *managedSignatureResult) (bool, int) {
	candidates, limit := decodeCandidates(main, r)
	if limit {
		result.Inspection = "decode_limit"
		if runtime.Options.Mode == "block" {
			return true, http.StatusForbidden
		}
	}
	if runtime.Options.SAMLConfirmation == "on" {
		result.SAMLConfirmed = confirmSAML(candidates)
		candidates = separateSAMLValues(candidates, runtime.Options.ArgumentLimit)
	}
	return a.inspectCandidates(runtime, runtime.DecodeWAF, candidates, r, ip, reliable, result)
}

// inspectCandidates runs values through the decode engine (the CRS attack
// detectors with their own threshold) on a neutral envelope, recording the
// field, chain and rule ids of every match in result.Decoded.
func (a *App) inspectCandidates(runtime *managedSignatureRuntime, engine coraza.WAF, candidates []decodeCandidate, r *http.Request, ip netip.Addr, reliable bool, result *managedSignatureResult) (bool, int) {
	if len(candidates) == 0 {
		return false, 0
	}
	var tx types.Transaction
	if withOptions, ok := engine.(experimental.WAFWithOptions); ok {
		tx = withOptions.NewTransactionWithOptions(experimental.Options{Context: r.Context()})
	} else {
		tx = engine.NewTransaction()
	}
	// Best-effort cleanup: the matches are collected inline below (the
	// tx.MatchedRules loop before any return) and the transaction is
	// discarded, so its close error has no handler.
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection(ip.String(), 0, "", 0)
	if e := applySignatureExceptions(tx, runtime.Options.ScopedExclusions, r, ip, reliable); e != nil {
		result.Inspection = "error"
		return true, http.StatusServiceUnavailable
	}
	query := make([]string, 0, len(candidates))
	byName := map[string]decodeCandidate{}
	for _, candidate := range candidates {
		query = append(query, decodeQueryEscape(candidate.name)+"="+decodeQueryEscape(candidate.value))
		if _, ok := byName[candidate.name]; !ok {
			byName[candidate.name] = candidate
		}
	}
	// A neutral path and envelope: only the decoded values are new evidence;
	// the original path, headers and body were inspected by the main pass.
	tx.ProcessURI("/?"+strings.Join(query, "&"), http.MethodGet, "HTTP/1.1")
	tx.AddRequestHeader("Host", requestHost(r.Host))
	interruption := tx.ProcessRequestHeaders()
	if interruption == nil {
		interruption, _ = tx.ProcessRequestBody()
	}
	fields := map[string]*decodedField{}
	ids := map[int]bool{}
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if !runtime.Reportable[id] || id >= 200000 && id < 201000 {
			continue
		}
		ids[id] = true
		for _, data := range match.MatchedDatas() {
			candidate, ok := byName[data.Key()]
			if !ok {
				continue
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
	for id := range ids {
		if !containsInt(result.RuleIDs, id) {
			result.RuleIDs = append(result.RuleIDs, id)
		}
	}
	for _, field := range fields {
		sort.Ints(field.RuleIDs)
		result.Decoded = append(result.Decoded, *field)
	}
	sort.Slice(result.Decoded, func(i, j int) bool { return result.Decoded[i].Field < result.Decoded[j].Field })
	return managedInterruption(interruption)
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
		return invalid("decode inspection must be on or off")
	}
	return nil
}

func init() { registerOptionNormaliser(normalizeDecodeOptions) }
