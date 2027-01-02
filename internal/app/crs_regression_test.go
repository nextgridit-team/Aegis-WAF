//go:build crsregression

package app

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	crsTests "github.com/corazawaf/coraza-coreruleset/crs/tests/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/goccy/go-yaml"
)

type probeDoc struct {
	RuleID int         `yaml:"rule_id"`
	Tests  []probeCase `yaml:"tests"`
}

type probeCase struct {
	TestID int          `yaml:"test_id"`
	Stages []probeStage `yaml:"stages"`
}

type probeStage struct {
	Input  probeInput  `yaml:"input"`
	Output probeOutput `yaml:"output"`
}

type probeInput struct {
	Method              *string        `yaml:"method"`
	Headers             map[string]any `yaml:"headers"`
	URI                 string         `yaml:"uri"`
	Version             *string        `yaml:"version"`
	Data                *string        `yaml:"data"`
	EncodedRequest      *string        `yaml:"encoded_request"`
	AutocompleteHeaders *bool          `yaml:"autocomplete_headers"`
}

type probeOutput struct {
	Log    *probeLog `yaml:"log"`
	Status *int      `yaml:"status"`
}

type probeLog struct {
	ExpectIDs    []int  `yaml:"expect_ids"`
	NoExpectIDs  []int  `yaml:"no_expect_ids"`
	MatchRegex   string `yaml:"match_regex"`
	NoMatchRegex string `yaml:"no_match_regex"`
}

type probeCaseRef struct {
	File string
	Test probeCase
	Doc  probeDoc
}

func loadProbeCases(t *testing.T) []probeCaseRef {
	t.Helper()
	var out []probeCaseRef
	err := fs.WalkDir(crsTests.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		raw, err := fs.ReadFile(crsTests.FS, p)
		if err != nil {
			return err
		}
		text := string(raw)
		if strings.Contains(p, "932270") {
			var lines []string
			for _, line := range strings.Split(text, "\n") {
				if strings.Contains(line, `desc: "`) && strings.Contains(line, "\t") {
					line = strings.ReplaceAll(line, "\t", `\t`)
				}
				lines = append(lines, line)
			}
			text = strings.Join(lines, "\n")
		}
		var doc probeDoc
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		for _, tc := range doc.Tests {
			out = append(out, probeCaseRef{File: p, Test: tc, Doc: doc})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("load CRS tests: %v", err)
	}
	return out
}

func headerValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case uint64:
		return strconv.FormatUint(x, 10)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

type builtRequest struct {
	raw      []byte
	parsed   *http.Request
	parseErr error
	framing  bool
}

func hasHeader(h map[string]any, name string) bool {
	for k := range h {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// buildProbeRequest renders the wire bytes a go-ftw client sends for a stage.

// expandProbeTemplates expands the CRS test suite's repeat templates such as
// {{ "%22" | repeat 500 }} in request payloads.
func expandProbeTemplates(text string) string {
	pattern := regexp.MustCompile(`\{\{\s*"([^"]*)"\s*\|\s*repeat\s+(\d+)\s*\}\}`)
	return pattern.ReplaceAllStringFunc(text, func(match string) string {
		parts := pattern.FindStringSubmatch(match)
		count, err := strconv.Atoi(parts[2])
		if err != nil || count < 0 || count > 1<<20 {
			return match
		}
		return strings.Repeat(parts[1], count)
	})
}

func buildProbeRequest(in probeInput) ([]byte, bool) {
	if in.EncodedRequest != nil {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*in.EncodedRequest))
		if err != nil {
			return nil, false
		}
		return decoded, true
	}
	method := "GET"
	if in.Method != nil {
		method = *in.Method
	}
	uri := in.URI
	if uri == "" {
		uri = "/"
	}
	version := "HTTP/1.1"
	if in.Version != nil && *in.Version != "" {
		version = *in.Version
	}
	var buf bytes.Buffer
	buf.WriteString(method)
	buf.WriteByte(' ')
	buf.WriteString(uri)
	buf.WriteByte(' ')
	buf.WriteString(version)
	buf.WriteString("\r\n")
	data := ""
	if in.Data != nil {
		data = expandProbeTemplates(*in.Data)
	}
	auto := in.AutocompleteHeaders == nil || *in.AutocompleteHeaders
	clPresent := hasHeader(in.Headers, "Content-Length")
	tePresent := hasHeader(in.Headers, "Transfer-Encoding")
	keys := make([]string, 0, len(in.Headers))
	for k := range in.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := headerValue(in.Headers[k])
		buf.WriteString(k)
		buf.WriteString(": ")
		buf.WriteString(v)
		buf.WriteString("\r\n")
	}
	if auto && data != "" && !clPresent && !tePresent {
		buf.WriteString("Content-Length: ")
		buf.WriteString(strconv.Itoa(len(data)))
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	buf.WriteString(data)
	return buf.Bytes(), true
}

// framingRefusal mirrors the framing guard: both Content-Length and
// Transfer-Encoding, or more than one Content-Length, are refused before
// net/http sees the request.
func probeFramingRefusal(raw []byte) bool {
	text := string(raw)
	if idx := strings.Index(text, "\r\n\r\n"); idx >= 0 {
		text = text[:idx]
	}
	lines := strings.Split(text, "\r\n")
	if len(lines) == 0 {
		return false
	}
	cl, te := 0, false
	for _, line := range lines[1:] {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(line[:colon]))
		switch name {
		case "content-length":
			cl++
		case "transfer-encoding":
			te = true
		}
	}
	return (cl > 0 && te) || cl > 1
}

func parseProbeRequest(raw []byte) builtRequest {
	br := builtRequest{raw: raw}
	if probeFramingRefusal(raw) {
		br.framing = true
		br.parseErr = fmt.Errorf("framing guard refused")
		return br
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		br.parseErr = err
		return br
	}
	br.parsed = req
	return br
}

func probeFreshRequest(raw []byte) (*http.Request, error) {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(body))
	return req, nil
}

type probeAegisResult struct {
	Status        int              `json:"status"`
	RuleIDs       []int            `json:"rule_ids"`
	Blocked       bool             `json:"blocked"`
	Inspection    string           `json:"inspection"`
	BodyError     string           `json:"body_error,omitempty"`
	ResponseState string           `json:"response_state,omitempty"`
	Signals       []string         `json:"signals,omitempty"`
	Waived        map[string][]int `json:"waived,omitempty"`
	WaivedAll     []int            `json:"waived_all,omitempty"`
	NoEvent       bool             `json:"no_event"`
}

func probeRunAegis(t *testing.T, app *App, req *http.Request) probeAegisResult {
	t.Helper()
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	app.Public(rec, req)
	out := probeAegisResult{Status: rec.Code}
	select {
	case ev := <-app.access:
		out.RuleIDs = append([]int(nil), ev.managed.RuleIDs...)
		out.Blocked = ev.blocked
		out.Inspection = ev.managed.Inspection
		out.BodyError = ev.managed.RequestBodyError
		out.ResponseState = ev.managed.ResponseInspection
		out.Signals = append([]string(nil), ev.signals...)
		kinds := map[string][]int{
			"prose":        ev.managed.ProseWaived,
			"search":       ev.managed.SearchWaived,
			"placeholder":  ev.managed.PlaceholderWaived,
			"graphql":      ev.managed.GraphQLWaived,
			"richtext":     ev.managed.RichTextWaived,
			"markup":       ev.managed.MarkupWaived,
			"xml_document": ev.managed.XMLDocumentWaived,
			"upload_name":  ev.managed.UploadNameWaived,
			"image":        ev.managed.ImageWaived,
			"template":     ev.managed.TemplateWaived,
			"odata":        ev.managed.ODataWaived,
			"domain":       ev.managed.DomainWaived,
		}
		waived := map[int]bool{}
		out.Waived = map[string][]int{}
		for name, list := range kinds {
			if len(list) == 0 {
				continue
			}
			out.Waived[name] = append([]int(nil), list...)
			for _, id := range list {
				waived[id] = true
			}
		}
		var decl []int
		for _, w := range ev.managed.FieldDeclarationWaivers {
			for _, id := range w.WaivedRuleIDs {
				decl = append(decl, id)
				waived[id] = true
			}
		}
		if len(decl) > 0 {
			sort.Ints(decl)
			out.Waived["declaration"] = decl
		}
		for id := range waived {
			out.WaivedAll = append(out.WaivedAll, id)
		}
		sort.Ints(out.WaivedAll)
		out.NoEvent = false
	default:
		out.NoEvent = true
	}
	return out
}

func probeHosts(in probeInput) string {
	if in.Headers == nil {
		return ""
	}
	for k, v := range in.Headers {
		if strings.EqualFold(k, "Host") {
			return strings.ToLower(strings.TrimSuffix(headerValue(v), "."))
		}
	}
	return ""
}

func probeFixture(t *testing.T, set signatureSet, pack detectionPack, opts managedSignatureOptions, upstream string, hosts map[string]bool) *App {
	t.Helper()
	runtime, options, err := testRuntimeFor(set, opts, &pack)
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	settings := defaultProtection()
	policy, err := compileProtection(settings)
	if err != nil {
		t.Fatal(err)
	}
	policy.connectionMode = "block"
	a := &App{managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 16)}
	engines := newEngineCache(defaultManagedEngineMemory)
	engines.install(runtime.Key, runtime, engineEstimate(&set))
	a.engines = engines
	routes := map[string]*route{}
	for h := range hosts {
		routes[h] = &route{site: Site{ID: 1, Name: "CRS"}, proxy: newProxy(target, true)}
	}
	a.active.Store(&snapshot{
		protection:     map[int64]*protectionPolicy{1: policy},
		routes:         routes,
		policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "Baseline", Priority: 10000, Protection: policy, ManagedOptions: options, ManagedKey: runtime.Key, ManagedSet: &set}}},
	})
	return a
}

type cilProbe struct {
	ID  int
	Msg string
}

// probeCoraza builds the reference Coraza engine from the unchanged bundled
// files with the same structural settings as Aegis, without Aegis's extra
// media-type directives or detection pack.
func probeCorazaCompile(t *testing.T, set signatureSet, options managedSignatureOptions, response bool) (coraza.WAF, map[int]bool) {
	t.Helper()
	responseAccess := "Off"
	if response {
		responseAccess = "On"
	}
	settings := fmt.Sprintf(`SecRuleEngine DetectionOnly
SecAuditEngine Off
SecDebugLogLevel 0
SecResponseBodyAccess %s
SecResponseBodyMimeTypesClear
SecResponseBodyMimeType text/plain text/html text/xml application/json application/xml application/xhtml+xml text/event-stream application/x-ndjson
SecResponseBodyLimit %d
SecResponseBodyLimitAction ProcessPartial
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyNoFilesLimit %d
SecRequestBodyInMemoryLimit %d
SecRequestBodyLimitAction ProcessPartial
SecArgumentsLimit %d
SecAction "id:100000,phase:1,pass,nolog,t:none,setvar:tx.paranoia_level=%d,setvar:tx.blocking_paranoia_level=%d"
`, responseAccess, options.ResponseBodyLimit+1, options.BodyLimit+1, options.BodyLimit+1, options.BodyLimit+1, options.ArgumentLimit, options.Paranoia, options.Paranoia)
	base := coraza.NewWAFConfig().WithRootFS(engineSignatureFiles(set.Files)).WithDebugLogger(debuglog.Noop()).WithErrorCallback(func(types.MatchedRule) {}).
		WithDirectivesFromFile("@coraza.conf-recommended").WithDirectivesFromFile("@crs-setup.conf.example").
		WithDirectives(settings + rxPreFilterDirective(options) + "\n").
		WithDirectivesFromFile("@owasp_crs/REQUEST-*.conf")
	if response {
		base = base.WithDirectivesFromFile("@owasp_crs/RESPONSE-*.conf")
	}
	reportable := map[int]bool{}
	base = experimental.WAFConfigWithRuleObserver(base, func(rule types.RuleMetadata) { markManagedReportable(reportable, rule) })
	waf, err := coraza.NewWAF(base)
	if err != nil {
		t.Fatal(err)
	}
	return waf, reportable
}

type probeCorazaResult struct {
	RuleIDs []int `json:"rule_ids"`
	Blocked bool  `json:"blocked"`
}

func probeRunCoraza(waf coraza.WAF, options managedSignatureOptions, req *http.Request, response bool, reportable map[int]bool) probeCorazaResult {
	out := probeCorazaResult{RuleIDs: []int{}}
	tx := waf.NewTransaction()
	defer tx.Close()
	_ = applyManagedTuning(tx, options)
	tx.ProcessConnection("127.0.0.1", 12345, "", 0)
	if req == nil {
		return out
	}
	tx.ProcessURI(req.URL.RequestURI(), req.Method, req.Proto)
	tx.SetServerName(requestHost(req.Host))
	for k, vals := range req.Header {
		for _, v := range vals {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("Host", req.Host)
	for _, enc := range req.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", enc)
	}
	if req.Body != nil && req.Body != http.NoBody && req.ContentLength >= 0 && req.Header.Get("Content-Length") == "" {
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(req.ContentLength, 10))
	}
	tx.ProcessRequestHeaders()
	body, _ := io.ReadAll(req.Body)
	if len(body) > 0 {
		_, _, _ = tx.WriteRequestBody(body)
	}
	_, _ = tx.ProcessRequestBody()
	if response {
		resp := probeReflectResponse(req, body)
		names := make([]string, 0, len(resp.headers))
		for k := range resp.headers {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			tx.AddResponseHeader(k, resp.headers[k])
		}
		tx.ProcessResponseHeaders(resp.status, req.Proto)
		if len(resp.body) > 0 {
			_, _, _ = tx.WriteResponseBody([]byte(resp.body))
		}
		_, _ = tx.ProcessResponseBody()
	}
	seen := map[int]bool{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if id == proseBlockingRule || id == outboundBlockingRule || engineDenyRules[id] {
			out.Blocked = true
		}
		if reportable[id] && !seen[id] {
			seen[id] = true
			out.RuleIDs = append(out.RuleIDs, id)
		}
	}
	sort.Ints(out.RuleIDs)
	return out
}

// probeReflectResponse is the CRS test suite's /reflect fixture: a JSON
// request body with status, headers and body keys becomes that response;
// every other request gets a 200 text/plain echo of its body.
type probeHTTPResponse struct {
	status  int
	headers map[string]string
	body    string
}

func probeReflectResponse(r *http.Request, raw []byte) probeHTTPResponse {
	var spec struct {
		Status  *int              `json:"status"`
		Headers map[string]string `json:"headers"`
		Body    *string           `json:"body"`
	}
	if r.URL.Path == "/reflect" && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(raw, &spec); err == nil {
			resp := probeHTTPResponse{status: 200, headers: map[string]string{"Content-Type": "text/html"}}
			for k, v := range spec.Headers {
				resp.headers[k] = v
			}
			if spec.Status != nil {
				resp.status = *spec.Status
			}
			if spec.Body != nil {
				resp.body = *spec.Body
			}
			return resp
		}
	}
	return probeHTTPResponse{status: 200, headers: map[string]string{"Content-Type": "text/plain"}, body: string(raw)}
}

func probeReflect(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	resp := probeReflectResponse(r, raw)
	for k, v := range resp.headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(resp.status)
	_, _ = io.WriteString(w, resp.body)
}

type cfgKey struct {
	pl       int
	response bool
}

type crsStageResult struct {
	File         string
	TestID       int
	Stage        int
	Level        int
	Response     bool
	Expect       []int
	NoExpect     []int
	ExpectStatus *int
	MatchRegex   string
	NoMatchRegex string
	Framing      bool
	AegisPL1     probeAegisResult
	AegisNeeds   probeAegisResult
	CorazaPL1    probeCorazaResult
	CorazaNeeds  probeCorazaResult
}

type crsDiff struct {
	File     string `json:"file"`
	Test     int    `json:"test"`
	Stage    int    `json:"stage"`
	Run      string `json:"run"`
	Kind     string `json:"kind"`
	RuleID   int    `json:"rule_id,omitempty"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

type crsExplained struct {
	File     string `json:"file"`
	Test     int    `json:"test"`
	Stage    int    `json:"stage"`
	Run      string `json:"run"`
	Kind     string `json:"kind"`
	RuleID   int    `json:"rule_id,omitempty"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Category string `json:"category"`
	Reason   string `json:"reason"`
	Issue    string `json:"issue,omitempty"`
}

type crsConfig struct {
	Shard  int
	Shards int
}

func crsConfigFromEnv(t *testing.T) crsConfig {
	t.Helper()
	cfg := crsConfig{Shard: 0, Shards: 1}
	if v := os.Getenv("CRS_REGRESSION_SHARDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 16 {
			t.Fatalf("CRS_REGRESSION_SHARDS must be 1..16, got %q", v)
		}
		cfg.Shards = n
	}
	if v := os.Getenv("CRS_REGRESSION_SHARD"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			t.Fatalf("CRS_REGRESSION_SHARD must be >= 0, got %q", v)
		}
		cfg.Shard = n
	}
	if cfg.Shard >= cfg.Shards {
		t.Fatalf("CRS_REGRESSION_SHARD %d is outside %d shards", cfg.Shard, cfg.Shards)
	}
	return cfg
}

func crsShardFor(file string, shards int) int {
	if shards <= 1 {
		return 0
	}
	var h uint32 = 2166136261
	for i := 0; i < len(file); i++ {
		h ^= uint32(file[i])
		h *= 16777619
	}
	return int(h % uint32(shards))
}

func crsDiffKey(d crsDiff) string {
	return fmt.Sprintf("%s|%d|%d|%s|%s|%d|%s|%s", d.File, d.Test, d.Stage, d.Run, d.Kind, d.RuleID, d.Expected, d.Actual)
}

func crsRuleIDsFromRegex(s string) map[int]bool {
	out := map[int]bool{}
	if s == "" {
		return out
	}
	re := regexp.MustCompile(`(?i)id["\s:]+([0-9]{6})`)
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		if id, err := strconv.Atoi(m[1]); err == nil {
			out[id] = true
		}
	}
	return out
}

func crsFileRuleID(file string) int {
	base := strings.TrimSuffix(path.Base(file), ".yaml")
	id, err := strconv.Atoi(base)
	if err != nil {
		return 0
	}
	return id
}

func crsStageExpectation(r crsStageResult) (map[int]bool, map[int]bool) {
	exp := map[int]bool{}
	forb := map[int]bool{}
	for _, id := range r.Expect {
		exp[id] = true
	}
	for _, id := range r.NoExpect {
		forb[id] = true
	}
	if r.MatchRegex == "" {
		return exp, forb
	}
	ids := crsRuleIDsFromRegex(r.MatchRegex)
	if strings.Contains(r.MatchRegex, "Multipart parsing error") {
		return exp, forb
	}
	if len(ids) > 0 {
		for id := range ids {
			exp[id] = true
		}
		return exp, forb
	}
	if id := crsFileRuleID(r.File); id > 0 {
		exp[id] = true
	}
	return exp, forb
}

func crsParseErrorAccepted(r crsStageResult) bool {
	return strings.Contains(r.MatchRegex, "Multipart parsing error")
}

// crsNoMatchExpectation lists the rule ids a no_match_regex log assertion
// forbids. The "PCRE limits exceeded" alternative of the SQL-injection tests
// forbids no rule here: ModSecurity v2 writes the rule id into a limit-error
// log, which neither Aegis nor its Coraza engine can report because Go's regex
// engine has no match limits, and expect_ids already checks the genuine match.
func crsNoMatchExpectation(text string) []int {
	if text == "" || strings.Contains(text, "PCRE limits exceeded") {
		return nil
	}
	ids := crsRuleIDsFromRegex(text)
	out := make([]int, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Ints(out)
	return out
}

// crsNoMatchParseError reports a no_match_regex alternative that forbids a
// multipart parsing error.
func crsNoMatchParseError(text string) bool {
	return strings.Contains(text, "Multipart parsing error")
}

func crsAegisParseSignal(r probeAegisResult) bool {
	for _, s := range r.Signals {
		if s == "request_body_parse_error" {
			return true
		}
	}
	return false
}

func crsCorazaHasParseError(r probeCorazaResult) bool {
	for _, id := range r.RuleIDs {
		if id == 200002 || id == 200003 {
			return true
		}
	}
	return false
}

func crsAegisBlocked(r probeAegisResult) bool {
	return r.Blocked || r.Status == http.StatusForbidden || r.Status == http.StatusRequestEntityTooLarge || r.Status == http.StatusBadGateway
}

func crsHasRule(runes []int, id int) bool {
	for _, v := range runes {
		if v == id {
			return true
		}
	}
	return false
}

func crsDiffForStage(r crsStageResult, run string, aegisRules map[int]bool, corazaRules map[int]bool, aegisBlocked, corazaBlocked bool, aegisStatus int) []crsDiff {
	exp, forb := crsStageExpectation(r)
	for _, id := range crsNoMatchExpectation(r.NoMatchRegex) {
		forb[id] = true
	}
	parseAccepted := crsParseErrorAccepted(r)
	var out []crsDiff
	for id := range exp {
		cb, ab := corazaRules[id], aegisRules[id]
		if parseAccepted {
			if crsAegisParseSignal(r.AegisNeeds) || crsAegisParseSignal(r.AegisPL1) {
				ab = true
			}
			if crsCorazaHasParseError(r.CorazaNeeds) || crsCorazaHasParseError(r.CorazaPL1) {
				cb = true
			}
		}
		if run == "default" {
			if cb == ab {
				continue
			}
		} else if cb && ab {
			continue
		}
		out = append(out, crsDiff{File: r.File, Test: r.TestID, Stage: r.Stage, Run: run, Kind: "expect", RuleID: id, Expected: strconv.FormatBool(cb), Actual: strconv.FormatBool(ab)})
	}
	for id := range forb {
		cb, ab := corazaRules[id], aegisRules[id]
		if run == "default" {
			if cb == ab {
				continue
			}
		} else if !cb && !ab {
			continue
		}
		out = append(out, crsDiff{File: r.File, Test: r.TestID, Stage: r.Stage, Run: run, Kind: "forbid", RuleID: id, Expected: strconv.FormatBool(cb), Actual: strconv.FormatBool(ab)})
	}
	if crsNoMatchParseError(r.NoMatchRegex) {
		out = append(out, crsNoMatchParseErrorDiff(r, run)...)
	}
	if !r.Framing && aegisBlocked != corazaBlocked {
		out = append(out, crsDiff{File: r.File, Test: r.TestID, Stage: r.Stage, Run: run, Kind: "block", Expected: strconv.FormatBool(corazaBlocked), Actual: strconv.FormatBool(aegisBlocked)})
	}
	if r.ExpectStatus != nil && aegisStatus != *r.ExpectStatus {
		out = append(out, crsDiff{File: r.File, Test: r.TestID, Stage: r.Stage, Run: run, Kind: "status", Expected: strconv.Itoa(*r.ExpectStatus), Actual: strconv.Itoa(aegisStatus)})
	}
	return out
}

// crsNoMatchParseErrorDiff compares a no_match_regex prohibition of a
// multipart parsing error. The default run records the difference between the
// two engines; the run at the case's level records it unless both engines
// satisfy the prohibition, the same rule the forbidden rule ids follow.
func crsNoMatchParseErrorDiff(r crsStageResult, run string) []crsDiff {
	aegis, coraza := r.AegisNeeds, r.CorazaNeeds
	if run == "default" {
		aegis, coraza = r.AegisPL1, r.CorazaPL1
	}
	ab := crsAegisParseSignal(aegis)
	cb := crsCorazaHasParseError(coraza)
	if run == "default" && ab == cb {
		return nil
	}
	if run != "default" && !ab && !cb {
		return nil
	}
	return []crsDiff{{File: r.File, Test: r.TestID, Stage: r.Stage, Run: run, Kind: "parse_error", Expected: strconv.FormatBool(cb), Actual: strconv.FormatBool(ab)}}
}

// crsLogAssertions pins how a no_match_regex assertion is read: an alternative
// naming a rule forbids that rule, one naming a multipart parsing error
// forbids that signal, and the ModSecurity v2 "PCRE limits exceeded"
// alternative, which no Go regex engine reports, forbids no rule. It also
// checks that a forbidden rule match and a forbidden parse error observed at
// the case's level each become a difference, and that a stage satisfying them
// records none.
func crsLogAssertions(t *testing.T) {
	t.Helper()
	const parseOrRule = `Multipart parsing error: Multipart: Invalid part header \(contains invalid character\)|\[id "922130"\].*\[msg "Multipart header contains characters outside of valid range"\]`
	tests := []struct {
		name       string
		text       string
		forbid     []int
		parseError bool
	}{
		{name: "no assertion"},
		{name: "parse error or rule", text: parseOrRule, forbid: []int{922130}, parseError: true},
		{name: "pcre limit log", text: `\[id "942330"\].*PCRE limits exceeded`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := crsNoMatchExpectation(tc.text); !slices.Equal(got, tc.forbid) {
				t.Errorf("crsNoMatchExpectation = %v, want %v", got, tc.forbid)
			}
			if got := crsNoMatchParseError(tc.text); got != tc.parseError {
				t.Errorf("crsNoMatchParseError = %v, want %v", got, tc.parseError)
			}
		})
	}
	t.Run("forbidden rule reports a difference", func(t *testing.T) {
		r := crsStageResult{File: "case.yaml", TestID: 1, NoMatchRegex: parseOrRule}
		r.AegisNeeds = probeAegisResult{RuleIDs: []int{922130}}
		diffs := crsDiffForStage(r, "needs", crsRuleSet(r.AegisNeeds.RuleIDs), map[int]bool{}, false, false, http.StatusOK)
		want := crsDiff{File: "case.yaml", Test: 1, Run: "needs", Kind: "forbid", RuleID: 922130, Expected: "false", Actual: "true"}
		if !slices.Contains(diffs, want) {
			t.Errorf("crsDiffForStage = %v, want it to hold %v", diffs, want)
		}
	})
	t.Run("forbidden parse error reports a difference", func(t *testing.T) {
		r := crsStageResult{File: "case.yaml", TestID: 1, NoMatchRegex: parseOrRule}
		r.AegisNeeds = probeAegisResult{Signals: []string{"request_body_parse_error"}}
		diffs := crsDiffForStage(r, "needs", map[int]bool{}, map[int]bool{}, false, false, http.StatusOK)
		want := crsDiff{File: "case.yaml", Test: 1, Run: "needs", Kind: "parse_error", Expected: "false", Actual: "true"}
		if !slices.Contains(diffs, want) {
			t.Errorf("crsDiffForStage = %v, want it to hold %v", diffs, want)
		}
	})
	t.Run("satisfied assertion reports no difference", func(t *testing.T) {
		r := crsStageResult{File: "case.yaml", TestID: 1, NoMatchRegex: parseOrRule}
		if diffs := crsDiffForStage(r, "needs", map[int]bool{}, map[int]bool{}, false, false, http.StatusOK); len(diffs) != 0 {
			t.Errorf("crsDiffForStage = %v, want none", diffs)
		}
	})
}

func crsLoadExplained(t *testing.T) []crsExplained {
	t.Helper()
	data, err := os.ReadFile("testdata/crs_regression_explained.json")
	if err != nil {
		t.Fatalf("read explained differences: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rows []crsExplained
	if err := dec.Decode(&rows); err != nil {
		t.Fatalf("parse explained differences: %v", err)
	}
	return rows
}

func crsCheckAllowlist(t *testing.T, cfg crsConfig, observed []crsDiff, rows []crsExplained) {
	t.Helper()
	allowed := map[string]crsExplained{}
	for _, row := range rows {
		key := crsDiffKey(crsDiff{File: row.File, Test: row.Test, Stage: row.Stage, Run: row.Run, Kind: row.Kind, RuleID: row.RuleID, Expected: row.Expected, Actual: row.Actual})
		if _, ok := allowed[key]; ok {
			t.Errorf("duplicate explained difference entry: %s", key)
		}
		if row.Category != "coraza-limit" && row.Category != "aegis-decision" {
			t.Errorf("explained difference %s has category %q, want coraza-limit or aegis-decision", key, row.Category)
		}
		if strings.TrimSpace(row.Reason) == "" {
			t.Errorf("explained difference %s has no reason", key)
		}
		allowed[key] = row
	}
	seen := map[string]bool{}
	for _, d := range observed {
		key := crsDiffKey(d)
		if _, ok := allowed[key]; !ok {
			t.Errorf("unexplained difference: %+v", d)
			continue
		}
		seen[key] = true
	}
	stale := 0
	for key, row := range allowed {
		if crsShardFor(row.File, cfg.Shards) != cfg.Shard {
			continue
		}
		if !seen[key] {
			stale++
			t.Errorf("explained difference no longer observed: %s", key)
		}
	}
	if stale > 0 {
		t.Logf("stale entries: %d", stale)
	}
	if t.Failed() {
		t.Logf("observed differences: %d; allowlist entries (all shards): %d", len(observed), len(rows))
	}
}

func TestCRSRegression(t *testing.T) {
	cfg := crsConfigFromEnv(t)
	if !t.Run("log assertions", crsLogAssertions) {
		t.Fatal("corpus log assertions are read wrongly")
	}
	started := time.Now()
	cases := loadProbeCases(t)
	set, err := bundledSignatureSet()
	if err != nil {
		t.Fatal(err)
	}
	pack, _ := bundledDetectionPack(t)
	inv, err := inventoryForSignatures(set)
	if err != nil {
		t.Fatal(err)
	}
	paranoia := map[int]int{}
	for _, e := range inv {
		paranoia[e.ID] = e.Paranoia
	}
	hosts := map[string]bool{"localhost": true, "managed.test": true}
	totalStages, totalCases := 0, 0
	for _, c := range cases {
		if crsShardFor(c.File, cfg.Shards) != cfg.Shard {
			continue
		}
		totalCases++
		for _, st := range c.Test.Stages {
			totalStages++
			if h := probeHosts(st.Input); h != "" {
				hosts[requestHost(h)] = true
			}
			if st.Input.Method != nil && *st.Input.Method == "CONNECT" {
				if h := requestHost(strings.ToLower(st.Input.URI)); h != "" {
					hosts[h] = true
				}
			}
		}
	}

	up := httptest.NewServer(http.HandlerFunc(probeReflect))
	defer up.Close()
	apps, refs, reps := crsFixtures(t, set, pack, up.URL, hosts)
	var observed []crsDiff
	for _, c := range cases {
		if crsShardFor(c.File, cfg.Shards) != cfg.Shard {
			continue
		}
		isResponse := strings.HasPrefix(path.Base(path.Dir(c.File)), "RESPONSE-")
		lvl := paranoia[c.Doc.RuleID]
		for _, st := range c.Test.Stages {
			if st.Output.Log != nil {
				for _, id := range st.Output.Log.ExpectIDs {
					if p := paranoia[id]; p > lvl {
						lvl = p
					}
				}
				for _, id := range st.Output.Log.NoExpectIDs {
					if p := paranoia[id]; p > lvl {
						lvl = p
					}
				}
			}
		}
		if lvl < 1 {
			lvl = 1
		}
		for si, st := range c.Test.Stages {
			raw, ok := buildProbeRequest(st.Input)
			if !ok {
				t.Fatalf("%s: could not build request", c.File)
			}
			br := parseProbeRequest(raw)
			base := crsStageResult{
				File: c.File, TestID: c.Test.TestID, Stage: si, Level: lvl, Response: isResponse,
				MatchRegex: regexOf(st.Output.Log, true), NoMatchRegex: regexOf(st.Output.Log, false),
				Framing: br.framing, ExpectStatus: st.Output.Status,
			}
			if st.Output.Log != nil {
				base.Expect = st.Output.Log.ExpectIDs
				base.NoExpect = st.Output.Log.NoExpectIDs
			}
			base.AegisPL1, base.CorazaPL1 = crsRunStagePair(t, apps, refs, reps, crsPairInput{raw: raw, br: br, pl: 1, response: false})
			if lvl == 1 && !isResponse {
				base.AegisNeeds, base.CorazaNeeds = base.AegisPL1, base.CorazaPL1
			} else {
				base.AegisNeeds, base.CorazaNeeds = crsRunStagePair(t, apps, refs, reps, crsPairInput{raw: raw, br: br, pl: lvl, response: isResponse})
			}
			observed = append(observed, crsStageDiffs(base)...)
		}
	}
	rows := crsLoadExplained(t)
	crsCheckAllowlist(t, cfg, observed, rows)
	if out := os.Getenv("CRS_REGRESSION_DUMP"); out != "" {
		raw, err := json.MarshalIndent(observed, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Printf("CRS regression shard %d/%d: cases=%d stages=%d differences=%d elapsed=%s\n", cfg.Shard, cfg.Shards, totalCases, totalStages, len(observed), time.Since(started))
}

type crsPairInput struct {
	raw      []byte
	br       builtRequest
	pl       int
	response bool
}

func crsStageDiffs(r crsStageResult) []crsDiff {
	var out []crsDiff
	if r.Level > 1 || r.Response {
		pl1RulesA := crsRuleSet(r.AegisPL1.RuleIDs)
		pl1RulesC := crsRuleSet(r.CorazaPL1.RuleIDs)
		out = append(out, crsDiffForStage(r, "default", pl1RulesA, pl1RulesC, crsAegisBlocked(r.AegisPL1), r.CorazaPL1.Blocked, r.AegisPL1.Status)...)
	}
	needsRulesA := crsRuleSet(r.AegisNeeds.RuleIDs)
	needsRulesC := crsRuleSet(r.CorazaNeeds.RuleIDs)
	out = append(out, crsDiffForStage(r, "needs", needsRulesA, needsRulesC, crsAegisBlocked(r.AegisNeeds), r.CorazaNeeds.Blocked, r.AegisNeeds.Status)...)
	return out
}

func crsRuleSet(ids []int) map[int]bool {
	out := map[int]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out
}

func crsRunStagePair(t *testing.T, apps map[cfgKey]*App, refs map[cfgKey]coraza.WAF, reps map[cfgKey]map[int]bool, in crsPairInput) (probeAegisResult, probeCorazaResult) {
	t.Helper()
	if in.br.framing {
		return probeAegisResult{Status: http.StatusBadRequest, Blocked: true, Signals: []string{"framing_refusal"}}, probeCorazaResult{}
	}
	if in.br.parseErr != nil {
		return probeAegisResult{Status: http.StatusBadRequest, NoEvent: true}, probeCorazaResult{}
	}
	app := crsAppFor(t, apps, in.pl, in.response)
	req, err := probeFreshRequest(in.raw)
	if err != nil {
		t.Fatalf("fresh request: %v", err)
	}
	aegis := probeRunAegis(t, app, req)
	ref, rep := crsRefFor(t, refs, reps, in.pl, in.response)
	czReq, err := probeFreshRequest(in.raw)
	if err != nil {
		t.Fatalf("fresh coraza request: %v", err)
	}
	coraza := probeRunCoraza(ref, managedSignatureOptions{Paranoia: in.pl, Threshold: 5, OutboundThreshold: 4}, czReq, in.response, rep)
	return aegis, coraza
}

func crsAppFor(t *testing.T, apps map[cfgKey]*App, pl int, response bool) *App {
	t.Helper()
	k := cfgKey{pl, response}
	if a := apps[k]; a != nil {
		return a
	}
	t.Fatalf("missing Aegis fixture for level %d response=%v", pl, response)
	return nil
}

func crsRefFor(t *testing.T, refs map[cfgKey]coraza.WAF, reps map[cfgKey]map[int]bool, pl int, response bool) (coraza.WAF, map[int]bool) {
	t.Helper()
	k := cfgKey{pl, response}
	if w := refs[k]; w != nil {
		return w, reps[k]
	}
	t.Fatalf("missing Coraza fixture for level %d response=%v", pl, response)
	return nil, nil
}

func crsFixtures(t *testing.T, set signatureSet, pack detectionPack, upstream string, hosts map[string]bool) (map[cfgKey]*App, map[cfgKey]coraza.WAF, map[cfgKey]map[int]bool) {
	t.Helper()
	apps := map[cfgKey]*App{}
	refs := map[cfgKey]coraza.WAF{}
	reps := map[cfgKey]map[int]bool{}
	for pl := 1; pl <= 4; pl++ {
		for _, response := range []bool{false, true} {
			k := cfgKey{pl, response}
			opts := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: pl, Threshold: 5, BodyLimit: 1 << 20}
			if response {
				opts.ResponseMode = "block"
			}
			apps[k] = probeFixture(t, set, pack, opts, upstream, hosts)
			refOpts := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: false, Paranoia: pl, Threshold: 5, BodyLimit: 1 << 20}
			if response {
				refOpts.ResponseMode = "block"
			}
			_, normalized, err := testRuntimeFor(set, refOpts, nil)
			if err != nil {
				t.Fatal(err)
			}
			refs[k], reps[k] = probeCorazaCompile(t, set, normalized, response)
		}
	}
	return apps, refs, reps
}

func regexOf(l *probeLog, match bool) string {
	if l == nil {
		return ""
	}
	if match {
		return l.MatchRegex
	}
	return l.NoMatchRegex
}
