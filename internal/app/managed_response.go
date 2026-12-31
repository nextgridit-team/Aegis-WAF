package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/types"
)

const (
	// managedTargetMaxNames caps the target names recorded per request across
	// every matched detection rule.
	managedTargetMaxNames = 16
	// managedTargetMaxBytes caps each recorded collection plus key name.
	managedTargetMaxBytes = 160
)

type managedResponseKey struct{}

// The transaction is used sequentially by request inspection and ModifyResponse.
// A bounded reservation spans the two phases only when responses are enabled.
type managedResponseState struct {
	app      *App
	site     Site
	clientIP netip.Addr
	reliable bool
	runtime  *managedSignatureRuntime
	options  managedSignatureOptions
	result   *managedSignatureResult
	blocked  *bool
	tx       types.Transaction
	release  func()
	cancel   context.CancelFunc
	once     sync.Once
	// inspectionUS accumulates the WAF's own buffered response-inspection
	// time so the forwarding path can subtract it from the measured upstream
	// span (WAF-added = duration - upstream must not count WAF work as
	// upstream time). Streaming windows stay separate samples.
	inspectionUS atomic.Int64
}

func (s *managedResponseState) Close() {
	if s.tx != nil {
		if e := s.tx.Close(); e != nil {
			slog.Warn("closing the managed response inspection transaction failed", "error", e)
		}
		s.tx = nil
	}
	s.once.Do(func() {
		if s.release != nil {
			s.release()
		}
	})
}
func collectManagedMatches(tx types.Transaction, options managedSignatureOptions, runtime *managedSignatureRuntime, result *managedSignatureResult) {
	ids := map[int]bool{}
	for _, id := range result.RuleIDs {
		ids[id] = true
	}
	engineRule := managedDenyRule(tx, runtime, result, ids)
	result.RuleIDs = result.RuleIDs[:0]
	for id := range ids {
		result.RuleIDs = append(result.RuleIDs, id)
	}
	sort.Ints(result.RuleIDs)
	result.Matches = len(result.RuleIDs)
	if len(result.RuleIDs) > 128 {
		result.RuleIDs = result.RuleIDs[:128]
	}
	result.Targets = collectManagedTargets(tx, result.RuleIDs)
	result.TargetsUntrusted = len(result.Targets) > 0
	if result.RequestBodyError == "" && engineRule != 0 && engineRule != 200009 && engineRule != responseArgumentLimitRule {
		result.RequestBodyError = engineRuleReason(engineRule, options.ArgumentLimit)
	}
}

// collectManagedTargets records where each reported matched detection rule
// hit: the rule variable and its key (such as ARGS:q or
// REQUEST_HEADERS:user-agent), never the matched value. Bounds keep a hostile
// request from inflating the record: at most sixteen names per request and
// 160 bytes each. Scoring rules such as 949110 are omitted.
func collectManagedTargets(tx types.Transaction, ruleIDs []int) map[int][]string {
	if len(ruleIDs) == 0 {
		return nil
	}
	wanted := make(map[int]bool, len(ruleIDs))
	for _, id := range ruleIDs {
		wanted[id] = true
	}
	parts := map[int][]string{}
	seen := map[int]map[string]bool{}
	count := 0
collect:
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if !wanted[id] || managedScoringRule(id) {
			continue
		}
		for _, data := range match.MatchedDatas() {
			if count >= managedTargetMaxNames {
				break collect
			}
			if addManagedTarget(id, data.Variable().Name(), data.Key(), parts, seen) {
				count++
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return parts
}

// managedScoringRule reports whether a rule is CRS's anomaly evaluation rather
// than a detection, so its target names add nothing an operator can scope.
func managedScoringRule(id int) bool {
	return id == proseBlockingRule || id == outboundBlockingRule
}

func addManagedTarget(id int, name, key string, parts map[int][]string, seen map[int]map[string]bool) bool {
	if name == "" {
		return false
	}
	part := managedTargetName(name, key)
	if seen[id] == nil {
		seen[id] = map[string]bool{}
	}
	if seen[id][part] {
		return false
	}
	seen[id][part] = true
	parts[id] = append(parts[id], part)
	return true
}

// managedTargetName builds the collection plus key display name, replaces
// invalid UTF-8 and caps the result at managedTargetMaxBytes without cutting
// a rune in half.
func managedTargetName(name, key string) string {
	part := name
	if key != "" {
		part += ":" + key
	}
	part = strings.ToValidUTF8(part, "\uFFFD")
	if len(part) <= managedTargetMaxBytes {
		return part
	}
	cut := managedTargetMaxBytes
	for cut > 0 && !utf8.RuneStart(part[cut]) {
		cut--
	}
	return part[:cut]
}

// managedDenyRule folds the matched rules into the reportable id set and
// returns the engine deny rule that explains the denial, if any. The
// threshold-waived blocking evaluation is not a detection (issue #148);
// argument-limit rules win over parse failures so the recorded reason stays
// actionable (issue #117).
func managedDenyRule(tx types.Transaction, runtime *managedSignatureRuntime, result *managedSignatureResult, ids map[int]bool) int {
	engineRule := 0
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if id == proseBlockingRule && result.belowThreshold {
			continue
		}
		if runtime.Reportable[id] {
			ids[id] = true
		}
		// Engine deny rules explain request-side denials that are not
		// signature matches.
		if engineDenyRules[id] && (engineRule == 0 || id == 200004 || id == 200005) {
			engineRule = id
		}
	}
	return engineRule
}

// engineDenyRules are the @coraza.conf-recommended rules, and the
// text/plain and gRPC-Web text rules beside them, that reject a request
// themselves: every rule the bundled configuration denies with is
// enforced, with its id recorded and a reason on the denial. The
// remaining engine rules (200000/200001/200006 body processor
// selectors) are pass rules that match every request of their content
// type and must not be read as denials; they are the only intentional
// omissions. 200012 (response argument limit, phase 4) is applied by the
// response path, which records the response_inspection state
// argument_limit.
var engineDenyRules = map[int]bool{
	200002: true, // request body failed to parse
	200003: true, // multipart body failed strict validation
	200004: true, // argument limit reached (GET/path)
	200005: true, // argument limit reached (POST body)
	200007: true, // multipart filename charset outside the allowed list
	200009: true, // request URI failed to parse
	200010: true, // request body charset outside the allowed list
	200011: true, // request body charset declared more than once
	200012: true, // response argument limit reached (phase 4)
	200013: true, // more than one Content-Type request header
	200016: true, // filename parameter inside a quoted multipart part name

	plainRefusedRule: true, // text/plain body is cross-site or another format

	grpcWebTextRefusedRule: true, // gRPC-Web text body is malformed, compressed or over a bound
}

// engineHeaderDenyRules are the engine deny rules that interrupt in the
// header phase; the request path applies them there, before any body read,
// preserving the phase the compiled engine denied in.
var engineHeaderDenyRules = map[int]bool{
	200004: true, // argument limit reached (GET/path)
	200009: true, // request URI failed to parse
	200013: true, // more than one Content-Type request header
}

// engineRuleReason explains an engine setup denial without recording any
// request values. The argument limit is the policy option, so the reason
// names the configured value rather than the request that tripped it.
func engineRuleReason(id, argumentLimit int) string {
	switch id {
	case 200004, 200005:
		return fmt.Sprintf("argument limit %d exceeded", argumentLimit)
	case 200003:
		return "multipart request body failed strict validation"
	case 200007:
		return "multipart filename charset is not allowed"
	case 200010:
		return "request body charset is not allowed"
	case 200011:
		return "request body charset is declared more than once"
	case 200013:
		return "more than one Content-Type request header"
	case 200016:
		return "multipart part name carries a filename parameter"
	case plainRefusedRule:
		return "text/plain body is cross-site or not plain text"
	case grpcWebTextRefusedRule:
		return "gRPC-Web text body is malformed, compressed or over a bound"
	default:
		return "request body failed to parse"
	}
}

type managedResponseError struct{}

func (managedResponseError) Error() string {
	return "upstream response rejected by managed signature protection"
}

func (s *managedResponseState) reject(reason string) error {
	s.result.ResponseInspection = reason
	*s.blocked = true
	return managedResponseError{}
}

func inspectManagedResponse(response *http.Response) error {
	s, ok := response.Request.Context().Value(managedResponseKey{}).(*managedResponseState)
	if !ok || s == nil || s.tx == nil {
		return nil
	}
	return s.inspect(response)
}

func (s *managedResponseState) inspect(response *http.Response) (err error) {
	started := time.Now()
	if s.app != nil {
		defer func() {
			d := time.Since(started)
			s.inspectionUS.Add(d.Microseconds())
			s.app.prom.observeInspection("response", d)
		}()
	}
	tx := s.tx
	buffered := false
	defer func() {
		if recover() != nil {
			err = s.reject("error")
		}
		collectManagedMatches(tx, s.options, s.runtime, s.result)
		if e := tx.Close(); e != nil {
			slog.Warn("closing the managed response inspection transaction failed", "error", e)
		}
		s.tx = nil
		if !buffered {
			s.Close()
		}
	}()
	options := s.options
	enforce := options.ResponseMode == "block"
	for key, values := range response.Header {
		for _, value := range values {
			tx.AddResponseHeader(key, value)
		}
	}
	interruption := tx.ProcessResponseHeaders(response.StatusCode, response.Proto)
	if reject, _ := managedInterruption(interruption); reject && enforce {
		return s.reject("headers")
	}
	switch {
	case response.StatusCode == http.StatusSwitchingProtocols:
		s.result.ResponseInspection = "skipped_upgrade"
		return nil
	case response.Request.Method == "HEAD" || response.StatusCode == 204 || response.StatusCode == 304 || response.Body == nil || response.Body == http.NoBody:
		s.result.ResponseInspection = "no_body"
		return nil
	}
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaErr != nil {
		// An absent or malformed Content-Type has no media type; keep the
		// existing empty-type fallthrough so body eligibility is unchanged.
		mediaType = ""
	}
	if mediaType == "text/event-stream" || s.site.TrafficProfile == "streaming" {
		return s.stream(response, mediaType)
	}
	if !tx.IsResponseBodyAccessible() || !tx.IsResponseBodyProcessable() {
		s.result.ResponseInspection = "skipped_content_type"
		return nil
	}
	if encoding := response.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		s.result.ResponseInspection = "unsupported_encoding"
		if enforce {
			return s.reject("unsupported_encoding")
		}
		return nil
	}
	if enforce && options.ResponseBodyLimitAction == "reject" && response.ContentLength > int64(options.ResponseBodyLimit) {
		return s.reject("body_limit")
	}
	// Cancel the upstream request if an eligible body stalls while being buffered.
	// No timer is applied to exempt streams or after the bounded prefix is read.
	timer := time.AfterFunc(5*time.Second, s.cancel)
	prefix, readErr := io.ReadAll(io.LimitReader(response.Body, int64(options.ResponseBodyLimit)+1))
	stopped := timer.Stop()
	if readErr != nil || !stopped {
		return s.reject("read_error_or_timeout")
	}
	inspected := prefix
	s.result.ResponseInspection = "complete"
	if len(prefix) > options.ResponseBodyLimit {
		s.result.ResponseInspection = "partial"
		if enforce && options.ResponseBodyLimitAction == "reject" {
			return s.reject("body_limit")
		}
		inspected = prefix[:options.ResponseBodyLimit]
	}
	interruption, _, e := tx.WriteResponseBody(inspected)
	if e != nil {
		return s.reject("error")
	}
	if reject, _ := managedInterruption(interruption); reject && enforce {
		return s.reject("match")
	}
	interruption, e = tx.ProcessResponseBody()
	if e != nil {
		return s.reject("error")
	}
	if reject, _ := managedInterruption(interruption); reject && enforce {
		return s.reject("match")
	}
	// The engine is DetectionOnly: CRS's outbound blocking evaluation
	// (959100, phase 4) matches without disrupting, and the per-transaction
	// outbound threshold set before phase 3 made its comparison carry this
	// policy's threshold. Apply its denial here, exactly where the compiled
	// engine's deny interrupted. The response-side argument limit (200012,
	// phase 4) is applied before it, in the order the rules are compiled.
	if matchedResponseArgumentLimit(tx) {
		if enforce {
			return s.reject("argument_limit")
		}
		s.result.ResponseInspection = "argument_limit"
	}
	if enforce && matchedOutboundThreshold(tx) {
		return s.reject("match")
	}
	// Replay exactly the consumed bytes, including the sentinel byte. The body
	// owns the reservation until the prefix has been forwarded or closed.
	response.Body = &bufferedSignatureBody{prefix: bytes.NewReader(prefix), original: response.Body, release: s.Close}
	buffered = true
	return nil
}
