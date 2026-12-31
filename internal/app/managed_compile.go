package app

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
)

// compileManagedSignatures builds the shared engine family for one engine
// key. The returned options are the validated, normalized set the caller
// must carry on the binding: the runtime itself is shared across policies,
// so every per-transaction tuning read (mode, thresholds, exclusions,
// methods, content types) comes from those options, not the engine.
func compileManagedSignatures(set signatureSet, options managedSignatureOptions) (*managedSignatureRuntime, managedSignatureOptions, error) {
	options, e := normalizeManagedSignatures(options)
	if e != nil {
		return nil, options, e
	}
	options = effectiveManagedOptions(options, options.Mode)
	known, e := managedExclusionKnowledge(set, options)
	if e != nil {
		return nil, options, e
	}
	options, e = expandScopedExclusionCategories(set, options)
	if e != nil {
		return nil, options, e
	}
	// Selected application presets expand to additional scoped exclusions
	// here, after operator entries were checked, so preset rules missing
	// from a curated set are skipped instead of failing the policy.
	options.ScopedExclusions = append(options.ScopedExclusions, presetScopedExclusions(options.ApplicationPresets, known)...)
	// The engine is always DetectionOnly: mode, thresholds, exclusions,
	// methods and content types are applied per transaction (issue #236), so
	// a block-mode engine is byte-identical to the observe-mode engine every
	// other policy with these compile-relevant fields shares. Denials are
	// taken by the request and response paths from the matched rules.
	base := managedBaseConfiguration(set, options)
	// Buffered response inspection runs on the request engine's own
	// transaction, so the response rules join that engine whenever response
	// inspection is on (stream windows compile their own engine below).
	// ResponseMode observe/block share it: the engine stays DetectionOnly
	// and the buffered path applies the denial itself.
	request := base.WithDirectivesFromFile("@owasp_crs/REQUEST-*.conf")
	if options.ResponseMode != "off" {
		request = request.WithDirectivesFromFile("@owasp_crs/RESPONSE-*.conf")
	}
	reportable := map[int]bool{}
	headerRules := newHeaderRuleCollector()
	waf, e := coraza.NewWAF(experimental.WAFConfigWithRuleObserver(request, func(rule types.RuleMetadata) {
		markManagedReportable(reportable, rule)
		headerRules.observe(rule)
	}))
	if e != nil {
		return nil, options, refused("managed signature configuration could not compile", refusalProblem{Code: codePrecondition, Field: "spec.managed_signatures", Hint: "check the managed signature settings and signature set files"})
	}
	// Set-derived confirmation patterns ride the shared runtime: their
	// extraction depends on the set (and its mounted detection pack) alone,
	// while the per-transaction waiver modes decide whether they are used.
	var mailHeaders *regexp.Regexp
	if setHasDetectionPack(set) {
		mailHeaders = mailHeaderPattern(mountedDetectionPack(set))
	}
	runtime := &managedSignatureRuntime{Key: managedEngineKey(options), Set: set, WAF: waf, HasBlockingRule: known[proseBlockingRule], UnixCommands: unixCommandPatterns(set), MailHeaders: mailHeaders, Reportable: reportable, WindowsCommands: windowsCommandPatterns(set), WrappedMethodList: methodListWrapped(set), ParameterRuleHelpers: parameterRuleHelpers(set), JSONSQL: jsonSQLPatternForSet(set.Files)}
	runtime.HeaderRules = headerRules.index()
	if len(runtime.HeaderRules.byHeader) > 0 {
		runtime.HeaderResults = newHeaderResultCache()
	}
	if e = attachFamilyEngines(runtime, managedCompileStages{
		literal:  func() (coraza.WAF, coraza.WAF, error) { return compileLiteralEngines(base, options, known) },
		stream:   func() (coraza.WAF, error) { return compileStreamEngine(base, options) },
		anchored: func() (coraza.WAF, error) { return compileAnchoredTextWAF(base, known) },
	}); e != nil {
		return nil, options, e
	}
	return runtime, options, nil
}

// managedCompileStages compiles the family members beside the main WAF. It
// is a set of closures so the partial-family cleanup can be exercised
// without a signature set whose main engine succeeds and a sibling fails.
type managedCompileStages struct {
	literal  func() (coraza.WAF, coraza.WAF, error)
	stream   func() (coraza.WAF, error)
	anchored func() (coraza.WAF, error)
}

// attachFamilyEngines compiles the decode/literal, streaming and
// anchored-text engines onto the runtime that already owns the main WAF.
// When any stage fails, the runtime is closed before returning so the
// engines compiled so far release their memoized-pattern ownership instead
// of retaining it forever.
func attachFamilyEngines(runtime *managedSignatureRuntime, stages managedCompileStages) error {
	decodeWAF, literalWAF, e := stages.literal()
	if e != nil {
		closeManagedRuntime(runtime)
		return e
	}
	runtime.DecodeWAF, runtime.LiteralWAF = decodeWAF, literalWAF
	streamWAF, e := stages.stream()
	if e != nil {
		closeManagedRuntime(runtime)
		return e
	}
	runtime.StreamWAF = streamWAF
	anchoredWAF, e := stages.anchored()
	if e != nil {
		closeManagedRuntime(runtime)
		return e
	}
	runtime.AnchoredTextWAF = anchoredWAF
	return nil
}

// managedExclusionKnowledge validates that every excluded rule exists in
// the set and returns the set's known rule ids.
func managedExclusionKnowledge(set signatureSet, options managedSignatureOptions) (map[int]bool, error) {
	known := signatureIDs(set.Files)
	for n, id := range options.Exclusions {
		if !known[id] {
			return nil, signatureRuleRefusal(set, options, fmt.Sprintf("spec.managed_signatures.excluded_rule_ids[%d]", n), id, "excluded")
		}
	}
	for n, exception := range options.ScopedExclusions {
		for j, id := range exception.RuleIDs {
			if !known[id] {
				return nil, signatureRuleRefusal(set, options, fmt.Sprintf("spec.managed_signatures.scoped_exclusions[%d].rule_ids[%d]", n, j), id, "scoped")
			}
		}
	}
	return known, nil
}

// managedBaseSettings builds the SecLang settings shared by the engine base.
// Connector bounds are authoritative; one extra engine byte avoids treating
// an exactly-at-limit body as oversize (Coraza rejects on >=). The anomaly
// thresholds are NOT set here: REQUEST-901-INITIALIZATION defaults them only
// when unset, so applyManagedTuning's per-transaction values win and
// engines are shared across thresholds.
func managedBaseSettings(options managedSignatureOptions) string {
	responseAccess := "Off"
	if options.ResponseMode != "off" {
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
	return settings + rxPreFilterDirective(options)
}

// managedBaseConfiguration builds the shared engine base.
func managedBaseConfiguration(set signatureSet, options managedSignatureOptions) coraza.WAFConfig {
	base := coraza.NewWAFConfig().WithRootFS(engineSignatureFiles(set.Files)).WithDebugLogger(debuglog.Noop()).WithErrorCallback(func(types.MatchedRule) {}).WithDirectivesFromFile("@coraza.conf-recommended").WithDirectivesFromFile("@crs-setup.conf.example").WithDirectives(managedBaseSettings(options) + xmlMediaTypesDirectives(options.XMLMediaTypes) + textMediaTypesDirectives(options.TextMediaTypes) + browserMediaTypesDirectives(options) + grpcWebTextDirectives(options) + "\n")
	// A detection-pack policy compiles from a derived set whose files carry
	// the mounted pack (see mergedDetectionSet); include those rules before
	// the CRS request rules so their anomaly-score contributions land before
	// the blocking evaluation. Sets without mounted files are unchanged.
	if setHasDetectionPack(set) {
		base = base.WithDirectivesFromFile(detectionPackMount + "*.conf")
	}
	return base
}

// setHasDetectionPack reports whether a signature set carries feed-shipped
// detection pack files at the pack mount.
func setHasDetectionPack(set signatureSet) bool {
	for name := range set.Files {
		if strings.HasPrefix(name, detectionPackMount) {
			return true
		}
	}
	return false
}

// mountedDetectionPack builds the detection-pack view of a set whose files
// carry the mounted pack (see mergedDetectionSet): the mail-header pattern
// (issue #355) is extracted from the pack's files, which the merge keeps
// under the pack mount.
func mountedDetectionPack(set signatureSet) detectionPack {
	mounted := detectionPack{Files: signatureFS{}}
	for name, content := range set.Files {
		if strings.HasPrefix(name, detectionPackMount) {
			mounted.Files[name] = content
		}
	}
	return mounted
}

// markManagedReportable records the rule ids whose matches are reported:
// CRS detection rules that carry a msg directive, the engine setup rules
// (2000xx) that explain body and argument denials that are not signature
// matches (issue #117), and detection pack rules (6000xx, issue #149).
func markManagedReportable(reportable map[int]bool, rule types.RuleMetadata) {
	engine := rule.ID() >= 200000 && rule.ID() < 201000
	if (rule.ID() >= 910000 && rule.ID() < 959000 || detectionPackBand(rule.ID()) || engine) && signatureMessage.MatchString(rule.Raw()) {
		reportable[rule.ID()] = true
	}
}

// compileLiteralEngines compiles the decode engine that inspects decoded
// values and the literal engine behind the confirmations: GraphQL string
// literals, confirmed upload names (issue #252) and OData query literals
// (issue #297). The GraphQL literals are inspected whatever the
// graphql_confirmation setting decided about the waiver, so the engine
// compiles whenever the set carries the inbound blocking evaluation the
// literal pass hangs from; the upload-name, OData and XML-document
// channels run under that same evaluation, so their switches are subsumed
// by it. Rule exclusions are per-transaction removals now, so neither
// engine compiles an exclusion slice.
func compileLiteralEngines(base coraza.WAFConfig, options managedSignatureOptions, known map[int]bool) (decodeWAF, literalWAF coraza.WAF, e error) {
	if options.DecodeInspection != "on" && !known[proseBlockingRule] {
		return nil, nil, nil
	}
	literalWAF, e = compileDecodeWAF(base, "")
	if e != nil {
		return nil, nil, refused("decode inspection configuration could not compile", refusalProblem{Code: codePrecondition, Field: "spec.managed_signatures.decode_inspection", Hint: "check the decode inspection setting"})
	}
	if options.DecodeInspection == "on" {
		decodeWAF = literalWAF
	}
	return decodeWAF, literalWAF, nil
}

// compileStreamEngine compiles the streaming response engine: the response
// rules on top of the initialization-only request rules, so windowed
// streaming responses can be inspected incrementally.
func compileStreamEngine(base coraza.WAFConfig, options managedSignatureOptions) (coraza.WAF, error) {
	if options.ResponseMode == "off" {
		return nil, nil
	}
	stream := base.WithDirectivesFromFile("@owasp_crs/REQUEST-901-INITIALIZATION.conf").WithDirectivesFromFile("@owasp_crs/RESPONSE-*.conf")
	streamWAF, e := coraza.NewWAF(stream)
	if e != nil {
		return nil, refused("streaming signature configuration could not compile", refusalProblem{Code: codePrecondition, Field: "spec.managed_signatures.stream_window_bytes", Hint: "check the streaming window setting"})
	}
	return streamWAF, nil
}
