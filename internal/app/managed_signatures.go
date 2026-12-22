package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	conf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jackc/pgx/v5"
	"github.com/jcchavezs/mergefs"
)

const maxSignatureBundleBytes = 8 << 20

type managedSignatureOptions struct {
	AllowedMethods          []string             `json:"allowed_methods,omitempty"`
	AllowedContentTypes     []string             `json:"allowed_content_types,omitempty"`
	StreamWindowBytes       int                  `json:"stream_window_bytes,omitempty"`
	ProseConfirmation       string               `json:"prose_confirmation,omitempty"`
	GraphQLConfirmation     string               `json:"graphql_confirmation,omitempty"`
	ApplicationPresets      []string             `json:"application_presets,omitempty"`
	ScopedExclusions        []signatureException `json:"scoped_exclusions,omitempty"`
	RichTextFields          []richTextField      `json:"rich_text_fields,omitempty"`
	SetID                   string               `json:"set_id"`
	Mode                    string               `json:"mode"`
	Paranoia                int                  `json:"paranoia_level"`
	Threshold               int                  `json:"inbound_threshold"`
	BodyLimit               int                  `json:"body_limit_bytes"`
	BodyLimitAction         string               `json:"body_limit_action"`
	ResponseMode            string               `json:"response_mode"`
	ResponseBodyLimit       int                  `json:"response_body_limit_bytes"`
	ResponseBodyLimitAction string               `json:"response_body_limit_action"`
	OutboundThreshold       int                  `json:"outbound_threshold"`
	ArgumentLimit           int                  `json:"argument_limit"`
	DecodeInspection        string               `json:"decode_inspection,omitempty"`
	XMLMediaTypes           string               `json:"xml_media_types,omitempty"`
	TextMediaTypes          string               `json:"text_media_types,omitempty"`
	HeaderInspection        string               `json:"header_inspection,omitempty"`
	PathInspection          string               `json:"path_inspection,omitempty"`
	XMLInspection           string               `json:"xml_inspection,omitempty"`
	XMLInspectionStrict     string               `json:"xml_inspection_strict,omitempty"`
	Exclusions              []int                `json:"excluded_rule_ids"`
}
type signatureSet struct {
	Curation  *signatureCuration `json:"curation,omitempty"`
	ID        string             `json:"id"`
	Name      string             `json:"name"`
	Version   string             `json:"version"`
	Digest    string             `json:"digest"`
	RuleCount int                `json:"rule_count"`
	Files     signatureFS        `json:"files,omitempty"`
}
type managedSignatureRuntime struct {
	// Key is the shared-engine cache key this engine is indexed under (see
	// managedEngineKey); the engine is shared by every policy whose options
	// carry the same key. Per-policy fields never live here: the request and
	// response paths read them from the binding's ManagedOptions.
	Key       string
	Set       signatureSet
	WAF       coraza.WAF
	StreamWAF coraza.WAF
	DecodeWAF coraza.WAF
	// HasBlockingRule reports whether the set carries CRS's inbound anomaly
	// evaluation (949110). The prose, GraphQL and rich-text confirmations
	// only change the blocking decision when it does; per-request switches
	// live in the binding's options.
	HasBlockingRule bool
	// LiteralWAF inspects GraphQL string literals: the decode engine's
	// detectors, compiled even when decode inspection itself is off.
	LiteralWAF coraza.WAF
	Reportable map[int]bool
}
type managedSignatureResult struct {
	StreamBytes        int64  `json:"stream_bytes,omitempty"`
	StreamWindows      int    `json:"stream_windows,omitempty"`
	SetID              string `json:"set_id,omitempty"`
	Version            string `json:"version,omitempty"`
	Mode               string `json:"mode,omitempty"`
	RuleIDs            []int  `json:"rule_ids,omitempty"`
	Matches            int    `json:"matched_count,omitempty"`
	Inspection         string `json:"inspection,omitempty"`
	RequestBodyError   string `json:"request_body_error,omitempty"`
	ResponseInspection string `json:"response_inspection,omitempty"`
	ResponseMode       string `json:"response_mode,omitempty"`
	// Decoded names the request values whose Base64-decoded form matched
	// (field, transformation chain, rule ids); never the decoded text.
	Decoded []decodedField `json:"decoded,omitempty"`
	// XML names the field and kind of an XML entity declaration, external
	// DTD or XInclude (layer "xml", issue #160); never the declaration.
	XML *xmlFinding `json:"xml,omitempty"`
	// ProseWaived lists SQLi/XSS regex rules whose hits matched only plain
	// prose that libinjection did not confirm; their weight was not counted
	// toward the inbound threshold. They stay in RuleIDs.
	ProseWaived []int `json:"prose_waived_rule_ids,omitempty"`
	// GraphQLFields names the arguments confirmed as valid GraphQL documents
	// and GraphQLWaived the regex rules whose weight on them was not counted;
	// their string literals were inspected separately (Decoded, chain
	// graphql_string).
	GraphQLFields []string `json:"graphql_fields,omitempty"`
	GraphQLWaived []int    `json:"graphql_waived_rule_ids,omitempty"`
	// RichTextWaived lists the rules whose weight on a declared rich-text
	// field was not counted toward the inbound threshold (issue #192);
	// they stay in RuleIDs.
	RichTextWaived []int `json:"rich_text_waived_rule_ids,omitempty"`
	// HeaderFields names the request headers whose values, inspected as
	// arguments header.<name>, matched a rule; never the values.
	HeaderFields []string `json:"header_fields,omitempty"`
	// PathFields names the URL path segments that, inspected as arguments
	// path.<n>, matched a rule; never the values.
	PathFields []string `json:"path_fields,omitempty"`
	// belowThreshold: CRS evaluated the threshold but the request stayed
	// below it once prose weight was removed, so 949110 is not reported.
	belowThreshold bool
}

var signatureIDPattern = regexp.MustCompile(`\bid\s*:\s*([0-9]+)`)
var bundledSetOnce sync.Once
var bundledSet signatureSet
var bundledSetError error

func normalizeManagedSignatures(o managedSignatureOptions) (managedSignatureOptions, error) {
	if len(o.AllowedMethods) > 16 {
		return o, invalid("at most 16 allowed HTTP methods")
	}
	seenMethods := map[string]bool{}
	methods := []string{}
	for _, method := range o.AllowedMethods {
		method = strings.ToUpper(strings.TrimSpace(method))
		if !methodName.MatchString(method) {
			return o, invalid("allowed methods must be HTTP method names of 1–24 letters")
		}
		if !seenMethods[method] {
			methods = append(methods, method)
			seenMethods[method] = true
		}
	}
	if len(methods) > 0 {
		sort.Strings(methods)
		o.AllowedMethods = methods
	} else {
		o.AllowedMethods = nil
	}
	if len(o.AllowedContentTypes) > 16 {
		return o, invalid("at most 16 allowed request content types")
	}
	seenContentTypes := map[string]bool{}
	contentTypes := []string{}
	for _, contentType := range o.AllowedContentTypes {
		contentType = strings.ToLower(strings.TrimSpace(contentType))
		if !mediaTypeToken.MatchString(contentType) {
			return o, invalid("allowed content types must be type/subtype tokens of 1–64 characters each, without parameters")
		}
		if !seenContentTypes[contentType] {
			contentTypes = append(contentTypes, contentType)
			seenContentTypes[contentType] = true
		}
	}
	if len(contentTypes) > 0 {
		sort.Strings(contentTypes)
		o.AllowedContentTypes = contentTypes
	} else {
		o.AllowedContentTypes = nil
	}
	if o.StreamWindowBytes != 0 && (o.StreamWindowBytes < 4096 || o.StreamWindowBytes > 65536) {
		return o, invalid("policy streaming window must be 4096–65536 bytes or 0 to retain the legacy host setting")
	}
	if o.Mode == "" {
		o.Mode = "off"
	}
	if o.Mode != "off" && o.Mode != "observe" && o.Mode != "block" {
		return o, invalid("managed signature mode must be off, observe or block")
	}
	if o.ProseConfirmation == "" {
		o.ProseConfirmation = "on"
	}
	if o.ProseConfirmation != "on" && o.ProseConfirmation != "off" {
		return o, invalid("prose confirmation must be on or off")
	}
	if o.GraphQLConfirmation == "" {
		o.GraphQLConfirmation = "on"
	}
	if o.GraphQLConfirmation != "on" && o.GraphQLConfirmation != "off" {
		return o, invalid("GraphQL confirmation must be on or off")
	}
	if o.Paranoia == 0 {
		o.Paranoia = 1
	}
	if o.Threshold == 0 {
		o.Threshold = 5
	}
	if o.BodyLimit == 0 {
		o.BodyLimit = 64 << 10
	}
	if o.BodyLimitAction == "" {
		o.BodyLimitAction = "reject"
	}
	if o.ResponseMode == "" {
		o.ResponseMode = "off"
	}
	if o.ResponseBodyLimit == 0 {
		o.ResponseBodyLimit = 256 << 10
	}
	if o.ResponseBodyLimitAction == "" {
		o.ResponseBodyLimitAction = "reject"
	}
	if o.OutboundThreshold == 0 {
		o.OutboundThreshold = 4
	}
	if o.ArgumentLimit == 0 {
		o.ArgumentLimit = 1000
	}
	if o.DecodeInspection == "" {
		o.DecodeInspection = "on"
	}
	if o.DecodeInspection != "on" && o.DecodeInspection != "off" {
		return o, invalid("decode inspection must be on or off")
	}
	if o.XMLMediaTypes == "" {
		o.XMLMediaTypes = "on"
	}
	if o.XMLMediaTypes != "on" && o.XMLMediaTypes != "off" {
		return o, invalid("xml media types must be on or off")
	}
	if o.TextMediaTypes == "" {
		o.TextMediaTypes = "on"
	}
	if o.TextMediaTypes != "on" && o.TextMediaTypes != "off" {
		return o, invalid("text media types must be on or off")
	}
	if o.HeaderInspection == "" {
		o.HeaderInspection = "on"
	}
	if o.HeaderInspection != "on" && o.HeaderInspection != "off" {
		return o, invalid("header inspection must be on or off")
	}
	if o.PathInspection == "" {
		o.PathInspection = "on"
	}
	if o.PathInspection != "on" && o.PathInspection != "off" {
		return o, invalid("path inspection must be on or off")
	}
	if o.XMLInspection == "" {
		o.XMLInspection = "on"
	}
	if o.XMLInspection != "on" && o.XMLInspection != "off" {
		return o, invalid("XML inspection must be on or off")
	}
	if o.XMLInspectionStrict == "" {
		o.XMLInspectionStrict = "off"
	}
	if o.XMLInspectionStrict != "on" && o.XMLInspectionStrict != "off" {
		return o, invalid("XML inspection strict must be on or off")
	}
	if (o.BodyLimitAction != "reject" && o.BodyLimitAction != "process_partial") || (o.ResponseBodyLimitAction != "reject" && o.ResponseBodyLimitAction != "process_partial") {
		return o, invalid("body limit action must be reject or process_partial")
	}
	if o.ResponseMode != "off" && o.ResponseMode != "observe" && o.ResponseMode != "block" {
		return o, invalid("response mode must be off, observe or block")
	}
	if o.ResponseBodyLimit < 4096 || o.ResponseBodyLimit > 1<<20 || o.OutboundThreshold < 1 || o.OutboundThreshold > 100 {
		return o, invalid("provide response body limit 4096–1048576 bytes and outbound threshold 1–100")
	}
	if o.Paranoia < 1 || o.Paranoia > 4 || o.Threshold < 1 || o.Threshold > 100 || o.BodyLimit < 4096 || o.BodyLimit > 1<<20 {
		return o, invalid("provide signature paranoia 1–4, threshold 1–100 and body limit 4096–1048576 bytes")
	}
	if o.ArgumentLimit < 1 || o.ArgumentLimit > 10000 {
		return o, invalid("provide body argument limit 1–10000 values")
	}
	if len(o.SetID) > 128 || (o.Mode != "off" && o.SetID == "") {
		return o, invalid("load and select a managed signature set")
	}
	if len(o.Exclusions) > 100 {
		return o, invalid("at most 100 managed rule exclusions")
	}
	ids := map[int]bool{}
	out := []int{}
	for _, id := range o.Exclusions {
		if id < 900000 || id > 999999 {
			return o, invalid("excluded rule IDs must be CRS rule IDs")
		}
		if !ids[id] {
			ids[id] = true
			out = append(out, id)
		}
	}
	sort.Ints(out)
	o.Exclusions = out
	var e error
	o.ScopedExclusions, e = normalizeSignatureExceptions(o.ScopedExclusions)
	if e != nil {
		return o, e
	}
	o.ApplicationPresets, e = normalizeApplicationPresets(o.ApplicationPresets)
	if e != nil {
		return o, e
	}
	o.RichTextFields, e = normalizeRichTextFields(o.RichTextFields)
	if e != nil {
		return o, e
	}
	return o, nil
}
func effectiveManagedOptions(o managedSignatureOptions, policyMode string) managedSignatureOptions {
	if policyMode == "off" || o.Mode == "" {
		o.Mode = "off"
	} else if policyMode == "observe" && o.Mode == "block" {
		o.Mode = "observe"
	}
	if o.Mode == "off" {
		o.ResponseMode = "off"
	} else if o.Mode == "observe" && o.ResponseMode == "block" {
		o.ResponseMode = "observe"
	}
	return o
}
func signatureIDs(files signatureFS) map[int]bool {
	out := map[int]bool{}
	for name, data := range files {
		if !strings.HasSuffix(name, ".conf") {
			continue
		}
		lines := []string{}
		for _, line := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") {
				lines = append(lines, line)
			}
		}
		for _, match := range signatureIDPattern.FindAllStringSubmatch(strings.Join(lines, "\n"), -1) {
			id, _ := strconv.Atoi(match[1])
			out[id] = true
		}
	}
	return out
}
func validateSignatureFiles(files signatureFS) (string, int, error) {
	if len(files) == 0 || len(files) > 256 {
		return "", 0, errors.New("invalid signature bundle file count")
	}
	size := 0
	for name, data := range files {
		if !fs.ValidPath(name) || name == "." || (!strings.HasPrefix(name, "@owasp_crs/") && name != "@coraza.conf-recommended" && name != "@crs-setup.conf.example" && name != "@crs-setup.conf.example-nodefaultact" && name != "LICENSE" && name != "NOTICE") {
			return "", 0, fmt.Errorf("invalid signature bundle path: %s", name)
		}
		size += len(data)
		if len(data) > 2<<20 || size > maxSignatureBundleBytes {
			return "", 0, errors.New("signature bundle size exceeded")
		}
	}
	for _, required := range []string{"@coraza.conf-recommended", "@crs-setup.conf.example"} {
		if _, ok := files[required]; !ok {
			return "", 0, errors.New("signature bundle configuration missing")
		}
	}
	raw, e := json.Marshal(files)
	if e != nil {
		return "", 0, e
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), len(signatureIDs(files)), nil
}
func bundledSignatureSet() (signatureSet, error) {
	bundledSetOnce.Do(func() {
		files := signatureFS{}
		source := mergefs.Merge(crs.FS, conf.FS)
		e := fs.WalkDir(source, ".", func(name string, entry fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if entry.IsDir() {
				return nil
			}
			data, e := fs.ReadFile(source, name)
			if e != nil {
				return e
			}
			files[name] = data
			return nil
		})
		if e != nil {
			bundledSetError = e
			return
		}
		digest, count, e := validateSignatureFiles(files)
		if e != nil {
			bundledSetError = e
			return
		}
		bundledSet = signatureSet{ID: "owasp-crs-" + crs.Version + "-" + digest[:12], Name: "OWASP Core Rule Set", Version: crs.Version, Digest: digest, RuleCount: count, Files: files}
	})
	return bundledSet, bundledSetError
}
func readSignatureSet(ctx context.Context, tx pgx.Tx, id string) (signatureSet, error) {
	var set signatureSet
	var raw, provenance []byte
	e := tx.QueryRow(ctx, "SELECT id,name,version,digest,rule_count,files,curation FROM signature_sets WHERE id=$1", id).Scan(&set.ID, &set.Name, &set.Version, &set.Digest, &set.RuleCount, &raw, &provenance)
	if errors.Is(e, pgx.ErrNoRows) {
		return set, invalid("managed signature set is not loaded")
	}
	if e != nil {
		return set, e
	}
	if e = json.Unmarshal(raw, &set.Files); e != nil {
		return set, e
	}
	if len(provenance) > 0 {
		if e = json.Unmarshal(provenance, &set.Curation); e != nil {
			return set, e
		}
	}
	digest, count, e := validateSignatureFiles(set.Files)
	if e != nil {
		return set, e
	}
	if digest != set.Digest || count != set.RuleCount {
		return set, errors.New("signature bundle integrity check failed")
	}
	return set, nil
}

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
	waf, e := coraza.NewWAF(experimental.WAFConfigWithRuleObserver(request, func(rule types.RuleMetadata) {
		markManagedReportable(reportable, rule)
	}))
	if e != nil {
		return nil, options, invalid("managed signature configuration could not compile")
	}
	decodeWAF, literalWAF, e := compileLiteralEngines(base, options, known)
	if e != nil {
		return nil, options, e
	}
	streamWAF, e := compileStreamEngine(base, options)
	if e != nil {
		return nil, options, e
	}
	return &managedSignatureRuntime{Key: managedEngineKey(options), Set: set, WAF: waf, StreamWAF: streamWAF, DecodeWAF: decodeWAF, HasBlockingRule: known[proseBlockingRule], LiteralWAF: literalWAF, Reportable: reportable}, options, nil
}

// managedExclusionKnowledge validates that every excluded rule exists in
// the set and returns the set's known rule ids.
func managedExclusionKnowledge(set signatureSet, options managedSignatureOptions) (map[int]bool, error) {
	known := signatureIDs(set.Files)
	for _, id := range options.Exclusions {
		if !known[id] {
			return nil, invalid(fmt.Sprintf("rule %d is not in this signature set", id))
		}
	}
	for _, exception := range options.ScopedExclusions {
		for _, id := range exception.RuleIDs {
			if !known[id] {
				return nil, invalid("scoped exception rule is not in this set")
			}
		}
	}
	return known, nil
}

// managedBaseConfiguration builds the shared engine base. Connector bounds
// are authoritative; one extra engine byte avoids treating an
// exactly-at-limit body as oversize (Coraza rejects on >=). The anomaly
// thresholds are NOT set here: REQUEST-901-INITIALIZATION defaults them only
// when unset, so applyManagedTuning's per-transaction values win and
// engines are shared across thresholds.
func managedBaseConfiguration(set signatureSet, options managedSignatureOptions) coraza.WAFConfig {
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
	return coraza.NewWAFConfig().WithRootFS(set.Files).WithDebugLogger(debuglog.Noop()).WithErrorCallback(func(types.MatchedRule) {}).WithDirectivesFromFile("@coraza.conf-recommended").WithDirectivesFromFile("@crs-setup.conf.example").WithDirectives(settings + xmlMediaTypesDirectives(options.XMLMediaTypes) + textMediaTypesDirectives(options.TextMediaTypes) + "\n")
}

// markManagedReportable records the rule ids whose matches are reported:
// CRS detection rules that carry a msg directive, and the engine setup rules
// (2000xx) that explain body and argument denials that are not signature
// matches (issue #117).
func markManagedReportable(reportable map[int]bool, rule types.RuleMetadata) {
	engine := rule.ID() >= 200000 && rule.ID() < 201000
	if (rule.ID() >= 910000 && rule.ID() < 959000 || engine) && signatureMessage.MatchString(rule.Raw()) {
		reportable[rule.ID()] = true
	}
}

// compileLiteralEngines compiles the decode engine that inspects decoded
// values and the GraphQL literal engine. The decode engine also inspects
// GraphQL string literals; rule exclusions are per-transaction removals
// now, so neither engine compiles an exclusion slice.
func compileLiteralEngines(base coraza.WAFConfig, options managedSignatureOptions, known map[int]bool) (decodeWAF, literalWAF coraza.WAF, e error) {
	graphqlConfirm := options.GraphQLConfirmation == "on" && known[proseBlockingRule]
	if options.DecodeInspection != "on" && !graphqlConfirm {
		return nil, nil, nil
	}
	literalWAF, e = compileDecodeWAF(base, "")
	if e != nil {
		return nil, nil, invalid("decode inspection configuration could not compile")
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
		return nil, invalid("streaming signature configuration could not compile")
	}
	return streamWAF, nil
}

func (a *App) loadManagedSignatures(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	next.managedSets = map[string]signatureSet{}
	for site, bindings := range next.policyBindings {
		for n := range bindings {
			binding := &bindings[n]
			options := binding.ManagedOptions
			if options.Mode == "off" || options.Mode == "" {
				continue
			}
			set, ok := next.managedSets[options.SetID]
			if !ok {
				var e error
				set, e = readSignatureSet(ctx, tx, options.SetID)
				if e != nil {
					return e
				}
				next.managedSets[set.ID] = set
			}
			// Validate the options against this set exactly as the compile
			// would: an unknown exclusion or scoped-exception rule ID fails
			// the refresh here, the same failure point the compile-time check
			// used to own. The engine itself compiles on first use and is
			// shared by every policy with the same managedEngineKey, so a
			// snapshot never compiles and never counts engines.
			validated, e := validateManagedOptions(set, options)
			if e != nil {
				return e
			}
			binding.ManagedOptions = validated
			binding.ManagedKey = managedEngineKey(validated)
			binding.ManagedSet = &set
		}
		next.policyBindings[site] = bindings
	}
	return nil
}

// validateManagedOptions runs the compile's option validation without
// building an engine: normalization, set membership for every exclusion and
// scoped-exception rule ID, and application-preset expansion.
func validateManagedOptions(set signatureSet, options managedSignatureOptions) (managedSignatureOptions, error) {
	options, e := normalizeManagedSignatures(options)
	if e != nil {
		return options, e
	}
	options = effectiveManagedOptions(options, options.Mode)
	known := signatureIDs(set.Files)
	for _, id := range options.Exclusions {
		if !known[id] {
			return options, invalid(fmt.Sprintf("rule %d is not in this signature set", id))
		}
	}
	for _, exception := range options.ScopedExclusions {
		for _, id := range exception.RuleIDs {
			if !known[id] {
				return options, invalid("scoped exception rule is not in this set")
			}
		}
	}
	options.ScopedExclusions = append(options.ScopedExclusions, presetScopedExclusions(options.ApplicationPresets, known)...)
	return options, nil
}
func signatureAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/application-presets", a.wrap(true, a.listApplicationPresets))
	m.HandleFunc("GET /api/signature-sets/{id}/updates", a.wrap(true, a.signatureSetUpdates))
	m.HandleFunc("GET /api/signature-sets/{id}/rules", a.wrap(true, a.signatureInventory))
	m.HandleFunc("GET /api/signature-sets", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		return a.list(w, r, "SELECT id,name,version,digest,rule_count,curation,created_at FROM signature_sets ORDER BY created_at,id")
	}))
	m.HandleFunc("GET /api/signature-sets/catalogue", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		set, e := bundledSignatureSet()
		if e != nil {
			return e
		}
		var loaded bool
		if e = a.db.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM signature_sets WHERE id=$1)", set.ID).Scan(&loaded); e != nil {
			return e
		}
		set.Files = nil
		respond(w, 200, []any{map[string]any{"set": set, "loaded": loaded, "engine": "Coraza", "engine_version": "3.8.1", "scope": "request inspection and optional bounded response inspection"}})
		return nil
	}))
	m.HandleFunc("POST /api/signature-sets", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		var input struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			SourceID string `json:"source_set_id"`
			Selected []int  `json:"selected_rule_ids"`
		}
		if e := decode(w, r, &input); e != nil {
			return e
		}
		if input.SourceID != "" {
			if input.ID != "" {
				return invalid("choose either a bundled ID or a curated source")
			}
			return a.createCuratedSet(w, r, i, input.Name, input.SourceID, input.Selected)
		}
		if input.Name != "" || input.Selected != nil {
			return invalid("curation requires an installed source set")
		}

		set, e := bundledSignatureSet()
		if e != nil {
			return e
		}
		if input.ID != set.ID {
			return invalid("choose a bundled signature set from the catalogue")
		}
		raw, _ := json.Marshal(set.Files)
		e = a.change(r.Context(), func(tx pgx.Tx) error {
			tag, e := tx.Exec(r.Context(), "INSERT INTO signature_sets(id,name,version,digest,rule_count,files) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO NOTHING", set.ID, set.Name, set.Version, set.Digest, set.RuleCount, raw)
			if e != nil {
				return e
			}
			if tag.RowsAffected() == 0 {
				return nil
			}
			return audit(r.Context(), tx, i.Username, "signature_set.loaded", set.ID)
		})
		if e != nil {
			return e
		}
		set.Files = nil
		respond(w, 200, set)
		return nil
	}))
}
