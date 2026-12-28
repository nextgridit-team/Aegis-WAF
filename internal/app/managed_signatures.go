package app

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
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
	"github.com/jackc/pgx/v5"
	"github.com/jcchavezs/mergefs"
)

const (
	maxSignatureBundleBytes = 8 << 20
	// managedEngineVersion is the Coraza module version reported by the
	// signature-set catalogue; a test pins it to the built module.
	managedEngineVersion = "3.9.0"
)

type managedSignatureOptions struct {
	AllowedMethods          []string             `json:"allowed_methods,omitempty"`
	AllowedContentTypes     []string             `json:"allowed_content_types,omitempty"`
	StreamWindowBytes       int                  `json:"stream_window_bytes,omitempty"`
	ProseConfirmation       string               `json:"prose_confirmation,omitempty"`
	ProseDecoded            string               `json:"prose_confirmation_decoded,omitempty"`
	ProseStructured         string               `json:"prose_confirmation_structured,omitempty"`
	GraphQLConfirmation     string               `json:"graphql_confirmation,omitempty"`
	MarkupConfirmation      string               `json:"markup_confirmation,omitempty"`
	XMLDocumentConfirmation string               `json:"xml_document_confirmation,omitempty"`
	UploadNames             string               `json:"upload_name_confirmation,omitempty"`
	ImageConfirmation       string               `json:"image_confirmation,omitempty"`
	TemplateConfirmation    string               `json:"template_confirmation,omitempty"`
	ODataConfirmation       string               `json:"odata_confirmation,omitempty"`
	DomainConfirmation      string               `json:"domain_confirmation,omitempty"`
	ApplicationPresets      []string             `json:"application_presets,omitempty"`
	ScopedExclusions        []signatureException `json:"scoped_exclusions,omitempty"`
	Declarations            string               `json:"declarations,omitempty"`
	DeclarationContentTypes []string             `json:"declaration_content_types,omitempty"`
	SetID                   string               `json:"set_id"`
	Mode                    string               `json:"mode"`
	DetectionPack           bool                 `json:"detection_pack"`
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
	SAMLConfirmation        string               `json:"saml_confirmation,omitempty"`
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
	// evaluation (949110). The prose, GraphQL, markup, rich-text, upload and
	// image confirmations only change the blocking decision when it does;
	// those per-request switches live in the binding's options, not this
	// shared runtime (issue #236).
	HasBlockingRule bool // UnixCommands are the patterns of 932230, 932235, 932250 and 932340, for sentence confirmation
	// (issues #334, #500, #600). They are extracted from the set's rules, so the
	// shared runtime carries them and the per-transaction modes gate their use
	// on prose confirmation.
	UnixCommands map[int]*regexp.Regexp
	// MailHeaders is the pattern of 600020 (issue #355), extracted from the
	// detection pack mounted in the set; nil without the pack. The
	// per-transaction modes gate its use on mail confirmation.
	MailHeaders *regexp.Regexp
	// LiteralWAF inspects GraphQL string literals and confirmed upload
	// names: the decode engine's detectors, compiled even when decode
	// inspection itself is off.
	LiteralWAF coraza.WAF
	Reportable map[int]bool
	// WindowsCommands holds the patterns of 932125, 932370 and 932380 (issue
	// #364). Set-derived like UnixCommands, so the shared runtime carries
	// them and the modes gate their use on prose confirmation.
	WindowsCommands map[int]*regexp.Regexp
	// WrappedMethodList reports whether the set's method rule (911100) reads
	// pipe-wrapped method tokens (CRS v4.31.0 and later) instead of a plain
	// space-separated list (v4.30.0).
	WrappedMethodList bool
	// ParameterRuleHelpers lists the helper rules whose ARGS targets a
	// parameter-scoped exclusion must remove alongside the scoring rule.
	ParameterRuleHelpers map[int][]int
	// JSONSQL is rule 942550's expression from the stored set, for placeholder
	// confirmation across v4.30.0 and v4.32.0 sets.
	JSONSQL *regexp.Regexp
}
type managedSignatureResult struct {
	StreamBytes int64 `json:"stream_bytes,omitempty"`
	// LearningFields carries the bounded field snapshot the learning
	// observer feeds from (#326, stage 1); nil when learning is off.
	LearningFields     []learningField `json:"-"`
	StreamWindows      int             `json:"stream_windows,omitempty"`
	SetID              string          `json:"set_id,omitempty"`
	Version            string          `json:"version,omitempty"`
	Mode               string          `json:"mode,omitempty"`
	RuleIDs            []int           `json:"rule_ids,omitempty"`
	Matches            int             `json:"matched_count,omitempty"`
	Inspection         string          `json:"inspection,omitempty"`
	RequestBodyError   string          `json:"request_body_error,omitempty"`
	ResponseInspection string          `json:"response_inspection,omitempty"`
	ResponseMode       string          `json:"response_mode,omitempty"`
	// Decoded names the request values whose Base64-decoded form matched
	// (field, transformation chain, rule ids); never the decoded text.
	Decoded []decodedField `json:"decoded,omitempty"`
	// SAMLConfirmed names the arguments whose decoded value is a SAML message
	// inspected without its XML envelope (issue #233).
	SAMLConfirmed []string `json:"saml_confirmed_fields,omitempty"`
	// XML names the field and kind of an XML entity declaration, external
	// DTD or XInclude (layer "xml", issue #160); never the declaration.
	XML *xmlFinding `json:"xml,omitempty"`
	// ProseWaived lists SQLi/XSS regex rules whose hits matched only plain
	// prose that libinjection did not confirm; their weight was not counted
	// toward the inbound threshold. They stay in RuleIDs.
	ProseWaived []int `json:"prose_waived_rule_ids,omitempty"`
	// PlaceholderWaived lists 942550 when its weight was not counted because it
	// matched only quoted template placeholders (issue #308); it stays in
	// RuleIDs.
	PlaceholderWaived []int `json:"placeholder_waived_rule_ids,omitempty"`
	// SearchWaived lists the SQLi rules whose weight was not counted because
	// the argument is a Boolean search that cannot be valid SQL (issue
	// #232); they stay in RuleIDs.
	SearchWaived []int `json:"search_waived_rule_ids,omitempty"`
	// GraphQLFields names the arguments read as GraphQL documents — every
	// value that parsed had its string literals inspected separately
	// (Decoded, chain graphql_string) — and GraphQLWaived the regex rules
	// whose weight on the confirmed documents was not counted.
	GraphQLFields []string `json:"graphql_fields,omitempty"`
	GraphQLWaived []int    `json:"graphql_waived_rule_ids,omitempty"`
	// RichTextWaived lists the rules whose weight on a declared rich-text
	// field was not counted toward the inbound threshold (issue #192);
	// they stay in RuleIDs. Kept for clients of the original rich-text
	// declarations; FieldDeclarationWaivers also names the declaration.
	RichTextWaived []int `json:"rich_text_waived_rule_ids,omitempty"`
	// FieldDeclarationWaivers names each application field declaration that
	// waived matched weight and the rule IDs it waived (issue #230). The
	// waived hits stay in RuleIDs.
	FieldDeclarationWaivers []declarationWaiver `json:"field_declaration_waivers,omitempty"`
	// MarkupWaived lists the XSS rules whose weight was not counted because
	// the argument is inert markup (issue #231); they stay in RuleIDs.
	MarkupWaived []int `json:"markup_waived_rule_ids,omitempty"`
	// XMLDocumentWaived lists the HTML-shape XSS rules whose weight was not
	// counted because the argument is one complete, well-formed XML document
	// (issue #664); they stay in RuleIDs.
	XMLDocumentWaived []int `json:"xml_document_waived_rule_ids,omitempty"`
	// UploadNameWaived lists 920120 when its weight was not counted because
	// the uploaded file names are ordinary (issue #252); it stays in RuleIDs.
	UploadNameWaived []int `json:"upload_name_waived_rule_ids,omitempty"`
	// ImageWaived lists the attack rules whose weight was not counted because
	// the argument is an image data URL (issue #296); they stay in RuleIDs.
	ImageWaived []int `json:"image_waived_rule_ids,omitempty"`
	// TemplateWaived lists 932130 and 933135 when their weight was not
	// counted because the argument's values hold only ${name} placeholders
	// (issue #305); they stay in RuleIDs.
	TemplateWaived []int `json:"template_waived_rule_ids,omitempty"`
	// ODataWaived lists the SQL injection rules whose weight was not counted
	// on OData query options (issue #297); they stay in RuleIDs.
	ODataWaived []int `json:"odata_waived_rule_ids,omitempty"`
	// DomainWaived lists 920440 when its weight was not counted because the
	// path ends in a domain name or e-mail address (issue #319); it stays in
	// RuleIDs.
	DomainWaived []int `json:"domain_waived_rule_ids,omitempty"`
	// HeaderFields names the request headers whose values, inspected as
	// arguments header.<name>, matched a rule; never the values.
	HeaderFields []string `json:"header_fields,omitempty"`
	// PathFields names the URL path segments that, inspected as arguments
	// path.<n>, matched a rule; never the values.
	PathFields []string `json:"path_fields,omitempty"`
	// belowThreshold: CRS evaluated the threshold but the request stayed
	// below it once prose weight was removed, so 949110 is not reported.
	belowThreshold bool
	// AnomalyScore is CRS's inbound anomaly score observed for this
	// transaction when the blocking evaluation ran; zero when unavailable.
	AnomalyScore      int  `json:"anomaly_score,omitempty"`
	AnomalyScoreKnown bool `json:"-"`
	// Targets names the request locations (variable and key, never the
	// matched value, for example ARGS:q or REQUEST_HEADERS:user-agent) each
	// matched detection rule hit. Bounded to sixteen names per request and
	// 160 bytes each; scoring rules such as 949110 are omitted. Names are
	// visitor-supplied untrusted display text.
	Targets map[int][]string `json:"targets,omitempty"`
	// TargetsUntrusted marks the target names as visitor-supplied display
	// text so a consumer never treats them as verified content.
	TargetsUntrusted bool `json:"targets_untrusted,omitempty"`
}

// declarationWaiver names one application field declaration that waived
// matched rule weight and the rules it waived (issue #230), so an operator or
// agent can audit what the declaration let through.
type declarationWaiver struct {
	PathPrefix    string `json:"path_prefix"`
	Location      string `json:"location"`
	FieldName     string `json:"field_name"`
	ContentType   string `json:"content_type"`
	WaivedRuleIDs []int  `json:"waived_rule_ids"`
}

var signatureIDPattern = regexp.MustCompile(`\bid\s*:\s*([0-9]+)`)
var bundledSetOnce sync.Once
var bundledSet signatureSet
var bundledSetError error

// optionNormalisers holds one normaliser per detection or confirmation
// feature (#405): each entry validates and defaults its feature's option
// fields, and lives with the feature in its own file, which registers it
// here through init. Adding a feature touches its file and one struct
// field line, instead of a branch inside normalizeManagedSignatures and a
// line in a shared list.
var optionNormalisers []func(*managedSignatureOptions) error

// registerOptionNormaliser adds one feature's normaliser; called from each
// feature file's init.
func registerOptionNormaliser(normalize func(*managedSignatureOptions) error) {
	optionNormalisers = append(optionNormalisers, normalize)
}

// runOptionNormalisers applies every feature normaliser in registration
// order.
func runOptionNormalisers(o *managedSignatureOptions) error {
	for _, normalize := range optionNormalisers {
		if e := normalize(o); e != nil {
			return e
		}
	}
	return nil
}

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
	if e := runOptionNormalisers(&o); e != nil {
		return o, e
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
		if (id < 900000 || id > 999999) && !detectionPackBand(id) {
			return o, invalid("excluded rule IDs must be CRS or detection pack rule IDs")
		}
		if !ids[id] {
			ids[id] = true
			out = append(out, id)
		}
	}
	sort.Ints(out)
	o.Exclusions = out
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

// signatureIDMemoSize bounds the memo of rule ids parsed from one signature
// set's files. A signature set is immutable content, so its id list is a pure
// function of the files; every policy save, snapshot build, validation and
// engine compile scans the same set again, and matching the files once per
// distinct content is far cheaper than repeating the scan.
const signatureIDMemoSize = 8

// signatureIDMemo holds the id lists of the most recent distinct signature
// file sets, keyed by a digest of their names and contents.
type signatureIDMemo struct {
	mu  sync.Mutex
	ids map[[32]byte]map[int]bool
}

var signatureIDCache = &signatureIDMemo{ids: map[[32]byte]map[int]bool{}}

// signatureFilesKey digests the file names and contents in a stable order.
// Each name and content is length-prefixed so the encoding is injective even
// when a file's bytes hold NUL separators.
func signatureFilesKey(files signatureFS) [32]byte {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	hash := sha256.New()
	var size [8]byte
	for _, name := range names {
		content := files[name]
		binary.BigEndian.PutUint64(size[:], uint64(len(name)))
		nameSize := size
		binary.BigEndian.PutUint64(size[:], uint64(len(content)))
		// Unreachable: sha256's Write never fails. Fail loudly rather than
		// key two different sets alike if that ever changed.
		if e := hashWrite(hash, nameSize[:], []byte(name), size[:], content); e != nil {
			panic(e)
		}
	}
	var key [32]byte
	copy(key[:], hash.Sum(nil))
	return key
}

// cloneSignatureIDs returns a copy the caller owns.
func cloneSignatureIDs(ids map[int]bool) map[int]bool {
	out := make(map[int]bool, len(ids))
	for id := range ids {
		out[id] = true
	}
	return out
}

// lookup returns a caller-owned copy of the memoized ids for key.
func (m *signatureIDMemo) lookup(key [32]byte) map[int]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	cached := m.ids[key]
	if cached == nil {
		return nil
	}
	return cloneSignatureIDs(cached)
}

// store remembers a copy of ids for key, starting a fresh memo when it is
// full: the entries are rebuildable, so dropping all of them keeps the bound
// simple.
func (m *signatureIDMemo) store(key [32]byte, ids map[int]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ids) >= signatureIDMemoSize {
		m.ids = map[[32]byte]map[int]bool{}
	}
	m.ids[key] = cloneSignatureIDs(ids)
}

// signatureIDs returns the rule ids named in the non-comment lines of the
// set's .conf files. Callers own the returned map.
func signatureIDs(files signatureFS) map[int]bool {
	key := signatureFilesKey(files)
	if cached := signatureIDCache.lookup(key); cached != nil {
		return cached
	}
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
	signatureIDCache.store(key, out)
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

// mergePackFiles merges the pack's files over the curated set, rejecting
// name collisions (issue #149).
func mergePackFiles(setFiles, packFiles signatureFS) (signatureFS, error) {
	merged := make(signatureFS, len(setFiles)+len(packFiles))
	for name, content := range setFiles {
		merged[name] = content
	}
	for name, content := range packFiles {
		if _, clash := merged[name]; clash {
			return nil, invalid("detection pack file collides with a signature set file")
		}
		merged[name] = content
	}
	return merged, nil
}

// mergedDetectionSet derives the set a detection-pack policy compiles from:
// the curated set with the feed's SecLang pack merged over it. The derived
// id and digest carry the pack revision, so the shared-engine key (see
// loadManagedSignatures) never reuses an engine compiled from older pack
// files, and a policy that differs only in the pack switch never shares the
// plain set's engine.
func mergedDetectionSet(set signatureSet, pack detectionPack) (signatureSet, error) {
	files, e := mergePackFiles(set.Files, pack.Files)
	if e != nil {
		return set, e
	}
	return signatureSet{
		Curation:  set.Curation,
		ID:        set.ID + "+pack:" + pack.Digest,
		Name:      set.Name,
		Version:   set.Version,
		Digest:    set.Digest + "+" + pack.Digest,
		RuleCount: set.RuleCount + len(signatureIDs(pack.Files)),
		Files:     files,
	}, nil
}

// validateCachedSignatureSet checks one cached signature set against its
// identity. A detection-pack derived set carries mounted pack files beside the
// curated files and validates both parts separately.
func validateCachedSignatureSet(id string, set signatureSet) error {
	if id != set.ID {
		return errors.New("cached signature set integrity rejected")
	}
	if setHasDetectionPack(set) {
		return validateMergedDetectionSet(set)
	}
	digest, count, e := validateSignatureFiles(set.Files)
	if e != nil {
		return e
	}
	if digest != set.Digest || count != set.RuleCount {
		return errors.New("cached signature set integrity rejected")
	}
	return nil
}

// validateMergedDetectionSet verifies a detection-pack derived set: the
// curated files validate as a plain set and the mounted pack files obey the
// live load path's name, size and count limits before the composite identity
// is compared.
func validateMergedDetectionSet(set signatureSet) error {
	if len(set.Files) > 256 {
		return errors.New("invalid signature bundle file count")
	}
	base, pack := splitSignaturePackFiles(set.Files)
	if len(pack) == 0 {
		return errors.New("invalid signature bundle detection pack")
	}
	packDigest, e := mountedDetectionPackDigest(pack)
	if e != nil {
		return e
	}
	baseDigest, baseCount, e := validateSignatureFiles(base)
	if e != nil {
		return e
	}
	return checkMergedDetectionIdentity(set, baseDigest, baseCount, len(signatureIDs(pack)), packDigest)
}

func splitSignaturePackFiles(files signatureFS) (signatureFS, signatureFS) {
	base := signatureFS{}
	pack := signatureFS{}
	for name, data := range files {
		if strings.HasPrefix(name, detectionPackMount) {
			pack[name] = data
		} else {
			base[name] = data
		}
	}
	return base, pack
}

func checkMergedDetectionIdentity(set signatureSet, baseDigest string, baseCount, packCount int, packDigest string) error {
	if len(set.ID) <= len("+pack:"+packDigest) || !strings.HasSuffix(set.ID, "+pack:"+packDigest) {
		return errors.New("cached signature set integrity rejected")
	}
	if set.Digest != baseDigest+"+"+packDigest {
		return errors.New("cached signature set integrity rejected")
	}
	if baseCount+packCount != set.RuleCount {
		return errors.New("cached signature set integrity rejected")
	}
	return nil
}

// mountedDetectionPackDigest reconstructs the pack digest loadDetectionPack
// derives from the feed ids and original member names carried by the mounted
// paths, so a cached merged set must match the pack revision it was built from.
func mountedDetectionPackDigest(pack signatureFS) (string, error) {
	feeds := map[string]map[string]bool{}
	for name, data := range pack {
		feed, file, e := mountedPackFileParts(name)
		if e != nil {
			return "", e
		}
		if e = validateMountedPackData(data); e != nil {
			return "", e
		}
		if e = recordMountedPackFile(feeds, feed, file); e != nil {
			return "", e
		}
	}
	return mountedPackContributionsDigest(feeds), nil
}

func invalidMountedPackPath(name string) error {
	return fmt.Errorf("invalid signature bundle detection pack path: %s", name)
}

func mountedPackFileParts(name string) (string, string, error) {
	if !fs.ValidPath(name) || !strings.HasPrefix(name, detectionPackMount) {
		return "", "", invalidMountedPackPath(name)
	}
	feed, file, found := strings.Cut(strings.TrimPrefix(name, detectionPackMount), "-")
	if !found || !validMountedPackFeed(feed) || !validMountedPackName(file) {
		return "", "", invalidMountedPackPath(name)
	}
	return feed, file, nil
}

func validMountedPackFeed(feed string) bool {
	number, e := strconv.ParseInt(feed, 10, 64)
	return e == nil && number > 0 && strconv.FormatInt(number, 10) == feed
}

func validMountedPackName(file string) bool {
	return len(file) >= 6 && len(file) <= 128 && detectionName.MatchString(file)
}

func validateMountedPackData(data []byte) error {
	if len(data) == 0 || len(data) > maxDetectionPackFileBytes {
		return errors.New("signature bundle detection pack file size exceeded")
	}
	return nil
}

func recordMountedPackFile(feeds map[string]map[string]bool, feed, file string) error {
	if feeds[feed] == nil {
		feeds[feed] = map[string]bool{}
	}
	if !feeds[feed][file] && len(feeds[feed]) >= maxDetectionPackFiles {
		return errors.New("invalid signature bundle detection pack file count")
	}
	feeds[feed][file] = true
	return nil
}

func mountedPackContributionsDigest(feeds map[string]map[string]bool) string {
	contributions := []string{}
	for feed, files := range feeds {
		contributions = append(contributions, feed)
		for file := range files {
			contributions = append(contributions, file)
		}
	}
	sort.Strings(contributions)
	h := sha256.New()
	for _, part := range contributions {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (a *App) loadManagedSignatures(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	next.managedSets = map[string]signatureSet{}
	if overrides, ok := ctx.Value(snapshotOverridesKey{}).(snapshotOverrides); ok && overrides.ManagedSet != nil {
		next.managedSets[overrides.ManagedSet.ID] = *overrides.ManagedSet
	}
	var pack *detectionPack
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
			// Detection packs (issue #149) participate as a derived set:
			// the feed's SecLang files merge over the curated set before
			// validation, so exclusions may name pack rules, and the pack
			// digest joins the engine key below — a pack revision never
			// reuses an engine compiled from older files.
			if options.DetectionPack {
				if pack == nil {
					loaded, e := loadDetectionPack(ctx, tx)
					if e != nil {
						return e
					}
					pack = &loaded
				}
				if len(pack.Files) > 0 {
					merged, ok := next.managedSets[set.ID+"+pack:"+pack.Digest]
					if !ok {
						var e error
						merged, e = mergedDetectionSet(set, *pack)
						if e != nil {
							return e
						}
						next.managedSets[merged.ID] = merged
					}
					set = merged
				}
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
			if options.DetectionPack && pack != nil && len(pack.Files) > 0 {
				binding.ManagedKey += "+" + pack.Digest
			}
			binding.ManagedSet = &set
		}
		next.policyBindings[site] = bindings
	}
	if e := a.attachCanaryEngines(ctx, tx, next, pack); e != nil {
		return e
	}
	return a.attachRuleSetWatchEngines(ctx, tx, next, pack)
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
		respond(w, 200, []any{map[string]any{"set": set, "loaded": loaded, "engine": "Coraza", "engine_version": managedEngineVersion, "scope": "request inspection and optional bounded response inspection"}})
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
