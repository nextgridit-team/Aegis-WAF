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
	"github.com/jackc/pgx/v5"
	"github.com/jcchavezs/mergefs"
)

const maxSignatureBundleBytes = 8 << 20

type managedSignatureOptions struct {
	AllowedMethods          []string             `json:"allowed_methods,omitempty"`
	AllowedContentTypes     []string             `json:"allowed_content_types,omitempty"`
	StreamWindowBytes       int                  `json:"stream_window_bytes,omitempty"`
	ProseConfirmation       string               `json:"prose_confirmation,omitempty"`
	ProseDecoded            string               `json:"prose_confirmation_decoded,omitempty"`
	ProseStructured         string               `json:"prose_confirmation_structured,omitempty"`
	GraphQLConfirmation     string               `json:"graphql_confirmation,omitempty"`
	MarkupConfirmation      string               `json:"markup_confirmation,omitempty"`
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
	HasBlockingRule bool // UnixCommands is the pattern of 932235, for sentence confirmation
	// (issue #334). It is extracted from the set's rules, so the shared
	// runtime carries it and the per-transaction modes gate its use on
	// prose confirmation.
	UnixCommands *regexp.Regexp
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
	// MarkupWaived lists the XSS rules whose weight was not counted because
	// the argument is inert markup (issue #231); they stay in RuleIDs.
	MarkupWaived []int `json:"markup_waived_rule_ids,omitempty"`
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
	if o.ProseDecoded == "" {
		o.ProseDecoded = "on"
	}
	if o.ProseDecoded != "on" && o.ProseDecoded != "off" {
		return o, invalid("prose confirmation of decoded values must be on or off")
	}
	var e error
	if o.ProseStructured, e = normalizeStructuredText(o.ProseStructured); e != nil {
		return o, e
	}
	if o.GraphQLConfirmation == "" {
		o.GraphQLConfirmation = "on"
	}
	if o.GraphQLConfirmation != "on" && o.GraphQLConfirmation != "off" {
		return o, invalid("GraphQL confirmation must be on or off")
	}
	if o.MarkupConfirmation, e = normalizeMarkupConfirmation(o.MarkupConfirmation); e != nil {
		return o, e
	}
	if o.UploadNames, e = normalizeUploadNames(o.UploadNames); e != nil {
		return o, e
	}
	if o.ImageConfirmation, e = normalizeImageConfirmation(o.ImageConfirmation); e != nil {
		return o, e
	}
	if o.TemplateConfirmation, e = normalizeTemplateConfirmation(o.TemplateConfirmation); e != nil {
		return o, e
	}
	if o.ODataConfirmation, e = normalizeODataConfirmation(o.ODataConfirmation); e != nil {
		return o, e
	}
	if o.DomainConfirmation, e = normalizeDomainConfirmation(o.DomainConfirmation); e != nil {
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
	o.ScopedExclusions, e = normalizeSignatureExceptions(o.ScopedExclusions)
	if e != nil {
		return o, e
	}
	o.ApplicationPresets, e = normalizeApplicationPresets(o.ApplicationPresets)
	if e != nil {
		return o, e
	}
	o.Declarations, e = normalizeDeclarationSwitch(o.Declarations)
	if e != nil {
		return o, e
	}
	o.DeclarationContentTypes, e = normalizeDeclarationContentTypes(o.DeclarationContentTypes)
	if e != nil {
		return o, e
	}
	o.SAMLConfirmation, e = normalizeSAMLConfirmation(o.SAMLConfirmation)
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

func (a *App) loadManagedSignatures(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	next.managedSets = map[string]signatureSet{}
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
