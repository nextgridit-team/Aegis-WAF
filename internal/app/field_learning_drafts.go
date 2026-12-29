package app

import (
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Field-declaration learning, stage 2 — Draft (issue #379). Drafts are derived
// from the stage-1 observer's shapes and counts: a field of an endpoint that
// meets the client floor and the sample floor within the evidence window
// produces a draft declaration in the #301 application-declaration format,
// with its confidence and the evidence behind it. A draft whose waiver would
// exempt content carrying syntax the waived signature families match is shown
// with a warning. Drafts are read-only: nothing here writes a declaration or
// changes an inspection decision.

// fieldLearningThresholds are the effective drafting gates: the sample floor,
// the distinct-client floor and the evidence window (seconds). The policy
// option sets them; the defaults apply when it is absent.
type fieldLearningThresholds struct {
	MinSamples    int `json:"min_samples"`
	MinClients    int `json:"min_clients"`
	WindowSeconds int `json:"window_seconds"`
}

// fieldDeclarationDraft is one proposed declaration with its confidence and
// evidence. ID is the stable review identifier of the proposed declaration
// that accept, edit and reject name. Confidence is the share of the window's
// samples whose shape matches the drafted one (0 to 1), the same value as
// Evidence.Share.
type fieldDeclarationDraft struct {
	ID          string             `json:"id"`
	Declaration fieldDeclaration   `json:"declaration"`
	Confidence  float64            `json:"confidence"`
	Evidence    fieldDraftEvidence `json:"evidence"`
	Warning     string             `json:"warning,omitempty"`
}

// fieldDraftEvidence is what the draft rests on: the endpoint and the shape
// the field's values hold, the window's sample count, how many of them match
// the dominant shape, the distinct clients and the per-shape window counts.
type fieldDraftEvidence struct {
	Endpoint      string         `json:"endpoint"`
	Shape         string         `json:"shape"`
	Samples       int            `json:"samples"`
	Matching      int            `json:"matching"`
	Share         float64        `json:"share"`
	Clients       int            `json:"clients"`
	WindowSeconds int            `json:"window_seconds"`
	Shapes        map[string]int `json:"shapes"`
}

// fieldLearningDrafts is the read surface of GET
// /api/field-learning/drafts?site_id=.
type fieldLearningDrafts struct {
	SiteID     int64                   `json:"site_id"`
	Thresholds fieldLearningThresholds `json:"thresholds"`
	Drafts     []fieldDeclarationDraft `json:"drafts"`
}

// fieldLearningShapeOrder fixes the tie-break between shapes with equal
// counts, so the same evidence always drafts the same dominant shape.
var fieldLearningShapeOrder = []string{"numeric", "identifier", "prose", "markup", "search", "mixed"}

// fieldLearningRoutes serves the field-learning surface: the observed shapes,
// the draft declarations derived from them and the stage-3 review routes that
// accept, edit or reject a draft.
func fieldLearningRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/field-learning", a.wrap(true, a.listFieldLearning))
	m.HandleFunc("GET /api/field-learning/drafts", a.wrap(true, a.listFieldLearningDrafts))
	fieldLearningDriftRoutes(a, m)
	fieldLearningReviewRoutes(a, m)
}

func init() { registerRoutes(fieldLearningRoutes) }

// listFieldLearningDrafts serves GET /api/field-learning/drafts?site_id=. The
// thresholds are the resolved field_learning option's, so the listing shows
// the gates the drafts were measured against; nothing is listed while the
// application does not observe.
func (a *App) listFieldLearningDrafts(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := siteIDParam(r)
	if e != nil {
		return e
	}
	settings := a.fieldLearningSettingsForSite(site)
	thresholds := fieldLearningThresholdsFor(settings)
	drafts := []fieldDeclarationDraft{}
	if settings != nil && settings.Mode == "observe" {
		var e error
		drafts, e = a.pendingFieldLearningDrafts(r.Context(), site, a.learning().drafts(site, thresholds))
		if e != nil {
			return e
		}
	}
	respond(w, 200, fieldLearningDrafts{SiteID: site, Thresholds: thresholds, Drafts: drafts})
	return nil
}

// fieldLearningSettingsForSite returns the field_learning option the drafts
// listing measures against. Bindings are walked in priority order, the order
// a request selects one in, and the first observing binding supplies the
// option; an unfiltered binding serves every client, so no later binding is
// ever selected and the walk stops there. When only address-filtered bindings
// exist and none observes, clients outside their ranges run under the
// application's protection settings, whose option is used. A listing has no
// client address, so an address-filtered observing binding is an
// approximation of the per-address selection a request makes. Nil means the
// application does not observe.
func (a *App) fieldLearningSettingsForSite(site int64) *fieldLearningSettings {
	snap := a.active.Load()
	if snap == nil {
		return nil
	}
	bindings := snap.policyBindings[site]
	for n := range bindings {
		if bindings[n].Protection == nil {
			continue
		}
		if settings := bindings[n].Protection.FieldLearning; settings != nil && settings.Mode == "observe" {
			return settings
		}
		if len(bindings[n].CIDRs) == 0 {
			return nil
		}
	}
	if protection := snap.protection[site]; protection != nil {
		return protection.FieldLearning
	}
	return nil
}

// drafts derives one application's draft declarations from its observed
// shapes. A field drafts only when the window's sample count, the distinct
// clients and the dominant shape all fall inside the declared shape's content
// type; an invalid name, path or location produces no draft.
func (s *fieldLearningStore) drafts(site int64, thresholds fieldLearningThresholds) []fieldDeclarationDraft {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sites[site]
	if !ok {
		return []fieldDeclarationDraft{}
	}
	now := s.now()
	candidates := map[string]fieldDeclarationDraft{}
	for _, endpoint := range current.endpoints {
		for key, summary := range endpoint.Fields {
			draft, ok := draftForField(endpoint, key, summary, thresholds, now)
			if !ok {
				continue
			}
			id := draftID(draft.Declaration)
			if prior, seen := candidates[id]; !seen || betterDraft(draft, prior) {
				candidates[id] = draft
			}
		}
	}
	return sortedDrafts(candidates)
}

// draftID identifies a declaration for de-duplication: two endpoints that
// share a static path prefix and field name propose the same declaration.
func draftID(declaration fieldDeclaration) string {
	return declaration.PathPrefix + "\x00" + declaration.Location + "\x00" + declaration.FieldName
}

// betterDraft picks the stronger evidence when two endpoints propose the same
// declaration: more window samples first, then a larger matching count, then
// more distinct clients, then the lexicographically first endpoint.
func betterDraft(candidate, prior fieldDeclarationDraft) bool {
	return betterEvidence(candidate.Evidence, prior.Evidence)
}

// betterEvidence orders two observations of the same field so the strongest
// one is kept: more window samples first, then a larger matching count, then
// more distinct clients, then the lexicographically first endpoint.
func betterEvidence(candidate, prior fieldDraftEvidence) bool {
	if candidate.Samples != prior.Samples {
		return candidate.Samples > prior.Samples
	}
	if candidate.Matching != prior.Matching {
		return candidate.Matching > prior.Matching
	}
	if candidate.Clients != prior.Clients {
		return candidate.Clients > prior.Clients
	}
	return candidate.Endpoint < prior.Endpoint
}

// sortedDrafts returns the drafts in declaration order, so the listing is
// stable across calls.
func sortedDrafts(candidates map[string]fieldDeclarationDraft) []fieldDeclarationDraft {
	out := make([]fieldDeclarationDraft, 0, len(candidates))
	for _, draft := range candidates {
		out = append(out, draft)
	}
	sort.Slice(out, func(i, j int) bool { return declarationLess(out[i].Declaration, out[j].Declaration) })
	return out
}

// draftForField evaluates one observed field against the thresholds and
// builds its draft, if it qualifies.
func draftForField(endpoint *learningEndpointSummary, key string, summary learningFieldSummary, thresholds fieldLearningThresholds, now time.Time) (fieldDeclarationDraft, bool) {
	if summary.Clients < thresholds.MinClients || now.Sub(summary.at) > fieldLearningCacheTTL {
		return fieldDeclarationDraft{}, false
	}
	window := time.Duration(thresholds.WindowSeconds) * time.Second
	samples, shapes := windowFieldShapes(summary.buckets, now, window)
	if samples < thresholds.MinSamples {
		return fieldDeclarationDraft{}, false
	}
	shape, matching := dominantFieldShape(shapes)
	contentType, ok := draftContentType(shape)
	if !ok {
		return fieldDeclarationDraft{}, false
	}
	declaration, ok := draftDeclaration(key, endpoint.Path, contentType)
	if !ok {
		return fieldDeclarationDraft{}, false
	}
	share := roundDraftShare(matching, samples)
	return fieldDeclarationDraft{
		ID:          draftIdentifier(declaration),
		Declaration: declaration,
		Confidence:  share,
		Evidence: fieldDraftEvidence{
			Endpoint:      endpoint.Method + " " + endpoint.Path,
			Shape:         shape,
			Samples:       samples,
			Matching:      matching,
			Share:         share,
			Clients:       summary.Clients,
			WindowSeconds: thresholds.WindowSeconds,
			Shapes:        shapes,
		},
		Warning: draftWarning(shape, shapes, contentType),
	}, true
}

// windowFieldShapes sums the field's buckets that fall inside the window
// ending now, returning the sample count and per-shape counts. A bucket at
// the window's edge is outside it.
func windowFieldShapes(buckets []learningFieldBucket, now time.Time, window time.Duration) (int, map[string]int) {
	samples := 0
	shapes := map[string]int{}
	for _, bucket := range buckets {
		if now.Sub(bucket.at) >= window {
			continue
		}
		samples += bucket.samples
		for shape, count := range bucket.shapes {
			shapes[shape] += count
		}
	}
	return samples, shapes
}

// dominantFieldShape returns the shape holding the most samples in the window
// and its count; equal counts keep the earlier shape in the fixed order.
func dominantFieldShape(shapes map[string]int) (string, int) {
	shape, matching := "", 0
	for _, candidate := range fieldLearningShapeOrder {
		if count := shapes[candidate]; count > matching {
			shape, matching = candidate, count
		}
	}
	return shape, matching
}

// roundDraftShare is matching/samples rounded to three decimals, so the
// confidence and evidence compare predictably in tests and listings.
func roundDraftShare(matching, samples int) float64 {
	if samples <= 0 {
		return 0
	}
	return math.Round(float64(matching)/float64(samples)*1000) / 1000
}

// draftContentType maps an observed shape to the declaration content type a
// draft proposes: prose and markup fields are rich text, search-expression
// fields are sql. Numeric, identifier and mixed shapes name no content type,
// so they produce no draft.
func draftContentType(shape string) (string, bool) {
	switch shape {
	case "prose", "markup":
		return "rich-text", true
	case "search":
		return "sql", true
	}
	return "", false
}

// draftWarning returns the warning shown when the proposed declaration would
// exempt content matching an attack signature: the window holds syntax the
// content type's waived rule families detect. A rich-text draft warns on any
// observed markup sample, whether or not markup is the dominant shape,
// because the waiver exempts the HTML-tag and script families in the field
// for the whole window; a sql draft warns on search-expression syntax, the
// shape that drafts it. It is empty when nothing the declaration waives was
// observed.
func draftWarning(shape string, shapes map[string]int, contentType string) string {
	switch {
	case contentType == "rich-text" && shapes["markup"] > 0 && declarationWaivesRule(contentType, 941160):
		return "observed values contain markup; accepting this declaration exempts the HTML-tag and script signature families in this field, so markup that matches an attack signature there does not count toward the threshold"
	case shape == "search" && declarationWaivesRule(contentType, 942100):
		return "observed values contain search-expression syntax; accepting this declaration exempts the SQL-injection signature family in this field, so such content that matches an attack signature there does not count toward the threshold"
	}
	return ""
}

// draftDeclaration builds the #301 declaration one draft proposes for an
// observed field key (`source:name`) at the endpoint's path class. The
// declaration passes the same normalizer a saved declaration does, so a draft
// can never name a field, location, path prefix or content type a save would
// refuse: an unrepresentable name produces no draft.
func draftDeclaration(key, path, contentType string) (fieldDeclaration, bool) {
	identity, ok := observedFieldIdentity(key, path)
	if !ok {
		return fieldDeclaration{}, false
	}
	identity.ContentType = contentType
	normalized, e := normalizeFieldDeclaration(identity)
	if e != nil {
		return fieldDeclaration{}, false
	}
	return normalized, true
}

// observedFieldIdentity resolves an observed field key (`source:name`) at an
// endpoint's path class into the declaration identity — path prefix, location
// and field name — it would carry, without a content type. A source outside
// query and body, or a name a declaration save would refuse, names no
// identity.
func observedFieldIdentity(key, path string) (fieldDeclaration, bool) {
	source, name, ok := strings.Cut(key, ":")
	if !ok || source == "" || name == "" {
		return fieldDeclaration{}, false
	}
	location := "form"
	switch source {
	case "query":
		location = "query"
	case "body":
		if after, found := strings.CutPrefix(name, jsonPrefix); found {
			location, name = "json", after
		}
	default:
		return fieldDeclaration{}, false
	}
	identity := fieldDeclaration{PathPrefix: draftPathPrefix(path), Location: location, FieldName: name}
	if !exceptionParameter.MatchString(identity.FieldName) {
		return fieldDeclaration{}, false
	}
	return identity, true
}

// draftPathPrefix turns an endpoint's normalized path class into the static
// prefix a declaration can name: class placeholders ({id}, {uuid}, {hash})
// are not path text a request carries, so the prefix ends before the first
// placeholder, and a class that begins with one drafts "/".
func draftPathPrefix(path string) string {
	segments := []string{}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" {
			continue
		}
		if segment == "{id}" || segment == "{uuid}" || segment == "{hash}" {
			break
		}
		segments = append(segments, segment)
	}
	if len(segments) == 0 {
		return "/"
	}
	return "/" + strings.Join(segments, "/")
}
