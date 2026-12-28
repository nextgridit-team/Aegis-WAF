package app

import (
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

// Field-declaration learning, stage 4 — Drift (issue #381). After acceptance
// the observer keeps comparing the traffic it sees with what the application
// declares: a declared field whose dominant observed shape in the evidence
// window no longer matches its declared content type, or an observed field
// meeting the evidence floors that no declaration covers. Drift is read-only:
// it reports the change with its evidence and never writes, relaxes or
// replaces a declaration by itself.

const (
	// fieldDriftTypeMismatch names a declared field whose traffic no longer
	// matches the declared content type.
	fieldDriftTypeMismatch = "type_mismatch"
	// fieldDriftUndeclaredField names a field meeting the evidence floors
	// that no stored declaration covers.
	fieldDriftUndeclaredField = "undeclared_field"
)

// fieldDriftObservation is one reported drift finding: its kind, the stored
// declaration concerned (the stored declaration for a type mismatch, the
// proposed declaration for an undeclared field) and the evidence behind it.
type fieldDriftObservation struct {
	Kind        string             `json:"kind"`
	Declaration fieldDeclaration   `json:"declaration"`
	Evidence    fieldDraftEvidence `json:"evidence"`
}

// fieldLearningDrift is the read surface of GET /api/field-learning/drift.
type fieldLearningDrift struct {
	SiteID     int64                   `json:"site_id"`
	Thresholds fieldLearningThresholds `json:"thresholds"`
	Drift      []fieldDriftObservation `json:"drift"`
}

// declarationCompatibleShapes names the observed value shapes whose traffic
// matches each declaration content type: prose and markup are the text
// shapes, search and mixed cover query, shell and stylesheet syntax. Numeric
// and identifier shapes match no content type, and an unknown stored type
// matches nothing (fail closed), so a declared field carrying them drifts.
var declarationCompatibleShapes = map[string][]string{
	"rich-text": {"prose", "markup"},
	"markdown":  {"prose", "markup", "mixed"},
	"shell":     {"prose", "markup", "mixed"},
	"code":      {"prose", "markup", "mixed"},
	"sql":       {"prose", "search", "mixed"},
	"theme-css": {"prose", "mixed"},
}

// fieldLearningDriftRoutes registers the stage-4 drift read beside the
// observed shapes, drafts and review decisions.
func fieldLearningDriftRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/field-learning/drift", a.wrap(true, a.listFieldLearningDrift))
}

// listFieldLearningDrift serves GET /api/field-learning/drift?site_id=. The
// thresholds are the resolved field_learning option's, so the report shows
// the gates it measured against, and nothing is reported while the
// application does not observe. Reading drift changes no declaration and
// writes nothing.
func (a *App) listFieldLearningDrift(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := siteIDParam(r)
	if e != nil {
		return e
	}
	settings := a.fieldLearningSettingsForSite(site)
	thresholds := fieldLearningThresholdsFor(settings)
	drift := []fieldDriftObservation{}
	if settings != nil && settings.Mode == "observe" {
		declarations, e := storedFieldDeclarations(r.Context(), a.db, site)
		if e != nil {
			return e
		}
		decided, e := fieldLearningDecisionIDs(r.Context(), a.db, site)
		if e != nil {
			return e
		}
		drift = a.learning().drift(site, thresholds, declarations, decided)
	}
	respond(w, 200, fieldLearningDrift{SiteID: site, Thresholds: thresholds, Drift: drift})
	return nil
}

// fieldDriftView carries the declarations and gates one drift pass compares
// observations against, so the per-field evaluator stays small.
type fieldDriftView struct {
	declarations []fieldDeclaration
	decided      map[string]bool
	thresholds   fieldLearningThresholds
	now          time.Time
	window       time.Duration
}

// drift compares one application's observed fields with its stored
// declarations. Each observed field inside the evidence window that meets the
// sample and client floors contributes at most one finding: a type mismatch
// when a stored declaration covers it and its dominant shape no longer
// matches the declared content type, or an undeclared field when no
// declaration covers it and its dominant shape drafts a declaration that was
// not already decided. Observations of one declaration keep the strongest
// evidence, and the result is sorted for a stable listing.
func (s *fieldLearningStore) drift(site int64, thresholds fieldLearningThresholds, declarations []fieldDeclaration, decided map[string]bool) []fieldDriftObservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sites[site]
	if !ok {
		return []fieldDriftObservation{}
	}
	view := fieldDriftView{
		declarations: declarations,
		decided:      decided,
		thresholds:   thresholds,
		now:          s.now(),
		window:       time.Duration(thresholds.WindowSeconds) * time.Second,
	}
	findings := map[string]fieldDriftObservation{}
	for _, endpoint := range current.endpoints {
		for key, summary := range endpoint.Fields {
			observation, ok := view.forField(endpoint, key, summary)
			if !ok {
				continue
			}
			id := observation.Kind + "\x00" + draftIdentifier(observation.Declaration)
			if prior, seen := findings[id]; !seen || betterEvidence(observation.Evidence, prior.Evidence) {
				findings[id] = observation
			}
		}
	}
	return sortedDrift(findings)
}

// forField evaluates one observed field against the stored declarations and
// returns its drift finding, if any.
func (v fieldDriftView) forField(endpoint *learningEndpointSummary, key string, summary learningFieldSummary) (fieldDriftObservation, bool) {
	if summary.Clients < v.thresholds.MinClients || v.now.Sub(summary.at) > fieldLearningCacheTTL {
		return fieldDriftObservation{}, false
	}
	samples, shapes := windowFieldShapes(summary.buckets, v.now, v.window)
	if samples < v.thresholds.MinSamples {
		return fieldDriftObservation{}, false
	}
	shape, matching := dominantFieldShape(shapes)
	identity, ok := observedFieldIdentity(key, endpoint.Path)
	if shape == "" || !ok {
		return fieldDriftObservation{}, false
	}
	evidence := fieldDraftEvidence{
		Endpoint:      endpoint.Method + " " + endpoint.Path,
		Shape:         shape,
		Samples:       samples,
		Matching:      matching,
		Share:         roundDraftShare(matching, samples),
		Clients:       summary.Clients,
		WindowSeconds: v.thresholds.WindowSeconds,
		Shapes:        shapes,
	}
	if declaration, declared := declarationCoveringField(v.declarations, endpoint.Path, identity.Location, identity.FieldName); declared {
		if declarationMatchesShape(declaration.ContentType, shape) {
			return fieldDriftObservation{}, false
		}
		return fieldDriftObservation{Kind: fieldDriftTypeMismatch, Declaration: declaration, Evidence: evidence}, true
	}
	proposal, ok := undeclaredProposal(identity, shape)
	if !ok || v.decided[draftIdentifier(proposal)] {
		return fieldDriftObservation{}, false
	}
	return fieldDriftObservation{Kind: fieldDriftUndeclaredField, Declaration: proposal, Evidence: evidence}, true
}

// declarationCoveringField returns the stored declaration describing one
// observed field: same location and field name, and a path prefix covering
// the endpoint's normalized path class. When several prefixes cover it the
// longest (most specific) wins, and equal lengths keep declaration order, so
// the choice cannot depend on map iteration.
func declarationCoveringField(declarations []fieldDeclaration, path, location, name string) (fieldDeclaration, bool) {
	match := matchPath(path)
	best := -1
	var found fieldDeclaration
	for _, declaration := range declarations {
		if declaration.Location != location || declaration.FieldName != name {
			continue
		}
		if !strings.HasPrefix(match, matchPath(declaration.PathPrefix)) {
			continue
		}
		if len(declaration.PathPrefix) > best || (len(declaration.PathPrefix) == best && declarationLess(declaration, found)) {
			best = len(declaration.PathPrefix)
			found = declaration
		}
	}
	return found, best >= 0
}

// declarationMatchesShape reports whether an observed dominant shape still
// matches a declared content type; an unknown type or shape matches nothing.
func declarationMatchesShape(contentType, shape string) bool {
	return slices.Contains(declarationCompatibleShapes[contentType], shape)
}

// undeclaredProposal builds the declaration an undeclared observed field
// would be declared with from its dominant shape; a shape that drafts no
// content type (numeric, identifier, mixed) proposes nothing.
func undeclaredProposal(identity fieldDeclaration, shape string) (fieldDeclaration, bool) {
	contentType, ok := draftContentType(shape)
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

// sortedDrift returns the findings in kind and declaration order.
func sortedDrift(findings map[string]fieldDriftObservation) []fieldDriftObservation {
	out := make([]fieldDriftObservation, 0, len(findings))
	for _, observation := range findings {
		out = append(out, observation)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return declarationLess(out[i].Declaration, out[j].Declaration)
	})
	return out
}
