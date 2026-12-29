package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Field-declaration learning, stage 1 — Observe (issue #326). A per-application
// learning mode records, for allowed requests only, a value-shape summary per
// endpoint and field: which fields appear, how often, from how many distinct
// clients, and what shape their values hold (numeric, identifier, prose,
// markup, search syntax or mixed). Shapes and counts only — never a raw value
// — and the summaries are bounded per application, endpoint and field.
//
// Stages 2–4 (draft declarations, the accept/edit/reject review surface, and
// drift reporting) build on this store; nothing here changes detection on its
// own. Learning is off by default and per application.

// The bounds are the #237 inventory style: fixed caps that hold under a
// high-cardinality flood instead of growing.
const (
	// fieldLearningCacheTTL bounds how long an unused summary is kept.
	fieldLearningCacheTTL = 24 * time.Hour
	// fieldLearningMaxSites bounds the applications carrying state.
	fieldLearningMaxSites = 256
	// fieldLearningMaxEndpoints bounds the endpoints tracked per application.
	fieldLearningMaxEndpoints = 256
	// fieldLearningMaxFields bounds the fields tracked per endpoint.
	fieldLearningMaxFields = 64
	// fieldLearningMaxClients bounds the distinct-client hashes per field.
	fieldLearningMaxClients = 128
	// fieldLearningCaptureFields bounds the fields captured per request.
	fieldLearningCaptureFields = 32
	// fieldLearningNameBytes bounds a stored field name.
	fieldLearningNameBytes = 128
	// fieldLearningValueBytes bounds the value prefix a shape reads.
	fieldLearningValueBytes = 4096
	// fieldLearningDefaultMinSamples is the default draft sample floor.
	fieldLearningDefaultMinSamples = 20
	// fieldLearningMaxMinSamples bounds the configurable draft sample floor.
	fieldLearningMaxMinSamples = 100000
	// fieldLearningDefaultMinClients is the default distinct-client floor. It
	// is at least 2 so a single client can never teach a draft type.
	fieldLearningDefaultMinClients = 3
	// fieldLearningMinClients is the lowest distinct-client floor a policy may
	// configure: one client must never produce a draft.
	fieldLearningMinClients = 2
	// fieldLearningDefaultWindowSeconds is the default evidence window: drafts
	// are computed from samples observed within it.
	fieldLearningDefaultWindowSeconds = 3600
	// fieldLearningMinWindowSeconds and fieldLearningMaxWindowSeconds bound
	// the configurable evidence window; the upper bound matches the 24-hour
	// summary TTL.
	fieldLearningMinWindowSeconds = 60
	fieldLearningMaxWindowSeconds = 86400
	// fieldLearningWindowBuckets is how many shape buckets span one evidence
	// window; fieldLearningMaxBuckets bounds the ring a field keeps.
	fieldLearningWindowBuckets = 8
	fieldLearningMaxBuckets    = 16
)

// fieldLearningSettings is the policy option. Absence means off; the draft
// thresholds have defaults (#326, stage 2).
type fieldLearningSettings struct {
	Mode          string `json:"mode"`
	MinSamples    int    `json:"min_samples,omitempty"`
	MinClients    int    `json:"min_clients,omitempty"`
	WindowSeconds int    `json:"window_seconds,omitempty"`
}

func (s *fieldLearningSettings) normalize() error {
	switch s.Mode {
	case "off", "observe":
	default:
		return refused("field_learning mode must be off or observe", refusalProblem{Code: codeInvalidValue, Field: "spec.field_learning.mode", Received: s.Mode, Allowed: []string{"off", "observe"}, Hint: "set field_learning mode to off or observe"})
	}
	if s.MinSamples == 0 {
		s.MinSamples = fieldLearningDefaultMinSamples
	}
	if s.MinSamples < 1 || s.MinSamples > fieldLearningMaxMinSamples {
		return refused("field_learning min_samples must be between 1 and 100000", refusalProblem{Code: codeOutOfRange, Field: "spec.field_learning.min_samples", Received: s.MinSamples, Limit: rangeLimit(1, fieldLearningMaxMinSamples), Hint: "set field_learning min_samples between 1 and 100000"})
	}
	if s.MinClients == 0 {
		s.MinClients = fieldLearningDefaultMinClients
	}
	if s.MinClients < fieldLearningMinClients || s.MinClients > fieldLearningMaxClients {
		return refused("field_learning min_clients must be between 2 and 128", refusalProblem{Code: codeOutOfRange, Field: "spec.field_learning.min_clients", Received: s.MinClients, Limit: rangeLimit(fieldLearningMinClients, fieldLearningMaxClients), Hint: "set field_learning min_clients between 2 and 128"})
	}
	if s.WindowSeconds == 0 {
		s.WindowSeconds = fieldLearningDefaultWindowSeconds
	}
	if s.WindowSeconds < fieldLearningMinWindowSeconds || s.WindowSeconds > fieldLearningMaxWindowSeconds {
		return refused("field_learning window_seconds must be between 60 and 86400", refusalProblem{Code: codeOutOfRange, Field: "spec.field_learning.window_seconds", Received: s.WindowSeconds, Limit: rangeLimit(fieldLearningMinWindowSeconds, fieldLearningMaxWindowSeconds), Hint: "set field_learning window_seconds between 60 and 86400"})
	}
	return nil
}

// fieldLearningThresholdsFor returns the effective draft thresholds, using
// the defaults when the option is absent or a value is zero.
func fieldLearningThresholdsFor(settings *fieldLearningSettings) fieldLearningThresholds {
	if settings == nil {
		return fieldLearningThresholds{MinSamples: fieldLearningDefaultMinSamples, MinClients: fieldLearningDefaultMinClients, WindowSeconds: fieldLearningDefaultWindowSeconds}
	}
	out := fieldLearningThresholds{MinSamples: settings.MinSamples, MinClients: settings.MinClients, WindowSeconds: settings.WindowSeconds}
	if out.MinSamples <= 0 {
		out.MinSamples = fieldLearningDefaultMinSamples
	}
	if out.MinClients <= 0 {
		out.MinClients = fieldLearningDefaultMinClients
	}
	if out.WindowSeconds <= 0 {
		out.WindowSeconds = fieldLearningDefaultWindowSeconds
	}
	return out
}

// normalizeFieldLearning validates the spec object and returns a private
// copy; a nil input stays nil (off).
func normalizeFieldLearning(in *fieldLearningSettings) (*fieldLearningSettings, error) {
	if in == nil {
		return nil, nil
	}
	out := *in
	if e := out.normalize(); e != nil {
		return nil, e
	}
	return &out, nil
}

// composeFieldLearning merges the learning mode of a stacked scope: any
// member asking to observe arms it for the whole scope, since a composed
// scope observes what its contributing policies observe. The first observing
// member's thresholds travel with the mode.
func composeFieldLearning(members []scopeMember) *fieldLearningSettings {
	for _, member := range members {
		if member.Spec.FieldLearning != nil && member.Spec.FieldLearning.Mode == "observe" {
			composed := *member.Spec.FieldLearning
			return &composed
		}
	}
	return members[0].Spec.FieldLearning
}

// learningField is one captured field occurrence: where it came from, its
// name, and one bounded value to classify. Header and path pseudo-arguments
// are excluded — they carry inspection syntax, not application fields.
type learningField struct {
	source string
	name   string
	value  string
}

// learningFieldSummary is the observed state of one endpoint field. Samples,
// MinLen and MaxLen run since the summary began; buckets hold the time-bounded
// shape counts drafts read, so an evidence window never counts age-old traffic.
type learningFieldSummary struct {
	Samples int            `json:"samples"`
	Clients int            `json:"clients"`
	MinLen  int            `json:"min_len"`
	MaxLen  int            `json:"max_len"`
	Shapes  map[string]int `json:"shapes"`
	clients map[string]bool
	at      time.Time
	buckets []learningFieldBucket
}

// learningFieldBucket groups one field's samples over a slice of the evidence
// window: at most eight buckets cover a window, and the summary keeps at most
// sixteen, so the ring stays bounded under any traffic.
type learningFieldBucket struct {
	at      time.Time
	samples int
	shapes  map[string]int
}

// learningEndpointSummary is one endpoint's observed fields.
type learningEndpointSummary struct {
	Method string                          `json:"method"`
	Path   string                          `json:"path"`
	Fields map[string]learningFieldSummary `json:"fields"`
	at     time.Time
}

// learningSite is one application's observed endpoints.
type learningSite struct {
	endpoints map[string]*learningEndpointSummary
	at        time.Time
}

// fieldLearningStore is the observer: a mutex-guarded, bounded map keyed by
// application, endpoint and field. It is lazily initialized once.
type fieldLearningStore struct {
	mu    sync.Mutex
	sites map[int64]*learningSite
	now   func() time.Time
}

func newFieldLearningStore() *fieldLearningStore {
	return &fieldLearningStore{sites: map[int64]*learningSite{}, now: time.Now}
}

// learning returns the app's field-learning store, initializing it on first
// use so every construction path is covered.
func (a *App) learning() *fieldLearningStore {
	a.learningOnce.Do(func() {
		if a.fieldLearning == nil {
			a.fieldLearning = newFieldLearningStore()
		}
	})
	return a.fieldLearning
}

// learningClientKey hashes one client's per-client limit identity under the
// install key so the distinct-client count never stores an address: an IPv6
// client counts per its /64, like every other per-client count.
func (a *App) learningClientKey(site int64, ip netip.Addr) string {
	mac := hmac.New(sha256.New, a.cfg.Key)
	_, _ = mac.Write([]byte("aegis-learning-v1:" + strconv.FormatInt(site, 10) + ":" + clientLimitAddr(ip).String()))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// learningObservation is one allowed request handed to the observer: the
// application, endpoint class, client hash, captured fields and the evidence
// window the effective policy set. It rides the deferred access closure, off
// the response path.
type learningObservation struct {
	site   int64
	method string
	path   string
	client string
	fields []learningField
	window time.Duration
}

// observe folds one allowed request's captured fields into the store. window
// is the effective policy's evidence window: shape buckets older than it are
// dropped so drafts never count stale samples.
func (s *fieldLearningStore) observe(observation learningObservation) {
	if !hasShapeEvidence(observation.fields) {
		return
	}
	window := observation.window
	if window <= 0 {
		window = fieldLearningDefaultWindowSeconds * time.Second
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sites[observation.site]
	if !ok {
		if len(s.sites) >= fieldLearningMaxSites {
			s.evictOldestSite()
		}
		current = &learningSite{endpoints: map[string]*learningEndpointSummary{}}
		s.sites[observation.site] = current
	}
	current.at = now
	key := observation.method + " " + observation.path
	endpoint, ok := current.endpoints[key]
	if !ok {
		if len(current.endpoints) >= fieldLearningMaxEndpoints {
			return // the endpoint cap holds under a path flood
		}
		endpoint = &learningEndpointSummary{Method: observation.method, Path: observation.path, Fields: map[string]learningFieldSummary{}}
		current.endpoints[key] = endpoint
	}
	endpoint.at = now
	for _, field := range observation.fields {
		foldFieldSample(endpoint, field, observation.client, now, window)
	}
}

// hasShapeEvidence reports whether any captured field carries a value: an
// empty value teaches nothing, so a request of only empty values creates no
// endpoint.
func hasShapeEvidence(fields []learningField) bool {
	for _, field := range fields {
		if field.value != "" {
			return true
		}
	}
	return false
}

// foldFieldSample folds one captured field into its endpoint summary,
// respecting the per-field client cap. An empty value carries no shape
// evidence and is skipped.
func foldFieldSample(endpoint *learningEndpointSummary, field learningField, client string, now time.Time, window time.Duration) {
	if field.value == "" {
		return
	}
	name := field.source + ":" + truncateUTF8(field.name, fieldLearningNameBytes)
	summary, ok := endpoint.Fields[name]
	if !ok {
		if len(endpoint.Fields) >= fieldLearningMaxFields {
			return // the field cap holds under a parameter flood
		}
		summary = learningFieldSummary{Shapes: map[string]int{}, clients: map[string]bool{}, MinLen: -1}
	}
	summary.Samples++
	if len(summary.clients) < fieldLearningMaxClients || summary.clients[client] {
		summary.clients[client] = true
	}
	summary.Clients = len(summary.clients)
	length := utf8.RuneCountInString(field.value)
	if summary.MinLen < 0 || length < summary.MinLen {
		summary.MinLen = length
	}
	if length > summary.MaxLen {
		summary.MaxLen = length
	}
	shape := classifyFieldShape(field.value)
	summary.Shapes[shape]++
	summary.buckets = addFieldBucket(summary.buckets, now, window, shape)
	summary.at = now
	endpoint.Fields[name] = summary
}

// addFieldBucket records one sample's shape in the field's evidence window:
// samples within an eighth of the window share a bucket, buckets older than
// the window are dropped, and the ring never exceeds sixteen buckets.
func addFieldBucket(buckets []learningFieldBucket, now time.Time, window time.Duration, shape string) []learningFieldBucket {
	span := window / fieldLearningWindowBuckets
	if span < time.Second {
		span = time.Second
	}
	if n := len(buckets); n > 0 && now.Sub(buckets[n-1].at) < span {
		last := &buckets[n-1]
		last.samples++
		last.shapes[shape]++
	} else {
		if len(buckets) >= fieldLearningMaxBuckets {
			buckets = buckets[1:]
		}
		buckets = append(buckets, learningFieldBucket{at: now, samples: 1, shapes: map[string]int{shape: 1}})
	}
	cut := 0
	for cut < len(buckets) && now.Sub(buckets[cut].at) >= window {
		cut++
	}
	if cut > 0 {
		buckets = buckets[cut:]
	}
	return buckets
}

// evictOldestSite drops the least recently touched application when the site
// cap is reached.
func (s *fieldLearningStore) evictOldestSite() {
	var oldest int64
	first := true
	for key, site := range s.sites {
		if first || site.at.Before(s.sites[oldest].at) {
			oldest, first = key, false
		}
	}
	delete(s.sites, oldest)
}

// learningSnapshot is the read surface: one application's summaries, oldest
// entries and expired summaries dropped.
type learningSnapshot struct {
	Endpoints []learningEndpointSummary `json:"endpoints"`
}

func (s *fieldLearningStore) snapshot(site int64) learningSnapshot {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sites[site]
	if !ok {
		return learningSnapshot{}
	}
	out := learningSnapshot{Endpoints: []learningEndpointSummary{}}
	for key, endpoint := range current.endpoints {
		if now.Sub(endpoint.at) > fieldLearningCacheTTL {
			delete(current.endpoints, key)
			continue
		}
		fields := map[string]learningFieldSummary{}
		for name, summary := range endpoint.Fields {
			if now.Sub(summary.at) > fieldLearningCacheTTL {
				delete(endpoint.Fields, name)
				continue
			}
			summary.Shapes = copyShapeCounts(summary.Shapes)
			fields[name] = summary
		}
		endpoint.Fields = fields
		out.Endpoints = append(out.Endpoints, *endpoint)
	}
	sort.Slice(out.Endpoints, func(i, j int) bool {
		if out.Endpoints[i].Path != out.Endpoints[j].Path {
			return out.Endpoints[i].Path < out.Endpoints[j].Path
		}
		return out.Endpoints[i].Method < out.Endpoints[j].Method
	})
	return out
}

// copyShapeCounts returns a private copy so the read surface cannot alias the
// store's maps.
func copyShapeCounts(shapes map[string]int) map[string]int {
	out := make(map[string]int, len(shapes))
	for shape, count := range shapes {
		out[shape] = count
	}
	return out
}

// runeCensus counts the digit, letter, space and other runes of a value.
type runeCensus struct {
	digits, letters, spaces, marks int
}

func countRunes(value string) runeCensus {
	var out runeCensus
	for _, r := range value {
		switch {
		case unicode.IsDigit(r):
			out.digits++
		case unicode.IsLetter(r):
			out.letters++
		case unicode.IsSpace(r):
			out.spaces++
		default:
			out.marks++
		}
	}
	return out
}

// classifyFieldShape names the shape of one bounded value prefix; an empty
// value names no shape.
func classifyFieldShape(value string) string {
	value = truncateUTF8(value, fieldLearningValueBytes)
	if value == "" {
		return ""
	}
	census := countRunes(value)
	if strings.Contains(value, "<") && strings.Contains(value, ">") {
		return "markup"
	}
	return classifyPlainShape(value, census)
}

// classifyPlainShape names the shape of a value without markup.
func classifyPlainShape(value string, census runeCensus) string {
	switch {
	case census.letters > 0 && census.spaces > 0 && census.digits+census.marks <= census.letters:
		return "prose"
	case isSearchSyntax(value):
		return "search"
	case census.letters == 0 && census.spaces == 0:
		return "numeric"
	case census.digits == 0 && census.spaces == 0 && census.marks <= 1:
		return "identifier"
	}
	return "mixed"
}

// isSearchSyntax reports whether a value reads like a search or filter
// expression rather than free prose.
func isSearchSyntax(value string) bool {
	upper := strings.ToUpper(value)
	for _, operator := range []string{" AND ", " OR ", " NOT "} {
		if strings.Contains(upper, operator) {
			return true
		}
	}
	return strings.Count(value, ":") >= 1 && strings.Count(value, " ") <= 2 ||
		strings.Contains(value, "=") && !strings.Contains(value, " ")
}

// listFieldLearning serves GET /api/field-learning?site_id=.
func (a *App) listFieldLearning(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := siteIDParam(r)
	if e != nil {
		return e
	}
	respond(w, 200, a.learning().snapshot(site))
	return nil
}

// siteIDParam parses the required site_id query filter of the field-learning
// reads.
func siteIDParam(r *http.Request) (int64, error) {
	site, e := strconv.ParseInt(r.URL.Query().Get("site_id"), 10, 64)
	if e != nil || site < 1 {
		return 0, refused("site_id must be a positive integer", refusalProblem{Code: codeInvalidValue, Field: "site_id", Hint: "pass site_id as a positive integer"})
	}
	return site, nil
}

// fieldLearningKey marks a request whose fields the inspection should capture
// for the learning observer. The request path sets it when the application's
// learning mode is observe, before managed inspection begins.
type fieldLearningKey struct{}

// captureLearningFields copies a bounded snapshot of the request's argument
// names and values for the observer: query fields and body fields (form,
// JSON, multipart parts all arrive as arguments), at most
// fieldLearningCaptureFields of them, header and path pseudo-arguments
// excluded — they carry inspection syntax, not application fields. It runs
// inside the inspection, where the transaction state is alive.
func captureLearningFields(tx types.Transaction, result *managedSignatureResult) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return
	}
	for _, source := range []struct {
		label string
		args  collection.Map
	}{{"query", state.Variables().ArgsGet()}, {"body", state.Variables().ArgsPost()}} {
		for _, match := range source.args.FindAll() {
			name := match.Key()
			if strings.HasPrefix(name, headerArgumentPrefix) || strings.HasPrefix(name, pathArgumentPrefix) {
				continue
			}
			if len(result.LearningFields) >= fieldLearningCaptureFields {
				return
			}
			for _, value := range source.args.Get(name) {
				if len(value) > fieldLearningValueBytes {
					value = value[:fieldLearningValueBytes]
				}
				result.LearningFields = append(result.LearningFields, learningField{source: source.label, name: name, value: value})
				break
			}
		}
	}
}
