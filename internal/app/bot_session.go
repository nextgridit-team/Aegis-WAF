package app

import (
	"math"
	"strings"
	"time"
)

// Session behaviour (bot intelligence stage 2, issue #366). One bounded,
// per-application table of per-client sessions records what a client has
// done in the session window: page reads, static asset requests,
// state-changing requests, the page paths read and the inter-request gaps.
// A client that claims to be a browser (a "Mozilla/" user agent) is expected
// to behave like one; each signal fires at most once per session:
//
//   - bot_mutation_before_read: a state-changing request arrived before any
//     page read;
//   - bot_form_submit_without_load: a form (urlencoded or multipart) was
//     posted to a path the session never read;
//   - bot_asset_ratio: the session read five pages and fetched no static
//     asset, while the application is known to serve static assets;
//   - bot_uniform_cadence: eight requests arrived at a near-constant
//     interval (mean at most 5 s, standard deviation at most 10% of it).
//
// Retention: a session entry expires 15 minutes after its last request; the
// table keeps at most 4,096 sessions per application and 256 applications
// (the least recently used application is evicted at the cap), and a session
// beyond the per-application cap is not tracked. The session keeps only the
// site-scoped HMAC identity key, path classes and counters — no address, user
// agent or request value.

const (
	// botIntelSites bounds the applications carrying behavioural state.
	botIntelSites = 256
	// botSessionEntriesPerSite bounds tracked sessions per application.
	botSessionEntriesPerSite = 4096
	// botSessionIdleTTL is the documented retention of an idle session.
	botSessionIdleTTL = 15 * time.Minute
	// botSessionCleanInterval bounds how often expired sessions are swept.
	botSessionCleanInterval = time.Minute
	// botSessionReadPathCap bounds the page paths remembered per session.
	botSessionReadPathCap = 64
	// botSessionAssetRatioPages is the page count with no asset request that
	// trips the ratio signal.
	botSessionAssetRatioPages = 5
	// botSessionCadenceRequests is the request count the cadence test needs.
	botSessionCadenceRequests = 8
	// botSessionCadenceMaxMeanMS is the slowest mean interval the cadence
	// test reads as machine-paced.
	botSessionCadenceMaxMeanMS = 5000
	// botSessionCadenceSpreadPct bounds the standard deviation of the gaps,
	// as a percentage of their mean.
	botSessionCadenceSpreadPct = 10
)

// botIntelSite is one application's behavioural state: its session table,
// the learned endpoint transitions, whether the application serves static
// assets and the bot reputation records.
type botIntelSite struct {
	at         time.Time
	sessions   map[string]*botIntelSession
	trans      map[string]int
	classes    map[string]bool
	fromCount  map[string]int
	inCount    map[string]int
	transAt    time.Time
	reputation map[string]*botReputation
	repCleaned time.Time
	// sessCleaned bounds how often expired sessions are swept, so the idle
	// retention holds below the entry cap as well as at it.
	sessCleaned time.Time
	// servesAssets is set once an allowed, unflagged request fetched a static
	// asset path the upstream answered successfully. A site that serves none
	// (all-inline pages) never sets it, so a browser reading its pages is not
	// scored for fetching no assets.
	servesAssets bool
}

func newBotIntelSite() *botIntelSite {
	return &botIntelSite{sessions: map[string]*botIntelSession{}, trans: map[string]int{}, classes: map[string]bool{}, fromCount: map[string]int{}, inCount: map[string]int{}, reputation: map[string]*botReputation{}, transAt: time.Time{}}
}

// expire drops the learned transition state of an application that has not
// taught it for the transition retention, keeping the table bounded in time
// as well as entries.
func (s *botIntelSite) expire(now time.Time) {
	if !s.transAt.IsZero() && now.Sub(s.transAt) > botTransitionTTL {
		s.trans = map[string]int{}
		s.classes = map[string]bool{}
		s.fromCount = map[string]int{}
		s.inCount = map[string]int{}
	}
}

// sweepSessions drops every session idle past the retention, at most once a
// minute, so the documented idle expiry holds below the entry cap as well as
// at it. An active session is never dropped, however close it sits to the cap.
func (s *botIntelSite) sweepSessions(now time.Time) {
	if !s.sessCleaned.IsZero() && now.Sub(s.sessCleaned) < botSessionCleanInterval {
		return
	}
	s.sessCleaned = now
	for key, session := range s.sessions {
		if now.Sub(session.at) > botSessionIdleTTL {
			delete(s.sessions, key)
		}
	}
}

// learnAssetProfile records that the application serves the static asset
// path this request asked for, so the asset-to-page ratio can judge later
// sessions; a mutating request, a non-asset path, or an asset request the
// upstream did not answer successfully (a 404, say, is evidence the site
// serves no such path) teaches nothing.
func (s *botIntelSite) learnAssetProfile(req botIntelRequest) {
	if botMutationMethod(req.method) || !botAssetPath(req.path) {
		return
	}
	if req.upstream && req.status >= 200 && req.status < 300 {
		s.servesAssets = true
	}
}

// session returns the tracked session for one identity key, creating it when
// the table has room after dropping expired entries. A session idle past the
// retention is expired even if the bounded sweep has not run yet. A key
// beyond the cap is not tracked.
func (s *botIntelSite) session(key string, now time.Time) *botIntelSession {
	s.sweepSessions(now)
	if existing, ok := s.sessions[key]; ok {
		if now.Sub(existing.at) <= botSessionIdleTTL {
			return existing
		}
		delete(s.sessions, key)
	}
	if len(s.sessions) >= botSessionEntriesPerSite {
		return nil
	}
	created := &botIntelSession{at: now, lastAt: time.Time{}, readPaths: map[string]struct{}{}, flags: map[string]bool{}, readOrder: nil}
	s.sessions[key] = created
	return created
}

// botIntelSession is one client's behaviour inside the session window.
type botIntelSession struct {
	// at is the session's last activity time, updated on every request; the
	// idle expiry is measured from it.
	at         time.Time
	lastAt     time.Time
	requests   int
	reads      int
	assets     int
	readPaths  map[string]struct{}
	readOrder  []string
	gaps       int
	gapSumMS   int64
	gapSumSq   int64
	flags      map[string]bool
	prevClass  string
	walkPrefix string
	walkLast   int
	walkSteps  int
	authClass  string
	authFails  int
}

// record folds one completed request into the session: counters, read paths,
// cadence statistics and the previous endpoint class.
func (s *botIntelSession) record(req botIntelRequest, now time.Time) {
	s.at = now
	if !s.lastAt.IsZero() {
		gap := now.Sub(s.lastAt).Milliseconds()
		if gap < 0 {
			gap = 0
		}
		s.gaps++
		s.gapSumMS += gap
		s.gapSumSq += gap * gap
	}
	s.requests++
	if !botMutationMethod(req.method) {
		s.read(req)
	}
	if req.class != "" {
		s.prevClass = req.class
	}
	s.lastAt = now
}

// read folds a non-mutating request into the page read or asset counters.
func (s *botIntelSession) read(req botIntelRequest) {
	if botAssetPath(req.path) {
		s.assets++
		return
	}
	s.reads++
	if _, ok := s.readPaths[req.class]; ok || len(s.readOrder) >= botSessionReadPathCap {
		return
	}
	s.readPaths[req.class] = struct{}{}
	s.readOrder = append(s.readOrder, req.class)
}

// updateWalk advances the enumeration walk state: consecutive requests whose
// path is the same prefix with an incrementing numeric last segment, no more
// than the walk gap apart, count as steps; anything else restarts the walk.
// It reports whether this request extended an existing walk.
func (s *botIntelSession) updateWalk(path string, now time.Time) bool {
	prefix, number, ok := botWalkStep(path)
	if !ok {
		s.walkPrefix, s.walkSteps = "", 0
		return false
	}
	extended := s.walkPrefix == prefix && number == s.walkLast+1 && !s.lastAt.IsZero() && now.Sub(s.lastAt) <= botWalkMaxGap
	if extended {
		s.walkSteps++
	} else {
		s.walkSteps = 1
	}
	s.walkPrefix, s.walkLast = prefix, number
	return extended
}

// behaviourSignals evaluates the session behaviour heuristics against the
// state before this request is recorded, for a client claiming a browser.
// The asset-to-page ratio is scored only on an application known to serve
// static assets (servesAssets): a site without static assets gives a
// legitimate browser nothing to fetch.
func (s *botIntelSite) behaviourSignals(session *botIntelSession, req botIntelRequest, now time.Time) []string {
	if !req.browser {
		return nil
	}
	out := session.orderSignals(req)
	if s.servesAssets {
		out = append(out, session.ratioSignals(req)...)
	}
	if !session.flags["bot_uniform_cadence"] && session.uniformCadence(now) {
		out = append(out, session.flag("bot_uniform_cadence"))
	}
	return out
}

// orderSignals evaluates the navigation order signals: a mutation before any
// page read, and a form posted to a path the session never read.
func (s *botIntelSession) orderSignals(req botIntelRequest) []string {
	var out []string
	if botMutationMethod(req.method) && s.reads == 0 && !s.flags["bot_mutation_before_read"] {
		out = append(out, s.flag("bot_mutation_before_read"))
	}
	if botFormSubmit(req) && !s.loaded(req.class) && !s.flags["bot_form_submit_without_load"] {
		out = append(out, s.flag("bot_form_submit_without_load"))
	}
	return out
}

// ratioSignals evaluates the asset-to-page ratio: the request is the fifth
// page read and the session fetched no static asset; the caller scores it
// only on an application known to serve static assets.
func (s *botIntelSession) ratioSignals(req botIntelRequest) []string {
	if botMutationMethod(req.method) || botAssetPath(req.path) || s.assets != 0 || s.flags["bot_asset_ratio"] {
		return nil
	}
	if s.reads+1 < botSessionAssetRatioPages {
		return nil
	}
	return []string{s.flag("bot_asset_ratio")}
}

// flag marks a signal as emitted for the session and returns its name.
func (s *botIntelSession) flag(name string) string {
	s.flags[name] = true
	return name
}

// loaded reports whether the session read the path class with a safe method.
func (s *botIntelSession) loaded(class string) bool {
	_, ok := s.readPaths[class]
	return ok
}

// uniformCadence tests the inter-request gaps including the gap this request
// adds: at least seven gaps, a mean of at most five seconds and a standard
// deviation of at most a tenth of the mean.
func (s *botIntelSession) uniformCadence(now time.Time) bool {
	if s.requests+1 < botSessionCadenceRequests || s.lastAt.IsZero() {
		return false
	}
	gap := now.Sub(s.lastAt).Milliseconds()
	if gap < 0 {
		gap = 0
	}
	count := s.gaps + 1
	if count < botSessionCadenceRequests-1 {
		return false
	}
	sum := s.gapSumMS + gap
	sumSq := s.gapSumSq + gap*gap
	mean := float64(sum) / float64(count)
	if mean > botSessionCadenceMaxMeanMS {
		return false
	}
	variance := float64(sumSq)/float64(count) - mean*mean
	if variance < 0 {
		variance = 0
	}
	return math.Sqrt(variance) <= mean*float64(botSessionCadenceSpreadPct)/100
}

// botMutationMethod reports whether a method changes server state.
func botMutationMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// botFormSubmit reports whether the request is a form submission: a POST with
// an urlencoded or multipart body, the shape a browser sends from a form.
func botFormSubmit(req botIntelRequest) bool {
	return strings.EqualFold(req.method, "POST") && req.form
}

// botAssetExtensions are the static asset suffixes a browser page load
// fetches beside the page itself.
var botAssetExtensions = []string{".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm"}

// botAssetPath reports whether a normalized path names a static asset.
func botAssetPath(path string) bool {
	lower := strings.ToLower(path)
	for _, extension := range botAssetExtensions {
		if strings.HasSuffix(lower, extension) {
			return true
		}
	}
	return false
}

// botWalkStep splits a normalized path's trailing numeric segment from its
// prefix: "/orders/101" yields ("/orders/", 101, true). A path with no
// numeric last segment, or with the number directly under the root, carries
// no walk step.
func botWalkStep(path string) (string, int, bool) {
	end := len(path)
	start := end
	for start > 0 && path[start-1] >= '0' && path[start-1] <= '9' {
		start--
	}
	if start == end || end-start > 12 {
		return "", 0, false
	}
	number := 0
	for _, digit := range path[start:end] {
		number = number*10 + int(digit-'0')
	}
	prefix := path[:start]
	if prefix == "" || prefix == "/" {
		return "", 0, false
	}
	return prefix, number, true
}
