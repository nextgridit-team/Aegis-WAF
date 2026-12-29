package app

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Bot intelligence stage 2 (issue #366): session behaviour, endpoint
// sequences and an own-observation bot reputation. Each signal group has one
// operator control in the policy's bot_intelligence option:
//
//   - session_behaviour scores per-session request cadence, navigation order
//     (a state-changing request before any page read, a form posted to a path
//     the session never loaded) and the asset-to-page ratio, the last only
//     where the application has served static assets to unflagged traffic;
//   - endpoint_sequences scores the application's learned endpoint
//     transitions: an improbable transition from a well-established endpoint,
//     an enumeration walk and a credential-stuffing loop;
//   - reputation keeps a per-client bot reputation built only from Aegis's
//     own observations (spoofed and verified crawler claims, the session and
//     sequence signals above), decaying with a half-life.
//
// Every mode is "off" (the default) or "signal". The signals join the access
// row and feed the client risk score (#197) as three further contribution
// classes: session_behaviour, endpoint_sequences and bot_reputation.
//
// Privacy boundaries: the state is per application, keyed by a site-scoped
// install-key HMAC identity (never a plain address, user agent or request
// value), bounded in entries and retention (the constants in bot_session.go
// and bot_reputation.go), held in replica memory only, nothing is exported,
// and no state is correlated across applications.

// botIntelligenceSettings is the per-policy option; absence means off. Each
// field is the operator control for one signal group: "off" or "signal".
type botIntelligenceSettings struct {
	SessionBehaviour  string `json:"session_behaviour"`
	EndpointSequences string `json:"endpoint_sequences"`
	Reputation        string `json:"reputation"`
}

// normalizeBotIntelligence validates the spec object and returns a private
// copy; a nil input stays nil (off).
func normalizeBotIntelligence(in *botIntelligenceSettings) (*botIntelligenceSettings, error) {
	if in == nil {
		return nil, nil
	}
	out := *in
	for _, field := range []struct {
		name  string
		value *string
	}{{"session_behaviour", &out.SessionBehaviour}, {"endpoint_sequences", &out.EndpointSequences}, {"reputation", &out.Reputation}} {
		switch *field.value {
		case "":
			*field.value = "off"
		case "off", "signal":
		default:
			return nil, refused("bot_intelligence modes must be off or signal", refusalProblem{Code: codeInvalidValue, Field: "spec.bot_intelligence." + field.name, Received: *field.value, Allowed: []string{"off", "signal"}, Hint: "set the mode to off or signal"})
		}
	}
	return &out, nil
}

// composeBotIntelligence merges the controls of a stacked scope: any member
// asking for a signal arms it for the whole scope.
func composeBotIntelligence(members []scopeMember) *botIntelligenceSettings {
	out := &botIntelligenceSettings{SessionBehaviour: "off", EndpointSequences: "off", Reputation: "off"}
	found := false
	for _, member := range members {
		if member.Spec.BotIntelligence == nil {
			continue
		}
		found = true
		out.SessionBehaviour = signalMode(out.SessionBehaviour, member.Spec.BotIntelligence.SessionBehaviour)
		out.EndpointSequences = signalMode(out.EndpointSequences, member.Spec.BotIntelligence.EndpointSequences)
		out.Reputation = signalMode(out.Reputation, member.Spec.BotIntelligence.Reputation)
	}
	if !found {
		return nil
	}
	return out
}

// signalMode keeps "signal" when either side asks for it.
func signalMode(current, next string) string {
	if current == "signal" || next == "signal" {
		return "signal"
	}
	return "off"
}

// botIntelModes is the decoded operator control set for one request.
type botIntelModes struct {
	session    bool
	sequences  bool
	reputation bool
}

// modes decodes the control set; a nil settings object is all off.
func (s *botIntelligenceSettings) modes() botIntelModes {
	if s == nil {
		return botIntelModes{}
	}
	return botIntelModes{session: s.SessionBehaviour == "signal", sequences: s.EndpointSequences == "signal", reputation: s.Reputation == "signal"}
}

// anyOn reports whether at least one signal group is enabled.
func (s *botIntelligenceSettings) anyOn() bool {
	if s == nil {
		return false
	}
	return s.SessionBehaviour == "signal" || s.EndpointSequences == "signal" || s.Reputation == "signal"
}

// botIntelRequest is one completed request's facts for the behavioural
// stores: the path class and normalized path, the method, whether the client
// claimed a browser and posted a form, and the upstream answer.
type botIntelRequest struct {
	site     int64
	key      string
	method   string
	class    string
	path     string
	browser  bool
	form     bool
	status   int
	upstream bool
}

// botCrawlerClaim carries the verified-crawler outcome into the reputation
// store: claimed is set only when the crawler signal is enabled and the user
// agent named a known crawler.
type botCrawlerClaim struct {
	claimed  bool
	verified bool
}

// botIntelCall is everything one deferred observation needs.
type botIntelCall struct {
	modes   botIntelModes
	req     botIntelRequest
	crawler botCrawlerClaim
	// teach allows the request to shape the application's learned state (the
	// static asset profile and the endpoint model): true only for an allowed,
	// unflagged request that produced no stage 2 signal, the field learning
	// poisoning bar.
	teach bool
}

// botIntelligence is the replica's bounded behavioural state. One mutex
// guards every store: the per-application session table holds the session
// state, the learned asset profile, the learned transitions and the
// reputation records.
type botIntelligence struct {
	mu    sync.Mutex
	sites map[int64]*botIntelSite
	now   func() time.Time
}

func newBotIntelligence() *botIntelligence {
	return &botIntelligence{sites: map[int64]*botIntelSite{}, now: time.Now}
}

// botIntel returns the replica's behavioural state, initializing it on first
// use so every construction path (including test replicas) is covered.
func (a *App) botIntel() *botIntelligence {
	a.botIntelOnce.Do(func() {
		if a.botIntelState == nil {
			a.botIntelState = newBotIntelligence()
		}
	})
	return a.botIntelState
}

// botIntelKey returns the identity key for one client in one application: the
// site-scoped install-key HMAC of the client fingerprint when the request
// carried one, else of the resolved address when its identity is reliable. An
// unreliable address with no fingerprint is never tracked. The key is the
// only identity value any stage 2 store keeps.
func (a *App) botIntelKey(site int64, fingerprint string, ip netip.Addr, reliable bool) (string, bool) {
	var identity string
	switch {
	case fingerprint != "":
		identity = "fp:" + fingerprint
	case reliable && ip.IsValid():
		identity = "ip:" + clientLimitKey(ip)
	default:
		return "", false
	}
	return a.botMAC("intel-"+strconv.FormatInt(site, 10), identity), true
}

// observeBotIntelligence computes the stage 2 bot intelligence signals once
// the response is complete and appends them to the access row. It runs in
// the deferred access closure, before the client risk update reads the
// signals, so the new contribution classes land on the same request's record.
func (f *requestFlow) observeBotIntelligence() {
	policy := f.policy
	if policy == nil || f.botEndpoint || !policy.BotIntelligence.anyOn() {
		return
	}
	key, ok := f.app.botIntelKey(f.rt.site.ID, f.fingerprint, f.clientIP, f.reliableIdentity)
	if !ok {
		return
	}
	req := botIntelRequest{site: f.rt.site.ID, key: key, method: f.r.Method, class: f.app.pathClasses.classify(f.rt.site.ID, f.path), path: normalizeBotPath(f.path), browser: botBrowserAgent(f.r.UserAgent()), form: botFormContentType(f.r.Header.Get("Content-Type")), status: f.rec.status, upstream: f.rec.responseSource == "upstream"}
	claim := botCrawlerClaim{claimed: f.crawlerClaimed && policy.BotChallenge.VerifiedCrawlerMode != "off", verified: f.crawlerVerified}
	call := botIntelCall{modes: policy.BotIntelligence.modes(), req: req, crawler: claim, teach: !f.requestTeachesNothing()}
	f.signals = append(f.signals, f.app.botIntel().observe(call)...)
}

// observe runs one request through the enabled signal groups under the
// single store lock and returns the signals it produced.
func (b *botIntelligence) observe(call botIntelCall) []string {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	site := b.site(call.req.site, now)
	if site == nil {
		return nil
	}
	site.at = now
	session := site.session(call.req.key, now)
	if session == nil {
		return nil
	}
	site.expire(now)
	var out []string
	if call.modes.session {
		out = append(out, site.behaviourSignals(session, call.req, now)...)
	}
	var sequence []string
	if call.modes.sequences {
		sequence = site.sequenceSignals(session, call.req, now)
		out = append(out, sequence...)
	}
	if call.modes.reputation {
		out = append(out, site.reputationSignals(call, len(out)-len(sequence), len(sequence), now)...)
	}
	// A request that produced a stage 2 signal does not teach either model:
	// the poisoning bar covers the stage 1 bot score and rule hits, and the
	// signals recorded here are the same reason not to trust its shape.
	if call.teach && len(out) == 0 {
		site.learnAssetProfile(call.req)
		if call.modes.sequences {
			site.learn(session, call.req)
		}
	}
	session.record(call.req, now)
	return out
}

// site returns the application's state, creating it under the application
// bound (the least recently touched application is evicted at the cap).
func (b *botIntelligence) site(id int64, now time.Time) *botIntelSite {
	if s, ok := b.sites[id]; ok {
		return s
	}
	if len(b.sites) >= botIntelSites {
		var oldest int64
		oldestAt := now
		first := true
		for key, candidate := range b.sites {
			if first || candidate.at.Before(oldestAt) {
				oldest, oldestAt, first = key, candidate.at, false
			}
		}
		delete(b.sites, oldest)
	}
	s := newBotIntelSite()
	b.sites[id] = s
	return s
}

// botIntelligenceCounts folds the stage 2 bot intelligence signal names on an
// access row into the three client risk contribution classes: session
// behaviour, endpoint sequences and the bot reputation crossing.
func botIntelligenceCounts(signals []string) [3]int {
	var out [3]int
	for _, signal := range signals {
		switch signal {
		case "bot_mutation_before_read", "bot_form_submit_without_load", "bot_asset_ratio", "bot_uniform_cadence":
			out[0]++
		case "bot_improbable_transition", "bot_enumeration_walk", "bot_credential_stuffing":
			out[1]++
		case "bot_reputation_elevated":
			out[2]++
		}
	}
	return out
}

// botBrowserAgent reports whether the user agent claims to be a browser; the
// session behaviour heuristics apply only to a client that does.
func botBrowserAgent(ua string) bool {
	return strings.Contains(strings.ToLower(ua), "mozilla/")
}

// botFormContentType reports whether a content type is a browser form
// submission (urlencoded or multipart).
func botFormContentType(contentType string) bool {
	mediaType := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(mediaType, ';'); i >= 0 {
		mediaType = strings.TrimSpace(mediaType[:i])
	}
	return mediaType == "application/x-www-form-urlencoded" || mediaType == "multipart/form-data"
}

// normalizeBotPath bounds the path kept for the enumeration walk: the query
// and fragment are dropped and the text is capped at the path class length.
func normalizeBotPath(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return truncateUTF8(path, pathClassMaxBytes)
}
