package app

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"
)

// The stage 2 bot intelligence heuristics (#366) run against a deterministic
// clock through the same observe entry point the request path uses.

type botIntelClock struct {
	at time.Time
}

func (c *botIntelClock) now() time.Time { return c.at }

func (c *botIntelClock) advance(step time.Duration) { c.at = c.at.Add(step) }

func newBotIntelTest() (*botIntelligence, *botIntelClock) {
	clock := &botIntelClock{at: time.Unix(1700000000, 0)}
	b := newBotIntelligence()
	b.now = clock.now
	return b, clock
}

func botObserve(b *botIntelligence, modes botIntelModes, req botIntelRequest) []string {
	req.site = 1
	if req.key == "" {
		req.key = "client-a"
	}
	if req.method == "" {
		req.method = "GET"
	}
	if req.class == "" {
		req.class = normalizePathClass(req.path)
	}
	if req.path == "" {
		req.path = req.class
	}
	return b.observe(botIntelCall{modes: modes, req: req, teach: true})
}

func botBrowserGet(path string) botIntelRequest {
	return botIntelRequest{method: "GET", path: path, browser: true}
}

func containsBotSignal(signals []string, name string) bool {
	for _, signal := range signals {
		if signal == name {
			return true
		}
	}
	return false
}

func TestBotIntelligenceSettingsValidation(t *testing.T) {
	off, e := normalizeBotIntelligence(nil)
	if off != nil || e != nil {
		t.Fatalf("nil settings must stay nil: %v %v", off, e)
	}
	out, e := normalizeBotIntelligence(&botIntelligenceSettings{SessionBehaviour: "signal"})
	if e != nil || out.EndpointSequences != "off" || out.Reputation != "off" || !out.anyOn() {
		t.Fatalf("empty modes must default off: %+v %v", out, e)
	}
	if modes := out.modes(); !modes.session || modes.sequences || modes.reputation {
		t.Fatalf("modes decode wrong: %+v", modes)
	}
	if _, e := normalizeBotIntelligence(&botIntelligenceSettings{Reputation: "yes"}); e == nil {
		t.Fatal("an unknown mode must be refused")
	}
	members := []scopeMember{{Spec: policySpec{BotIntelligence: &botIntelligenceSettings{SessionBehaviour: "off", EndpointSequences: "signal", Reputation: "off"}}}, {Spec: policySpec{BotIntelligence: &botIntelligenceSettings{SessionBehaviour: "signal", EndpointSequences: "off", Reputation: "off"}}}}
	composed := composeBotIntelligence(members)
	if composed == nil || composed.SessionBehaviour != "signal" || composed.EndpointSequences != "signal" || composed.Reputation != "off" {
		t.Fatalf("composition must arm any member's signal: %+v", composed)
	}
	if composed := composeBotIntelligence([]scopeMember{{Spec: policySpec{}}}); composed != nil {
		t.Fatalf("composition without the option must stay absent: %+v", composed)
	}
}

func TestBotSessionMutationBeforeRead(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true}
	signals := botObserve(b, modes, botIntelRequest{method: "POST", path: "/login", browser: true, form: true})
	if !containsBotSignal(signals, "bot_mutation_before_read") || !containsBotSignal(signals, "bot_form_submit_without_load") {
		t.Fatalf("a first form POST must trip both order signals: %v", signals)
	}
	clock.advance(time.Second)
	if again := botObserve(b, modes, botIntelRequest{method: "POST", path: "/login", browser: true, form: true}); len(again) != 0 {
		t.Fatalf("session signals must fire once per session: %v", again)
	}
	// A browser that loads the form path first submits it normally.
	clock.advance(time.Second)
	if signals := botObserve(b, modes, botIntelRequest{key: "client-b", method: "POST", path: "/profile", browser: true, form: true}); !containsBotSignal(signals, "bot_form_submit_without_load") {
		t.Fatalf("an unloaded form path must trip the load signal: %v", signals)
	}
	if signals := botObserve(b, modes, botBrowserGet("/profile")); len(signals) != 0 {
		t.Fatalf("a page read trips no signal: %v", signals)
	}
	if signals := botObserve(b, modes, botIntelRequest{key: "client-b", method: "POST", path: "/profile", browser: true, form: true}); containsBotSignal(signals, "bot_form_submit_without_load") {
		t.Fatalf("a loaded form path must not trip again: %v", signals)
	}
	// A client that does not claim to be a browser is not judged by browser
	// navigation order.
	if signals := botObserve(b, modes, botIntelRequest{key: "client-c", method: "POST", path: "/api/orders", form: true}); len(signals) != 0 {
		t.Fatalf("a non-browser client must not be judged: %v", signals)
	}
}

func TestBotSessionAssetRatio(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true}
	// A site that has never served a static asset (all-inline pages) gives a
	// browser nothing to fetch: reading its pages must not trip the ratio.
	for _, path := range []string{"/", "/pricing", "/about", "/docs", "/contact"} {
		clock.advance(2 * time.Second)
		if signals := botObserve(b, modes, botBrowserGet(path)); len(signals) != 0 {
			t.Fatalf("an all-inline site must not trip the ratio: %v", signals)
		}
	}
	// An asset request outside the learning bar teaches nothing.
	blocked := botIntelRequest{site: 1, key: "blocked-asset", method: "GET", path: "/static/site.css", class: normalizePathClass("/static/site.css")}
	if out := b.observe(botIntelCall{modes: modes, req: blocked, teach: false}); len(out) != 0 {
		t.Fatalf("an asset request outside the learning bar must not signal: %v", out)
	}
	for _, path := range []string{"/one", "/two", "/three", "/four", "/five"} {
		clock.advance(2 * time.Second)
		if signals := botObserve(b, modes, botIntelRequest{key: "client-blocked", method: "GET", path: path, browser: true}); len(signals) != 0 {
			t.Fatalf("an asset request outside the learning bar must not teach the asset profile: %v", signals)
		}
	}
	// One allowed, unflagged asset request the upstream answers successfully
	// shows the application serves static assets; a browser session that then
	// reads five pages without fetching one trips the signal on the fifth read.
	clock.advance(2 * time.Second)
	botObserve(b, modes, botIntelRequest{key: "site-asset", method: "GET", path: "/static/site.css", status: 200, upstream: true})
	for i, path := range []string{"/", "/pricing", "/about", "/docs", "/contact"} {
		clock.advance(2 * time.Second)
		signals := botObserve(b, modes, botIntelRequest{key: "client-c", method: "GET", path: path, browser: true})
		if got := containsBotSignal(signals, "bot_asset_ratio"); got != (i == 4) {
			t.Fatalf("page %d asset ratio signal = %v, want %v (%v)", i+1, got, i == 4, signals)
		}
	}
	// A browser that fetches one stylesheet keeps the ratio normal.
	for i, path := range []string{"/", "/static/site.css", "/pricing", "/about", "/docs", "/contact"} {
		clock.advance(2 * time.Second)
		if signals := botObserve(b, modes, botIntelRequest{key: "client-b", method: "GET", path: path, browser: true}); containsBotSignal(signals, "bot_asset_ratio") {
			t.Fatalf("request %d with an asset must not trip the ratio (%v)", i+1, signals)
		}
	}
}

func TestBotSessionAssetProfileRequiresUpstreamSuccess(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true}
	// A missing favicon the application answers 404 is evidence the site
	// serves no such path, not evidence it serves static assets; neither is
	// an asset path the gateway answered itself.
	clock.advance(2 * time.Second)
	botObserve(b, modes, botIntelRequest{key: "favicon", method: "GET", path: "/favicon.ico", status: 404, upstream: true})
	clock.advance(2 * time.Second)
	botObserve(b, modes, botIntelRequest{key: "gateway", method: "GET", path: "/static/site.css", status: 200})
	for _, path := range []string{"/", "/pricing", "/about", "/docs", "/contact"} {
		clock.advance(2 * time.Second)
		if signals := botObserve(b, modes, botIntelRequest{key: "client-a", method: "GET", path: path, browser: true}); containsBotSignal(signals, "bot_asset_ratio") {
			t.Fatalf("an unsuccessful asset request must not arm the profile: %s %v", path, signals)
		}
	}
	// A 2xx upstream answer for an asset path arms the profile.
	clock.advance(2 * time.Second)
	botObserve(b, modes, botIntelRequest{key: "site-asset", method: "GET", path: "/static/site.css", status: 200, upstream: true})
	var last []string
	for _, path := range []string{"/", "/pricing", "/about", "/docs", "/contact"} {
		clock.advance(2 * time.Second)
		last = botObserve(b, modes, botIntelRequest{key: "client-b", method: "GET", path: path, browser: true})
	}
	if !containsBotSignal(last, "bot_asset_ratio") {
		t.Fatalf("a successfully served asset must arm the profile: %v", last)
	}
}

func TestBotSessionUniformCadence(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true}
	var fired bool
	for i := 0; i < 8; i++ {
		clock.advance(200 * time.Millisecond)
		signals := botObserve(b, modes, botBrowserGet("/page"))
		if containsBotSignal(signals, "bot_uniform_cadence") {
			if i != 7 {
				t.Fatalf("cadence tripped early at request %d", i+1)
			}
			fired = true
		}
	}
	if !fired {
		t.Fatal("machine-paced requests must trip the cadence signal on the eighth request")
	}
	// Human-varied pacing stays below the spread bound.
	steps := []time.Duration{400 * time.Millisecond, 3 * time.Second, 900 * time.Millisecond, 6 * time.Second, 300 * time.Millisecond, 2 * time.Second, 5 * time.Second, time.Second}
	for _, step := range steps {
		clock.advance(step)
		if signals := botObserve(b, modes, botIntelRequest{key: "client-b", method: "GET", path: "/page", browser: true}); containsBotSignal(signals, "bot_uniform_cadence") {
			t.Fatalf("irregular pacing must not trip the cadence signal: %v", signals)
		}
	}
}

func TestBotSequenceEnumerationWalk(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{sequences: true}
	for i := 0; i < 8; i++ {
		clock.advance(200 * time.Millisecond)
		path := "/orders/" + strconv.Itoa(100+i)
		signals := botObserve(b, modes, botBrowserGet(path))
		got := containsBotSignal(signals, "bot_enumeration_walk")
		if got != (i == 7) {
			t.Fatalf("step %d walk signal = %v, want %v (%v)", i+1, got, i == 7, signals)
		}
	}
	// Slow, non-consecutive requests do not read as a walk.
	for i := 0; i < 8; i++ {
		clock.advance(6 * time.Second)
		if signals := botObserve(b, modes, botIntelRequest{key: "client-b", method: "GET", path: "/items/" + strconv.Itoa(500+i*3), browser: true}); containsBotSignal(signals, "bot_enumeration_walk") {
			t.Fatalf("a slow spaced walk must not trip: %v", signals)
		}
	}
}

func TestBotSequenceCredentialStuffing(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{sequences: true}
	failed := botIntelRequest{method: "POST", path: "/login", form: true, status: 401, upstream: true}
	for i := 0; i < 5; i++ {
		clock.advance(time.Second)
		req := failed
		req.key = "client-a"
		signals := botObserve(b, modes, req)
		got := containsBotSignal(signals, "bot_credential_stuffing")
		if got != (i == 4) {
			t.Fatalf("failure %d credential signal = %v, want %v (%v)", i+1, got, i == 4, signals)
		}
	}
	// A WAF-answered or successful request is not a credential failure, and a
	// failure against another endpoint resets the count.
	other := failed
	other.key, other.class, other.status = "client-b", "/login", 200
	for i := 0; i < 5; i++ {
		clock.advance(time.Second)
		if signals := botObserve(b, modes, other); containsBotSignal(signals, "bot_credential_stuffing") {
			t.Fatalf("a successful login must not trip: %v", signals)
		}
	}
	waf := failed
	waf.key, waf.upstream = "client-c", false
	for i := 0; i < 5; i++ {
		clock.advance(time.Second)
		if signals := botObserve(b, modes, waf); containsBotSignal(signals, "bot_credential_stuffing") {
			t.Fatalf("a gateway-answered request must not trip: %v", signals)
		}
	}
}

func TestBotSequenceImprobableTransition(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{sequences: true}
	// Teach the model that /home is followed by /search: more than the floor
	// of transitions leave /home, and both classes are known. Six sessions
	// teach /search -> /admin so /admin is an established destination too.
	for session := 0; session < 22; session++ {
		key := "learner-" + strconv.Itoa(session)
		botObserve(b, modes, botIntelRequest{key: key, method: "GET", path: "/home", browser: true})
		clock.advance(time.Second)
		botObserve(b, modes, botIntelRequest{key: key, method: "GET", path: "/search", browser: true})
		clock.advance(time.Second)
	}
	for session := 0; session < 6; session++ {
		key := "learner-admin-" + strconv.Itoa(session)
		botObserve(b, modes, botIntelRequest{key: key, method: "GET", path: "/search", browser: true})
		clock.advance(time.Second)
		botObserve(b, modes, botIntelRequest{key: key, method: "GET", path: "/admin", browser: true})
		clock.advance(time.Second)
	}
	// The taught transition is ordinary; an unseen destination from the
	// established endpoint is improbable.
	botObserve(b, modes, botIntelRequest{key: "walker", method: "GET", path: "/home", browser: true})
	clock.advance(time.Second)
	if signals := botObserve(b, modes, botIntelRequest{key: "walker", method: "GET", path: "/search", browser: true}); containsBotSignal(signals, "bot_improbable_transition") {
		t.Fatalf("the taught transition must not be improbable: %v", signals)
	}
	clock.advance(time.Second)
	botObserve(b, modes, botIntelRequest{key: "walker", method: "GET", path: "/home", browser: true})
	clock.advance(time.Second)
	if signals := botObserve(b, modes, botIntelRequest{key: "walker", method: "GET", path: "/admin", browser: true}); !containsBotSignal(signals, "bot_improbable_transition") {
		t.Fatalf("an unseen destination from an established endpoint must be improbable: %v", signals)
	}
	// An endpoint below the transition floor is never judged.
	botObserve(b, modes, botIntelRequest{key: "walker2", method: "GET", path: "/search", browser: true})
	clock.advance(time.Second)
	if signals := botObserve(b, modes, botIntelRequest{key: "walker2", method: "GET", path: "/admin", browser: true}); containsBotSignal(signals, "bot_improbable_transition") {
		t.Fatalf("an endpoint below the transition floor must not judge: %v", signals)
	}
	// A destination that is not itself established is not judged.
	botObserve(b, modes, botIntelRequest{key: "walker4", method: "GET", path: "/home", browser: true})
	clock.advance(time.Second)
	if signals := botObserve(b, modes, botIntelRequest{key: "walker4", method: "GET", path: "/pricing", browser: true}); containsBotSignal(signals, "bot_improbable_transition") {
		t.Fatalf("an unestablished destination must not trip: %v", signals)
	}
	// An unknown destination class is not judged a transition.
	botObserve(b, modes, botIntelRequest{key: "walker3", method: "GET", path: "/home", browser: true})
	clock.advance(time.Second)
	if signals := botObserve(b, modes, botIntelRequest{key: "walker3", method: "GET", path: "/never-seen-before", browser: true}); containsBotSignal(signals, "bot_improbable_transition") {
		t.Fatalf("an unknown target class must not trip: %v", signals)
	}
}

func TestBotSequenceOverflowClassNotJudged(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{sequences: true}
	for session := 0; session < 22; session++ {
		key := "learner-" + strconv.Itoa(session)
		botObserve(b, modes, botIntelRequest{key: key, method: "GET", path: "/home", browser: true})
		clock.advance(time.Second)
		botObserve(b, modes, botIntelRequest{key: key, method: "GET", path: "/search", browser: true})
		clock.advance(time.Second)
	}
	for session := 0; session < 6; session++ {
		key := "learner-admin-" + strconv.Itoa(session)
		botObserve(b, modes, botIntelRequest{key: key, method: "GET", path: "/search", browser: true})
		clock.advance(time.Second)
		botObserve(b, modes, botIntelRequest{key: key, method: "GET", path: "/admin", browser: true})
		clock.advance(time.Second)
	}
	// A session coming from the overflow bucket ("other", the folded class for
	// paths beyond the site's 256-class budget) is not judged, and neither is
	// a request into it.
	botObserve(b, modes, botIntelRequest{key: "overflow", method: "GET", path: "/a", class: pathClassOverflow, browser: true})
	clock.advance(time.Second)
	if signals := botObserve(b, modes, botIntelRequest{key: "overflow", method: "GET", path: "/admin", browser: true}); containsBotSignal(signals, "bot_improbable_transition") {
		t.Fatalf("a transition out of the overflow bucket must not be judged: %v", signals)
	}
	botObserve(b, modes, botIntelRequest{key: "overflow2", method: "GET", path: "/home", browser: true})
	clock.advance(time.Second)
	if signals := botObserve(b, modes, botIntelRequest{key: "overflow2", method: "GET", path: "/z", class: pathClassOverflow, browser: true}); containsBotSignal(signals, "bot_improbable_transition") {
		t.Fatalf("a transition into the overflow bucket must not be judged: %v", signals)
	}
}

func TestBotReputationThresholdAndDecay(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{reputation: true}
	spoof := botIntelCall{modes: modes, teach: false, crawler: botCrawlerClaim{claimed: true}, req: botIntelRequest{site: 1, key: "client-a", method: "GET", path: "/", class: "/"}}
	if out := b.observe(spoof); len(out) != 0 {
		t.Fatalf("first observation is below the threshold: %v", out)
	}
	clock.advance(10 * time.Second)
	if out := b.observe(spoof); len(out) != 1 || out[0] != "bot_reputation_elevated" {
		t.Fatalf("the second spoofed claim crosses 15 and must signal: %v", out)
	}
	clock.advance(time.Second)
	if out := b.observe(spoof); len(out) != 0 {
		t.Fatalf("the signal fires only on the crossing: %v", out)
	}
	// Half an hour later the score halves (20 -> 10): a third spoofed claim
	// puts it back at 20 and crosses again.
	clock.advance(botReputationHalfLife)
	if out := b.observe(spoof); len(out) != 1 || out[0] != "bot_reputation_elevated" {
		t.Fatalf("a decayed score re-crosses on the next observation: %v", out)
	}
	// A verified crawler clears the record.
	clock.advance(time.Second)
	verified := spoof
	verified.crawler = botCrawlerClaim{claimed: true, verified: true}
	if out := b.observe(verified); len(out) != 0 {
		t.Fatalf("a verified crawler must not signal: %v", out)
	}
	clock.advance(time.Second)
	if out := b.observe(spoof); len(out) != 0 {
		t.Fatalf("the cleared record must restart below the threshold: %v", out)
	}
}

func TestBotReputationCountsSignals(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true, reputation: true}
	// One request that produces two session signals scores 6 (2 * 3), below
	// the threshold: session signals alone never elevate.
	signals := botObserve(b, modes, botIntelRequest{method: "POST", path: "/login", browser: true, form: true})
	if containsBotSignal(signals, "bot_reputation_elevated") {
		t.Fatalf("session signals alone must not elevate: %v", signals)
	}
	// A spoofed crawler claim adds 10: the score crosses 15.
	clock.advance(time.Second)
	call := botIntelCall{modes: modes, teach: false, crawler: botCrawlerClaim{claimed: true}, req: botIntelRequest{site: 1, key: "client-a", method: "GET", path: "/", class: "/", browser: true}}
	if out := b.observe(call); len(out) != 1 || out[0] != "bot_reputation_elevated" {
		t.Fatalf("6 + 10 crosses the threshold: %v", out)
	}
}

func TestBotSequenceFlaggedRequestDoesNotTeach(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true, sequences: true}
	// Seven requests at a fixed interval stay below the cadence threshold and
	// teach their transitions; the eighth trips bot_uniform_cadence and must
	// not teach the transition it makes. The session fetches one asset so the
	// asset ratio stays out of this check.
	paths := []string{"/alpha", "/static/app.js", "/bravo", "/charlie", "/delta", "/echo", "/foxtrot", "/golf"}
	for i, path := range paths {
		clock.advance(200 * time.Millisecond)
		signals := botObserve(b, modes, botBrowserGet(path))
		if i < 7 && len(signals) != 0 {
			t.Fatalf("request %d must not signal yet: %v", i+1, signals)
		}
		if i == 7 && !containsBotSignal(signals, "bot_uniform_cadence") {
			t.Fatalf("the eighth request must trip the cadence signal: %v", signals)
		}
	}
	trans := b.sites[1].trans
	if trans[botTransitionKey("/alpha", "/static/app.js")] != 1 {
		t.Fatalf("an unflagged transition must be taught: %v", trans)
	}
	if trans[botTransitionKey("/foxtrot", "/golf")] != 0 {
		t.Fatalf("the flagged request's transition must not be taught: %v", trans)
	}
	// A clean session still teaches after a flagged one.
	clock.advance(3 * time.Second)
	botObserve(b, modes, botIntelRequest{key: "clean", method: "GET", path: "/home"})
	clock.advance(3 * time.Second)
	botObserve(b, modes, botIntelRequest{key: "clean", method: "GET", path: "/search"})
	if trans[botTransitionKey("/home", "/search")] != 1 {
		t.Fatalf("an unflagged transition must still be taught: %v", trans)
	}
}

func TestBotIntelligenceModesGate(t *testing.T) {
	b, clock := newBotIntelTest()
	// Everything off: nothing is recorded and nothing fires.
	if out := botObserve(b, botIntelModes{}, botIntelRequest{method: "POST", path: "/login", browser: true, form: true}); len(out) != 0 {
		t.Fatalf("a disabled option must produce no signal: %v", out)
	}
	// Session behaviour off, sequences on: the ordering signal stays silent
	// while a sequence signal still fires.
	modes := botIntelModes{sequences: true}
	for i := 0; i < 8; i++ {
		clock.advance(100 * time.Millisecond)
		signals := botObserve(b, modes, botIntelRequest{method: "POST", path: "/login", browser: true, form: true})
		if containsBotSignal(signals, "bot_mutation_before_read") || containsBotSignal(signals, "bot_form_submit_without_load") {
			t.Fatalf("session signals must stay off when the mode is off: %v", signals)
		}
	}
}

func TestBotIntelligenceLegitCorpusNoSignals(t *testing.T) {
	raw, e := os.ReadFile("../../tests/efficacy/legit/corpus.json")
	if e != nil {
		t.Fatalf("read the legitimate corpus: %v", e)
	}
	var corpus struct {
		Requests []struct {
			ID      string            `json:"id"`
			Method  string            `json:"method"`
			Path    string            `json:"path"`
			Headers map[string]string `json:"headers"`
		} `json:"requests"`
	}
	if e := json.Unmarshal(raw, &corpus); e != nil {
		t.Fatalf("decode the legitimate corpus: %v", e)
	}
	// The harness replays the corpus with a non-browser user agent; the two
	// sites are the default web site and the API-profile site.
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true, sequences: true, reputation: true}
	for _, entry := range corpus.Requests {
		clock.advance(50 * time.Millisecond)
		req := botIntelRequest{site: 1, key: "corpus-client", method: entry.Method, path: entry.Path, class: normalizePathClass(entry.Path), form: botFormContentType(entry.Headers["Content-Type"]), upstream: true}
		if signals := b.observe(botIntelCall{modes: modes, req: req, teach: true}); len(signals) != 0 {
			t.Fatalf("corpus request %s (%s %s) tripped bot signals: %v", entry.ID, entry.Method, entry.Path, signals)
		}
	}
}

func TestBotSessionEntriesBounded(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true}
	for i := 0; i < botSessionEntriesPerSite; i++ {
		botObserve(b, modes, botIntelRequest{key: "client-" + strconv.Itoa(i), method: "GET", path: "/", browser: true})
	}
	if out := botObserve(b, modes, botIntelRequest{key: "client-overflow", method: "POST", path: "/login", browser: true, form: true}); len(out) != 0 {
		t.Fatalf("a session beyond the cap must not be tracked: %v", out)
	}
	// Expired sessions are dropped at the cap, admitting new clients again.
	clock.advance(botSessionIdleTTL + time.Second)
	if out := botObserve(b, modes, botIntelRequest{key: "client-late", method: "POST", path: "/login", browser: true, form: true}); len(out) == 0 {
		t.Fatalf("expired sessions must be pruned to admit a new client: %v", out)
	}
}

func TestBotSessionIdleExpiryBelowCap(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true}
	post := botIntelRequest{key: "client-a", method: "POST", path: "/login", browser: true, form: true}
	if out := botObserve(b, modes, post); !containsBotSignal(out, "bot_mutation_before_read") {
		t.Fatalf("the first form POST must trip the order signal: %v", out)
	}
	// Inside the retention window, with the table below its entry cap, the
	// session keeps its once-per-session flags.
	clock.advance(botSessionIdleTTL - time.Second)
	if out := botObserve(b, modes, post); len(out) != 0 {
		t.Fatalf("a session inside the idle window must keep its flags: %v", out)
	}
	// Idle past the retention the session expires below the cap and its
	// once-per-session signals fire again for the new session.
	clock.advance(botSessionIdleTTL + time.Second)
	if out := botObserve(b, modes, post); !containsBotSignal(out, "bot_mutation_before_read") {
		t.Fatalf("a session idle past the retention must expire below the cap: %v", out)
	}
}

func TestBotSessionExpiresIdleBetweenSweeps(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true}
	post := botIntelRequest{key: "client-a", method: "POST", path: "/login", browser: true, form: true}
	botObserve(b, modes, post)
	// Another client's request just before the expiry runs the bounded sweep
	// while the session is still inside the retention window.
	clock.advance(botSessionIdleTTL - 30*time.Second)
	botObserve(b, modes, botIntelRequest{key: "client-b", method: "GET", path: "/", browser: true})
	// The session returns idle past the retention, before the next sweep is
	// due: it must still expire.
	clock.advance(50 * time.Second)
	if out := botObserve(b, modes, post); !containsBotSignal(out, "bot_mutation_before_read") {
		t.Fatalf("a session idle past the retention must expire before the next sweep is due: %v", out)
	}
}

func TestBotSessionActiveSurvivesCapSweep(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{session: true}
	for i := 0; i < botSessionEntriesPerSite-1; i++ {
		botObserve(b, modes, botIntelRequest{key: "filler-" + strconv.Itoa(i), method: "GET", path: "/", browser: true})
	}
	post := botIntelRequest{key: "client-active", method: "POST", path: "/login", browser: true, form: true}
	if out := botObserve(b, modes, post); !containsBotSignal(out, "bot_mutation_before_read") {
		t.Fatalf("the first form POST must trip the order signal: %v", out)
	}
	// Keep one session active past the idle retention while the table sits at
	// its entry cap; it must survive the sweep an arriving client triggers.
	for i := 0; i < 20; i++ {
		clock.advance(time.Minute)
		botObserve(b, modes, botIntelRequest{key: "client-active", method: "GET", path: "/", browser: true})
	}
	clock.advance(time.Second)
	botObserve(b, modes, botIntelRequest{key: "client-new", method: "GET", path: "/", browser: true})
	clock.advance(time.Second)
	out := botObserve(b, modes, post)
	if containsBotSignal(out, "bot_mutation_before_read") || containsBotSignal(out, "bot_form_submit_without_load") {
		t.Fatalf("an active session must survive the cap sweep: %v", out)
	}
}

func TestBotReputationIdleExpiryBelowCap(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{reputation: true}
	spoofA := botIntelCall{modes: modes, teach: false, crawler: botCrawlerClaim{claimed: true}, req: botIntelRequest{site: 1, key: "client-a", method: "GET", path: "/", class: "/"}}
	spoofB := spoofA
	spoofB.req.key = "client-b"
	b.observe(spoofA)
	b.observe(spoofB)
	site := b.sites[1]
	if len(site.reputation) != 2 {
		t.Fatalf("both observations must keep a record: %d", len(site.reputation))
	}
	// client-b stays active while client-a goes idle.
	clock.advance(botReputationIdleTTL - time.Minute)
	b.observe(spoofB)
	clock.advance(2 * time.Minute)
	b.observe(spoofB)
	if _, ok := site.reputation[spoofA.req.key]; ok {
		t.Fatal("a reputation record idle past 6 hours must expire below the cap")
	}
	if _, ok := site.reputation[spoofB.req.key]; !ok {
		t.Fatal("an active reputation record must stay tracked")
	}
}

func TestBotReputationExpiresIdleBetweenSweeps(t *testing.T) {
	b, clock := newBotIntelTest()
	modes := botIntelModes{reputation: true}
	spoofA := botIntelCall{modes: modes, teach: false, crawler: botCrawlerClaim{claimed: true}, req: botIntelRequest{site: 1, key: "client-a", method: "GET", path: "/", class: "/"}}
	spoofB := spoofA
	spoofB.req.key = "client-b"
	b.observe(spoofA)
	// Another client's request just before the expiry runs the bounded sweep
	// while client-a's record is still inside the retention window.
	clock.advance(botReputationIdleTTL - 30*time.Second)
	b.observe(spoofB)
	// client-a returns idle past the retention, before the next sweep is due:
	// the stale record must not be reused.
	clock.advance(50 * time.Second)
	b.observe(spoofA)
	record := b.sites[1].reputation[spoofA.req.key]
	if record == nil || record.score != float64(botReputationSpoofDelta) {
		t.Fatalf("an idle record must expire before the next sweep is due: %+v", record)
	}
}
