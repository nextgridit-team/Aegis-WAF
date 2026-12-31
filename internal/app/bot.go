package app

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type botChallengeSettings struct {
	Enabled           bool `json:"enabled"`
	Threshold         int  `json:"score_threshold"`
	ClearanceMinutes  int  `json:"clearance_minutes"`
	RequestsPerSecond int  `json:"risk_requests_per_second"`
	Burst             int  `json:"risk_burst"`
	// VerifiedCrawlerMode governs the verified-crawler signal (issue #240):
	// "off" disables both the pass-through and the spoofing signal, "allow"
	// lets a verified crawler through without the challenge (the risk rate
	// still shapes it), "signal" adds the spoofed-crawler risk without a
	// pass-through. This is the operator control that turns the signal off.
	VerifiedCrawlerMode string `json:"verified_crawler_mode"`
}

func normalizeBotChallenge(s botChallengeSettings) (botChallengeSettings, error) {
	s = defaultBotChallenge(s)
	if e := validateBotChallengeBounds(s); e != nil {
		return s, e
	}
	switch s.VerifiedCrawlerMode {
	case "":
		s.VerifiedCrawlerMode = "off"
	case "off", "allow", "signal":
	default:
		return s, refused("verified_crawler_mode must be off, allow or signal", refusalProblem{Code: codeInvalidValue, Field: "spec.bot_challenge.verified_crawler_mode", Received: s.VerifiedCrawlerMode, Allowed: []string{"off", "allow", "signal"}, Hint: "set verified_crawler_mode to off, allow or signal"})
	}
	return s, nil
}

// validateBotChallengeBounds checks the numeric fields after defaults.
func validateBotChallengeBounds(s botChallengeSettings) error {
	problems := []refusalProblem{}
	if s.Threshold < 1 || s.Threshold > 100 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "spec.bot_challenge.score_threshold", Received: s.Threshold, Limit: rangeLimit(1, 100), Hint: "use 1–100"})
	}
	if s.ClearanceMinutes < 1 || s.ClearanceMinutes > 120 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "spec.bot_challenge.clearance_minutes", Received: s.ClearanceMinutes, Limit: rangeLimit(1, 120), Hint: "use 1–120 minutes"})
	}
	if s.RequestsPerSecond < 1 || s.RequestsPerSecond > 100000 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "spec.bot_challenge.risk_requests_per_second", Received: s.RequestsPerSecond, Limit: rangeLimit(1, 100000), Hint: "use 1–100000 requests per second"})
	}
	if s.Burst < s.RequestsPerSecond || s.Burst > 1000000 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "spec.bot_challenge.risk_burst", Received: s.Burst, Limit: rangeLimit(s.RequestsPerSecond, 1000000), Hint: "set risk_burst at least risk_requests_per_second and at most 1000000"})
	}
	if len(problems) > 0 {
		return refused("provide bot score threshold 1–100, clearance 1–120 minutes, and positive risk rate/burst with burst at least the rate", problems...)
	}
	return nil
}

// defaultBotChallenge fills the unset numeric fields with their defaults.
func defaultBotChallenge(s botChallengeSettings) botChallengeSettings {
	if s.Threshold == 0 {
		s.Threshold = 60
	}
	if s.ClearanceMinutes == 0 {
		s.ClearanceMinutes = 30
	}
	if s.RequestsPerSecond == 0 {
		s.RequestsPerSecond = 25
	}
	if s.Burst == 0 {
		s.Burst = 50
	}
	return s
}

// sensitivePathProbe reports whether the request path, in its normalized
// spelling, is one of the bot sensitive-path probes. Bot suspicion scores it
// at 35 and client risk scoring counts it as a scanner-path contribution, so
// both read one list.
func sensitivePathProbe(raw string) bool {
	path := strings.ToLower(matchPath(raw))
	for _, v := range []string{"/.git/", "/.env", "/wp-config.php", "/vendor/phpunit/"} {
		if strings.HasPrefix(path, v) {
			return true
		}
	}
	return false
}

type botResult struct {
	StateUnavailable     bool     `json:"state_unavailable,omitempty"`
	RateCapacityExceeded bool     `json:"rate_capacity_exceeded,omitempty"`
	Score                int      `json:"score"`
	Threshold            int      `json:"threshold"`
	Reasons              []string `json:"reasons,omitempty"`
	Decision             string   `json:"decision,omitempty"`
	ChallengeFailed      bool     `json:"challenge_failed,omitempty"`
}
type botRequest struct {
	site                   int64
	scope, binding, bucket string
	secure                 bool
	// identityReliable mirrors the closure's reliableIdentity so the
	// challenge paths need no control-flag parameter.
	identityReliable bool
	result           botResult
}

func (a *App) botContext(p *protectionPolicy, site int64, policyID, revision int64, r *http.Request, ip netip.Addr, secure bool) botRequest {
	// Scope changes invalidate clearance on policy/trust/tuning changes. No visitor
	// data is stored in the clear in the challenge and clearance tables.
	scope := hash(strconv.FormatInt(site, 10) + ":" + requestHost(r.Host) + ":" + strconv.FormatInt(policyID, 10) + ":" + strconv.FormatInt(revision, 10) + ":" + p.botFingerprint)
	// The binding and bucket are keyed on the per-client limit identity, so
	// an IPv6 sender cannot reset its challenge state by changing address
	// within its /64.
	limitKey := clientLimitKey(ip)
	return botRequest{site: site, scope: scope, binding: a.botMAC("binding", scope+":"+limitKey+":"+r.UserAgent()), bucket: a.botMAC("bucket", strconv.FormatInt(site, 10)+":"+limitKey), secure: secure, result: botResult{Threshold: p.BotChallenge.Threshold}}
}

// botRequestHeuristics computes the request-local bot suspicion score and
// reasons. The live path adds the shared request-frequency signal on top; the
// offline explanation uses the same heuristics and names the frequency counter
// unknown.
func botRequestHeuristics(p *protectionPolicy, r *http.Request, profile ...string) botResult {
	result := botResult{Threshold: p.BotChallenge.Threshold, Decision: "allow"}
	addBotScore(&result, botUserAgentScore(p, r, profile...)...)
	addBotScore(&result, botBrowserShapeScore(p, r, profile...)...)
	return result
}

type botSignal struct {
	score  int
	reason string
}

func addBotScore(result *botResult, signals ...botSignal) {
	for _, signal := range signals {
		if signal.score == 0 {
			continue
		}
		result.Score += signal.score
		if signal.reason != "" {
			result.Reasons = append(result.Reasons, signal.reason)
		}
	}
}

func botUserAgentScore(p *protectionPolicy, r *http.Request, _ ...string) []botSignal {
	ua := strings.ToLower(r.UserAgent())
	out := []botSignal{}
	for _, v := range []string{"sqlmap", "nikto", "nuclei", "masscan", "zgrab"} {
		if strings.Contains(ua, v) {
			out = append(out, botSignal{80, "scanner_user_agent"})
			break
		}
	}
	if strings.Contains(ua, "headlesschrome") || strings.Contains(ua, "phantomjs") {
		out = append(out, botSignal{60, "headless_user_agent"})
	}
	if ua == "" && p.BlockEmptyUA {
		out = append(out, botSignal{60, "empty_user_agent"})
	}
	return out
}

func botBrowserShapeScore(_ *protectionPolicy, r *http.Request, profile ...string) []botSignal {
	out := []botSignal{}
	ua := strings.ToLower(r.UserAgent())
	if (len(profile) == 0 || !(Site{TrafficProfile: profile[0]}).machineEndpoint()) && strings.Contains(ua, "mozilla/") && r.Header.Get("Accept") == "" && r.Header.Get("Accept-Language") == "" {
		out = append(out, botSignal{25, "browser_header_mismatch"})
	}
	// The probe list is scored against the normalized spelling (see matchPath):
	// /x/../.env resolves to /.env, so dot segments cannot step around it.
	// Access logging keeps the raw path the client sent.
	if sensitivePathProbe(r.URL.Path) {
		out = append(out, botSignal{35, "sensitive_path_probe"})
	}
	return out
}

//nolint:revive // bot scoring takes the request context fields explicitly
func (a *App) botScore(p *protectionPolicy, site int64, r *http.Request, ip netip.Addr, now time.Time, profile ...string) botResult {
	result := botRequestHeuristics(p, r, profile...)
	key := rateKey{site, "bot:" + strconv.FormatInt(p.budgetScope, 10) + ":" + clientLimitKey(ip)}
	var decisions [1]bool
	saturated, err := takeRateState(r.Context(), rateStateCall{client: clientWorkKey(site, clientLimitKey(ip)), local: &a.botRates, limits: []rateLimit{{Key: key, Rate: p.BotChallenge.RequestsPerSecond, Burst: p.BotChallenge.Burst}}, out: decisions[:]}, now)
	if err != nil {
		result.StateUnavailable = true
		result.Reasons = append(result.Reasons, "rate_state_unavailable")
	} else {
		if saturated {
			// The bot map shares the flood limiter's 100k-bucket cap: while it
			// is pinned, new clients score unmetered. Surface the condition
			// instead of letting it stay invisible (no score bump — saturation
			// means the rate is unknown, not suspicious).
			result.RateCapacityExceeded = true
			result.Reasons = append(result.Reasons, "bot_rate_capacity_exceeded")
		}
		if !decisions[0] {
			result.Score += 40
			result.Reasons = append(result.Reasons, "request_frequency")
		}
	}
	result.Score = min(result.Score, 100)
	return result
}
func botSettingsJSON(p *protectionPolicy) string {
	b, e := json.Marshal(p.BotChallenge)
	if e != nil {
		// The settings struct holds only JSON-safe scalar fields today; log
		// so a future non-marshalable field does not silently yield "".
		slog.Warn("encoding bot challenge settings failed", "error", e)
		return ""
	}
	return string(b)
}
