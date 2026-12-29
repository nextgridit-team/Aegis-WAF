package app

import (
	"encoding/json"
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
		return s, invalid("verified_crawler_mode must be off, allow or signal")
	}
	return s, nil
}

// validateBotChallengeBounds checks the numeric fields after defaults.
func validateBotChallengeBounds(s botChallengeSettings) error {
	if s.Threshold < 1 || s.Threshold > 100 || s.ClearanceMinutes < 1 || s.ClearanceMinutes > 120 || s.RequestsPerSecond < 1 || s.RequestsPerSecond > 100000 || s.Burst < s.RequestsPerSecond || s.Burst > 1000000 {
		return invalid("provide bot score threshold 1–100, clearance 1–120 minutes, and positive risk rate/burst with burst at least the rate")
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
func (a *App) botScore(p *protectionPolicy, site int64, r *http.Request, ip netip.Addr, now time.Time, profile ...string) botResult {
	result := botResult{Threshold: p.BotChallenge.Threshold, Decision: "allow"}
	add := func(score int, reason string) { result.Score += score; result.Reasons = append(result.Reasons, reason) }
	ua := strings.ToLower(r.UserAgent())
	for _, v := range []string{"sqlmap", "nikto", "nuclei", "masscan", "zgrab"} {
		if strings.Contains(ua, v) {
			add(80, "scanner_user_agent")
			break
		}
	}
	if strings.Contains(ua, "headlesschrome") || strings.Contains(ua, "phantomjs") {
		add(60, "headless_user_agent")
	}
	if ua == "" && p.BlockEmptyUA {
		add(60, "empty_user_agent")
	}
	if (len(profile) == 0 || !(Site{TrafficProfile: profile[0]}).machineEndpoint()) && strings.Contains(ua, "mozilla/") && r.Header.Get("Accept") == "" && r.Header.Get("Accept-Language") == "" {
		add(25, "browser_header_mismatch")
	}
	// The probe list is scored against the normalized spelling (see matchPath):
	// /x/../.env resolves to /.env, so dot segments cannot step around it.
	// Access logging keeps the raw path the client sent.
	if sensitivePathProbe(r.URL.Path) {
		add(35, "sensitive_path_probe")
	}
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
			add(40, "request_frequency")
		}
	}
	result.Score = min(result.Score, 100)
	return result
}
func botSettingsJSON(p *protectionPolicy) string {
	b, _ := json.Marshal(p.BotChallenge)
	return string(b)
}
