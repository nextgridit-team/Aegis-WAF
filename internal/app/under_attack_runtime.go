package app

import "time"

// applyUnderAttack composes the application's active under-attack switch onto
// the request's protection policy. The saved policy and protection settings
// are never modified: the effective policy is a copy carrying the stricter of
// the saved and the under-attack limits. Detection rule actions stay exactly
// as the saved policy compiled them, so a watching application keeps watching
// its rules.
func (f *requestFlow) applyUnderAttack() {
	entry, ok := f.s.underAttack[f.rt.site.ID]
	if !ok {
		return
	}
	now := time.Now()
	if f.app.ruleClock != nil {
		now = f.app.ruleClock()
	}
	if !entry.active(now) {
		return
	}
	effective, ok := underAttackEffectivePolicy(f.policy, f.rt.site.TrafficProfile)
	if !ok {
		return
	}
	f.policy = effective
	f.underAttack = true
}

// underAttackEffectivePolicy builds the stricter request-path policy. A site
// without saved protection or an assigned policy starts from the built-in
// defaults, so the switch still lowers its limits and, for a website, adds the
// existing browser check.
func underAttackEffectivePolicy(base *protectionPolicy, trafficProfile string) (*protectionPolicy, bool) {
	if base == nil {
		compiled, e := compileProtection(defaultProtection())
		if e != nil {
			return nil, false
		}
		base = compiled
	}
	effective := *base
	effective.underAttack = true
	effective.RequestsPerSecond = min(effective.RequestsPerSecond, underAttackClientRate)
	effective.Burst = min(effective.Burst, underAttackClientBurst)
	effective.SiteRequestsPerSecond = min(effective.SiteRequestsPerSecond, underAttackSiteRate)
	effective.SiteBurst = min(effective.SiteBurst, underAttackSiteBurst)
	if trafficProfile != "api" && trafficProfile != "streaming" {
		challenge := defaultBotChallenge(effective.BotChallenge)
		challenge.Enabled = true
		challenge.Threshold = min(challenge.Threshold, underAttackBotThreshold)
		effective.BotChallenge = challenge
		effective.BotMode = "block"
	}
	return &effective, true
}
