package app

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// Runtime enforcement for attacker-view group actions (#1432). The snapshot
// loads active actions per application from the three group-action tables;
// the request path checks them after the temporary-block overlay. Block rides
// the temporary-block refusal path, slow down charges the existing per-client
// rate limiter with the browsing floor, and check the browser forces the
// existing bot-challenge flow.

// compiledAttackerGroupAction is one active action for one application.
type compiledAttackerGroupAction struct {
	ID        int64
	Action    string
	ExpiresAt time.Time
	Addresses []netip.Addr
}

// cachedAttackerGroupAction is one active action in the sealed cache.
type cachedAttackerGroupAction struct {
	ID        int64
	Action    string
	ExpiresAt time.Time
	Addresses []string
}

// attackerGroupActionSignal is the per-action access-row signal an action adds
// when it refuses or challenges a request, so the action report can join it.
func attackerGroupActionSignal(id int64) string {
	return "group_action:" + strconv.FormatInt(id, 10)
}

// cachedAttackerGroupActionJSON converts one compiled entry to its cache form.
func cachedAttackerGroupActionJSON(action compiledAttackerGroupAction) cachedAttackerGroupAction {
	out := cachedAttackerGroupAction{ID: action.ID, Action: action.Action, ExpiresAt: action.ExpiresAt}
	for _, addr := range action.Addresses {
		out.Addresses = append(out.Addresses, addr.String())
	}
	return out
}

// restoreAttackerGroupActions rebuilds the cached group-action overlays.
func restoreAttackerGroupActions(s *snapshot, entries map[int64][]cachedAttackerGroupAction) error {
	for site, actions := range entries {
		if len(actions) > attackerGroupActivePerSite {
			return errors.New("cached attacker group action capacity exceeded")
		}
		for _, cached := range actions {
			restored, e := restoreAttackerGroupAction(cached)
			if e != nil {
				return e
			}
			s.groupActions[site] = append(s.groupActions[site], restored)
		}
	}
	return nil
}

// restoreAttackerGroupAction validates and converts one cached entry.
func restoreAttackerGroupAction(cached cachedAttackerGroupAction) (compiledAttackerGroupAction, error) {
	if cached.ID < 1 || cached.ExpiresAt.IsZero() || len(cached.Addresses) == 0 || len(cached.Addresses) > attackerGroupMaxAddresses {
		return compiledAttackerGroupAction{}, errors.New("invalid cached attacker group action")
	}
	if _, e := normalizeAttackerGroupAction(cached.Action); e != nil {
		return compiledAttackerGroupAction{}, errors.New("invalid cached attacker group action")
	}
	out := compiledAttackerGroupAction{ID: cached.ID, Action: cached.Action, ExpiresAt: cached.ExpiresAt}
	for _, value := range cached.Addresses {
		addr, e := netip.ParseAddr(value)
		if e != nil || addr.Zone() != "" {
			return compiledAttackerGroupAction{}, errors.New("invalid cached attacker group action address")
		}
		out.Addresses = append(out.Addresses, addr.Unmap())
	}
	return out, nil
}

// loadAttackerGroupActions compiles every active action for each application
// into the snapshot. Expiry is rechecked on the request path.
type attackerGroupActionLoadRow struct {
	id        int64
	action    string
	expires   time.Time
	siteID    int64
	addresses []netip.Addr
}

func loadAttackerGroupActions(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	s.groupActions = map[int64][]compiledAttackerGroupAction{}
	rows, e := tx.Query(ctx, `SELECT a.id,a.action,a.expires_at,s.site_id,m.address
		FROM attacker_group_actions a
		JOIN attacker_group_action_sites s ON s.action_id=a.id
		JOIN attacker_group_action_members m ON m.action_id=a.id AND m.removed_at IS NULL
		WHERE a.cancelled_at IS NULL AND a.expires_at>now()
		ORDER BY a.id,s.site_id,m.address`)
	if e != nil {
		return e
	}
	defer rows.Close()
	byKey, order, e := scanAttackerGroupActionLoadRows(rows)
	if e != nil {
		return e
	}
	for _, k := range order {
		row := byKey[k]
		if len(s.groupActions[row.siteID]) >= attackerGroupActivePerSite {
			return errors.New("attacker group action capacity exceeded")
		}
		s.groupActions[row.siteID] = append(s.groupActions[row.siteID], compiledAttackerGroupAction{ID: row.id, Action: row.action, ExpiresAt: row.expires, Addresses: row.addresses})
	}
	return nil
}

// attackerGroupActionLoadKey identifies one action on one application.
type attackerGroupActionLoadKey struct{ id, site int64 }

// scanAttackerGroupActionLoadRows groups the joined action rows by action and
// application, preserving first-seen order.
func scanAttackerGroupActionLoadRows(rows pgx.Rows) (map[attackerGroupActionLoadKey]*attackerGroupActionLoadRow, []attackerGroupActionLoadKey, error) {
	byKey := map[attackerGroupActionLoadKey]*attackerGroupActionLoadRow{}
	order := []attackerGroupActionLoadKey{}
	for rows.Next() {
		var id, site int64
		var action, address string
		var expires time.Time
		if e := rows.Scan(&id, &action, &expires, &site, &address); e != nil {
			return nil, nil, e
		}
		k := attackerGroupActionLoadKey{id, site}
		row := byKey[k]
		if row == nil {
			row = &attackerGroupActionLoadRow{id: id, action: action, expires: expires, siteID: site}
			byKey[k] = row
			order = append(order, k)
		}
		addr, err := netip.ParseAddr(address)
		if err != nil || addr.Zone() != "" || len(row.addresses) >= attackerGroupMaxAddresses {
			return nil, nil, errors.New("attacker group action row is invalid")
		}
		row.addresses = append(row.addresses, addr.Unmap())
	}
	return byKey, order, rows.Err()
}

func init() {
	registerSnapshotSection(85, "attacker group actions", appSnapshotSection(loadAttackerGroupActions))
}

// attackerGroupActionMatchesIP reports whether one compiled action covers addr.
func attackerGroupActionMatchesIP(action *compiledAttackerGroupAction, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	for _, candidate := range action.Addresses {
		if candidate == a {
			return true
		}
	}
	return false
}

// activeAttackerGroupAction returns the first active action of one kind that
// covers addr for the site at now.
func activeAttackerGroupAction(actions []compiledAttackerGroupAction, kind string, addr netip.Addr, now time.Time) *compiledAttackerGroupAction {
	for n := range actions {
		action := &actions[n]
		if action.Action != kind || !now.Before(action.ExpiresAt) {
			continue
		}
		if attackerGroupActionMatchesIP(action, addr) {
			return action
		}
	}
	return nil
}

// evaluateGroupActions records the active group-action overlays for this
// request. A block action joins the temporary-block refusal path, while slow
// down and check the browser are applied by their stages below.
func (f *requestFlow) evaluateGroupActions() {
	actions := f.s.groupActions[f.rt.site.ID]
	if len(actions) == 0 {
		return
	}
	now := time.Now()
	if block := activeAttackerGroupAction(actions, attackerGroupActionBlock, f.clientIP, now); block != nil {
		if !f.temporaryBlocked {
			f.temporaryBlocked = true
			f.signals = append(f.signals, "temporary_block", attackerGroupActionSignal(block.ID))
		}
		return
	}
	if slow := activeAttackerGroupAction(actions, attackerGroupActionSlow, f.clientIP, now); slow != nil {
		f.groupSlow = slow
	}
	if challenge := activeAttackerGroupAction(actions, attackerGroupActionChallenge, f.clientIP, now); challenge != nil {
		f.groupChallenge = challenge
	}
}

// applyGroupSlow charges the existing per-client flood limiter for a slowed
// address. A denial answers 429 with the same Retry-After path as a rate
// limit; a shared-state failure fails closed with 503, as the enforcing
// flood control does.
func (f *requestFlow) applyGroupSlow(r *http.Request) {
	action := f.groupSlow
	if action == nil || f.temporaryBlocked || f.network.Blocked || f.network.BypassWAF || f.protectionBlocked || f.blocked {
		return
	}
	now := time.Now()
	if !now.Before(action.ExpiresAt) {
		return
	}
	clientKey := clientLimitKey(f.clientIP)
	key := "group:" + strconv.FormatInt(action.ID, 10) + ":" + clientKey
	limits := []rateLimit{{Key: rateKey{f.rt.site.ID, key}, Rate: attackerGroupSlowRate, Burst: attackerGroupSlowBurst, Group: rateGroupClient}}
	var decisions [1]bool
	if _, err := takeRateState(r.Context(), rateStateCall{client: clientWorkKey(f.rt.site.ID, key), local: &f.app.flood, limits: limits, out: decisions[:]}, now); err != nil {
		f.protectionBlocked = true
		f.protectionStatus = 503
		f.signals = append(f.signals, "group_slow_down_unavailable", attackerGroupActionSignal(action.ID))
		return
	}
	if !decisions[0] {
		f.protectionBlocked = true
		f.protectionStatus = 429
		f.signals = append(f.signals, "group_slow_down", attackerGroupActionSignal(action.ID))
	}
}

// withBotChallenge returns a copy of a protection policy with the existing
// bot-challenge flow enabled at its defaults, so check the browser works on an
// application whose policy has bot challenges off.
func withBotChallenge(p *protectionPolicy) *protectionPolicy {
	if p == nil {
		return nil
	}
	copied := *p
	copied.BotChallenge = defaultBotChallenge(copied.BotChallenge)
	copied.BotChallenge.Enabled = true
	copied.BotMode = "block"
	return &copied
}

// attackerGroupChallengeEligible reports whether the challenge action may
// route this request through the bot-challenge flow.
func (f *requestFlow) attackerGroupChallengeEligible() bool {
	action := f.groupChallenge
	if action == nil || !time.Now().Before(action.ExpiresAt) || f.policy == nil {
		return false
	}
	return !f.botEndpoint && !f.earlierStageSettled()
}

// earlierStageSettled reports whether a stage before the challenge flow
// already refused or settled the request.
func (f *requestFlow) earlierStageSettled() bool {
	return f.temporaryBlocked || f.network.Blocked || f.network.BypassWAF || f.protectionBlocked || f.blocked || f.botRequired
}

// applyGroupChallenge routes an active check-the-browser action through the
// existing bot-challenge and clearance flow: an existing clearance lets the
// request through, otherwise the normal challenge response is served.
func (f *requestFlow) applyGroupChallenge(r *http.Request) {
	if !f.attackerGroupChallengeEligible() {
		return
	}
	action := f.groupChallenge
	policy := withBotChallenge(f.policy)
	f.botReq = f.app.botContext(policy, f.rt.site.ID, f.policyID, f.policyRevision, f.r, f.clientIP, f.secureResponse)
	f.botReq.result = f.botDecision
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	cleared, err := f.app.hasBotClearance(ctx, f.r, f.botReq)
	cancel()
	if err != nil {
		f.protectionBlocked = true
		f.protectionStatus = 503
		f.botDecision.Decision = "unavailable"
		f.signals = append(f.signals, "group_challenge_unavailable", attackerGroupActionSignal(action.ID))
		return
	}
	if cleared {
		return
	}
	f.botRequired = true
	f.botDecision.Decision = "group_challenge"
	f.signals = append(f.signals, "group_challenge_required", attackerGroupActionSignal(action.ID))
}

// groupChallengePolicyForRequest returns the effective policy for serving a
// challenge endpoint request when a check-the-browser action covers the client.
func (f *requestFlow) groupChallengePolicyForRequest() (*protectionPolicy, bool) {
	actions := f.s.groupActions[f.rt.site.ID]
	if len(actions) == 0 || f.policy == nil {
		return f.policy, false
	}
	if activeAttackerGroupAction(actions, attackerGroupActionChallenge, f.clientIP, time.Now()) == nil {
		return f.policy, false
	}
	return withBotChallenge(f.policy), true
}

// attackerGroupActionBlockMatches reports whether a block action covers addr.
func attackerGroupActionBlockMatches(actions []compiledAttackerGroupAction, addr netip.Addr, now time.Time) bool {
	return activeAttackerGroupAction(actions, attackerGroupActionBlock, addr, now) != nil
}

// applyAttackerGroupBlock evaluates an active block group action for a
// request decision explanation, matching the live path's order after the
// temporary-block overlay.
func (b *decisionBuilder) applyAttackerGroupBlock() bool {
	actions := b.ev.snapshot.groupActions[b.ev.route.site.ID]
	if !attackerGroupActionBlockMatches(actions, b.ev.clientIP, time.Now()) {
		return false
	}
	b.addLayer(explainLayer{Layer: "attacker_group_action", Outcome: "block", Reason: "group_action"})
	b.addMatched(explainMatch{Field: "client_ip"})
	b.addBlock("attacker_group_action", "group_action", http.StatusForbidden)
	return true
}
