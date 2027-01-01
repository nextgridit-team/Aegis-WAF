package app

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type riskEvidence struct {
	ID            string                      `json:"id"`
	IdentityKind  string                      `json:"identity_kind"`
	ClientIP      string                      `json:"client_ip"`
	Score         int                         `json:"score"`
	HalfLifeS     int                         `json:"half_life_s"`
	Tier          string                      `json:"tier"`
	Contributions map[string]riskContribution `json:"contributions"`
	FirstSeen     time.Time                   `json:"first_seen"`
	LastSeen      time.Time                   `json:"last_seen"`
	ExpiresAt     time.Time                   `json:"expires_at"`
	BlockedUntil  *time.Time                  `json:"blocked_until"`
}

type riskContribution struct {
	Count  int `json:"count"`
	Points int `json:"points"`
}

func riskEvidenceFrom(view riskRecordView) riskEvidence {
	contributions := map[string]riskContribution{}
	for i, name := range riskContributionNames {
		contributions[name] = riskContribution{Count: view.counts[i], Points: view.points[i]}
	}
	evidence := riskEvidence{
		ID:            base64.RawURLEncoding.EncodeToString([]byte(view.key)),
		IdentityKind:  view.kind,
		ClientIP:      view.ip,
		Score:         int(math.Round(view.score)),
		HalfLifeS:     view.halfLifeS,
		Tier:          riskTier(view.score, view.thresholds),
		Contributions: contributions,
		FirstSeen:     view.first,
		LastSeen:      view.at,
		ExpiresAt:     view.expires,
	}
	if view.blockedUntil.After(time.Now()) {
		blockedUntil := view.blockedUntil
		evidence.BlockedUntil = &blockedUntil
	}
	return evidence
}

// riskUpdateScript is the shared-backend read-modify-write: server-time lazy
// decay, per-signal counters, the 100,000-record namespace registry with the
// sharedBucketScript capacity discipline (admit-and-signal on overflow, per
// record), record TTL, and a bounded cleanup pass over the lowest-scoring
// registry members whose record hash already expired. Scores return as
// strings because Lua numbers truncate to integers on the wire.

// clientRiskEvidence is what the deferred access closure knows once the
// response is complete; counts() derives the five contributions from it.
type clientRiskEvidence struct {
	path            string
	signals         []string
	managedRuleHits int
	challengeFailed bool
	status          int
	responseSource  string
}

// counts derives the per-request contribution vector: managed-signature rule
// hits (below-threshold included), scanner-path probes, upstream 4xx (the
// design's status set, WAF-answered and 429 excluded), bot-challenge failure,
// one rate denial per denied budget (the application-wide budget is not
// client-attributable and does not score), and one canary trip per tripped
// credential.
func (e clientRiskEvidence) counts() [riskSignalCount]int {
	var counts [riskSignalCount]int
	counts[riskSignalManagedRuleHits] = e.managedRuleHits
	if sensitivePathProbe(e.path) {
		counts[riskSignalScannerPaths] = 1
	}
	if e.responseSource == "upstream" {
		switch e.status {
		case 400, 401, 403, 404, 405, 410:
			counts[riskSignalUpstream4xx] = 1
		}
	}
	if e.challengeFailed {
		counts[riskSignalChallengeFailures] = 1
	}
	intelligence := botIntelligenceCounts(e.signals)
	counts[riskSignalSessionBehaviour] = intelligence[0]
	counts[riskSignalEndpointSequences] = intelligence[1]
	counts[riskSignalBotReputation] = intelligence[2]
	for _, signal := range e.signals {
		switch signal {
		case "client_rate", "endpoint_rate", "fingerprint_rate":
			counts[riskSignalRateDenials]++
		case "trap_path":
			counts[riskSignalTrapPaths]++
		case "robots_ignored":
			counts[riskSignalRobotsIgnored]++
		case "honeypot_field":
			counts[riskSignalHoneypotField]++
		}
		if strings.HasPrefix(signal, canaryTripPrefix) {
			counts[riskSignalCanaryTrips]++
		}
	}
	return counts
}

// clientRiskRequest carries the request's identity and configuration into
// the deferred update.
type clientRiskRequest struct {
	cfg         *clientRiskSettings
	site        int64
	clientIP    netip.Addr
	fingerprint string
	reliable    bool
	counts      [riskSignalCount]int
}

// accumulateClientRisk applies the request's contributions to the identity
// records and returns the signals for the access row: the fingerprint record
// when the request carried one, and the coarse IP record only when the
// trusted-proxy configuration resolved the request's identity — an
// unresolvable forwarded chain resolves to the PROXY's own address, and
// scoring it would let any client behind the proxy raise the shared egress's
// record (design part 1.1: an unreliable identity is never scored, so with
// no fingerprint either the request is not scored at all). The evaluated
// record is the fingerprint record when the request carried one, the IP
// record otherwise; risk_elevated fires when its post-update score reached
// the log tier. A backend failure degrades to risk_state_unavailable
// (Observe continues), and capacity overflow admits the request unscored
// with risk_capacity_exceeded. The update runs after the response completes,
// so this never delays forwarding; WithoutCancel keeps the shared client's
// context values after the client disconnects.
func (a *App) accumulateClientRisk(r *http.Request, q clientRiskRequest) []string {
	op := riskOperation{site: q.site, ip: q.clientIP.String(), limitKey: clientLimitKey(q.clientIP), halfLife: time.Duration(q.cfg.HalfLifeS) * time.Second, thresholds: q.cfg.Thresholds.array(), weights: q.cfg.Weights.array()}
	if q.fingerprint != "" {
		op.writes = append(op.writes, riskWrite{key: a.riskMAC(q.site, "fingerprint", q.fingerprint), kind: "fingerprint", counts: q.counts})
	}
	if q.reliable {
		op.writes = append(op.writes, riskWrite{key: a.riskMAC(q.site, "ip", clientLimitKey(q.clientIP)), kind: "ip", counts: q.counts})
	}
	if len(op.writes) == 0 {
		return nil
	}
	result, e := riskUpdate(context.WithoutCancel(r.Context()), &a.riskScores, op)
	if e != nil {
		return []string{"risk_state_unavailable"}
	}
	var out []string
	if result.overflow {
		out = append(out, "risk_capacity_exceeded")
	}
	// writes[0] is the evaluated record: the fingerprint record when the
	// request carried a fingerprint, the IP record otherwise.
	if result.scored[0] && result.scores[0] >= float64(q.cfg.Thresholds.Log)-riskEpsilon {
		out = append(out, "risk_elevated")
	}
	return out
}

// riskMarkChallengeFailure attributes a bot-challenge failure once per
// challenge id: a dead or exhausted challenge surfaces repeatedly (repeated
// verify POSTs, reissues), and its weight must land once. It reports whether
// this call carries the attribution.
func (a *App) riskMarkChallengeFailure(challengeID string) bool {
	key := hash("risk-challenge:" + challengeID)
	now := time.Now()
	if a.riskChallengeFailures.contains(key, now.Unix()) {
		return false
	}
	a.riskChallengeFailures.remember(key, now.Add(riskChallengeDedupT).Unix())
	return true
}

// activeRiskBackend returns the shared rate state when the loaded snapshot
// runs Redis, nil for local memory.
func (a *App) activeRiskBackend() *sharedRateState {
	s := a.active.Load()
	if s == nil || s.rateState == nil || s.rateState.stored.Settings.Backend != "redis" {
		return nil
	}
	return s.rateState
}

var riskIDFormat = regexp.MustCompile(riskIDPattern)

// riskListLimitFromQuery bounds the page size, defaulting to 50 members.
func riskListLimitFromQuery(query url.Values) (int, error) {
	limit := 50
	value := query.Get("limit")
	if value == "" {
		return limit, nil
	}
	limit, e := strconv.Atoi(value)
	if e != nil || limit < 1 || limit > riskListLimitMax {
		return 0, invalid("limit must be between 1 and " + strconv.Itoa(riskListLimitMax))
	}
	return limit, nil
}

// riskListQueryFromRequest applies the listing's strict filter validation:
// known names only, a positive site id, a bounded limit and a well-formed
// cursor, mirroring the investigation listing's discipline.
func riskListQueryFromRequest(r *http.Request) (riskListQuery, error) {
	query, e := strictQueryValues(r)
	if e != nil {
		return riskListQuery{}, e
	}
	for name := range query {
		switch name {
		case "site_id", "limit", "cursor":
		default:
			return riskListQuery{}, invalid("unknown filter " + name)
		}
	}
	site, e := strconv.ParseInt(query.Get("site_id"), 10, 64)
	if e != nil || site < 1 {
		return riskListQuery{}, invalid("site_id must be a positive integer")
	}
	limit, e := riskListLimitFromQuery(query)
	if e != nil {
		return riskListQuery{}, e
	}
	cursorScore, hasCursor, e := decodeRiskCursor(query.Get("cursor"))
	if e != nil {
		return riskListQuery{}, e
	}
	return riskListQuery{site: site, limit: limit, cursorScore: cursorScore, hasCursor: hasCursor}, nil
}

func (a *App) listClientRisk(w http.ResponseWriter, r *http.Request, _ identity) error {
	q, e := riskListQueryFromRequest(r)
	if e != nil {
		return e
	}
	var result riskListResult
	if shared := a.activeRiskBackend(); shared != nil {
		if result, e = shared.riskList(r.Context(), q); e != nil {
			return apiError{503, "risk state unavailable"}
		}
	} else {
		result = a.riskScores.list(q)
	}
	clients := make([]riskEvidence, 0, len(result.views))
	for _, view := range result.views {
		clients = append(clients, riskEvidenceFrom(view))
	}
	respond(w, 200, map[string]any{"clients": clients, "next_cursor": result.next})
	return nil
}

// explainClientRisk serves GET /api/client-risk/{id}: the evidence object for
// one record. Foreign or expired ids return 404 — no existence oracle.
func (a *App) explainClientRisk(w http.ResponseWriter, r *http.Request, _ identity) error {
	id := r.PathValue("id")
	raw, e := base64.RawURLEncoding.DecodeString(id)
	if e != nil || len(raw) != 64 || !riskIDFormat.Match(raw) {
		return apiError{404, "no such client risk record"}
	}
	key := string(raw)
	var view riskRecordView
	var ok bool
	if shared := a.activeRiskBackend(); shared != nil {
		if view, ok, e = shared.riskRecord(r.Context(), key); e != nil {
			return apiError{503, "risk state unavailable"}
		}
	} else {
		view, ok = a.riskScores.record(key)
	}
	if !ok {
		return apiError{404, "no such client risk record"}
	}
	respond(w, 200, riskEvidenceFrom(view))
	return nil
}

// forgiveClientRisk serves POST /api/client-risk/{id}/forgive (design part
// 7): zeroes the record and clears any block in one operation. The prior
// score and tier return in the response and land in the audit trail as
// risk.client_forgiven (actor, record id, prior score/tier). Foreign or
// expired ids return 404 — no existence oracle, and nothing is audited
// because nothing happened. The block field is a stage 3 concern: forgiving
// deletes the whole record, so a future block stored on it clears with it.
func (a *App) forgiveClientRisk(w http.ResponseWriter, r *http.Request, idn identity) error {
	id := r.PathValue("id")
	raw, e := base64.RawURLEncoding.DecodeString(id)
	if e != nil || len(raw) != 64 || !riskIDFormat.Match(raw) {
		return apiError{404, "no such client risk record"}
	}
	key := string(raw)
	var view riskRecordView
	var ok bool
	if shared := a.activeRiskBackend(); shared != nil {
		if view, ok, e = shared.riskForgive(r.Context(), key); e != nil {
			return apiError{503, "risk state unavailable"}
		}
	} else {
		view, ok = a.riskScores.forgive(key)
	}
	if !ok {
		// Same discipline as explain: a foreign or expired id is a 404 with
		// no existence oracle, and nothing is audited because nothing
		// happened — a retried forgive after a success lands here too.
		return apiError{404, "no such client risk record"}
	}
	priorScore := int(math.Round(view.score))
	priorTier := riskTier(view.score, view.thresholds)
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer rollbackForgive(r.Context(), tx)
	if e = audit(r.Context(), tx, idn.Username, "risk.client_forgiven", "client-risk:"+id+" prior_score="+strconv.Itoa(priorScore)+" prior_tier="+priorTier); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	respond(w, 200, map[string]any{"forgiven": true, "prior_score": priorScore, "prior_tier": priorTier})
	return nil
}

// rollbackForgive mirrors the config-import rollback helper: a rollback
// failure after a successful commit is expected (ErrTxClosed) and only
// worth a warning.
func rollbackForgive(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.Warn("client risk forgive rollback failed", "error", e)
	}
}

// clientRiskAPI registers the stage 2 read-only routes and the stage 4
// forgive mutation.
func clientRiskAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/client-risk", a.wrap(true, a.listClientRisk))
	m.HandleFunc("GET /api/client-risk/{id}", a.wrap(true, a.explainClientRisk))
	m.HandleFunc("POST /api/client-risk/{id}/forgive", a.wrap(true, a.forgiveClientRisk))
}

func init() { registerRoutes(clientRiskAPI) }
