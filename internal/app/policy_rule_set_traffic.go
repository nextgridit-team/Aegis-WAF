package app

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
)

// policyRuleSetTraffic is the recorded-traffic preview shown before a rule set
// switch: what the recorded window covers, what changes, and what the records
// cannot show.
type policyRuleSetTraffic struct {
	LookbackMinutes        int      `json:"lookback_minutes"`
	CoveredApplications    int      `json:"covered_applications"`
	SampledRequests        int      `json:"sampled_requests"`
	SampleTruncated        bool     `json:"sample_truncated"`
	EvaluatedRequests      int      `json:"evaluated_requests"`
	NewlyBlocked           int      `json:"newly_blocked"`
	NewlyUnblocked         int      `json:"newly_unblocked"`
	UnknownRequests        int      `json:"unknown_requests"`
	UnknownPathNotRecorded int      `json:"unknown_path_not_recorded"`
	Warnings               []string `json:"warnings"`
}

var policyRuleSetTrafficWarningText = []string{
	"Recorded requests are re-evaluated from metadata and opt-in captured fields only; request bodies, unrecorded headers, live rate counters, connections, browser clearances and upstream responses are not recorded.",
	"A request without a captured path, or with an engine decision that cannot be reconstructed, counts as unknown instead of a change.",
	"Allowed recorded traffic is not proof of legitimacy, and a sample covers only the recorded window.",
}

type ruleSetTrafficSnapshots struct {
	Original  *snapshot
	Candidate *snapshot
}

type ruleSetTrafficQuery struct {
	SiteIDs   []int64
	Lookback  int
	MaxEvents int
}

func policyRuleSetTrafficWarnings() []string {
	return append([]string{}, policyRuleSetTrafficWarningText...)
}

type ruleSetTrafficRow struct {
	SiteID   int64
	Host     string
	Method   string
	Peer     string
	Evidence []byte
}

type ruleSetTrafficRequest struct {
	Host     string
	Method   string
	Path     string
	IP       netip.Addr
	Evidence TrafficEvidence
}

// evaluatePolicyRuleSetTraffic re-evaluates the recorded traffic of the
// applications using a policy under the current and candidate snapshots.
func (a *App) evaluatePolicyRuleSetTraffic(ctx context.Context, snaps ruleSetTrafficSnapshots, query ruleSetTrafficQuery) (policyRuleSetTraffic, error) {
	traffic := policyRuleSetTraffic{LookbackMinutes: query.Lookback, CoveredApplications: len(query.SiteIDs), Warnings: policyRuleSetTrafficWarnings()}
	if len(query.SiteIDs) == 0 {
		return traffic, nil
	}
	rows, e := a.ruleSetTrafficRows(ctx, query)
	if e != nil {
		return traffic, e
	}
	defer rows.Close()
	for rows.Next() {
		if e := ctx.Err(); e != nil {
			return traffic, e
		}
		row, e := scanRuleSetTrafficRow(rows)
		if e != nil {
			return traffic, e
		}
		if traffic.SampledRequests == query.MaxEvents {
			traffic.SampleTruncated = true
			break
		}
		traffic.SampledRequests++
		result, e := a.policyRuleSetRowChange(ctx, snaps, row)
		if e != nil {
			return traffic, e
		}
		traffic.record(result)
	}
	if e := rows.Err(); e != nil {
		return traffic, e
	}
	return traffic, nil
}

func (a *App) ruleSetTrafficRows(ctx context.Context, query ruleSetTrafficQuery) (pgx.Rows, error) {
	sql := `SELECT l.site_id,coalesce(l.host,''),l.method,l.peer,CASE WHEN e.expires_at>now() AND e.at>now()-` + evidenceRetentionWindowSQL + ` THEN e.data END
		FROM access_logs l LEFT JOIN traffic_evidence e ON e.id=l.event_id AND e.site_id=l.site_id
		WHERE l.site_id=ANY($1) AND l.at>now()-($2::integer*interval '1 minute')
		ORDER BY l.id DESC LIMIT $3`
	return a.db.Query(ctx, sql, query.SiteIDs, query.Lookback, query.MaxEvents+1)
}

func scanRuleSetTrafficRow(rows pgx.Rows) (ruleSetTrafficRow, error) {
	var row ruleSetTrafficRow
	var blocked bool
	e := rows.Scan(&row.SiteID, &row.Host, &row.Method, &row.Peer, &blocked, &row.Evidence)
	return row, e
}

type ruleSetRowResult struct {
	Evaluated   bool
	PathMissing bool
	Change      policyTrafficChange
}

func (t *policyRuleSetTraffic) record(result ruleSetRowResult) {
	if !result.Evaluated {
		t.UnknownRequests++
		if result.PathMissing {
			t.UnknownPathNotRecorded++
		}
		return
	}
	t.EvaluatedRequests++
	switch result.Change {
	case policyTrafficNewlyBlocked:
		t.NewlyBlocked++
	case policyTrafficNewlyUnblocked:
		t.NewlyUnblocked++
	case policyTrafficUnchanged:
	}
}

type policyTrafficChange int

const (
	policyTrafficUnchanged policyTrafficChange = iota
	policyTrafficNewlyBlocked
	policyTrafficNewlyUnblocked
)

// policyRuleSetRowChange compares one recorded request under both snapshots.
func (a *App) policyRuleSetRowChange(ctx context.Context, snaps ruleSetTrafficSnapshots, row ruleSetTrafficRow) (ruleSetRowResult, error) {
	evidence := parseRecordedEvidence(row.Evidence)
	path, pathKnown := recordedPath(evidence)
	if !pathKnown {
		return ruleSetRowResult{PathMissing: true}, nil
	}
	ip, ok := recordedPeer(row.Peer)
	if !ok {
		return ruleSetRowResult{}, nil
	}
	originalRoute, routeHost := recordedRoute(snaps.Original, row.SiteID, requestHost(row.Host))
	candidateRoute, _ := recordedRoute(snaps.Candidate, row.SiteID, requestHost(row.Host))
	if originalRoute == nil || candidateRoute == nil {
		return ruleSetRowResult{}, nil
	}
	if routeHost == "" {
		routeHost = "recorded.invalid"
	}
	request, ok := policyTrafficRequest(ctx, ruleSetTrafficRequest{Host: routeHost, Method: row.Method, Path: path, IP: ip, Evidence: evidence})
	if !ok {
		return ruleSetRowResult{}, nil
	}
	original, e := policyRuleSetDecision(ctx, a, policyRuleSetDecisionInput{Snapshot: snaps.Original, Route: originalRoute, Host: routeHost, Method: row.Method, IP: ip, Request: request})
	if e != nil {
		return ruleSetRowResult{}, e
	}
	candidate, e := policyRuleSetDecision(ctx, a, policyRuleSetDecisionInput{Snapshot: snaps.Candidate, Route: candidateRoute, Host: routeHost, Method: row.Method, IP: ip, Request: request})
	if e != nil {
		return ruleSetRowResult{}, e
	}
	return comparePolicyTrafficDecisions(original, candidate), nil
}

func recordedPeer(peer string) (netip.Addr, bool) {
	ip, e := netip.ParseAddr(peer)
	return ip, e == nil
}

type policyRuleSetVerdict struct {
	Decision string
	Unknown  bool
}

func comparePolicyTrafficDecisions(original, candidate policyRuleSetVerdict) ruleSetRowResult {
	if original.Unknown || candidate.Unknown {
		return ruleSetRowResult{}
	}
	wasBlocked, blocked := original.Decision == "block", candidate.Decision == "block"
	if !wasBlocked && blocked {
		return ruleSetRowResult{Evaluated: true, Change: policyTrafficNewlyBlocked}
	}
	if wasBlocked && !blocked {
		return ruleSetRowResult{Evaluated: true, Change: policyTrafficNewlyUnblocked}
	}
	return ruleSetRowResult{Evaluated: true}
}

func policyTrafficRequest(ctx context.Context, in ruleSetTrafficRequest) (*http.Request, bool) {
	request, e := http.NewRequestWithContext(ctx, in.Method, "https://"+in.Host+in.Path, nil)
	if e != nil {
		return nil, false
	}
	request.Host = in.Host
	applyRecordedHeaders(request, in.Evidence)
	applyRecordedQuery(request, in.Evidence)
	request.RemoteAddr = in.IP.String() + ":0"
	return request, true
}

func applyRecordedQuery(request *http.Request, evidence TrafficEvidence) {
	query := request.URL.Query()
	for id, fact := range evidence.Facts {
		field, key, found := strings.Cut(id, ":")
		if !found || field != "query" || fact.State != "present" || len(fact.Values) == 0 {
			continue
		}
		for _, value := range fact.Values {
			query.Add(key, value)
		}
	}
	request.URL.RawQuery = query.Encode()
}

type policyRuleSetDecisionInput struct {
	Snapshot *snapshot
	Route    *route
	Host     string
	Method   string
	IP       netip.Addr
	Request  *http.Request
}

func policyRuleSetDecision(ctx context.Context, app *App, in policyRuleSetDecisionInput) (policyRuleSetVerdict, error) {
	facts := newRequestFacts(in.Request)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{in.IP.String()}}
	explanation, e := evaluateRequestDecision(ctx, requestEvaluation{
		snapshot: in.Snapshot, app: app, mode: stateUnknown, route: in.Route, host: in.Host,
		method: in.Method, path: in.Request.URL.Path, pathKnown: true, clientIP: in.IP,
		request: in.Request, botRequest: in.Request, facts: facts.get,
	})
	if e != nil {
		return policyRuleSetVerdict{}, e
	}
	return policyRuleSetVerdict{Decision: explanation.Decision, Unknown: policyRuleSetManagedUnknown(explanation)}, nil
}

func policyRuleSetManagedUnknown(explanation requestExplanation) bool {
	for _, layer := range explanation.Layers {
		if layer.Layer == "managed_signatures" && layer.Outcome == "unknown" {
			return true
		}
	}
	return false
}
