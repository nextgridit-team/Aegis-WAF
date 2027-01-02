package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// loadActionReportTarget reads the action row and derives its period and
// conditions.
func loadActionReportTarget(ctx context.Context, q rowQuerier, query actionReportQuery, now time.Time) (actionReportTarget, error) {
	switch query.Kind {
	case actionReportKindTemporaryBlock:
		return loadActionReportTemporaryBlock(ctx, q, query.ID, now)
	case actionReportKindEmergencyRule:
		return loadActionReportEmergencyRule(ctx, q, query.ID, now)
	case actionReportKindActivatedRule:
		return loadActionReportRule(ctx, q, query.ID, now)
	case actionReportKindGroupAction:
		return loadActionReportGroupAction(ctx, q, query.ID, now)
	}
	return actionReportTarget{}, actionReportNotFound(query.Kind, query.ID, "action report target not found")
}

func loadActionReportTemporaryBlock(ctx context.Context, q rowQuerier, id int64, now time.Time) (actionReportTarget, error) {
	var target actionReportTarget
	var expires time.Time
	var cancelled *time.Time
	action := actionReportAction{Kind: actionReportKindTemporaryBlock, ID: id}
	e := q.QueryRow(ctx, `SELECT b.id,b.site_id,coalesce(s.name,''),b.source_cidrs,b.path_prefix,b.reason,b.created_at,b.expires_at,b.cancelled_at
		FROM temporary_blocks b LEFT JOIN sites s ON s.id=b.site_id WHERE b.id=$1`, id).
		Scan(&action.ID, &action.SiteID, &action.SiteName, &action.SourceCIDRs, &action.PathPrefix, &action.Reason, &action.StartedAt, &expires, &cancelled)
	if errors.Is(e, pgx.ErrNoRows) {
		return target, actionReportNotFound(actionReportKindTemporaryBlock, id, "temporary block not found")
	}
	if e != nil {
		return target, e
	}
	action.SourceCIDRs = nonNilStrings(action.SourceCIDRs)
	end := reportTemporaryBlockEnd(now, expires, cancelled, &action)
	pathPrefix := ""
	if action.PathPrefix != "" {
		pathPrefix = normalizePathClass(matchPath(action.PathPrefix))
	}
	target = actionReportTarget{action: action, sourceCIDRs: action.SourceCIDRs, pathPrefix: pathPrefix, windowStart: action.StartedAt}
	target.windowEnd = reportWindowEnd(now, end)
	return target, nil
}

// loadActionReportGroupAction reads one attacker-view group action with its
// target sites and active addresses.
func loadActionReportGroupAction(ctx context.Context, q rowQuerier, id int64, now time.Time) (actionReportTarget, error) {
	var target actionReportTarget
	var expires time.Time
	var cancelled *time.Time
	var rawSites, rawAddresses []byte
	action := actionReportAction{Kind: actionReportKindGroupAction, ID: id}
	e := q.QueryRow(ctx, `SELECT a.id,a.reason,a.created_at,a.expires_at,a.cancelled_at,a.action,
		COALESCE((SELECT site_id FROM attacker_group_action_sites s WHERE s.action_id=a.id ORDER BY site_id LIMIT 1),0),
		COALESCE((SELECT coalesce(t.name,'') FROM attacker_group_action_sites s JOIN sites t ON t.id=s.site_id WHERE s.action_id=a.id ORDER BY s.site_id LIMIT 1),''),
		COALESCE((SELECT to_json(array_agg(site_id ORDER BY site_id)) FROM attacker_group_action_sites s WHERE s.action_id=a.id),'[]'::json),
		COALESCE((SELECT to_json(array_agg(address ORDER BY address)) FROM attacker_group_action_members m WHERE m.action_id=a.id AND m.removed_at IS NULL),'[]'::json)
		FROM attacker_group_actions a WHERE a.id=$1`, id).
		Scan(&action.ID, &action.Reason, &action.StartedAt, &expires, &cancelled, &action.AttackerAction, &action.SiteID, &action.SiteName, &rawSites, &rawAddresses)
	if errors.Is(e, pgx.ErrNoRows) {
		return target, actionReportNotFound(actionReportKindGroupAction, id, "group action not found")
	}
	if e != nil {
		return target, e
	}
	if e = json.Unmarshal(rawSites, &action.SiteIDs); e != nil {
		return target, e
	}
	if e = json.Unmarshal(rawAddresses, &action.Addresses); e != nil {
		return target, e
	}
	action.Addresses = nonNilStrings(action.Addresses)
	end := reportTemporaryBlockEnd(now, expires, cancelled, &action)
	target = actionReportTarget{action: action, ruleID: id, windowStart: action.StartedAt}
	target.windowEnd = reportWindowEnd(now, end)
	return target, nil
}

// reportTemporaryBlockEnd sets the status and ended_at and returns the end
// instant, or nil while the block is still active.
func reportTemporaryBlockEnd(now, expires time.Time, cancelled *time.Time, action *actionReportAction) *time.Time {
	switch {
	case cancelled != nil && cancelled.Before(expires):
		action.Status = "cancelled"
		action.EndedAt = cancelled
		return cancelled
	case !now.Before(expires):
		action.Status = "expired"
		action.EndedAt = &expires
		return &expires
	default:
		action.Status = "active"
		return nil
	}
}

func loadActionReportEmergencyRule(ctx context.Context, q rowQuerier, id int64, now time.Time) (actionReportTarget, error) {
	var target actionReportTarget
	var expires *time.Time
	var permanent bool
	var cancelled *time.Time
	action := actionReportAction{Kind: actionReportKindEmergencyRule, ID: id}
	e := q.QueryRow(ctx, `SELECT e.id,e.site_id,coalesce(s.name,''),e.rule_id,coalesce(r.spec->>'name',''),coalesce(r.spec->>'action',''),e.reason,e.created_at,e.expires_at,e.permanent,e.cancelled_at
		FROM emergency_rules e JOIN rules r ON r.id=e.rule_id LEFT JOIN sites s ON s.id=e.site_id WHERE e.id=$1`, id).
		Scan(&action.ID, &action.SiteID, &action.SiteName, &action.RuleID, &action.RuleName, &action.RuleAction, &action.Reason, &action.StartedAt, &expires, &permanent, &cancelled)
	if errors.Is(e, pgx.ErrNoRows) {
		return target, actionReportNotFound(actionReportKindEmergencyRule, id, "emergency rule not found")
	}
	if e != nil {
		return target, e
	}
	end := reportEmergencyRuleEnd(now, expires, permanent, cancelled, &action)
	target = actionReportTarget{action: action, ruleID: action.RuleID, windowStart: action.StartedAt}
	target.windowEnd = reportWindowEnd(now, end)
	return target, nil
}

// reportEmergencyRuleEnd sets the status and ended_at for an emergency rule.
func reportEmergencyRuleEnd(now time.Time, expires *time.Time, permanent bool, cancelled *time.Time, action *actionReportAction) *time.Time {
	switch {
	case cancelled != nil:
		action.Status = "cancelled"
		action.EndedAt = cancelled
		return cancelled
	case permanent || expires == nil:
		action.Status = "permanent"
		return nil
	case !now.Before(*expires):
		action.Status = "expired"
		action.EndedAt = expires
		return expires
	default:
		action.Status = "active"
		return nil
	}
}

func loadActionReportRule(ctx context.Context, q rowQuerier, id int64, now time.Time) (actionReportTarget, error) {
	var target actionReportTarget
	var enabled bool
	var expires *time.Time
	var updated time.Time
	action := actionReportAction{Kind: actionReportKindActivatedRule, ID: id, RuleID: id}
	e := q.QueryRow(ctx, `SELECT r.id,r.site_id,coalesce(s.name,''),coalesce(r.spec->>'name',''),coalesce(r.spec->>'action',''),r.enabled,r.expires_at,r.updated_at
		FROM rules r LEFT JOIN sites s ON s.id=r.site_id WHERE r.id=$1`, id).
		Scan(&action.ID, &action.SiteID, &action.SiteName, &action.RuleName, &action.RuleAction, &enabled, &expires, &updated)
	if errors.Is(e, pgx.ErrNoRows) {
		return target, actionReportNotFound(actionReportKindActivatedRule, id, "rule not found")
	}
	if e != nil {
		return target, e
	}
	end, windowEnd := reportRuleEnd(now, reportRuleState{enabled: enabled, expires: expires, updated: updated}, &action)
	start, activated, e := reportRuleStart(ctx, q, id, updated, windowEnd)
	if e != nil {
		return target, e
	}
	if !activated && !enabled && expires == nil {
		return target, actionReportNotFound(actionReportKindActivatedRule, id, "rule has no activation to report")
	}
	action.StartedAt = start
	target = actionReportTarget{action: action, ruleID: id, windowStart: start, windowEnd: windowEnd}
	if end != nil {
		target.action.EndedAt = end
	}
	return target, nil
}

// reportRuleState is the stored activation state of one rule, bundled so the
// end calculation reads by name.
type reportRuleState struct {
	enabled bool
	expires *time.Time
	updated time.Time
}

// reportRuleEnd sets a rule's status and ended_at and returns the ended
// instant (nil while active) and the exclusive end of the reported window.
func reportRuleEnd(now time.Time, state reportRuleState, action *actionReportAction) (*time.Time, time.Time) {
	if !state.enabled {
		action.Status = "disabled"
		end := state.updated
		if state.expires != nil && state.expires.Before(end) {
			end = *state.expires
		}
		return &end, end
	}
	if state.expires == nil {
		action.Status = "active"
		return nil, now
	}
	if !now.Before(*state.expires) {
		action.Status = "expired"
		return state.expires, *state.expires
	}
	action.Status = "active"
	return nil, now
}

// reportRuleStart returns when the rule's current activation began: the last
// activation audit at or before the window end, or the stored update time when
// no audit is retained.
func reportRuleStart(ctx context.Context, q rowQuerier, id int64, updated, windowEnd time.Time) (time.Time, bool, error) {
	var audit *time.Time
	e := q.QueryRow(ctx, `SELECT max(at) FROM audit_events WHERE resource=$1 AND action IN ('rule.activated.block','rule.activated.observe') AND at<=$2`, fmt.Sprint(id), windowEnd).Scan(&audit)
	if e != nil {
		return time.Time{}, false, e
	}
	if audit != nil {
		start := *audit
		if start.After(windowEnd) {
			start = windowEnd
		}
		return start, true, nil
	}
	if updated.After(windowEnd) {
		updated = windowEnd
	}
	return updated, false, nil
}

// reportWindowEnd returns the end instant for the query window, cap at now
// when the action is still active.
func reportWindowEnd(now time.Time, end *time.Time) time.Time {
	if end == nil {
		return now
	}
	return *end
}

// loadActionReportCoverage records which part of the action period the
// retained access logs still cover.
func loadActionReportCoverage(ctx context.Context, q rowQuerier, target actionReportTarget, now time.Time) (actionReportCoverage, error) {
	var logsFrom *time.Time
	if e := q.QueryRow(ctx, "SELECT min(at) FROM access_logs").Scan(&logsFrom); e != nil {
		return actionReportCoverage{}, e
	}
	out := actionReportCoverage{
		PeriodFrom: target.windowStart, PeriodTo: target.windowEnd,
		LogsFrom: logsFrom, LogsTo: now,
		Complete: logsFrom != nil && !logsFrom.After(target.windowStart),
		Note:     "Access logs cover the whole period.",
	}
	if !out.Complete {
		fillCoverageGap(&out, logsFrom, target)
	}
	return out, nil
}

// fillCoverageGap names the earlier part of the period the logs no longer
// cover.
func fillCoverageGap(out *actionReportCoverage, logsFrom *time.Time, target actionReportTarget) {
	from := target.windowStart
	to := target.windowEnd
	if logsFrom != nil && logsFrom.Before(to) {
		to = *logsFrom
	}
	out.UncoveredFrom = &from
	out.UncoveredTo = &to
	if to.After(from) {
		out.UncoveredSeconds = int64(to.Sub(from) / time.Second)
	}
	if logsFrom == nil || !logsFrom.Before(target.windowEnd) {
		out.Note = "Access logs no longer cover this period."
		return
	}
	out.Note = fmt.Sprintf("Access logs cover the period from %s; the earlier part is no longer covered.", logsFrom.UTC().Format(time.RFC3339))
}

// actionReportRead carries the one snapshot and the loaded target.
type actionReportRead struct {
	ctx      context.Context
	tx       pgx.Tx
	target   actionReportTarget
	now      time.Time
	coverage actionReportCoverage
}

// actionReportWhere builds the refused-request predicate. $1 site, $2 window
// start, $3 window end, $4 source CIDRs, $5 path prefix, $6 rule id.
func actionReportWhere(target actionReportTarget) string {
	base := "site_id=ANY($1::bigint[]) AND blocked AND at>=$2 AND at<$3"
	switch target.action.Kind {
	case actionReportKindGroupAction:
		base += " AND signals ? ('group_action:'||$6::bigint::text)"
	case actionReportKindTemporaryBlock:
		base += " AND signals ? 'temporary_block'"
		if len(target.sourceCIDRs) > 0 {
			base += " AND (CASE WHEN pg_input_is_valid(peer,'inet') THEN peer::inet END) <<= ANY (SELECT unnest($4::text[])::cidr)"
		}
		if target.pathPrefix != "" {
			base += " AND left(path_class, length($5)) = $5"
		}
	case actionReportKindEmergencyRule:
		base += " AND EXISTS (SELECT 1 FROM jsonb_array_elements(rule_results) e WHERE e->>'rule_id'=($6::bigint)::text AND e->>'result'='matched' AND e->>'action'='block' AND e->>'group'='emergency')"
	case actionReportKindActivatedRule:
		base += " AND EXISTS (SELECT 1 FROM jsonb_array_elements(rule_results) e WHERE e->>'rule_id'=($6::bigint)::text AND e->>'result'='matched' AND e->>'action'='block' AND coalesce(e->>'policy_id','0')='0' AND coalesce(e->>'group','')='')"
	}
	// Every predicate names $1..$6 so the parameter count never depends on
	// which conditions the action carries.
	return base + " AND (cardinality($4::text[]) >= 0) AND (length($5) >= 0) AND ($6::bigint >= 0)"
}

// actionReportBaseArgs returns the six parameters the refused predicate
// reads: site, window bounds, source CIDRs, path prefix and rule id.
func (r actionReportRead) actionReportBaseArgs() []any {
	cidrs := r.target.sourceCIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	return []any{r.target.siteIDs(), r.target.windowStart, r.target.windowEnd, cidrs, r.target.pathPrefix, r.target.ruleID}
}

// siteIDs returns every application the target action spans.
func (t actionReportTarget) siteIDs() []int64 {
	if len(t.action.SiteIDs) > 0 {
		return t.action.SiteIDs
	}
	return []int64{t.action.SiteID}
}

// actionReportEvidenceArgs extends the base parameters with the evidence
// lookback start, the current time and the address cap.
func (r actionReportRead) actionReportEvidenceArgs() []any {
	return append(r.actionReportBaseArgs(), r.target.windowStart.Add(-actionReportLookback), r.now, actionReportAddressLimit)
}

// build assembles the whole report.
func (r actionReportRead) build() (actionReportResponse, error) {
	where := actionReportWhere(r.target)
	base := r.actionReportBaseArgs()
	refused, e := r.refusedStats(where, base)
	if e != nil {
		return actionReportResponse{}, e
	}
	if refused.Paths, refused.PathsTruncated, e = r.topPaths(where, base); e != nil {
		return actionReportResponse{}, e
	}
	sources, e := r.sourceEvidence(where, r.actionReportEvidenceArgs())
	if e != nil {
		return actionReportResponse{}, e
	}
	visitors := actionReportVisitorsFrom(sources, refused.Addresses > int64(len(sources)))
	cameBack := actionReportCameBackFrom(sources)
	result := actionReportVerdict(refused, visitors, cameBack, r.coverage)
	return actionReportResponse{
		Action: r.target.action, Refused: refused, LooksLikeNormalVisitor: visitors,
		CameBack: cameBack, LogsCoverage: r.coverage, Result: result,
	}, nil
}

// refusedStats counts the refused requests, addresses and period bounds.
func (r actionReportRead) refusedStats(where string, args []any) (actionReportRefused, error) {
	out := actionReportRefused{Paths: []actionReportPath{}, Applications: []actionReportApplication{}}
	var first, last *time.Time
	e := r.tx.QueryRow(r.ctx, "SELECT count(*),count(DISTINCT peer),min(at),max(at) FROM access_logs WHERE "+where, args...).
		Scan(&out.Requests, &out.Addresses, &first, &last)
	if e != nil {
		return out, e
	}
	out.FirstAt, out.LastAt = first, last
	if r.target.action.Kind != actionReportKindGroupAction {
		out.Applications = append(out.Applications, actionReportApplication{SiteID: r.target.action.SiteID, Name: r.target.action.SiteName, Refused: out.Requests})
		return out, nil
	}
	out.Applications, e = r.groupActionApplications(where, args)
	return out, e
}

// groupActionApplications reports the refused volume per target application.
func (r actionReportRead) groupActionApplications(where string, args []any) ([]actionReportApplication, error) {
	rows, e := r.tx.Query(r.ctx, `SELECT l.site_id,coalesce(s.name,''),count(*) FROM access_logs l
		LEFT JOIN sites s ON s.id=l.site_id WHERE `+where+` GROUP BY l.site_id,s.name ORDER BY count(*) DESC,l.site_id`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []actionReportApplication{}
	for rows.Next() {
		var item actionReportApplication
		if e = rows.Scan(&item.SiteID, &item.Name, &item.Refused); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// topPaths reads the most frequent stored path classes among the refused
// requests.
func (r actionReportRead) topPaths(where string, args []any) ([]actionReportPath, bool, error) {
	rows, e := r.tx.Query(r.ctx, "SELECT path_class,count(*) FROM access_logs WHERE "+where+" GROUP BY path_class ORDER BY count(*) DESC,path_class LIMIT $7", append(args, actionReportPathLimit+1)...)
	if e != nil {
		return nil, false, e
	}
	defer rows.Close()
	out := []actionReportPath{}
	for rows.Next() {
		var item actionReportPath
		if e = rows.Scan(&item.PathClass, &item.Requests); e != nil {
			return nil, false, e
		}
		out = append(out, actionReportPath{PathClass: truncateChangeText(item.PathClass, actionReportPathTextMax), Requests: item.Requests})
	}
	if e = rows.Err(); e != nil {
		return nil, false, e
	}
	if len(out) > actionReportPathLimit {
		return out[:actionReportPathLimit], true, nil
	}
	return out, false, nil
}

// sourceEvidence reads the refused addresses (busiest first, bounded) and
// their visitor and return evidence from the retained logs.
func (r actionReportRead) sourceEvidence(where string, args []any) ([]actionReportSource, error) {
	query := `WITH refused AS (
		SELECT peer, count(*) AS refused, min(at) AS first_at, max(at) AS last_at,
			coalesce(bool_or(signals ? 'application_session'),false) AS signed_in
		FROM access_logs WHERE ` + where + `
		GROUP BY peer ORDER BY count(*) DESC, peer LIMIT $9)
	SELECT r.peer,r.refused,r.signed_in,
		coalesce(bool_or(l.at IS NOT NULL AND l.at < $2 AND NOT l.blocked AND l.status BETWEEN 200 AND 399),false),
		coalesce(bool_or(l.at IS NOT NULL AND l.at < $3 AND (coalesce(l.bot->>'decision','')='cleared' OR l.signals ? 'bot_challenge_passed')),false),
		coalesce(bool_or(l.at IS NOT NULL AND l.at >= r.first_at AND l.at < $3 AND NOT l.blocked AND l.status BETWEEN 200 AND 399),false),
		coalesce(bool_or(l.at IS NOT NULL AND l.at >= $3 AND l.at <= $8 AND NOT l.blocked AND l.status BETWEEN 200 AND 399),false)
	FROM refused r LEFT JOIN access_logs l ON l.site_id=ANY($1::bigint[]) AND l.peer=r.peer AND l.at >= $7 AND l.at <= $8
	GROUP BY r.peer,r.refused,r.signed_in ORDER BY r.refused DESC, r.peer`
	rows, e := r.tx.Query(r.ctx, query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []actionReportSource{}
	for rows.Next() {
		var item actionReportSource
		if e = rows.Scan(&item.Address, &item.Refused, &item.SignedIn, &item.OrdinaryBefore, &item.PassedChallenge, &item.CameBackActive, &item.CameBackAfter); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// actionReportVisitorReasons names the reasons one refused source looks like
// a normal visitor.
func actionReportVisitorReasons(source actionReportSource) []string {
	reasons := []string{}
	if source.SignedIn {
		reasons = append(reasons, "signed_in_session")
	}
	if source.PassedChallenge {
		reasons = append(reasons, "passed_challenge")
	}
	if source.OrdinaryBefore {
		reasons = append(reasons, "ordinary_use_before")
	}
	return reasons
}

// actionReportVisitorsFrom summarizes the refused sources that look like
// normal visitors.
func actionReportVisitorsFrom(sources []actionReportSource, truncated bool) actionReportVisitors {
	out := actionReportVisitors{Reasons: map[string]int{"signed_in_session": 0, "passed_challenge": 0, "ordinary_use_before": 0}, Samples: []actionReportVisitorSample{}, AnalysedAddresses: len(sources), Truncated: truncated}
	for _, source := range sources {
		reasons := actionReportVisitorReasons(source)
		if len(reasons) == 0 {
			continue
		}
		out.Addresses++
		out.RefusedRequests += source.Refused
		for _, reason := range reasons {
			out.Reasons[reason]++
		}
		if len(out.Samples) < actionReportSampleLimit {
			out.Samples = append(out.Samples, actionReportVisitorSample{Address: truncateChangeText(source.Address, actionReportAddrTextMax), RefusedRequests: source.Refused, Reasons: reasons})
		}
	}
	return out
}

// actionReportCameBackFrom summarizes refused sources seen again on allowed
// requests while the action was active or after it ended.
func actionReportCameBackFrom(sources []actionReportSource) actionReportCameBack {
	out := actionReportCameBack{Samples: []actionReportCameBackSample{}}
	for _, source := range sources {
		if source.CameBackActive {
			out.WhileActiveAddresses++
		}
		if source.CameBackAfter {
			out.AfterEndAddresses++
		}
		if (source.CameBackActive || source.CameBackAfter) && len(out.Samples) < actionReportSampleLimit {
			out.Samples = append(out.Samples, actionReportCameBackSample{Address: truncateChangeText(source.Address, actionReportAddrTextMax), RefusedRequests: source.Refused, WhileActive: source.CameBackActive, AfterEnd: source.CameBackAfter})
		}
	}
	return out
}

// actionReportVerdict derives the short keep, narrow or end answer with the
// numbers behind it.
func actionReportVerdict(refused actionReportRefused, visitors actionReportVisitors, cameBack actionReportCameBack, coverage actionReportCoverage) actionReportResult {
	summary := actionReportSummary(refused, visitors, cameBack)
	if !coverage.Complete {
		summary += " " + coverage.Note
	}
	switch {
	case refused.Requests == 0:
		return actionReportResult{Decision: "end", Summary: summary}
	case visitors.Addresses == 0:
		return actionReportResult{Decision: "keep", Summary: summary}
	case !visitors.Truncated && visitors.RefusedRequests >= refused.Requests:
		return actionReportResult{Decision: "end", Summary: summary}
	default:
		return actionReportResult{Decision: "narrow", Summary: summary}
	}
}

// actionReportSummary writes the numbers behind the answer in one or two
// short sentences.
func actionReportSummary(refused actionReportRefused, visitors actionReportVisitors, cameBack actionReportCameBack) string {
	if refused.Requests == 0 {
		return "No request was refused during this period."
	}
	head := fmt.Sprintf("Refused %s from %s.", pluralCount(refused.Requests, "request", "requests"), pluralCount(refused.Addresses, "address", "addresses"))
	if visitors.Addresses > 0 {
		head += fmt.Sprintf(" %d of %d analysed addresses look like normal visitors and account for %s.", visitors.Addresses, visitors.AnalysedAddresses, pluralCount(visitors.RefusedRequests, "refused request", "refused requests"))
	} else {
		head += fmt.Sprintf(" No source among the %d analysed addresses looks like a normal visitor.", visitors.AnalysedAddresses)
	}
	if cameBack.WhileActiveAddresses > 0 {
		head += fmt.Sprintf(" %d came back another way while it was active.", cameBack.WhileActiveAddresses)
	}
	return head
}

// pluralCount renders a count and its noun.
func pluralCount(count int64, singular, plural string) string {
	if count == 1 {
		return fmt.Sprintf("%d %s", count, singular)
	}
	return fmt.Sprintf("%d %s", count, plural)
}
