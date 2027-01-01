package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// suggestionSiteAggregate is one application's counts for the window.
type suggestionSiteAggregate struct {
	siteID          int64
	blocked         int64
	blockedPeers    int64
	connectionLimit int64
	floodCapacity   int64
	directVisits    int64
	firstAt         time.Time
	lastAt          time.Time
}

// suggestionPeerRow is one blocked source address at or above the listing
// threshold.
type suggestionPeerRow struct {
	address string
	blocked int64
	first   time.Time
	last    time.Time
}

// suggestionSiteConfig is one application's loaded exclusion and limit
// configuration for the evaluation.
type suggestionSiteConfig struct {
	protection       ProtectionSettings
	protectionRaw    json.RawMessage
	compiled         *protectionPolicy
	exclusions       suggestionExclusions
	behindCloudflare bool
	policy           *suggestionPolicyFacts
	name             string
	id               int64
	// cloudflareConnected marks an application selected into the configured
	// Cloudflare edge connection (#1045).
	cloudflareConnected bool
}

// suggestionFactInput assembles one application's facts from its loaded
// configuration, window counts and examples.
type suggestionFactInput struct {
	cfg      *suggestionSiteConfig
	agg      suggestionSiteAggregate
	peers    []suggestionPeerRow
	blocked  *suggestionRequestExample
	direct   *suggestionRequestExample
	topBlock string
}

// SuggestionWorker runs the evaluator every minute for the replica's lifetime.
// The advisory lock inside evaluateSuggestions lets one replica at a time
// refresh the shared rows; the others wait their turn.
func (a *App) SuggestionWorker(ctx context.Context) {
	if !a.waitInitialized(ctx) {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 30*time.Second)
		if e := a.evaluateSuggestions(work); e != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "suggestion evaluation unavailable; forwarding unaffected", "error", e)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// evaluateSuggestions refreshes the stored suggestions from the last window of
// recorded access logs: confirms what is still happening, opens what is new,
// closes what has ended and prunes old decided history.
func (a *App) evaluateSuggestions(ctx context.Context) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.WarnContext(ctx, "suggestion evaluation rollback failed", "error", err)
		}
	}()
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(0x53554747)); e != nil {
		return e
	}
	ev, e := a.suggestionFacts(ctx, tx)
	if e != nil {
		return e
	}
	touched, e := upsertSuggestionCandidates(ctx, tx, suggestionCandidates(ev))
	if e != nil {
		return e
	}
	if e = closeResolvedSuggestions(ctx, tx, touched, ev.At); e != nil {
		return e
	}
	if e = pruneSuggestionHistory(ctx, tx); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// suggestionFacts loads every application's window evidence and the
// configuration the exclusions and prepared changes need.
func (a *App) suggestionFacts(ctx context.Context, tx pgx.Tx) (suggestionEvaluation, error) {
	ev := suggestionEvaluation{}
	var e error
	if e = tx.QueryRow(ctx, "SELECT now()").Scan(&ev.At); e != nil {
		return ev, e
	}
	since := ev.At.Add(-suggestionWindowMinutes * time.Minute)
	aggregates, e := suggestionAggregateRows(ctx, tx, since)
	if e != nil || len(aggregates) == 0 {
		return ev, e
	}
	peers, e := suggestionPeerRows(ctx, tx, since)
	if e != nil {
		return ev, e
	}
	configs, e := suggestionSiteConfigs(ctx, tx)
	if e != nil {
		return ev, e
	}
	blocked, e := suggestionExamples(ctx, tx, since, "l.blocked")
	if e != nil {
		return ev, e
	}
	direct, e := suggestionExamples(ctx, tx, since, "l.signals ?| ARRAY['"+signalCloudflareDirect+"']")
	if e != nil {
		return ev, e
	}
	kinds, e := suggestionTopKinds(ctx, tx, since)
	if e != nil {
		return ev, e
	}
	ev.Ports = configuredSuggestionPorts(a.cfg.HTTPSAddr, a.cfg.HTTPAddr)
	ev.Sites = buildSuggestionSites(aggregates, configs, suggestionLoadedEvidence{peers: peers, blocked: blocked, direct: direct, kinds: kinds})
	return ev, nil
}

// suggestionLoadedEvidence is the per-application evidence loaded for one
// evaluation.
type suggestionLoadedEvidence struct {
	peers   map[int64][]suggestionPeerRow
	blocked map[int64]*suggestionRequestExample
	direct  map[int64]*suggestionRequestExample
	kinds   map[int64]string
}

// buildSuggestionSites assembles one set of site facts per application with
// traffic in the window, in application order.
func buildSuggestionSites(aggregates []suggestionSiteAggregate, configs map[int64]*suggestionSiteConfig, loaded suggestionLoadedEvidence) []suggestionSiteFacts {
	out := []suggestionSiteFacts{}
	for _, agg := range aggregates {
		cfg, ok := configs[agg.siteID]
		if !ok {
			continue
		}
		out = append(out, buildSuggestionSiteFacts(suggestionFactInput{cfg: cfg, agg: agg, peers: loaded.peers[agg.siteID], blocked: loaded.blocked[agg.siteID], direct: loaded.direct[agg.siteID], topBlock: loaded.kinds[agg.siteID]}))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SiteID < out[j].SiteID })
	return out
}

// configuredSuggestionPorts names the public listener ports in copy-ready
// details. An unset or unparseable address falls back to the standard port.
func configuredSuggestionPorts(httpsAddr, httpAddr string) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, item := range []struct {
		addr     string
		fallback int
	}{{httpsAddr, 443}, {httpAddr, 80}} {
		port := item.fallback
		if _, raw, e := net.SplitHostPort(item.addr); e == nil {
			if n, convErr := strconv.Atoi(raw); convErr == nil && n > 0 && n < 65536 {
				port = n
			}
		}
		if !seen[port] {
			seen[port] = true
			out = append(out, port)
		}
	}
	sort.Ints(out)
	return out
}

// suggestionAggregateRows counts each application's window traffic in one
// pass: blocked requests, distinct blocked addresses and the signal counts the
// rules use.
func suggestionAggregateRows(ctx context.Context, tx pgx.Tx, since time.Time) ([]suggestionSiteAggregate, error) {
	rows, e := tx.Query(ctx, `SELECT site_id,
	count(*) FILTER (WHERE blocked),
	count(DISTINCT peer) FILTER (WHERE blocked),
	count(*) FILTER (WHERE signals ?| ARRAY['connection_limit_exceeded']),
	count(*) FILTER (WHERE signals ?| ARRAY['flood_capacity_exceeded']),
	count(*) FILTER (WHERE signals ?| ARRAY['cloudflare_bypass']),
	min(at),max(at)
	FROM access_logs
	WHERE at>$1 AND site_id>0 AND (blocked OR signals ?| ARRAY['connection_limit_exceeded','flood_capacity_exceeded','cloudflare_bypass'])
	GROUP BY site_id ORDER BY site_id`, since)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []suggestionSiteAggregate{}
	for rows.Next() {
		var item suggestionSiteAggregate
		if e = rows.Scan(&item.siteID, &item.blocked, &item.blockedPeers, &item.connectionLimit, &item.floodCapacity, &item.directVisits, &item.firstAt, &item.lastAt); e != nil {
			return nil, e
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// suggestionPeerRows lists the blocked source addresses at or above the
// listing threshold, busiest first, bounded to the busiest rows of each
// application: every application's own rows survive however busy the others
// are. Address eligibility and exclusions are applied per application later.
func suggestionPeerRows(ctx context.Context, tx pgx.Tx, since time.Time) (map[int64][]suggestionPeerRow, error) {
	rows, e := tx.Query(ctx, `SELECT site_id,peer,n,first,last FROM (
SELECT site_id,peer,count(*) AS n,min(at) AS first,max(at) AS last,
row_number() OVER (PARTITION BY site_id ORDER BY count(*) DESC,peer) AS site_rank
FROM access_logs
WHERE at>$1 AND site_id>0 AND blocked
GROUP BY site_id,peer
HAVING count(*)>=$2
) heavy
WHERE site_rank<=$3
ORDER BY n DESC,site_id,peer`, since, suggestionPeerBlocked, suggestionPeerRowsPerSite)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[int64][]suggestionPeerRow{}
	for rows.Next() {
		var site int64
		var row suggestionPeerRow
		if e = rows.Scan(&site, &row.address, &row.blocked, &row.first, &row.last); e != nil {
			return nil, e
		}
		out[site] = append(out[site], row)
	}
	return out, rows.Err()
}

// suggestionExamples picks the most recent matching request per application
// for one static row condition: a blocked request, or a direct-to-origin
// request for the bypass suggestion. The fields are untrusted request text.
func suggestionExamples(ctx context.Context, tx pgx.Tx, since time.Time, condition string) (map[int64]*suggestionRequestExample, error) {
	rows, e := tx.Query(ctx, "SELECT DISTINCT ON (l.site_id) l.site_id,l.host,l.method,l.path_class,l.at FROM access_logs l WHERE l.at>$1 AND l.site_id>0 AND "+condition+" ORDER BY l.site_id,l.at DESC", since)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[int64]*suggestionRequestExample{}
	for rows.Next() {
		var site int64
		example := &suggestionRequestExample{}
		if e = rows.Scan(&site, &example.Host, &example.Method, &example.PathClass, &example.At); e != nil {
			return nil, e
		}
		out[site] = example
	}
	return out, rows.Err()
}

// suggestionTopKinds names each application's most frequent block reason kind
// in the window, using the shared live-traffic classification.
func suggestionTopKinds(ctx context.Context, tx pgx.Tx, since time.Time) (map[int64]string, error) {
	reason := liveKindReasonSQL("l")
	rows, e := tx.Query(ctx, "SELECT l.site_id,("+reason+") AS reason,count(*) FROM access_logs l WHERE l.at>$1 AND l.site_id>0 AND l.blocked GROUP BY l.site_id,("+reason+") ORDER BY l.site_id,count(*) DESC", since)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var site, count int64
		var key string
		if e = rows.Scan(&site, &key, &count); e != nil {
			return nil, e
		}
		if _, seen := out[site]; !seen {
			out[site] = ""
			if key != "other" {
				out[site] = liveBlockKindForReason(key)
			}
		}
	}
	return out, rows.Err()
}

// suggestionSiteConfigs loads every application's protection settings,
// policies and exclusion addresses.
func suggestionSiteConfigs(ctx context.Context, tx pgx.Tx) (map[int64]*suggestionSiteConfig, error) {
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return nil, e
	}
	owner, e := loadOwnerAddresses(ctx, tx)
	if e != nil {
		return nil, e
	}
	configs, e := suggestionProtectionConfigs(ctx, tx, catalog, owner)
	if e != nil {
		return nil, e
	}
	if e = suggestionPolicyConfigs(ctx, tx, catalog, configs); e != nil {
		return nil, e
	}
	if e = markSuggestionCloudflareSelection(ctx, tx, configs); e != nil {
		return nil, e
	}
	return configs, nil
}

// markSuggestionCloudflareSelection records which applications are selected
// into the configured Cloudflare edge connection (#1045), so the address
// suggestion can stop asking for a connection the owner already has. A
// selection row exists only while its connection exists — deleting the
// connection cascades to the selection — so joining the two tables is the
// full test: configured AND selected.
func markSuggestionCloudflareSelection(ctx context.Context, tx pgx.Tx, configs map[int64]*suggestionSiteConfig) error {
	rows, e := tx.Query(ctx, `SELECT ca.site_id FROM cloudflare_applications ca
JOIN cloudflare_connections c ON c.id = ca.connection_id`)
	if e != nil {
		return e
	}
	defer rows.Close()
	selected := map[int64]bool{}
	for rows.Next() {
		var site int64
		if e = rows.Scan(&site); e != nil {
			return e
		}
		selected[site] = true
	}
	if e = rows.Err(); e != nil {
		return e
	}
	for site, cfg := range configs {
		cfg.cloudflareConnected = selected[site]
	}
	return nil
}

// suggestionProtectionConfigs loads each application's resolved protection
// settings and compiles the same policy the request path uses, so the
// Cloudflare-behind test and the exclusions agree with enforcement.
func suggestionProtectionConfigs(ctx context.Context, tx pgx.Tx, catalog addressCatalog, owner suggestionExclusions) (map[int64]*suggestionSiteConfig, error) {
	rows, e := tx.Query(ctx, "SELECT s.id,s.name,ps.settings FROM sites s LEFT JOIN protection_settings ps ON ps.site_id=s.id ORDER BY s.id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[int64]*suggestionSiteConfig{}
	for rows.Next() {
		var id int64
		var name string
		var raw []byte
		if e = rows.Scan(&id, &name, &raw); e != nil {
			return nil, e
		}
		settings := defaultProtection()
		if len(raw) > 0 {
			if e = json.Unmarshal(raw, &settings); e != nil {
				return nil, e
			}
		}
		if settings, e = catalog.protection(settings); e != nil {
			return nil, e
		}
		compiled, e := compileProtection(settings)
		if e != nil {
			slog.WarnContext(ctx, "suggestion evaluation skipped an application with invalid protection settings", "site_id", id)
			continue
		}
		cfg := &suggestionSiteConfig{id: id, name: name, protection: compiled.ProtectionSettings, compiled: compiled, behindCloudflare: compiled.behindCloudflare()}
		if len(raw) > 0 {
			cfg.protectionRaw = json.RawMessage(append([]byte(nil), raw...))
		}
		cfg.exclusions = owner.addPrefixes(compiled.trusted).addPrefixes(compiled.floodExempt).addPrefixes(compiled.botExempt)
		out[id] = cfg
	}
	return out, rows.Err()
}

// suggestionPolicyConfigs adds each application's broadest assigned policy
// (the one a prepared limit change edits) and adds every bound policy's
// allowlisted addresses to the application's exclusions.
//
// Rows are ordered so the first one per application is the lead of its
// broadest scope: a policy assigned without source address limits first, then
// the stacking order (priority, id). The remaining rows contribute enforcement
// flags, because a stacked scope composes them.
func suggestionPolicyConfigs(ctx context.Context, tx pgx.Tx, catalog addressCatalog, configs map[int64]*suggestionSiteConfig) error {
	composed, e := loadSuggestionPolicyAssignments(ctx, tx, catalog, configs)
	if e != nil {
		return e
	}
	for site, cfg := range configs {
		flags := composed[site]
		if flags == nil || cfg.policy == nil {
			continue
		}
		cfg.policy.FloodEnforced = flags.blockMode && flags.floodOn
		cfg.policy.ConnectionEnforced = flags.connectionOn
	}
	return nil
}

// suggestionPolicyRow is one policy assignment row of a site's stack.
type suggestionPolicyRow struct {
	site                       int64
	blockMode, floodOn, connOn bool
	facts                      suggestionPolicyFacts
	spec, applications         []byte
}

// loadSuggestionPolicyAssignments reads every policy assignment and returns
// what each application's assigned policies enforce together.
func loadSuggestionPolicyAssignments(ctx context.Context, tx pgx.Tx, catalog addressCatalog, configs map[int64]*suggestionSiteConfig) (map[int64]*suggestionPolicyEnforcement, error) {
	rows, e := tx.Query(ctx, `SELECT a.site_id,p.id,p.revision,p.spec,
 coalesce((SELECT jsonb_agg(jsonb_build_object('site_id',b.site_id,'source_cidrs',b.source_cidrs,'priority',b.priority) ORDER BY b.priority,b.site_id) FROM policy_assignments b WHERE b.policy_id=p.id),'[]'::jsonb),
 coalesce((p.spec->>'mode'='block'),false),
 coalesce((p.spec->>'flood_enabled')::bool,false),
 coalesce((p.spec->>'mode'='block' AND (p.spec->'connection_limits'->>'enabled')::bool),false)
FROM policy_assignments a JOIN policies p ON p.id=a.policy_id
ORDER BY a.site_id,(coalesce(cardinality(a.source_cidrs),0)=0) DESC,a.priority,p.id`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	composed := map[int64]*suggestionPolicyEnforcement{}
	for rows.Next() {
		row, e := scanSuggestionPolicyRow(rows)
		if e != nil {
			return nil, e
		}
		cfg, ok := configs[row.site]
		if !ok {
			continue
		}
		if e = applySuggestionPolicyRow(cfg, catalog, row); e != nil {
			return nil, e
		}
		flags := composed[row.site]
		if flags == nil {
			flags = &suggestionPolicyEnforcement{}
			composed[row.site] = flags
		}
		flags.blockMode = flags.blockMode || row.blockMode
		flags.floodOn = flags.floodOn || row.floodOn
		flags.connectionOn = flags.connectionOn || row.connOn
	}
	return composed, rows.Err()
}

// scanSuggestionPolicyRow reads one assignment row.
func scanSuggestionPolicyRow(rows pgx.Rows) (suggestionPolicyRow, error) {
	var row suggestionPolicyRow
	e := rows.Scan(&row.site, &row.facts.ID, &row.facts.Revision, &row.spec, &row.applications, &row.blockMode, &row.floodOn, &row.connOn)
	return row, e
}

// applySuggestionPolicyRow adds one policy's allowlisted addresses to the
// application's exclusions and keeps the first row as the policy a prepared
// change edits.
func applySuggestionPolicyRow(cfg *suggestionSiteConfig, catalog addressCatalog, row suggestionPolicyRow) error {
	var parsed policySpec
	if e := json.Unmarshal(row.spec, &parsed); e != nil {
		return e
	}
	network, e := catalog.network(parsed.NetworkAccess)
	if e != nil {
		return e
	}
	cfg.exclusions = cfg.exclusions.addValues(network.AllowCIDRs)
	if cfg.policy != nil {
		return nil
	}
	facts := row.facts
	facts.Spec, facts.Applications = row.spec, row.applications
	facts.Name, facts.Mode, facts.FloodEnabled = parsed.Name, parsed.Mode, parsed.FloodEnabled
	facts.RequestsPerSecond, facts.Burst = parsed.RequestsPerSecond, parsed.Burst
	facts.SiteRequestsPerSecond, facts.SiteBurst = parsed.SiteRequestsPerSecond, parsed.SiteBurst
	facts.ConnectionLimits = parsed.ConnectionLimits
	cfg.policy = &facts
	return nil
}

// suggestionPolicyEnforcement is what the policies assigned to one application
// enforce together.
type suggestionPolicyEnforcement struct {
	blockMode, floodOn, connectionOn bool
}

// buildSuggestionSiteFacts turns loaded config, counts and examples into one
// application's facts, dropping addresses that are not eligible or are
// excluded from suggestions.
func buildSuggestionSiteFacts(in suggestionFactInput) suggestionSiteFacts {
	site := suggestionSiteFacts{
		SiteID: in.cfg.id, SiteName: in.cfg.name, BehindCloudflare: in.cfg.behindCloudflare,
		CloudflareConnected: in.cfg.cloudflareConnected,
		Blocked:             in.agg.blocked, BlockedPeers: in.agg.blockedPeers,
		ConnectionLimitExceeded: in.agg.connectionLimit, FloodCapacityExceeded: in.agg.floodCapacity,
		DirectVisits: in.agg.directVisits, Policy: in.cfg.policy, TopBlockKind: in.topBlock,
		WindowFirst: in.agg.firstAt, WindowLast: in.agg.lastAt,
		ProtectionMode: in.cfg.protection.Mode, ProtectionRequestsPerSecond: in.cfg.protection.RequestsPerSecond,
		ProtectionBurst: in.cfg.protection.Burst, ProtectionSiteRequestsPerSec: in.cfg.protection.SiteRequestsPerSecond,
		ProtectionSiteBurst: in.cfg.protection.SiteBurst, ProtectionSettings: in.cfg.protectionRaw,
		BlockedExample: in.blocked, DirectExample: in.direct,
	}
	for _, row := range in.peers {
		addr, e := netip.ParseAddr(row.address)
		if e != nil || !suggestionAddressEligible(addr) || in.cfg.exclusions.contains(addr) {
			continue
		}
		site.HeavyPeers++
		if len(site.Peers) < suggestionListedPeers {
			site.Peers = append(site.Peers, suggestionPeerFacts{Address: addr.Unmap().String(), Blocked: row.blocked, FirstSeen: row.first, LastSeen: row.last})
		}
	}
	return site
}

// upsertSuggestionCandidates opens or refreshes one row per candidate and
// returns the ids it touched. A cause an operator dismissed is left untouched:
// the upsert's predicate drops the update, so it never reopens.
func upsertSuggestionCandidates(ctx context.Context, tx pgx.Tx, candidates []suggestionCandidate) ([]int64, error) {
	ids := []int64{}
	for _, cand := range candidates {
		details, e := json.Marshal(cand.Details)
		if e != nil {
			return ids, e
		}
		evidence, e := json.Marshal(cand.Evidence)
		if e != nil {
			return ids, e
		}
		var id int64
		e = tx.QueryRow(ctx, `INSERT INTO suggestions(site_id,type,severity,state,cause,title,summary,action,details,evidence,first_seen,last_seen,opened_at,updated_at)
VALUES($1,$2,$3,'open',$4,$5,$6,$7,$8,$9,$10,$11,now(),now())
ON CONFLICT (type,site_id,cause) DO UPDATE SET
 severity=EXCLUDED.severity,title=EXCLUDED.title,summary=EXCLUDED.summary,action=EXCLUDED.action,
 details=EXCLUDED.details,evidence=EXCLUDED.evidence,
 first_seen=CASE WHEN suggestions.state='open' THEN LEAST(suggestions.first_seen,EXCLUDED.first_seen) ELSE EXCLUDED.first_seen END,
 last_seen=GREATEST(suggestions.last_seen,EXCLUDED.last_seen),
 opened_at=CASE WHEN suggestions.state='open' THEN suggestions.opened_at ELSE now() END,
 state='open',state_at=NULL,state_by='',state_reason='',updated_at=now()
WHERE suggestions.state<>'dismissed'
RETURNING id`, cand.SiteID, cand.Type, cand.Severity, cand.Cause, cand.Title, cand.Summary, cand.Action, details, evidence, cand.FirstSeen, cand.LastSeen).Scan(&id)
		if errors.Is(e, pgx.ErrNoRows) {
			continue
		}
		if e != nil {
			return ids, e
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// closeResolvedSuggestions closes every open suggestion the evaluation did
// not confirm whose last evidence is older than the close delay: the cause is
// gone. A person's decision is never overwritten: only open rows change.
func closeResolvedSuggestions(ctx context.Context, tx pgx.Tx, touched []int64, at time.Time) error {
	cutoff := at.Add(-suggestionCloseAfter)
	_, e := tx.Exec(ctx, `UPDATE suggestions SET state='done',state_at=$3,state_by='system',
 state_reason='The cause is gone: no matching traffic was recorded in the last 20 minutes.',updated_at=now()
WHERE state='open' AND last_seen<=$1 AND id<>ALL($2::bigint[])`, cutoff, touched, at)
	return e
}

// pruneSuggestionHistory bounds decided history: closed suggestions keep 30
// days and dismissed causes keep the newest 1000 rows so a dismissal keeps
// suppressing its cause.
func pruneSuggestionHistory(ctx context.Context, tx pgx.Tx) error {
	if _, e := tx.Exec(ctx, "DELETE FROM suggestions WHERE state='done' AND updated_at<now()-make_interval(days=>$1)", suggestionKeepDoneDays); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "DELETE FROM suggestions WHERE state='dismissed' AND id<(SELECT id FROM suggestions WHERE state='dismissed' ORDER BY id DESC OFFSET $1 LIMIT 1)", suggestionKeepDismissed)
	return e
}

// suggestionAlertMatches counts the suggestions opened in the window for the
// suggestion_opened alert trigger and names them in the alert details. The
// count is unbounded so a rule threshold above the detail list's ten names
// still fires; the details name the first ten. The existing alerts inbox and
// destinations carry them: suggestions add no notification system of their
// own (#920).
func suggestionAlertMatches(ctx context.Context, tx pgx.Tx, start, now time.Time, site int64) (int64, string, error) {
	var count int64
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM suggestions WHERE state='open' AND opened_at>$1 AND opened_at<=$2 AND ($3=0 OR site_id=$3)", start, now, site).Scan(&count); e != nil {
		return 0, "", e
	}
	if count == 0 {
		return 0, "", nil
	}
	rows, e := tx.Query(ctx, "SELECT id,site_id,title FROM suggestions WHERE state='open' AND opened_at>$1 AND opened_at<=$2 AND ($3=0 OR site_id=$3) ORDER BY id LIMIT 10", start, now, site)
	if e != nil {
		return 0, "", e
	}
	defer rows.Close()
	parts := []string{}
	for rows.Next() {
		var id, siteID int64
		var title string
		if e = rows.Scan(&id, &siteID, &title); e != nil {
			return 0, "", e
		}
		parts = append(parts, fmt.Sprintf("%s (#%d, application %d)", title, id, siteID))
	}
	return count, strings.Join(parts, "; "), rows.Err()
}
