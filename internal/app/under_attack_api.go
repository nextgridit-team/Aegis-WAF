package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

func underAttackAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/under-attack", a.wrap(true, a.listUnderAttack))
	m.HandleFunc("GET /api/sites/{id}/under-attack", a.wrap(true, a.getUnderAttack))
	m.HandleFunc("GET /api/sites/{id}/under-attack/preview", a.wrap(true, a.previewUnderAttack))
	m.HandleFunc("POST /api/sites/{id}/under-attack", a.wrap(true, a.startUnderAttack))
	m.HandleFunc("POST /api/sites/{id}/under-attack/extend", a.wrap(true, a.extendUnderAttack))
	m.HandleFunc("POST /api/sites/{id}/under-attack/end", a.wrap(true, a.endUnderAttack))
}

func init() { registerRoutes(underAttackAPI) }

func underAttackActiveFor(ctx context.Context, q underAttackQuerier, site int64) (*underAttackActive, error) {
	var active underAttackActive
	e := q.QueryRow(ctx, "SELECT id,site_id,started_by,reason,started_at,expires_at,GREATEST(0,EXTRACT(EPOCH FROM (expires_at-now()))::bigint) FROM site_under_attack WHERE site_id=$1 AND cancelled_at IS NULL AND ended_at IS NULL AND expires_at>now() ORDER BY id DESC LIMIT 1", site).Scan(&active.ID, &active.SiteID, &active.StartedBy, &active.Reason, &active.StartedAt, &active.ExpiresAt, &active.RemainingSeconds)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return &active, nil
}

func underAttackLastFor(ctx context.Context, q underAttackQuerier, site int64) (*underAttackEnded, error) {
	var last underAttackEnded
	var raw []byte
	e := q.QueryRow(ctx, "SELECT started_by,reason,started_at,expires_at,ended_at,ended_by,summary,CASE WHEN cancelled_at IS NOT NULL THEN 'ended' ELSE 'expired' END FROM site_under_attack WHERE site_id=$1 AND ended_at IS NOT NULL ORDER BY ended_at DESC,id DESC LIMIT 1", site).Scan(&last.StartedBy, &last.Reason, &last.StartedAt, &last.ExpiresAt, &last.EndedAt, &last.EndedBy, &raw, &last.Status)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(raw, &last.Summary); e != nil {
		return nil, e
	}
	return &last, nil
}

func underAttackViewFor(ctx context.Context, q underAttackQuerier, site int64, name, profile string) (underAttackView, error) {
	active, e := underAttackActiveFor(ctx, q, site)
	if e != nil {
		return underAttackView{}, e
	}
	last, e := underAttackLastFor(ctx, q, site)
	if e != nil {
		return underAttackView{}, e
	}
	return underAttackView{SiteID: site, SiteName: name, Active: active, Last: last, Limits: underAttackLimitsFor(profile == "api" || profile == "streaming")}, nil
}

func (a *App) getUnderAttack(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	name, profile, e := underAttackSite(r.Context(), a.db, id)
	if e != nil {
		return e
	}
	view, e := underAttackViewFor(r.Context(), a.db, id, name, profile)
	if e != nil {
		return e
	}
	respond(w, 200, view)
	return nil
}

// listUnderAttack answers the dashboard and live page state for every
// application in the caller's scope in one read, with one row per application.
func (a *App) listUnderAttack(w http.ResponseWriter, r *http.Request, i identity) error {
	ctx := r.Context()
	rows, e := a.db.Query(ctx, `SELECT s.id,s.name,s.traffic_profile,
		COALESCE(a.id,0),COALESCE(a.started_by,''),COALESCE(a.reason,''),COALESCE(a.started_at,'epoch'::timestamptz),COALESCE(a.expires_at,'epoch'::timestamptz),COALESCE(GREATEST(0,EXTRACT(EPOCH FROM (a.expires_at-now()))::bigint),0),
		COALESCE(l.started_by,''),COALESCE(l.reason,''),COALESCE(l.started_at,'epoch'::timestamptz),COALESCE(l.expires_at,'epoch'::timestamptz),COALESCE(l.ended_at,'epoch'::timestamptz),COALESCE(l.ended_by,''),COALESCE(l.summary,'{}'::jsonb),COALESCE(CASE WHEN l.cancelled_at IS NOT NULL THEN 'ended' ELSE 'expired' END,'')
		FROM sites s
		LEFT JOIN LATERAL (SELECT id,started_by,reason,started_at,expires_at FROM site_under_attack WHERE site_id=s.id AND cancelled_at IS NULL AND ended_at IS NULL AND expires_at>now() ORDER BY id DESC LIMIT 1) a ON true
		LEFT JOIN LATERAL (SELECT started_by,reason,started_at,expires_at,ended_at,ended_by,summary,cancelled_at FROM site_under_attack WHERE site_id=s.id AND ended_at IS NOT NULL ORDER BY ended_at DESC,id DESC LIMIT 1) l ON true
		WHERE ($1::bigint[] IS NULL OR s.id=ANY($1)) ORDER BY s.id`, i.ApplicationScope)
	if e != nil {
		return e
	}
	defer rows.Close()
	views := []underAttackView{}
	for rows.Next() {
		var id, activeID, activeRemaining int64
		var name, profile, activeBy, activeReason, lastBy, lastReason, endedBy, status string
		var activeStarted, activeExpires, lastStarted, lastExpires, lastEnded time.Time
		var raw []byte
		if e = rows.Scan(&id, &name, &profile, &activeID, &activeBy, &activeReason, &activeStarted, &activeExpires, &activeRemaining, &lastBy, &lastReason, &lastStarted, &lastExpires, &lastEnded, &endedBy, &raw, &status); e != nil {
			return e
		}
		view := underAttackView{SiteID: id, SiteName: name, Limits: underAttackLimitsFor(profile == "api" || profile == "streaming")}
		if activeID > 0 {
			view.Active = &underAttackActive{ID: activeID, SiteID: id, StartedBy: activeBy, Reason: activeReason, StartedAt: activeStarted, ExpiresAt: activeExpires, RemainingSeconds: activeRemaining}
		}
		if !lastEnded.IsZero() {
			last := underAttackEnded{StartedBy: lastBy, Reason: lastReason, StartedAt: lastStarted, ExpiresAt: lastExpires, EndedAt: lastEnded, EndedBy: endedBy, Status: status}
			if e = json.Unmarshal(raw, &last.Summary); e != nil {
				return e
			}
			view.Last = &last
		}
		views = append(views, view)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	respond(w, 200, views)
	return nil
}

func underAttackActiveRow(ctx context.Context, tx pgx.Tx, site int64) (underAttackActive, error) {
	var active underAttackActive
	e := tx.QueryRow(ctx, "SELECT id,site_id,started_by,reason,started_at,expires_at FROM site_under_attack WHERE site_id=$1 AND cancelled_at IS NULL AND ended_at IS NULL AND expires_at>now() ORDER BY id DESC LIMIT 1 FOR UPDATE", site).Scan(&active.ID, &active.SiteID, &active.StartedBy, &active.Reason, &active.StartedAt, &active.ExpiresAt)
	if errors.Is(e, pgx.ErrNoRows) {
		return underAttackActive{}, refusedAt(http.StatusConflict, "under attack is not on for this application", refusalProblem{Code: codeConflict, Field: "id", Received: site, Hint: "turn it on first, or list the application state to see whether it ended"})
	}
	return active, e
}

func (a *App) startUnderAttack(w http.ResponseWriter, r *http.Request, i identity) error {
	var in underAttackStartInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	if e := validateUnderAttackDuration(in.DurationSeconds); e != nil {
		return e
	}
	reason, e := normalizeUnderAttackReason(in.Reason)
	if e != nil {
		return e
	}
	in.Reason = reason
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var created underAttackActive
	var name, profile string
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		name, profile, created, err = insertUnderAttack(ctx, tx, id, i.Username, in)
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, underAttackView{SiteID: id, SiteName: name, Active: &created, Limits: underAttackLimitsFor(profile == "api" || profile == "streaming")})
	return nil
}

func insertUnderAttack(ctx context.Context, tx pgx.Tx, id int64, actor string, in underAttackStartInput) (string, string, underAttackActive, error) {
	var created underAttackActive
	name, profile, e := underAttackSite(ctx, tx, id)
	if e != nil {
		return "", "", created, e
	}
	var exists bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM site_under_attack WHERE site_id=$1 AND cancelled_at IS NULL AND ended_at IS NULL AND expires_at>now())", id).Scan(&exists); e != nil {
		return "", "", created, e
	}
	if exists {
		return "", "", created, refusedAt(http.StatusConflict, "under attack is already on for this application", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "extend or end the active switch instead of starting a second one"})
	}
	if e = tx.QueryRow(ctx, "INSERT INTO site_under_attack(site_id,started_by,reason,expires_at) VALUES($1,$2,$3,now()+make_interval(secs=>$4)) RETURNING id,site_id,started_by,reason,started_at,expires_at", id, actor, in.Reason, in.DurationSeconds).Scan(&created.ID, &created.SiteID, &created.StartedBy, &created.Reason, &created.StartedAt, &created.ExpiresAt); e != nil {
		return "", "", created, e
	}
	created.RemainingSeconds = int64(in.DurationSeconds)
	if e = audit(ctx, tx, actor, "site.under_attack.started", underAttackAuditResource(created.ID, id)); e != nil {
		return "", "", created, e
	}
	e = raiseUnderAttackAlert(ctx, tx, alertEvent{At: created.StartedAt, Kind: underAttackAlertStarted, Severity: "warning", SiteID: id, Title: "Under attack mode started: " + name, Details: fmt.Sprintf("Under attack mode is on for %s until %s. Started by %s. Reason: %s.", name, created.ExpiresAt.UTC().Format(time.RFC3339), actor, underAttackReasonText(in.Reason)), Count: 1, WindowStart: created.StartedAt, WindowEnd: created.ExpiresAt})
	return name, profile, created, e
}

// extendUnderAttack moves the end time forward to now plus the duration and
// never shortens an existing switch.
func (a *App) extendUnderAttack(w http.ResponseWriter, r *http.Request, i identity) error {
	var in underAttackExtendInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	if e := validateUnderAttackDuration(in.DurationSeconds); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var updated underAttackActive
	var name, profile string
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		name, profile, err = underAttackSite(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err = underAttackActiveRow(ctx, tx, id); err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, "UPDATE site_under_attack SET expires_at=GREATEST(expires_at,now()+make_interval(secs=>$2)) WHERE site_id=$1 AND cancelled_at IS NULL AND ended_at IS NULL AND expires_at>now() RETURNING id,site_id,started_by,reason,started_at,expires_at,GREATEST(0,EXTRACT(EPOCH FROM (expires_at-now()))::bigint)", id, in.DurationSeconds).Scan(&updated.ID, &updated.SiteID, &updated.StartedBy, &updated.Reason, &updated.StartedAt, &updated.ExpiresAt, &updated.RemainingSeconds); err != nil {
			return err
		}
		return audit(ctx, tx, i.Username, "site.under_attack.extended", underAttackAuditResource(updated.ID, id))
	})
	if e != nil {
		return e
	}
	respond(w, 200, underAttackView{SiteID: id, SiteName: name, Active: &updated, Limits: underAttackLimitsFor(profile == "api" || profile == "streaming")})
	return nil
}

// endUnderAttack ends the switch early, records what it stopped and raises the
// end alert in the same transaction.
func (a *App) endUnderAttack(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var view underAttackView
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		view, err = endUnderAttackTx(ctx, tx, id, i.Username)
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, view)
	return nil
}

func endUnderAttackTx(ctx context.Context, tx pgx.Tx, id int64, actor string) (underAttackView, error) {
	name, profile, e := underAttackSite(ctx, tx, id)
	if e != nil {
		return underAttackView{}, e
	}
	active, e := underAttackActiveRow(ctx, tx, id)
	if e != nil {
		return underAttackView{}, e
	}
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT now()").Scan(&now); e != nil {
		return underAttackView{}, e
	}
	summary, e := summarizeUnderAttack(ctx, tx, id, active.StartedAt, now)
	if e != nil {
		return underAttackView{}, e
	}
	if e = recordEndedUnderAttack(ctx, tx, underAttackEnding{Active: active, SiteName: name, Actor: actor, Summary: summary, Now: now}); e != nil {
		return underAttackView{}, e
	}
	return underAttackView{SiteID: id, SiteName: name, Last: &underAttackEnded{StartedBy: active.StartedBy, Reason: active.Reason, StartedAt: active.StartedAt, ExpiresAt: active.ExpiresAt, EndedAt: now, EndedBy: actor, Status: "ended", Summary: summary}, Limits: underAttackLimitsFor(profile == "api" || profile == "streaming")}, nil
}

type underAttackEnding struct {
	Active   underAttackActive
	SiteName string
	Actor    string
	Summary  underAttackSummary
	Now      time.Time
}

func recordEndedUnderAttack(ctx context.Context, tx pgx.Tx, ending underAttackEnding) error {
	raw, e := json.Marshal(ending.Summary)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE site_under_attack SET cancelled_at=now(),cancelled_by=$2,ended_at=now(),ended_by=$2,summary=$3 WHERE id=$1", ending.Active.ID, ending.Actor, raw); e != nil {
		return e
	}
	if e = audit(ctx, tx, ending.Actor, "site.under_attack.ended", underAttackAuditResource(ending.Active.ID, ending.Active.SiteID)); e != nil {
		return e
	}
	return raiseUnderAttackAlert(ctx, tx, alertEvent{At: ending.Now, Kind: underAttackAlertEnded, Severity: "info", SiteID: ending.Active.SiteID, Title: "Under attack mode ended: " + ending.SiteName, Details: fmt.Sprintf("Under attack mode was ended for %s by %s. %s", ending.SiteName, ending.Actor, underAttackSummaryText(ending.Summary)), Count: 1, WindowStart: ending.Active.StartedAt, WindowEnd: ending.Now})
}

// previewUnderAttack estimates from the last 15 minutes of recorded traffic
// how many visitors the switch would slow down and, for a website, how many
// the browser check would ask to verify.
func (a *App) previewUnderAttack(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	name, profile, e := underAttackSite(ctx, a.db, id)
	if e != nil {
		return e
	}
	preview, e := underAttackPreviewFor(ctx, a.db, id, name, profile == "api" || profile == "streaming")
	if e != nil {
		return e
	}
	respond(w, 200, preview)
	return nil
}

type underAttackTrafficRow struct {
	Peer   string
	Second int64
	Count  int
}

func underAttackPreviewFor(ctx context.Context, q underAttackQuerier, site int64, name string, machineEndpoint bool) (underAttackPreview, error) {
	out := underAttackPreview{SiteID: site, SiteName: name, WindowSeconds: underAttackPreviewWindowSeconds, BrowserCheck: !machineEndpoint}
	if e := q.QueryRow(ctx, "SELECT count(DISTINCT peer) FROM access_logs WHERE site_id=$1 AND at>now()-make_interval(secs=>$2)", site, underAttackPreviewWindowSeconds).Scan(&out.RecentVisitors); e != nil {
		return out, e
	}
	rows, e := q.Query(ctx, "SELECT peer,floor(extract(epoch FROM at))::bigint AS sec,count(*) FROM access_logs WHERE site_id=$1 AND at>now()-make_interval(secs=>$2) GROUP BY 1,2 ORDER BY 1,2 LIMIT $3", site, underAttackPreviewWindowSeconds, underAttackPreviewMaxRows+1)
	if e != nil {
		return out, e
	}
	traffic := make([]underAttackTrafficRow, 0, 256)
	for rows.Next() {
		var row underAttackTrafficRow
		if e = rows.Scan(&row.Peer, &row.Second, &row.Count); e != nil {
			rows.Close()
			return out, e
		}
		traffic = append(traffic, row)
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		return out, e
	}
	rows.Close()
	if len(traffic) > underAttackPreviewMaxRows {
		out.Truncated = true
		traffic = traffic[:underAttackPreviewMaxRows]
	}
	out.WouldSlowDown = countUnderAttackSlowed(traffic)
	if out.BrowserCheck {
		if e = q.QueryRow(ctx, "SELECT count(DISTINCT peer) FROM access_logs WHERE site_id=$1 AND at>now()-make_interval(secs=>$2) AND coalesce((bot->>'score')::int,0)>=$3", site, underAttackPreviewWindowSeconds, underAttackBotThreshold).Scan(&out.WouldCheck); e != nil {
			return out, e
		}
	}
	return out, nil
}

type underAttackBucket struct {
	tokens float64
	last   int64
}

// countUnderAttackSlowed replays the per-visitor token bucket over the
// aggregated one-second counts in order and returns how many visitors would
// have had at least one request above the lower limit.
func countUnderAttackSlowed(rows []underAttackTrafficRow) int {
	sorted := append([]underAttackTrafficRow(nil), rows...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Peer != sorted[j].Peer {
			return sorted[i].Peer < sorted[j].Peer
		}
		return sorted[i].Second < sorted[j].Second
	})
	slowed := map[string]bool{}
	buckets := map[string]*underAttackBucket{}
	for _, row := range sorted {
		b, ok := buckets[row.Peer]
		if !ok {
			b = &underAttackBucket{tokens: underAttackClientBurst, last: row.Second}
			buckets[row.Peer] = b
		}
		if elapsed := row.Second - b.last; elapsed > 0 {
			b.tokens = min(float64(underAttackClientBurst), b.tokens+float64(elapsed*underAttackClientRate))
			b.last = row.Second
		}
		if float64(row.Count) > b.tokens {
			slowed[row.Peer] = true
			b.tokens = 0
			continue
		}
		b.tokens -= float64(row.Count)
	}
	return len(slowed)
}
