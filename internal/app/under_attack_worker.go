package app

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type expiredUnderAttack struct {
	ID        int64
	SiteID    int64
	SiteName  string
	StartedBy string
	Reason    string
	StartedAt time.Time
	ExpiresAt time.Time
}

// expireUnderAttack records the end of every switch whose end time has passed:
// it computes what the switch stopped, stores the summary, writes the activity
// and alert entries and bumps config_version so snapshots drop the overlay.
// The UPDATE predicate makes the sweep idempotent across replicas.
func (a *App) expireUnderAttack(ctx context.Context) (int, error) {
	due, e := underAttackExpiryDue(ctx, a.db)
	if e != nil || !due {
		return 0, e
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return 0, e
	}
	defer rollbackTx(ctx, tx, "under attack expiry")
	count, e := finishUnderAttackExpiry(ctx, tx)
	if e != nil {
		return 0, e
	}
	if e = tx.Commit(ctx); e != nil {
		return 0, e
	}
	return count, nil
}

func finishUnderAttackExpiry(ctx context.Context, tx pgx.Tx) (int, error) {
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return 0, e
	}
	expired, e := collectExpiredUnderAttack(ctx, tx)
	if e != nil || len(expired) == 0 {
		return 0, e
	}
	for _, item := range expired {
		if e = recordExpiredUnderAttack(ctx, tx, item); e != nil {
			return 0, e
		}
	}
	if _, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return 0, e
	}
	return len(expired), nil
}

func underAttackExpiryDue(ctx context.Context, q underAttackQuerier) (bool, error) {
	var due bool
	e := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM site_under_attack WHERE cancelled_at IS NULL AND ended_at IS NULL AND expires_at<=now())").Scan(&due)
	return due, e
}

func collectExpiredUnderAttack(ctx context.Context, tx pgx.Tx) ([]expiredUnderAttack, error) {
	rows, e := tx.Query(ctx, `UPDATE site_under_attack u SET ended_at=u.expires_at,ended_by=''
		FROM sites s WHERE s.id=u.site_id AND u.cancelled_at IS NULL AND u.ended_at IS NULL AND u.expires_at<=now()
		RETURNING u.id,u.site_id,s.name,u.started_by,u.reason,u.started_at,u.expires_at`)
	if e != nil {
		return nil, e
	}
	items := []expiredUnderAttack{}
	for rows.Next() {
		var item expiredUnderAttack
		if e = rows.Scan(&item.ID, &item.SiteID, &item.SiteName, &item.StartedBy, &item.Reason, &item.StartedAt, &item.ExpiresAt); e != nil {
			rows.Close()
			return nil, e
		}
		items = append(items, item)
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		return nil, e
	}
	rows.Close()
	return items, nil
}

func recordExpiredUnderAttack(ctx context.Context, tx pgx.Tx, item expiredUnderAttack) error {
	summary, e := summarizeUnderAttack(ctx, tx, item.SiteID, item.StartedAt, item.ExpiresAt)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(summary)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE site_under_attack SET summary=$2 WHERE id=$1", item.ID, raw); e != nil {
		return e
	}
	if e = audit(ctx, tx, "system", "site.under_attack.expired", underAttackAuditResource(item.ID, item.SiteID)); e != nil {
		return e
	}
	return raiseUnderAttackAlert(ctx, tx, alertEvent{
		At:          item.ExpiresAt,
		Kind:        underAttackAlertEnded,
		Severity:    "info",
		SiteID:      item.SiteID,
		Title:       "Under attack mode ended: " + item.SiteName,
		Details:     fmt.Sprintf("Under attack mode ended by itself at its end time for %s. It was started by %s with reason: %s. %s", item.SiteName, item.StartedBy, underAttackReasonText(item.Reason), underAttackSummaryText(summary)),
		Count:       1,
		WindowStart: item.StartedAt,
		WindowEnd:   item.ExpiresAt,
	})
}
