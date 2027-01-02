package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// The per-application "Under attack" switch (#1427) is a temporary layer on top
// of the saved protection and policy settings. It never edits them: the request
// path composes the stricter of the saved value and these limits, and the
// switch ends at its stored end time even when the database is unreachable.
const (
	underAttackMinSeconds           = 60
	underAttackMaxSeconds           = 86400
	underAttackReasonMax            = 500
	underAttackClientRate           = 5
	underAttackClientBurst          = 30
	underAttackSiteRate             = 100
	underAttackSiteBurst            = 400
	underAttackBotThreshold         = 25
	underAttackPreviewWindowSeconds = 900
	underAttackPreviewMaxRows       = 50000
	underAttackSignalRate           = "under_attack_rate"
	underAttackSignalChallenge      = "under_attack_challenge"
	underAttackAlertStarted         = "under_attack_started"
	underAttackAlertEnded           = "under_attack_ended"
)

type underAttackStartInput struct {
	DurationSeconds int    `json:"duration_seconds"`
	Reason          string `json:"reason"`
}

type underAttackExtendInput struct {
	DurationSeconds int `json:"duration_seconds"`
}

type underAttackActive struct {
	ID               int64     `json:"id"`
	SiteID           int64     `json:"site_id"`
	StartedBy        string    `json:"started_by"`
	Reason           string    `json:"reason"`
	StartedAt        time.Time `json:"started_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	RemainingSeconds int64     `json:"remaining_seconds"`
}

type underAttackSummary struct {
	Stopped     int `json:"stopped"`
	RateLimited int `json:"rate_limited"`
	Challenged  int `json:"challenged"`
}

type underAttackEnded struct {
	StartedBy string             `json:"started_by"`
	Reason    string             `json:"reason"`
	StartedAt time.Time          `json:"started_at"`
	ExpiresAt time.Time          `json:"expires_at"`
	EndedAt   time.Time          `json:"ended_at"`
	EndedBy   string             `json:"ended_by,omitempty"`
	Status    string             `json:"status"`
	Summary   underAttackSummary `json:"summary"`
}

type underAttackLimits struct {
	ClientRequestsPerSecond      int  `json:"client_requests_per_second"`
	ClientBurst                  int  `json:"client_burst"`
	ApplicationRequestsPerSecond int  `json:"application_requests_per_second"`
	ApplicationBurst             int  `json:"application_burst"`
	BrowserCheckThreshold        int  `json:"browser_check_threshold"`
	BrowserCheck                 bool `json:"browser_check"`
}

type underAttackView struct {
	SiteID   int64              `json:"site_id"`
	SiteName string             `json:"site_name"`
	Active   *underAttackActive `json:"active,omitempty"`
	Last     *underAttackEnded  `json:"last,omitempty"`
	Limits   underAttackLimits  `json:"limits"`
}

type underAttackPreview struct {
	SiteID         int64  `json:"site_id"`
	SiteName       string `json:"site_name"`
	WindowSeconds  int    `json:"window_seconds"`
	RecentVisitors int    `json:"recent_visitors"`
	WouldSlowDown  int    `json:"would_slow_down"`
	WouldCheck     int    `json:"would_check"`
	BrowserCheck   bool   `json:"browser_check"`
	Truncated      bool   `json:"truncated,omitempty"`
}

// compiledUnderAttack is the request-path form loaded into the snapshot. Its
// end time is compared against the request clock so every replica stops
// applying it at the same instant without waiting for a refresh.
type compiledUnderAttack struct {
	ID        int64
	SiteID    int64
	ExpiresAt time.Time
}

func (u compiledUnderAttack) active(now time.Time) bool { return now.Before(u.ExpiresAt) }

// underAttackQuerier is the query surface shared by the database pool and a
// transaction for the read-only traffic summaries.
type underAttackQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func validateUnderAttackDuration(seconds int) error {
	if seconds < underAttackMinSeconds || seconds > underAttackMaxSeconds {
		return refused(fmt.Sprintf("duration_seconds must be between %d and %d", underAttackMinSeconds, underAttackMaxSeconds),
			refusalProblem{Code: codeOutOfRange, Field: "duration_seconds", Received: seconds, Limit: rangeLimit(underAttackMinSeconds, underAttackMaxSeconds), Hint: fmt.Sprintf("use duration_seconds between %d and %d", underAttackMinSeconds, underAttackMaxSeconds)})
	}
	return nil
}

func normalizeUnderAttackReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if len(reason) > underAttackReasonMax || containsNUL(reason) || !utf8.ValidString(reason) {
		return "", refused(fmt.Sprintf("reason must fit %d readable bytes", underAttackReasonMax),
			refusalProblem{Code: codeInvalidValue, Field: "reason", Limit: maxLimit(underAttackReasonMax, "bytes"), Hint: fmt.Sprintf("give a readable reason of at most %d bytes", underAttackReasonMax)})
	}
	return reason, nil
}

func underAttackLimitsFor(machineEndpoint bool) underAttackLimits {
	return underAttackLimits{
		ClientRequestsPerSecond:      underAttackClientRate,
		ClientBurst:                  underAttackClientBurst,
		ApplicationRequestsPerSecond: underAttackSiteRate,
		ApplicationBurst:             underAttackSiteBurst,
		BrowserCheckThreshold:        underAttackBotThreshold,
		BrowserCheck:                 !machineEndpoint,
	}
}

// loadUnderAttack compiles every active, unexpired switch into the snapshot.
func loadUnderAttack(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	s.underAttack = map[int64]compiledUnderAttack{}
	rows, e := tx.Query(ctx, "SELECT id,site_id,expires_at FROM site_under_attack WHERE cancelled_at IS NULL AND ended_at IS NULL AND expires_at>now() ORDER BY id")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var entry compiledUnderAttack
		if e = rows.Scan(&entry.ID, &entry.SiteID, &entry.ExpiresAt); e != nil {
			return e
		}
		s.underAttack[entry.SiteID] = entry
	}
	return rows.Err()
}

func underAttackAuditResource(id, site int64) string {
	return fmt.Sprintf("site:%d under_attack:%d", site, id)
}

// underAttackSite loads the application's name and traffic profile, refusing
// a missing application with the standard 404 refusal.
func underAttackSite(ctx context.Context, q underAttackQuerier, site int64) (string, string, error) {
	var name, profile string
	e := q.QueryRow(ctx, "SELECT name,traffic_profile FROM sites WHERE id=$1", site).Scan(&name, &profile)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", "", refusedAt(http.StatusNotFound, "application not found", refusalProblem{Code: codeNotFound, Field: "id", Received: site, Hint: "list applications to find a current application id"})
	}
	return name, profile, e
}

func underAttackSummaryText(summary underAttackSummary) string {
	return fmt.Sprintf("It stopped %d requests: %d above the lower request limit and %d at the browser check.", summary.Stopped, summary.RateLimited, summary.Challenged)
}

func underAttackReasonText(reason string) string {
	if reason == "" {
		return "no reason given"
	}
	return reason
}

// summarizeUnderAttack counts what the switch stopped from the recorded access
// logs between its start and end. The signals are written only by the
// under-attack layer, so the totals do not depend on any saved setting.
func summarizeUnderAttack(ctx context.Context, q underAttackQuerier, site int64, from, to time.Time) (underAttackSummary, error) {
	var summary underAttackSummary
	e := q.QueryRow(ctx, `SELECT count(*) FILTER (WHERE signals @> '["under_attack_rate"]'::jsonb),count(*) FILTER (WHERE signals @> '["under_attack_challenge"]'::jsonb) FROM access_logs WHERE site_id=$1 AND at>=$2 AND at<$3`, site, from, to).Scan(&summary.RateLimited, &summary.Challenged)
	if e != nil {
		return summary, e
	}
	summary.Stopped = summary.RateLimited + summary.Challenged
	return summary, nil
}

func raiseUnderAttackAlert(ctx context.Context, tx pgx.Tx, event alertEvent) error {
	data, e := json.Marshal(event)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "INSERT INTO alerts(data) VALUES($1)", data)
	return e
}

func init() { registerSnapshotSection(85, "under attack", appSnapshotSection(loadUnderAttack)) }
