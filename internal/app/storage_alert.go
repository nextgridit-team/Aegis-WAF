package app

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// storageAlertKind reports whether an alert kind tracks a storage condition
// with a cleared state instead of a repeat-after-cooldown volume trigger.
func storageAlertKind(kind string) bool {
	return kind == "storage_pressure" || kind == "storage_growth"
}

type storageEval struct {
	ruleID int64
	rule   alertRule
	now    time.Time
}

type storageAlertSignal struct {
	severity string
	raise    bool
	clear    bool
	count    int64
	details  string
}

// evaluateStorageAlert runs one storage alert rule from the newest shared
// sample. Storage conditions are deployment-wide, so every replica reaches
// the same decision; the rule row lock keeps one alert per threshold. An
// active alert stays active until usage falls below the threshold by the
// hysteresis margin, so a value hovering at the threshold does not flap.
func (a *App) evaluateStorageAlert(ctx context.Context, tx pgx.Tx, ev storageEval) error {
	status, err := loadStorageStatus(ctx, tx, a.cfg.DatabaseVolumePath)
	if err != nil {
		return err
	}
	switch ev.rule.Kind {
	case "storage_pressure":
		return a.evaluateStoragePressure(ctx, tx, ev, status)
	case "storage_growth":
		return a.evaluateStorageGrowth(ctx, tx, ev, status)
	default:
		return nil
	}
}

func (a *App) evaluateStoragePressure(ctx context.Context, tx pgx.Tx, ev storageEval, status storageStatus) error {
	if status.Volume != storageVolumeAvailable || status.UsedPercent == nil {
		// Without readable free space the percentage alert does not fire and
		// cannot observe a recovery; it keeps its current state.
		return nil
	}
	used := *status.UsedPercent
	levels := []struct {
		severity  string
		threshold float64
	}{
		{"warning", float64(ev.rule.Threshold)},
		{"critical", float64(ev.rule.CriticalThreshold)},
	}
	for _, level := range levels {
		signal := storageAlertSignal{
			severity: level.severity,
			raise:    used >= level.threshold,
			clear:    used <= storageClearThreshold(level.threshold),
			count:    int64(math.Round(used)),
			details:  storagePressureDetails(level.severity, level.threshold, status),
		}
		if err := a.syncStorageAlert(ctx, tx, ev, signal); err != nil {
			return err
		}
	}
	return nil
}

// storageClearThreshold is the usage percent below which a raised alert
// clears: the threshold minus a small hysteresis margin, half the threshold
// itself for very low thresholds so the margin can never exceed the threshold.
func storageClearThreshold(threshold float64) float64 {
	return math.Max(0, threshold-math.Min(storageClearMarginPercent, threshold/2))
}

func (a *App) evaluateStorageGrowth(ctx context.Context, tx pgx.Tx, ev storageEval, status storageStatus) error {
	threshold := float64(ev.rule.Threshold)
	signal := storageAlertSignal{severity: "warning", details: storageGrowthDetails(threshold, status)}
	switch {
	case status.ExpectedFullHours != nil:
		signal.count = int64(math.Ceil(*status.ExpectedFullHours))
		signal.raise = *status.ExpectedFullHours <= threshold
		signal.clear = *status.ExpectedFullHours >= threshold*storageGrowthClearFactor
	case status.GrowthBytesPerHour != nil && *status.GrowthBytesPerHour <= 0:
		signal.clear = true
	default:
		// Not enough samples for a forecast, or the volume is unreadable:
		// leave the active state unchanged.
		return nil
	}
	return a.syncStorageAlert(ctx, tx, ev, signal)
}

// syncStorageAlert raises the alert once on crossing (subject to the rule's
// cooldown since this severity's previous alert) and records its cleared time
// when the condition has stayed below the threshold by the margin.
func (a *App) syncStorageAlert(ctx context.Context, tx pgx.Tx, ev storageEval, signal storageAlertSignal) error {
	state, err := latestStorageAlert(ctx, tx, ev.ruleID, signal.severity)
	if err != nil {
		return err
	}
	if state.activeID != 0 {
		if !signal.clear {
			return nil
		}
		_, err = tx.Exec(ctx, "UPDATE alerts SET cleared_at=now() WHERE id=$1 AND cleared_at IS NULL", state.activeID)
		return err
	}
	if !signal.raise || state.coolingDown(ev.rule, ev.now) {
		return nil
	}
	event := alertEvent{RuleID: ev.ruleID, At: ev.now, Kind: ev.rule.Kind, Severity: signal.severity, SiteID: ev.rule.SiteID, Title: ev.rule.Name, Details: signal.details, Count: signal.count, WindowStart: ev.now, WindowEnd: ev.now}
	return raiseAlert(ctx, tx, ev.ruleID, ev.rule, event)
}

type storageAlertState struct {
	activeID int64
	lastAt   time.Time
	found    bool
}

func (s storageAlertState) coolingDown(rule alertRule, now time.Time) bool {
	if !s.found {
		return false
	}
	return now.Sub(s.lastAt) < time.Duration(rule.CooldownMinutes)*time.Minute
}

// latestStorageAlert reads the newest alert for one rule and severity: its
// active id when still uncleared, and its emission time for the cooldown.
func latestStorageAlert(ctx context.Context, tx pgx.Tx, ruleID int64, severity string) (storageAlertState, error) {
	var state storageAlertState
	var cleared *time.Time
	err := tx.QueryRow(ctx, "SELECT id,at,cleared_at FROM alerts WHERE (data->>'rule_id')::bigint=$1 AND (data->>'severity')=$2 ORDER BY id DESC LIMIT 1", ruleID, severity).Scan(&state.activeID, &state.lastAt, &cleared)
	if errors.Is(err, pgx.ErrNoRows) {
		return storageAlertState{}, nil
	}
	if err != nil {
		return storageAlertState{}, err
	}
	state.found = true
	if cleared != nil {
		state.activeID = 0
	}
	return state, nil
}
