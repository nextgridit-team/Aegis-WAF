package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
)

// Database storage pressure sampling and status.
//
// The database size is always observable through SQL; free space is only
// observable when the operator names a folder on the database volume
// (DATABASE_VOLUME_PATH), so a remote database leaves it unavailable. Samples
// live in one shared, bounded table: replicas coordinate through an advisory
// lock and a one-minute cooldown, so every replica reads the same history and
// together they raise one alert, not one each.

const (
	storageSampleInterval         = time.Minute
	storageSampleRetention        = 24 * time.Hour
	storageSampleLimit            = 1440
	storageForecastWindow         = time.Hour
	storageMinGrowthSpan          = 5 * time.Minute
	storageDefaultWarningPercent  = 80
	storageDefaultCriticalPercent = 90
	storageClearMarginPercent     = 5.0
	storageGrowthClearFactor      = 1.25
	storageSampleLock             = 700072
)

const (
	storageVolumeAvailable   = "available"
	storageVolumeUnavailable = "unavailable"
	storageStateCritical     = "critical"
	storageStateWarning      = "warning"
	storageStateOK           = "ok"
)

// storageStatus is the storage section of GET /api/status and the source of
// the Prometheus storage gauges. A nil pointer means the value is not
// observable and the corresponding JSON field and metric are absent.
type storageStatus struct {
	DatabaseBytes      int64      `json:"database_bytes"`
	Volume             string     `json:"volume"`
	VolumeTotalBytes   *int64     `json:"volume_total_bytes,omitempty"`
	VolumeFreeBytes    *int64     `json:"volume_free_bytes,omitempty"`
	UsedPercent        *float64   `json:"used_percent,omitempty"`
	State              string     `json:"state"`
	GrowthBytesPerHour *float64   `json:"growth_bytes_per_hour,omitempty"`
	ExpectedFullHours  *float64   `json:"expected_full_hours,omitempty"`
	SampledAt          *time.Time `json:"sampled_at,omitempty"`
}

type storageSample struct {
	At               time.Time
	DatabaseBytes    int64
	VolumeTotalBytes *int64
	VolumeFreeBytes  *int64
}

// storageQuerier is the pool/tx surface the storage reads need so alert
// evaluation can read the newest sample inside its rule transaction.
type storageQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// storageStatus answers the storage section for the authenticated status
// endpoint with a bounded read deadline.
func (a *App) storageStatus(ctx context.Context) (storageStatus, error) {
	work, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return loadStorageStatus(work, a.db, a.cfg.DatabaseVolumePath)
}

// storageStatusForEndpoint answers the storage section without letting a
// failed or slow storage read fail the rest of the status payload. It falls
// back to the worker's last in-memory snapshot and, before any snapshot
// exists, reports the state unavailable. The error is logged, never dropped.
func (a *App) storageStatusForEndpoint(ctx context.Context) storageStatus {
	status, err := a.storageStatus(ctx)
	if err == nil {
		return status
	}
	slog.Warn("storage status read failed; serving last snapshot", "error", truncateUTF8(err.Error(), 180))
	if cached := a.storageSnapshot.Load(); cached != nil {
		return *cached
	}
	return storageStatus{Volume: storageVolumeUnavailable, State: storageVolumeUnavailable}
}

// loadStorageStatus reads the newest shared sample and derives growth and
// state. With no sample yet it falls back to a live one-shot reading so the
// database size is reported from the first request.
func loadStorageStatus(ctx context.Context, q storageQuerier, volumePath string) (storageStatus, error) {
	status, found, err := latestStorageStatus(ctx, q)
	if err != nil {
		return storageStatus{}, err
	}
	if !found {
		status, err = liveStorageStatus(ctx, q, volumePath)
		if err != nil {
			return storageStatus{}, err
		}
	} else if err = fillStorageGrowth(ctx, q, &status); err != nil {
		return storageStatus{}, err
	}
	warning, critical, err := storagePressureThresholds(ctx, q)
	if err != nil {
		return storageStatus{}, err
	}
	status.State = storageState(status.Volume, status.UsedPercent, warning, critical)
	return status, nil
}

// latestStorageStatus converts the newest stored sample. A sample recorded
// without a readable volume leaves the volume unavailable while keeping the
// database size.
func latestStorageStatus(ctx context.Context, q storageQuerier) (storageStatus, bool, error) {
	var s storageSample
	err := q.QueryRow(ctx, "SELECT at,database_bytes,volume_total_bytes,volume_free_bytes FROM storage_samples ORDER BY at DESC,id DESC LIMIT 1").
		Scan(&s.At, &s.DatabaseBytes, &s.VolumeTotalBytes, &s.VolumeFreeBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return storageStatus{}, false, nil
	}
	if err != nil {
		return storageStatus{}, false, err
	}
	return sampleStatus(s), true, nil
}

func sampleStatus(s storageSample) storageStatus {
	out := storageStatus{DatabaseBytes: s.DatabaseBytes, Volume: storageVolumeUnavailable, State: storageVolumeUnavailable, SampledAt: &s.At}
	if s.VolumeTotalBytes == nil || s.VolumeFreeBytes == nil || *s.VolumeTotalBytes <= 0 {
		return out
	}
	used := storageUsedPercent(*s.VolumeTotalBytes, *s.VolumeFreeBytes)
	out.Volume = storageVolumeAvailable
	out.VolumeTotalBytes = s.VolumeTotalBytes
	out.VolumeFreeBytes = s.VolumeFreeBytes
	out.UsedPercent = &used
	return out
}

// liveStorageStatus reads the database size and volume space directly when no
// shared sample exists yet.
func liveStorageStatus(ctx context.Context, q storageQuerier, volumePath string) (storageStatus, error) {
	var size int64
	if err := q.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&size); err != nil {
		return storageStatus{}, err
	}
	now := time.Now().UTC()
	s := storageSample{At: now, DatabaseBytes: size}
	if total, free, ok := readVolumeSpace(volumePath); ok {
		s.VolumeTotalBytes, s.VolumeFreeBytes = &total, &free
	}
	return sampleStatus(s), nil
}

// fillStorageGrowth computes the database growth rate over the forecast
// window and, when free space is observable and data is growing, the hours
// until the volume would be full.
func fillStorageGrowth(ctx context.Context, q storageQuerier, status *storageStatus) error {
	var firstAt, lastAt time.Time
	var firstBytes, lastBytes int64
	err := q.QueryRow(ctx, `SELECT f.at,f.database_bytes,l.at,l.database_bytes
FROM (SELECT at,database_bytes FROM storage_samples WHERE at>=now()-make_interval(secs=>$1) ORDER BY at ASC,id ASC LIMIT 1) f,
     (SELECT at,database_bytes FROM storage_samples WHERE at>=now()-make_interval(secs=>$1) ORDER BY at DESC,id DESC LIMIT 1) l`, storageForecastWindow.Seconds()).
		Scan(&firstAt, &firstBytes, &lastAt, &lastBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	span := lastAt.Sub(firstAt)
	if span < storageMinGrowthSpan {
		return nil
	}
	rate := float64(lastBytes-firstBytes) / span.Hours()
	status.GrowthBytesPerHour = &rate
	if rate > 0 && status.VolumeFreeBytes != nil {
		hours := float64(*status.VolumeFreeBytes) / rate
		status.ExpectedFullHours = &hours
	}
	return nil
}

// storagePressureThresholds resolves the thresholds the posture state uses:
// the tightest enabled storage_pressure rule thresholds, or the documented
// defaults (warning 80%, critical 90%) when no such rule is enabled.
func storagePressureThresholds(ctx context.Context, q storageQuerier) (int, int, error) {
	rows, err := q.Query(ctx, "SELECT spec FROM alert_rules WHERE spec->>'kind'='storage_pressure' AND coalesce((spec->>'enabled')::boolean,false) ORDER BY id")
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	warning, critical, err := scanStorageThresholds(rows)
	if err != nil {
		return 0, 0, err
	}
	warning, critical = resolveStorageThresholds(warning, critical)
	return warning, critical, nil
}

func scanStorageThresholds(rows pgx.Rows) (int, int, error) {
	warning, critical := 0, 0
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return 0, 0, err
		}
		var rule alertRule
		if err := json.Unmarshal(raw, &rule); err != nil {
			return 0, 0, err
		}
		warning = lowerStorageThreshold(warning, rule.Threshold)
		critical = lowerStorageThreshold(critical, rule.CriticalThreshold)
	}
	return warning, critical, rows.Err()
}

func lowerStorageThreshold(current, candidate int) int {
	if candidate <= 0 {
		return current
	}
	if current == 0 || candidate < current {
		return candidate
	}
	return current
}

func resolveStorageThresholds(warning, critical int) (int, int) {
	if warning == 0 || critical <= warning {
		return storageDefaultWarningPercent, storageDefaultCriticalPercent
	}
	return warning, critical
}

func storageState(volume string, used *float64, warning, critical int) string {
	if volume != storageVolumeAvailable || used == nil {
		return storageVolumeUnavailable
	}
	switch {
	case *used >= float64(critical):
		return storageStateCritical
	case *used >= float64(warning):
		return storageStateWarning
	default:
		return storageStateOK
	}
}

func storageUsedPercent(total, free int64) float64 {
	if total <= 0 {
		return 0
	}
	free = max(0, min(free, total))
	return float64(total-free) / float64(total) * 100
}

// readVolumeSpace returns the total and available bytes of the filesystem
// holding path, matching what df reports. An unset path, a missing folder or
// an unreadable filesystem leaves the volume unavailable.
func readVolumeSpace(path string) (int64, int64, bool) {
	if path == "" {
		return 0, 0, false
	}
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil || st.Bsize <= 0 {
		return 0, 0, false
	}
	total := storageBlocksBytes(st.Blocks, st.Bsize)
	free := storageBlocksBytes(st.Bavail, st.Bsize)
	if total <= 0 {
		return 0, 0, false
	}
	return total, free, true
}

func storageBlocksBytes(blocks uint64, sizeBytes int64) int64 {
	if blocks == 0 || sizeBytes <= 0 {
		return 0
	}
	size := uint64(sizeBytes) //nolint:gosec // G115: the sizeBytes <= 0 guard above proves the value positive
	if blocks > uint64(math.MaxInt64)/size {
		return math.MaxInt64
	}
	return int64(blocks * size) //nolint:gosec // G115: the overflow guard above bounds the product to int64
}

// sampleStorage records one shared sample when the interval has passed and
// refreshes this replica's metric snapshot. Failures are counted and warned
// once per episode so gauges holding a stale value stay distinguishable.
func (a *App) sampleStorage(ctx context.Context) {
	work, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err := a.collectStorageSample(work)
	if err == nil {
		err = a.refreshStorageSnapshot(work)
	}
	if err != nil {
		a.storageSampleFailures.Add(1)
		if !a.storageSampleFailing.Swap(true) {
			slog.Warn("storage sample unavailable; gauges hold their last value", "error", truncateUTF8(err.Error(), 180))
		}
		return
	}
	a.storageSampleFailing.Store(false)
}

// collectStorageSample writes at most one sample per interval across all
// replicas and prunes old rows so the table stays bounded.
func (a *App) collectStorageSample(ctx context.Context) error {
	tx, err := a.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackStorage(ctx, tx)
	var locked bool
	if err = tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1, hashtext(current_schema()))", storageSampleLock).Scan(&locked); err != nil || !locked {
		return err
	}
	var due bool
	if err = tx.QueryRow(ctx, "SELECT coalesce(max(at)<=now()-make_interval(secs=>$1),true) FROM storage_samples", storageSampleInterval.Seconds()).Scan(&due); err != nil {
		return err
	}
	if !due {
		return tx.Commit(ctx)
	}
	var size int64
	if err = tx.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&size); err != nil {
		return err
	}
	total, free := a.volumeSpace()
	if _, err = tx.Exec(ctx, "INSERT INTO storage_samples(database_bytes,volume_total_bytes,volume_free_bytes) VALUES($1,$2,$3)", size, total, free); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM storage_samples WHERE at<now()-make_interval(secs=>$1) OR id IN (SELECT id FROM storage_samples ORDER BY at DESC,id DESC OFFSET $2)", storageSampleRetention.Seconds(), storageSampleLimit); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (a *App) volumeSpace() (*int64, *int64) {
	if total, free, ok := readVolumeSpace(a.cfg.DatabaseVolumePath); ok {
		return &total, &free
	}
	return nil, nil
}

func (a *App) refreshStorageSnapshot(ctx context.Context) error {
	status, err := loadStorageStatus(ctx, a.db, a.cfg.DatabaseVolumePath)
	if err != nil {
		return err
	}
	a.storageSnapshot.Store(&status)
	return nil
}

// rollbackStorage releases the sampling transaction; a rollback after a
// successful commit reports ErrTxClosed, which is the expected result.
func rollbackStorage(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.Warn("storage sample rollback failed", "error", truncateUTF8(e.Error(), 180))
	}
}

// storageHumanBytes renders a byte count for alert details.
func storageHumanBytes(n int64) string {
	value := float64(max(0, n))
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	unit := 0
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", int64(value))
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}

func storagePressureDetails(severity string, threshold float64, status storageStatus) string {
	used := 0.0
	if status.UsedPercent != nil {
		used = *status.UsedPercent
	}
	parts := []string{fmt.Sprintf("database volume %.1f%% in use (%s threshold %.0f%%)", used, severity, threshold)}
	if status.VolumeFreeBytes != nil && status.VolumeTotalBytes != nil {
		parts = append(parts, fmt.Sprintf("%s free of %s", storageHumanBytes(*status.VolumeFreeBytes), storageHumanBytes(*status.VolumeTotalBytes)))
	}
	if status.ExpectedFullHours != nil {
		parts = append(parts, fmt.Sprintf("projected full in %.1f hours", *status.ExpectedFullHours))
	}
	return strings.Join(parts, "; ")
}

func storageGrowthDetails(threshold float64, status storageStatus) string {
	parts := []string{fmt.Sprintf("database growth projects the volume full within %.0f hours", threshold)}
	if status.GrowthBytesPerHour != nil {
		parts = append(parts, fmt.Sprintf("growing %s per hour", storageHumanBytes(int64(*status.GrowthBytesPerHour))))
	}
	if status.ExpectedFullHours != nil {
		parts = append(parts, fmt.Sprintf("projected full in %.1f hours", *status.ExpectedFullHours))
	}
	return strings.Join(parts, "; ")
}
