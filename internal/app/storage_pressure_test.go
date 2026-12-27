package app

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The storage triggers carry their own threshold units and defaults: percent
// of the disk in use (1-99, warning 80 and critical 90 when omitted) and hours
// to fill for the growth forecast. Every out-of-range or mis-scoped rule is
// refused, and a typo names the accepted kinds.
func TestStorageAlertKindValidation(t *testing.T) {
	rule := alertRule{Name: "Database volume", Enabled: true, Kind: "storage_pressure", WindowMinutes: 5, CooldownMinutes: 10}
	if e := normalizeAlertRule(&rule); e != nil {
		t.Fatal("storage_pressure rule rejected:", e)
	}
	if rule.Threshold != 80 || rule.CriticalThreshold != 90 {
		t.Fatalf("defaults not applied: threshold=%d critical=%d", rule.Threshold, rule.CriticalThreshold)
	}
	for _, bad := range []alertRule{
		{Name: "x", Kind: "storage_pressure", Threshold: 100, CriticalThreshold: 99, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "storage_pressure", Threshold: 60, CriticalThreshold: 100, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "storage_pressure", Threshold: 90, CriticalThreshold: 90, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "storage_pressure", Threshold: 70, CriticalThreshold: 60, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "storage_pressure", Threshold: 70, CriticalThreshold: 80, SiteID: 4, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "storage_growth", Threshold: 0, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "storage_growth", Threshold: 9000, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "storage_growth", Threshold: 24, CriticalThreshold: 90, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "storage_growth", Threshold: 24, SiteID: 1, WindowMinutes: 5, CooldownMinutes: 10},
		{Name: "x", Kind: "blocked_volume", Threshold: 10, CriticalThreshold: 90, WindowMinutes: 5, CooldownMinutes: 10},
	} {
		candidate := bad
		if e := normalizeAlertRule(&candidate); e == nil {
			t.Fatalf("invalid storage rule accepted: %+v", bad)
		}
	}
	typo := alertRule{Name: "x", Kind: "storage_presure", Threshold: 80, WindowMinutes: 5, CooldownMinutes: 10}
	e := normalizeAlertRule(&typo)
	if e == nil || !strings.Contains(e.Error(), "storage_pressure") {
		t.Fatal("typo kind not named in rejection:", e)
	}
	growth := alertRule{Name: "Fill forecast", Enabled: true, Kind: "storage_growth", Threshold: 24, WindowMinutes: 5, CooldownMinutes: 10}
	if e := normalizeAlertRule(&growth); e != nil {
		t.Fatal("storage_growth rule rejected:", e)
	}
}

func storageTestManagement(t *testing.T, a *App, cfg Config) testAPI {
	t.Helper()
	management := httptest.NewServer(a.Management())
	t.Cleanup(management.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "storage pressure password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "storage pressure password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	return api
}

func (a *App) addStorageSample(t *testing.T, at time.Time, databaseBytes int64, total, free *int64) int64 {
	t.Helper()
	var id int64
	if e := a.db.QueryRow(context.Background(), "INSERT INTO storage_samples(at,database_bytes,volume_total_bytes,volume_free_bytes) VALUES($1,$2,$3,$4) RETURNING id", at, databaseBytes, total, free).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}

func armAlertRules(t *testing.T, a *App) {
	t.Helper()
	if _, e := a.db.Exec(context.Background(), "UPDATE alert_rules SET next_eval=now()"); e != nil {
		t.Fatal(e)
	}
}

func readAlerts(t *testing.T, api testAPI) []alertEvent {
	t.Helper()
	var alerts []alertEvent
	if e := json.Unmarshal(api.call("GET", "/api/alerts", nil, 200), &alerts); e != nil {
		t.Fatal(e)
	}
	return alerts
}

func metricGauge(t *testing.T, p *gatewayTelemetry, name string) (float64, bool) {
	t.Helper()
	families, e := p.registry.Gather()
	if e != nil {
		t.Fatal(e)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.Metric {
			return metric.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

// Driving the sampled usage past the warning and critical thresholds raises
// one alert per threshold, never a second while the alert is active, keeps it
// through the hysteresis margin, records a cleared time below the margin, and
// raises again after the cooldown on a new crossing.
func TestStoragePressureAlertLifecycle(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	api := storageTestManagement(t, a, cfg)
	ruleID := mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Database volume", Enabled: true, Kind: "storage_pressure", WindowMinutes: 5, CooldownMinutes: 1}, 200))
	var rules []alertRule
	if e := json.Unmarshal(api.call("GET", "/api/alert-rules", nil, 200), &rules); e != nil {
		t.Fatal(e)
	}
	// A new installation also carries the cautious default blocked-volume rule,
	// so look up this rule by id instead of expecting it to be the only one.
	stored := false
	for _, rule := range rules {
		if rule.ID != ruleID {
			continue
		}
		stored = true
		if rule.Threshold != 80 || rule.CriticalThreshold != 90 {
			t.Fatalf("stored defaults wrong: %+v", rule)
		}
	}
	if !stored {
		t.Fatalf("created storage rule %d missing: %+v", ruleID, rules)
	}
	api.call("POST", "/api/alert-rules", map[string]any{"name": "Too high", "enabled": true, "kind": "storage_pressure", "threshold": 100, "critical_threshold": 99, "window_minutes": 5, "cooldown_minutes": 10}, 400)
	total := int64(1000)
	freeAt := func(used int64) *int64 {
		f := total - used*total/100
		return &f
	}
	now := time.Now()
	a.addStorageSample(t, now, 100, &total, freeAt(70))
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if alerts := readAlerts(t, api); len(alerts) != 0 {
		t.Fatalf("below threshold raised alerts: %+v", alerts)
	}
	a.addStorageSample(t, now.Add(time.Second), 100, &total, freeAt(85))
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	alerts := readAlerts(t, api)
	if len(alerts) != 1 || alerts[0].Severity != "warning" || alerts[0].Kind != "storage_pressure" || alerts[0].ClearedAt != nil || alerts[0].Count != 85 {
		t.Fatalf("warning alert wrong: %+v", alerts)
	}
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if again := readAlerts(t, api); len(again) != 1 {
		t.Fatalf("warning alert re-raised while active: %+v", again)
	}
	a.addStorageSample(t, now.Add(2*time.Second), 100, &total, freeAt(93))
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	alerts = readAlerts(t, api)
	if len(alerts) != 2 {
		t.Fatalf("critical crossing did not add one alert: %+v", alerts)
	}
	// 77% is below the warning threshold but inside the 5-point margin, so the
	// warning alert stays active while the critical alert (clear below 85) clears.
	a.addStorageSample(t, now.Add(3*time.Second), 100, &total, freeAt(77))
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	for _, alert := range readAlerts(t, api) {
		switch alert.Severity {
		case "warning":
			if alert.ClearedAt != nil {
				t.Fatalf("warning alert cleared inside the hysteresis margin: %+v", alert)
			}
		case "critical":
			if alert.ClearedAt == nil {
				t.Fatalf("critical alert stayed active well below its margin: %+v", alert)
			}
		default:
			t.Fatalf("unexpected severity: %+v", alert)
		}
	}
	a.addStorageSample(t, now.Add(4*time.Second), 100, &total, freeAt(70))
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	cleared := map[string]bool{}
	for _, alert := range readAlerts(t, api) {
		if alert.ClearedAt == nil {
			t.Fatalf("alert not cleared after recovery: %+v", alert)
		}
		cleared[alert.Severity] = true
	}
	if !cleared["warning"] || !cleared["critical"] {
		t.Fatalf("cleared state missing by severity: %+v", cleared)
	}
	if _, e := a.db.Exec(ctx, "UPDATE alerts SET at=now()-interval '10 minutes'"); e != nil {
		t.Fatal(e)
	}
	a.addStorageSample(t, now.Add(5*time.Second), 100, &total, freeAt(86))
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if alerts = readAlerts(t, api); len(alerts) != 3 {
		t.Fatalf("crossing after a cleared alert did not raise again: %+v", alerts)
	}
}

// Without a readable volume the percentage alert does not fire, the status
// says unavailable, the database size is still reported and the free-space
// gauges are absent instead of zero.
func TestStorageVolumeUnavailableStatusAndMetrics(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	api := storageTestManagement(t, a, cfg)
	mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Database volume", Enabled: true, Kind: "storage_pressure", WindowMinutes: 5, CooldownMinutes: 10}, 200))
	size := int64(4026531840)
	a.addStorageSample(t, time.Now(), size, nil, nil)
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if alerts := readAlerts(t, api); len(alerts) != 0 {
		t.Fatalf("percentage alert fired without readable free space: %+v", alerts)
	}
	var status struct {
		Storage storageStatus `json:"storage"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/status", nil, 200), &status); e != nil {
		t.Fatal(e)
	}
	if status.Storage.DatabaseBytes != size || status.Storage.Volume != "unavailable" || status.Storage.State != "unavailable" || status.Storage.UsedPercent != nil || status.Storage.VolumeFreeBytes != nil {
		t.Fatalf("unavailable storage status wrong: %+v", status.Storage)
	}
	if e := a.refreshStorageSnapshot(ctx); e != nil {
		t.Fatal(e)
	}
	if value, ok := metricGauge(t, a.prom, "aegis_database_size_bytes"); !ok || value != float64(size) {
		t.Fatalf("database size gauge = %v found=%v", value, ok)
	}
	for _, name := range []string{"aegis_database_volume_total_bytes", "aegis_database_volume_free_bytes", "aegis_database_volume_used_percent"} {
		if _, ok := metricGauge(t, a.prom, name); ok {
			t.Fatalf("volume gauge %s present while free space is unavailable", name)
		}
	}
}

// With a readable volume the status and gauges report the size, used percent
// and the growth forecast from the same shared samples; the state follows the
// tightest enabled storage_pressure thresholds.
func TestStorageStatusMetricsAndGrowth(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	api := storageTestManagement(t, a, cfg)
	total := int64(10 << 30)
	start := time.Now().Add(-20 * time.Minute)
	a.addStorageSample(t, start, 1<<30, &total, ptrInt64(6<<30))
	a.addStorageSample(t, time.Now(), 2<<30, &total, ptrInt64(4<<30))
	var status struct {
		Storage storageStatus `json:"storage"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/status", nil, 200), &status); e != nil {
		t.Fatal(e)
	}
	got := status.Storage
	if got.DatabaseBytes != 2<<30 || got.Volume != "available" || got.State != "ok" {
		t.Fatalf("storage status wrong: %+v", got)
	}
	if got.UsedPercent == nil || math.Abs(*got.UsedPercent-60) > 0.01 {
		t.Fatalf("used percent not 60: %+v", got.UsedPercent)
	}
	if got.GrowthBytesPerHour == nil || math.Abs(*got.GrowthBytesPerHour-float64(3<<30)) > float64(3<<30)*0.001 || got.ExpectedFullHours == nil || math.Abs(*got.ExpectedFullHours-float64(4)/3) > 0.01 {
		t.Fatalf("growth forecast wrong: growth=%v hours=%v", got.GrowthBytesPerHour, got.ExpectedFullHours)
	}
	mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Volume warning", Enabled: true, Kind: "storage_pressure", Threshold: 50, CriticalThreshold: 70, WindowMinutes: 5, CooldownMinutes: 10}, 200))
	if e := json.Unmarshal(api.call("GET", "/api/status", nil, 200), &status); e != nil {
		t.Fatal(e)
	}
	if status.Storage.State != "warning" {
		t.Fatalf("state did not follow configured thresholds: %+v", status.Storage)
	}
	if e := a.refreshStorageSnapshot(ctx); e != nil {
		t.Fatal(e)
	}
	if value, ok := metricGauge(t, a.prom, "aegis_database_size_bytes"); !ok || value != float64(2<<30) {
		t.Fatalf("size gauge = %v found=%v", value, ok)
	}
	if value, ok := metricGauge(t, a.prom, "aegis_database_volume_free_bytes"); !ok || value != float64(4<<30) {
		t.Fatalf("free gauge = %v found=%v", value, ok)
	}
	if value, ok := metricGauge(t, a.prom, "aegis_database_volume_used_percent"); !ok || math.Abs(value-60) > 0.01 {
		t.Fatalf("used percent gauge = %v found=%v", value, ok)
	}
	if value, ok := metricGauge(t, a.prom, "aegis_database_expected_full_hours"); !ok || math.Abs(value-float64(4)/3) > 0.01 {
		t.Fatalf("forecast gauge = %v found=%v", value, ok)
	}
}

// The growth forecast alert raises when the projected time to full falls
// inside the configured hours, stays active until the forecast clears the
// margin above it, and then records a cleared time.
func TestStorageGrowthAlertLifecycle(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	api := storageTestManagement(t, a, cfg)
	mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Disk fill forecast", Enabled: true, Kind: "storage_growth", Threshold: 2, WindowMinutes: 5, CooldownMinutes: 1}, 200))
	total := int64(100 << 30)
	start := time.Now().Add(-40 * time.Minute)
	a.addStorageSample(t, start, 1<<30, &total, ptrInt64(90<<30))
	id := a.addStorageSample(t, start.Add(20*time.Minute), 2<<30, &total, ptrInt64(80<<30))
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if alerts := readAlerts(t, api); len(alerts) != 0 {
		t.Fatalf("slow growth raised an alert: %+v", alerts)
	}
	// 1 GiB per 20 minutes is 3 GiB/h; 5 GiB free is 0.83 hours to full.
	if _, e := a.db.Exec(ctx, "UPDATE storage_samples SET database_bytes=$2,volume_free_bytes=$3 WHERE id=$1", id, 3<<30, 5<<30); e != nil {
		t.Fatal(e)
	}
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	alerts := readAlerts(t, api)
	if len(alerts) != 1 || alerts[0].Kind != "storage_growth" || alerts[0].Severity != "warning" || alerts[0].ClearedAt != nil || alerts[0].Count != 1 {
		t.Fatalf("growth alert wrong: %+v", alerts)
	}
	// 6 GiB/h and 8 GiB free is 1.33 hours: still inside, stays active.
	if _, e := a.db.Exec(ctx, "UPDATE storage_samples SET volume_free_bytes=$2 WHERE id=$1", id, 8<<30); e != nil {
		t.Fatal(e)
	}
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if alerts = readAlerts(t, api); len(alerts) != 1 || alerts[0].ClearedAt != nil {
		t.Fatalf("growth alert did not stay active: %+v", alerts)
	}
	// Slower growth (1 GiB in 20 minutes = 3 GiB/h) projects 2.67 hours out:
	// above the 2-hour threshold with its 25% margin, so it clears.
	if _, e := a.db.Exec(ctx, "UPDATE storage_samples SET database_bytes=$2 WHERE id=$1", id, 2<<30); e != nil {
		t.Fatal(e)
	}
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if alerts = readAlerts(t, api); len(alerts) != 1 || alerts[0].ClearedAt == nil {
		t.Fatalf("growth alert did not clear: %+v", alerts)
	}
}

// Sampling is shared across replicas and bounded: at most one row per
// interval, the table keeps the newest 1440 rows, and two replicas evaluating
// the same rule produce one alert, not one each.
func TestStorageSamplingSharedAndBounded(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	b := newTestReplica(t, cfg)
	ctx := context.Background()
	if _, e := a.db.Exec(ctx, "INSERT INTO storage_samples(at,database_bytes) SELECT now()-make_interval(mins=>g+2),100 FROM generate_series(1,1445) g"); e != nil {
		t.Fatal(e)
	}
	if e := a.collectStorageSample(ctx); e != nil {
		t.Fatal(e)
	}
	var count, stale int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM storage_samples").Scan(&count); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM storage_samples WHERE at<now()-interval '24 hours'").Scan(&stale); e != nil {
		t.Fatal(e)
	}
	if count == 0 || count > storageSampleLimit || stale != 0 {
		t.Fatalf("unbounded storage samples: count=%d stale=%d", count, stale)
	}
	if e := a.collectStorageSample(ctx); e != nil {
		t.Fatal(e)
	}
	var after int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM storage_samples").Scan(&after); e != nil {
		t.Fatal(e)
	}
	if after != count {
		t.Fatalf("sample inside the interval inserted a row: %d -> %d", count, after)
	}
	api := storageTestManagement(t, a, cfg)
	rule := mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Database volume", Enabled: true, Kind: "storage_pressure", WindowMinutes: 5, CooldownMinutes: 10}, 200))
	total := int64(1000)
	a.addStorageSample(t, time.Now(), 100, &total, ptrInt64(150))
	armAlertRules(t, a)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, replica := range []*App{a, b} {
		wg.Add(1)
		go func(r *App) {
			defer wg.Done()
			if e := r.evaluateAlerts(ctx); e != nil {
				errs <- e
			}
		}(replica)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	var firing int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM alerts WHERE (data->>'rule_id')::bigint=$1", rule).Scan(&firing); e != nil {
		t.Fatal(e)
	}
	if firing != 1 {
		t.Fatalf("replicas raised %d alerts for one rule, want 1", firing)
	}
}

// Storage pressure never changes retention: evaluating a critical alert and
// running the log cleanup leaves the stored windows exactly as configured.
func TestStoragePressureLeavesRetentionUnchanged(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	api := storageTestManagement(t, a, cfg)
	type retentionView struct {
		RetentionHours      int   `json:"retention_hours"`
		AuditRetentionHours int   `json:"audit_retention_hours"`
		Revision            int64 `json:"revision"`
	}
	var before retentionView
	if e := json.Unmarshal(api.call("GET", "/api/log-settings", nil, 200), &before); e != nil {
		t.Fatal(e)
	}
	mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Database volume", Enabled: true, Kind: "storage_pressure", WindowMinutes: 5, CooldownMinutes: 1}, 200))
	total := int64(1000)
	a.addStorageSample(t, time.Now(), 100, &total, ptrInt64(50))
	armAlertRules(t, a)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if alerts := readAlerts(t, api); len(alerts) != 2 {
		t.Fatalf("critical storage sample did not raise both alerts: %+v", alerts)
	}
	if e := a.cleanupLogs(ctx); e != nil {
		t.Fatal(e)
	}
	var after retentionView
	if e := json.Unmarshal(api.call("GET", "/api/log-settings", nil, 200), &after); e != nil {
		t.Fatal(e)
	}
	if before != after || after.RetentionHours != 24 || after.AuditRetentionHours != 720 {
		t.Fatalf("storage pressure changed retention: before=%+v after=%+v", before, after)
	}
}

// A failed storage sample increments a metrics gauge so a scraper can tell a
// held gauge reading from a fresh one; the count survives recovery.
func TestStorageSampleFailureExposed(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	if _, e := a.db.Exec(ctx, "ALTER TABLE storage_samples RENAME TO storage_samples_broken"); e != nil {
		t.Fatal(e)
	}
	restore := func() {
		if _, e := a.db.Exec(ctx, "ALTER TABLE IF EXISTS storage_samples_broken RENAME TO storage_samples"); e != nil {
			t.Error(e)
		}
	}
	t.Cleanup(restore)
	a.sampleStorage(ctx)
	if value, ok := metricGauge(t, a.prom, "aegis_storage_sample_failures"); !ok || value != 1 {
		t.Fatalf("storage sample failure gauge = %v found=%v", value, ok)
	}
	restore()
	a.sampleStorage(ctx)
	if value, ok := metricGauge(t, a.prom, "aegis_storage_sample_failures"); !ok || value != 1 {
		t.Fatalf("failure count not retained after recovery: %v found=%v", value, ok)
	}
}

// A failed storage read never fails GET /api/status: the rest of the payload
// stays available, storage falls back to the worker's last snapshot, and
// without a snapshot the state is reported unavailable.
func TestStatusSurvivesStorageReadFailure(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	api := storageTestManagement(t, a, cfg)
	if _, e := a.db.Exec(ctx, "ALTER TABLE storage_samples RENAME TO storage_samples_broken"); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := a.db.Exec(ctx, "ALTER TABLE IF EXISTS storage_samples_broken RENAME TO storage_samples"); e != nil {
			t.Error(e)
		}
	})
	snap := storageStatus{DatabaseBytes: 4242, Volume: storageVolumeAvailable, State: storageStateWarning}
	a.storageSnapshot.Store(&snap)
	var payload struct {
		ConfigurationVersion int64         `json:"configuration_version"`
		DatabaseAvailable    bool          `json:"database_available"`
		Storage              storageStatus `json:"storage"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/status", nil, 200), &payload); e != nil {
		t.Fatal(e)
	}
	if !payload.DatabaseAvailable || payload.Storage.DatabaseBytes != snap.DatabaseBytes || payload.Storage.State != snap.State {
		t.Fatalf("status did not fall back to the snapshot: %+v", payload)
	}
	a.storageSnapshot.Store(nil)
	if e := json.Unmarshal(api.call("GET", "/api/status", nil, 200), &payload); e != nil {
		t.Fatal(e)
	}
	if !payload.DatabaseAvailable || payload.Storage.Volume != "unavailable" || payload.Storage.State != "unavailable" || payload.Storage.DatabaseBytes != 0 {
		t.Fatalf("status without snapshot wrong: %+v", payload)
	}
}

func TestReadVolumeSpace(t *testing.T) {
	if _, _, ok := readVolumeSpace(""); ok {
		t.Fatal("unset volume path reported a volume")
	}
	if _, _, ok := readVolumeSpace(filepath.Join(t.TempDir(), "missing")); ok {
		t.Fatal("missing volume folder reported a volume")
	}
	total, free, ok := readVolumeSpace(t.TempDir())
	if !ok || total <= 0 || free < 0 || free > total {
		t.Fatalf("read volume space total=%d free=%d ok=%v", total, free, ok)
	}
}
