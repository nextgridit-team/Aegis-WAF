package app

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func cloudflareUnderAttackBody(zoneID string, ttl int, revision int64) map[string]any {
	return map[string]any{"zone_id": zoneID, "ttl_seconds": ttl, "revision": revision}
}

func cloudflareUnderAttackEnable(t *testing.T, api testAPI, body map[string]any, status int) []byte {
	t.Helper()
	return api.call("PUT", "/api/cloudflare/under-attack", body, status)
}

func cloudflareUnderAttackRows(t *testing.T, a *App) int {
	t.Helper()
	var count int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM cloudflare_under_attack WHERE connection_id").Scan(&count); e != nil {
		t.Fatal(e)
	}
	return count
}

func cloudflareUnderAttackAudit(t *testing.T, a *App, action string) (int, string) {
	t.Helper()
	var count int
	var actor string
	if e := a.db.QueryRow(context.Background(), "SELECT count(*),COALESCE(max(actor),'') FROM audit_events WHERE action=$1 AND resource='cloudflare'", action).Scan(&count, &actor); e != nil {
		t.Fatal(e)
	}
	return count, actor
}

func TestCloudflareUnderAttackEnableAndExpiryRestore(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	if view.UnderAttackWarning == "" || len(view.UnderAttack) != 0 {
		t.Fatalf("initial view = %+v", view)
	}
	before := time.Now()
	saved := decodeCloudflareView(t, cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 3600, view.Revision), 200))
	if len(saved.UnderAttack) != 1 || saved.UnderAttackWarning != cloudflareUnderAttackWarning || saved.Revision != view.Revision+1 {
		t.Fatalf("enabled view = %+v", saved)
	}
	row := saved.UnderAttack[0]
	if row.ZoneID != cloudflareBlocklistTestZone || row.ZoneName != "example.com" || row.PreviousLevel != "medium" || !row.Confirmed || row.StartedBy != "admin" || row.Error != "" {
		t.Fatalf("enabled row = %+v", row)
	}
	if row.ExpiresAt.Before(before.Add(3590*time.Second)) || row.ExpiresAt.After(time.Now().Add(3610*time.Second)) {
		t.Fatalf("expires_at = %v", row.ExpiresAt)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "under_attack" {
		t.Fatalf("Cloudflare security level = %q", level)
	}
	if count, actor := cloudflareUnderAttackAudit(t, f.a, "cloudflare.under_attack.enabled"); count != 1 || actor != "admin" {
		t.Fatalf("enabled audit count=%d actor=%q", count, actor)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET expires_at=now()-interval '1 minute' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	if e := f.a.reconcileCloudflareUnderAttackDue(ctx); e != nil {
		t.Fatal(e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("restored security level = %q", level)
	}
	if count := cloudflareUnderAttackRows(t, f.a); count != 0 {
		t.Fatalf("rows after restore = %d", count)
	}
	if count, actor := cloudflareUnderAttackAudit(t, f.a, "cloudflare.under_attack.restored"); count != 1 || actor != "system" {
		t.Fatalf("restored audit count=%d actor=%q", count, actor)
	}
}

func TestCloudflareUnderAttackExtensionKeepsEarlierLevel(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 60, view.Revision), 200)
	second := cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 86400, view.Revision+1), 200)
	saved := decodeCloudflareView(t, second)
	if len(saved.UnderAttack) != 1 || saved.UnderAttack[0].PreviousLevel != "medium" || !saved.UnderAttack[0].Confirmed {
		t.Fatalf("extended view = %+v", saved)
	}
	if count := cloudflareUnderAttackRows(t, f.a); count != 1 {
		t.Fatalf("rows after extension = %d", count)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET expires_at=now()-interval '1 minute' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	if e := f.a.reconcileCloudflareUnderAttackDue(ctx); e != nil {
		t.Fatal(e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("security level after extension restore = %q", level)
	}
}

func TestCloudflareUnderAttackRefusesZoneAlreadyOnAtCloudflare(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	f.mock.setSecurityLevel(cloudflareBlocklistTestZone, "under_attack")
	body := cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 409)
	if !strings.Contains(string(body), "already in Under Attack mode") {
		t.Fatalf("conflict body = %s", body)
	}
	if count := cloudflareUnderAttackRows(t, f.a); count != 0 {
		t.Fatalf("rows after conflict = %d", count)
	}
	if writes := f.mock.securityWrites(); writes != 0 {
		t.Fatalf("security level writes after conflict = %d", writes)
	}
}

func TestCloudflareUnderAttackCancelAndValidation(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 59, view.Revision), 400)
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 86401, view.Revision), 400)
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody("zone0000000000000000000000000009", 600, view.Revision), 400)
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision+7), 409)
	saved := decodeCloudflareView(t, cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 60, view.Revision), 200))
	f.api.call("DELETE", "/api/cloudflare/under-attack", map[string]any{"zone_id": cloudflareBlocklistTestZone, "revision": saved.Revision + 1}, 409)
	body := f.api.call("DELETE", "/api/cloudflare/under-attack", map[string]any{"zone_id": cloudflareBlocklistTestZone, "revision": saved.Revision}, 200)
	after := decodeCloudflareView(t, body)
	if len(after.UnderAttack) != 0 || after.Revision != saved.Revision+1 {
		t.Fatalf("cancelled view = %+v", after)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("security level after cancel = %q", level)
	}
	if count, actor := cloudflareUnderAttackAudit(t, f.a, "cloudflare.under_attack.cancelled"); count != 1 || actor != "admin" {
		t.Fatalf("cancelled audit count=%d actor=%q", count, actor)
	}
	f.api.call("DELETE", "/api/cloudflare/under-attack", map[string]any{"zone_id": cloudflareBlocklistTestZone, "revision": after.Revision}, 409)
	f.api.call("DELETE", "/api/cloudflare/under-attack", map[string]any{"zone_id": "bad zone", "revision": after.Revision}, 400)
	// 86400 seconds is the upper bound and is accepted.
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 86400, after.Revision), 200)
}

func TestCloudflareUnderAttackUnconnectedRefused(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, 0), 409)
	f.api.call("DELETE", "/api/cloudflare/under-attack", map[string]any{"zone_id": cloudflareBlocklistTestZone, "revision": 0}, 409)
}

func TestCloudflareUnderAttackPermissionAndOutageRecovery(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	f.mock.setDeny("zone_settings", true)
	report := decodeCloudflareReport(t, f.api.call("POST", "/api/cloudflare/test", map[string]string{}, 200))
	if report.OK || cloudflarePermissionStatusByName(t, report, "Zone → Zone Settings → Edit") != "missing" {
		t.Fatalf("missing permission report = %+v", report)
	}
	body := cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 502)
	if !strings.Contains(string(body), "Zone Settings Edit") || cloudflareUnderAttackRows(t, f.a) != 0 {
		t.Fatalf("missing permission body = %s rows=%d", body, cloudflareUnderAttackRows(t, f.a))
	}
	f.mock.setDeny("zone_settings", false)
	f.mock.setRateLimit(true)
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 502)
	f.mock.setRateLimit(false)
	if count := cloudflareUnderAttackRows(t, f.a); count != 0 {
		t.Fatalf("rows after rate limit = %d", count)
	}
	f.mock.setWriteStatus(503)
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 502)
	if count := cloudflareUnderAttackRows(t, f.a); count != 1 {
		t.Fatalf("pending rows after write failure = %d", count)
	}
	var confirmed bool
	var lastError string
	if e := f.a.db.QueryRow(ctx, "SELECT confirmed,last_error FROM cloudflare_under_attack WHERE connection_id").Scan(&confirmed, &lastError); e != nil {
		t.Fatal(e)
	}
	if confirmed || lastError == "" {
		t.Fatalf("pending row confirmed=%t last_error=%q", confirmed, lastError)
	}
	f.mock.setWriteStatus(0)
	if e := f.a.reconcileCloudflareUnderAttackDue(ctx); e != nil {
		t.Fatal(e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "under_attack" {
		t.Fatalf("pending enable was not applied: %q", level)
	}
	if e := f.a.db.QueryRow(ctx, "SELECT confirmed,last_error FROM cloudflare_under_attack WHERE connection_id").Scan(&confirmed, &lastError); e != nil {
		t.Fatal(e)
	}
	if !confirmed || lastError != "" {
		t.Fatalf("recovered row confirmed=%t last_error=%q", confirmed, lastError)
	}
	if count, actor := cloudflareUnderAttackAudit(t, f.a, "cloudflare.under_attack.enabled"); count != 1 || actor != "system" {
		t.Fatalf("recovered enabled audit count=%d actor=%q", count, actor)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET expires_at=now()-interval '1 minute' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	f.mock.setUnreachable(true)
	if e := f.a.reconcileCloudflareUnderAttackDue(ctx); e == nil {
		t.Fatal("restore during an outage returned no error")
	}
	if count := cloudflareUnderAttackRows(t, f.a); count != 1 {
		t.Fatalf("rows after failed restore = %d", count)
	}
	if e := f.a.db.QueryRow(ctx, "SELECT last_error FROM cloudflare_under_attack WHERE connection_id").Scan(&lastError); e != nil || lastError == "" {
		t.Fatalf("failed restore last_error=%q err=%v", lastError, e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "under_attack" {
		t.Fatalf("security level during outage = %q", level)
	}
	f.mock.setUnreachable(false)
	if e := f.a.reconcileCloudflareUnderAttackDue(ctx); e != nil {
		t.Fatal(e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" || cloudflareUnderAttackRows(t, f.a) != 0 {
		t.Fatalf("restored level=%q rows=%d", level, cloudflareUnderAttackRows(t, f.a))
	}
}

func TestCloudflareUnderAttackRepairsManualChangeAndLeavesManualRestore(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 200)
	f.mock.setSecurityLevel(cloudflareBlocklistTestZone, "high")
	if e := f.a.reconcileCloudflareUnderAttackAll(ctx); e != nil {
		t.Fatal(e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "under_attack" {
		t.Fatalf("manual change was not repaired: %q", level)
	}
	if count := cloudflareUnderAttackRows(t, f.a); count != 1 {
		t.Fatalf("rows after drift repair = %d", count)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET expires_at=now()-interval '1 minute' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	f.mock.setSecurityLevel(cloudflareBlocklistTestZone, "low")
	if e := f.a.reconcileCloudflareUnderAttackDue(ctx); e != nil {
		t.Fatal(e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "low" {
		t.Fatalf("manual setting at expiry was overwritten: %q", level)
	}
	if count := cloudflareUnderAttackRows(t, f.a); count != 0 {
		t.Fatalf("rows after manual-setting expiry = %d", count)
	}
}

func TestCloudflareUnderAttackDisconnectRestoresAndKeepsConnectionOnFailure(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	saved := decodeCloudflareView(t, cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 200))
	f.mock.setDeny("zone_settings", true)
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": saved.Revision}, 502)
	var connections, rows int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_connections").Scan(&connections); e != nil || connections != 1 {
		t.Fatalf("connection after failed disconnect = %d err=%v", connections, e)
	}
	if rows = cloudflareUnderAttackRows(t, f.a); rows != 1 {
		t.Fatalf("rows after failed disconnect = %d", rows)
	}
	f.mock.setDeny("zone_settings", false)
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": saved.Revision}, 200)
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_connections").Scan(&connections); e != nil || connections != 0 {
		t.Fatalf("connection after disconnect = %d err=%v", connections, e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("security level after disconnect = %q", level)
	}
	if count, actor := cloudflareUnderAttackAudit(t, f.a, "cloudflare.under_attack.restored"); count != 1 || actor != "admin" {
		t.Fatalf("disconnect restore audit count=%d actor=%q", count, actor)
	}
}

func TestCloudflareUnderAttackConcurrentReplicasRestoreOnce(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 200)
	replica := newTestReplica(t, f.cfg)
	replica.cloudflareAPIBase = f.mock.server.URL
	if _, e := f.a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET expires_at=now()-interval '1 minute' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	apps := []*App{f.a, replica}
	errs := make([]error, len(apps))
	var wg sync.WaitGroup
	for i, app := range apps {
		wg.Add(1)
		go func(index int, target *App) {
			defer wg.Done()
			errs[index] = target.reconcileCloudflareUnderAttackDue(ctx)
		}(i, app)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			t.Fatalf("concurrent reconcile failed: %v", e)
		}
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("security level = %q", level)
	}
	if count := cloudflareUnderAttackRows(t, f.a); count != 0 {
		t.Fatalf("rows after concurrent restore = %d", count)
	}
	if count, _ := cloudflareUnderAttackAudit(t, f.a, "cloudflare.under_attack.restored"); count != 1 {
		t.Fatalf("restore audit count = %d", count)
	}
}

func TestCloudflareUnderAttackActiveZoneLimit(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	for i := 0; i < cloudflareUnderAttackMaxZones; i++ {
		zoneID := "zone00000000000000000000000000" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if _, e := f.a.db.Exec(ctx, "INSERT INTO cloudflare_under_attack(connection_id,zone_id,zone_name,previous_level,confirmed,started_by,expires_at) VALUES(true,$1,'extra.test','medium',true,'admin',now()+interval '1 hour')", zoneID); e != nil {
			t.Fatal(e)
		}
	}
	body := cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 409)
	if !strings.Contains(string(body), "limit is 50") {
		t.Fatalf("limit body = %s", body)
	}
	if _, e := f.a.db.Exec(ctx, "DELETE FROM cloudflare_under_attack WHERE zone_id='zone00000000000000000000000000aa'"); e != nil {
		t.Fatal(e)
	}
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 200)
	if count := cloudflareUnderAttackRows(t, f.a); count != cloudflareUnderAttackMaxZones {
		t.Fatalf("rows at limit = %d", count)
	}
}
