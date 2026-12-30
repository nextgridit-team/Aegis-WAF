package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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
	f.mock.setSecurityLevel("under_attack")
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
	f.mock.setSecurityLevel("high")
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
	f.mock.setSecurityLevel("low")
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

func TestCloudflareUnderAttackEnableHoldsLockAcrossCloudflareWrite(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	reached := make(chan struct{})
	release := make(chan struct{})
	backend := f.mock.server.Config.Handler
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/settings/security_level") {
			close(reached)
			<-release
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	f.a.cloudflareAPIBase = proxy.URL
	payload, e := json.Marshal(cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision))
	if e != nil {
		t.Fatal(e)
	}
	request, e := http.NewRequestWithContext(context.Background(), http.MethodPut, f.api.base+"/api/cloudflare/under-attack", bytes.NewReader(payload))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Requested-With", "aegis-waf")
	request.Header.Set("X-CSRF-Token", f.api.csrf)
	type reply struct {
		status int
		err    error
	}
	first := make(chan reply, 1)
	go func() {
		res, err := f.api.client.Do(request)
		if err != nil {
			first <- reply{err: err}
			return
		}
		defer res.Body.Close()
		_, copyErr := io.Copy(io.Discard, res.Body)
		first <- reply{status: res.StatusCode, err: copyErr}
	}()
	<-reached
	busy := cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 409)
	if !strings.Contains(string(busy), "another Cloudflare operation") {
		t.Fatalf("busy body = %s", busy)
	}
	if writes := f.mock.securityWrites(); writes != 0 {
		t.Fatalf("security writes while enable held the lock = %d", writes)
	}
	close(release)
	if result := <-first; result.err != nil || result.status != 200 {
		t.Fatalf("first enable status=%d err=%v", result.status, result.err)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "under_attack" {
		t.Fatalf("security level after enable = %q", level)
	}
}

func TestCloudflareUnderAttackEnableRefusesWhenReturnedRowVanishes(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	if _, e := f.a.db.Exec(ctx, "CREATE OR REPLACE FUNCTION cloudflare_under_attack_drop_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$"); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(ctx, "CREATE TRIGGER cloudflare_under_attack_drop_insert BEFORE INSERT ON cloudflare_under_attack FOR EACH ROW EXECUTE FUNCTION cloudflare_under_attack_drop_insert()"); e != nil {
		t.Fatal(e)
	}
	body := cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 409)
	if !strings.Contains(string(body), "removed while saving") {
		t.Fatalf("vanished-row body = %s", body)
	}
	if writes := f.mock.securityWrites(); writes != 0 {
		t.Fatalf("security writes after vanished row = %d", writes)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("security level after vanished row = %q", level)
	}
}

func TestCloudflareUnderAttackExtensionDuringDriftKeepsStoredLevel(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 200)
	f.mock.setSecurityLevel("high")
	saved := decodeCloudflareView(t, cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 3600, view.Revision+1), 200))
	if len(saved.UnderAttack) != 1 || saved.UnderAttack[0].PreviousLevel != "medium" {
		t.Fatalf("extended view = %+v", saved)
	}
	var stored string
	if e := f.a.db.QueryRow(ctx, "SELECT previous_level FROM cloudflare_under_attack WHERE connection_id").Scan(&stored); e != nil || stored != "medium" {
		t.Fatalf("stored previous_level=%q err=%v", stored, e)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET expires_at=now()-interval '1 minute' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	if e := f.a.reconcileCloudflareUnderAttackDue(ctx); e != nil {
		t.Fatal(e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("security level after drift-window extension restore = %q", level)
	}
}

func TestCloudflareUnderAttackWorkerSkipsRowExtendedAfterSnapshot(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 200)
	if _, e := f.a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET expires_at=now()-interval '1 minute' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	stale, e := f.a.readCloudflareUnderAttackDueRows(ctx)
	if e != nil || len(stale) != 1 {
		t.Fatalf("due rows = %d err=%v", len(stale), e)
	}
	if _, e = f.a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET expires_at=now()+interval '1 hour' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	api := cloudflareUnderAttackAPI{client: f.a.cloudflareClient(), token: cloudflareTestToken}
	if e = f.a.processCloudflareUnderAttackRow(ctx, api, stale[0], f.a.reconcileDueCloudflareUnderAttackRow); e != nil {
		t.Fatal(e)
	}
	if count := cloudflareUnderAttackRows(t, f.a); count != 1 {
		t.Fatalf("rows after stale worker snapshot = %d", count)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "under_attack" {
		t.Fatalf("security level after stale worker snapshot = %q", level)
	}
}

type cloudflareAsyncReply struct {
	status int
	body   []byte
	err    error
}

func startCloudflareRequest(t *testing.T, api testAPI, method, path string, body any) chan cloudflareAsyncReply {
	t.Helper()
	payload, e := json.Marshal(body)
	if e != nil {
		t.Fatal(e)
	}
	request, e := http.NewRequestWithContext(context.Background(), method, api.base+path, bytes.NewReader(payload))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Requested-With", "aegis-waf")
	request.Header.Set("X-CSRF-Token", api.csrf)
	reply := make(chan cloudflareAsyncReply, 1)
	go func() {
		res, err := api.client.Do(request)
		if err != nil {
			reply <- cloudflareAsyncReply{err: err}
			return
		}
		defer res.Body.Close()
		data, readErr := io.ReadAll(res.Body)
		reply <- cloudflareAsyncReply{status: res.StatusCode, body: data, err: readErr}
	}()
	return reply
}

func TestCloudflareUnderAttackDisconnectRefusedWhileEnableHoldsLock(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	reached := make(chan struct{})
	release := make(chan struct{})
	releaseNow := sync.OnceFunc(func() { close(release) })
	var paused atomic.Bool
	backend := f.mock.server.Config.Handler
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/settings/security_level") && !paused.Swap(true) {
			close(reached)
			<-release
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		releaseNow()
		proxy.Close()
	})
	f.a.cloudflareAPIBase = proxy.URL
	enable := startCloudflareRequest(t, f.api, http.MethodPut, "/api/cloudflare/under-attack", cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision))
	<-reached
	busy := f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": view.Revision}, 409)
	if !strings.Contains(string(busy), "another Cloudflare operation") {
		t.Fatalf("busy body = %s", busy)
	}
	var connections int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_connections").Scan(&connections); e != nil || connections != 1 {
		t.Fatalf("connection while disconnect refused = %d err=%v", connections, e)
	}
	if rows := cloudflareUnderAttackRows(t, f.a); rows != 1 {
		t.Fatalf("rows while disconnect refused = %d", rows)
	}
	releaseNow()
	enabled := <-enable
	if enabled.err != nil || enabled.status != 200 {
		t.Fatalf("enable status=%d err=%v", enabled.status, enabled.err)
	}
	saved := decodeCloudflareView(t, enabled.body)
	if len(saved.UnderAttack) != 1 || saved.UnderAttack[0].ZoneID != cloudflareBlocklistTestZone {
		t.Fatalf("enabled view = %+v", saved)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "under_attack" {
		t.Fatalf("security level after enable = %q", level)
	}
	removed := f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": saved.Revision}, 200)
	if !strings.Contains(string(removed), `"removed":true`) {
		t.Fatalf("disconnect body = %s", removed)
	}
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_connections").Scan(&connections); e != nil || connections != 0 {
		t.Fatalf("connection after disconnect = %d err=%v", connections, e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("security level after disconnect = %q", level)
	}
	if rows := cloudflareUnderAttackRows(t, f.a); rows != 0 {
		t.Fatalf("rows after disconnect = %d", rows)
	}
}

func TestCloudflareUnderAttackEnableRefusedWhileDisconnectHoldsLock(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := cloudflareBlocklistConnect(t, f, []int64{f.portal})
	saved := decodeCloudflareView(t, cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, view.Revision), 200))
	reached := make(chan struct{})
	release := make(chan struct{})
	releaseNow := sync.OnceFunc(func() { close(release) })
	var paused atomic.Bool
	backend := f.mock.server.Config.Handler
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/settings/security_level") && !paused.Swap(true) {
			close(reached)
			<-release
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		releaseNow()
		proxy.Close()
	})
	f.a.cloudflareAPIBase = proxy.URL
	disconnect := startCloudflareRequest(t, f.api, http.MethodDelete, "/api/cloudflare", map[string]int64{"revision": saved.Revision})
	<-reached
	busy := cloudflareUnderAttackEnable(t, f.api, cloudflareUnderAttackBody(cloudflareBlocklistTestZone, 600, saved.Revision), 409)
	if !strings.Contains(string(busy), "another Cloudflare operation") {
		t.Fatalf("busy body = %s", busy)
	}
	if writes := f.mock.securityWrites(); writes != 1 {
		t.Fatalf("security writes while disconnect held the lock = %d", writes)
	}
	releaseNow()
	result := <-disconnect
	if result.err != nil || result.status != 200 {
		t.Fatalf("disconnect status=%d err=%v", result.status, result.err)
	}
	var connections int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_connections").Scan(&connections); e != nil || connections != 0 {
		t.Fatalf("connection after disconnect = %d err=%v", connections, e)
	}
	if level := f.mock.securityLevel(cloudflareBlocklistTestZone); level != "medium" {
		t.Fatalf("security level after disconnect = %q", level)
	}
	if rows := cloudflareUnderAttackRows(t, f.a); rows != 0 {
		t.Fatalf("rows after disconnect = %d", rows)
	}
}
