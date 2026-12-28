package app

// Encryption-key rotation acceptance tests (issue #239). Every scenario seeds
// sealed material under an old key, then drives the real worker, read paths
// and startup checks against PostgreSQL:
//
//   - refusal: a key removed while rows still use it fails initialization
//   - drain: rotation completes while reads and writes run concurrently
//   - resume: an interrupted rotation continues from stored state
//   - rollback: the old key can become primary again with the new one ringed
//   - backup restore: a mid-rotation backup stays readable after rotation

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func rotationKeyPair() (primary, old []byte, ringJSON string) {
	primary = bytes.Repeat([]byte{1}, 32)
	old = bytes.Repeat([]byte{2}, 32)
	ringJSON = "old:" + b64key(2)
	return
}

func mustSeal(t *testing.T, key []byte, aad, plain string) []byte {
	t.Helper()
	cipher, e := seal(key, aad, []byte(plain))
	if e != nil {
		t.Fatal(e)
	}
	return cipher
}

// rotationApp connects a fresh App with the given key material to the test
// schema without running the background workers.
func rotationApp(t *testing.T, cfg Config, primaryID string, primary []byte, ringJSON string) *App {
	t.Helper()
	c := cfg
	c.Key = primary
	c.KeyID = primaryID
	c.PreviousKeys = nil
	if ringJSON != "" {
		ring, e := parsePreviousKeys(ringJSON, primaryID)
		if e != nil {
			t.Fatal(e)
		}
		c.PreviousKeys = ring
	}
	a, e := New(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Close)
	return a
}

// seedSealedRows fills every sealed table with material sealed under the
// caller's key with the previous ring identifier "old".
func seedSealedRows(t *testing.T, a *App, key []byte, dnsRows int) {
	t.Helper()
	kid := "old"
	ctx := context.Background()
	acme := mustSeal(t, key, kid+":account", "acme-account-key")
	var acmeID int64
	if e := a.db.QueryRow(ctx, "INSERT INTO acme_accounts(directory,email,key_cipher,key_id,account_url) VALUES('https://acme.example/dir','ops@example.com',$1,$2,'https://acme.example/acct') RETURNING id", acme, kid).Scan(&acmeID); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	for i := 0; i < 3; i++ {
		chain, keyPEM := testCertificate(t, []string{fmt.Sprintf("rot%d.example.com", i)}, int64(9000+i), now.Add(-time.Hour), now.Add(90*24*time.Hour))
		cipher := mustSeal(t, key, kid+":certificate", keyPEM)
		if _, e := a.db.Exec(ctx, "INSERT INTO certificates(name,origin,domains,chain_pem,key_cipher,key_id,account_id) VALUES($1,'upload',ARRAY[$2],$3,$4,$5,$6)", fmt.Sprintf("rotation-%d", i), fmt.Sprintf("rot%d.example.com", i), chain, cipher, kid, acmeID); e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < dnsRows; i++ {
		cipher := mustSeal(t, key, kid+":dns-credential", fmt.Sprintf("dns-token-%d", i))
		if _, e := a.db.Exec(ctx, "INSERT INTO dns_credentials(name,token_cipher,key_id) VALUES($1,$2,$3)", fmt.Sprintf("rotation-dns-%d", i), cipher, kid); e != nil {
			t.Fatal(e)
		}
	}
	channel := mustSeal(t, key, kid+":notification-channel-v1", `{"url":"https://alerts.example/hook"}`)
	if _, e := a.db.Exec(ctx, "INSERT INTO notification_channels(name,provider,config_cipher,key_id) VALUES('rotation-channel','webhook',$1,$2)", channel, kid); e != nil {
		t.Fatal(e)
	}
	var providerID int64
	if e := a.db.QueryRow(ctx, "INSERT INTO identity_providers(settings) VALUES('{}'::jsonb) RETURNING id").Scan(&providerID); e != nil {
		t.Fatal(e)
	}
	providerCipher := mustSeal(t, key, kid+":identity-provider:"+fmt.Sprint(providerID), "provider-secret")
	if _, e := a.db.Exec(ctx, "UPDATE identity_providers SET secret_cipher=$1,key_id=$2 WHERE id=$3", providerCipher, kid, providerID); e != nil {
		t.Fatal(e)
	}
	var adminID int64
	if e := a.db.QueryRow(ctx, "INSERT INTO administrators(username,password_hash) VALUES('seed-totp-admin','x') RETURNING id").Scan(&adminID); e != nil {
		t.Fatal(e)
	}
	totp := mustSeal(t, key, kid+":"+totpAAD(adminID, false), "JBSWY3DPEHPK3PXP")
	if _, e := a.db.Exec(ctx, "UPDATE administrators SET totp_secret_cipher=$1,totp_key_id=$2 WHERE id=$3", totp, kid, adminID); e != nil {
		t.Fatal(e)
	}
	answer := mustSeal(t, key, kid+":bot-answer:chall-1:scope-a", "123456")
	if _, e := a.db.Exec(ctx, "INSERT INTO bot_challenges(id,scope,binding,client_bucket,answer_cipher,key_id,expires_at) VALUES('chall-1','scope-a','binding-1','bucket-1',$1,$2,now()+interval '10 minutes')", answer, kid); e != nil {
		t.Fatal(e)
	}
	rate := mustSeal(t, key, kid+":rate-state-password", "redis-password")
	if _, e := a.db.Exec(ctx, "INSERT INTO rate_state(id,password_cipher,key_id) VALUES(true,$1,$2) ON CONFLICT (id) DO UPDATE SET password_cipher=excluded.password_cipher,key_id=excluded.key_id", rate, kid); e != nil {
		t.Fatal(e)
	}
	ai := mustSeal(t, key, kid+":ai-provider:https://ai.example.com", "ai-api-key")
	if _, e := a.db.Exec(ctx, "INSERT INTO ai_provider(id,base_url,key_cipher,key_id,model,models) VALUES(true,'https://ai.example.com',$1,$2,'gpt-test','[]'::jsonb) ON CONFLICT (id) DO UPDATE SET key_cipher=excluded.key_cipher,key_id=excluded.key_id", ai, kid); e != nil {
		t.Fatal(e)
	}
	cloudflare := mustSeal(t, key, kid+cloudflareSealContext, "cloudflare-edge-token")
	if _, e := a.db.Exec(ctx, "INSERT INTO cloudflare_connections(id,token_cipher,key_id,account_id,account_name,token_status,verified_at,revision) VALUES(true,$1,$2,'account-1','Example account','active',now(),1) ON CONFLICT (id) DO UPDATE SET token_cipher=excluded.token_cipher,key_id=excluded.key_id", cloudflare, kid); e != nil {
		t.Fatal(e)
	}
}

func countKid(t *testing.T, a *App, sql string) map[string]int64 {
	t.Helper()
	rows, e := a.db.Query(context.Background(), sql)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var kid string
		var n int64
		if e := rows.Scan(&kid, &n); e != nil {
			t.Fatal(e)
		}
		out[kid] = n
	}
	if e := rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

func drained(t *testing.T, a *App) bool {
	t.Helper()
	for _, sql := range []string{
		"SELECT key_id,count(*) FROM acme_accounts GROUP BY key_id",
		"SELECT key_id,count(*) FROM certificates WHERE key_cipher IS NOT NULL GROUP BY key_id",
		"SELECT key_id,count(*) FROM dns_credentials GROUP BY key_id",
		"SELECT key_id,count(*) FROM notification_channels GROUP BY key_id",
		"SELECT key_id,count(*) FROM identity_providers WHERE secret_cipher IS NOT NULL GROUP BY key_id",
		"SELECT totp_key_id,count(*) FROM administrators WHERE totp_secret_cipher IS NOT NULL GROUP BY totp_key_id",
		"SELECT key_id,count(*) FROM bot_challenges GROUP BY key_id",
		"SELECT key_id,count(*) FROM rate_state WHERE password_cipher IS NOT NULL GROUP BY key_id",
		"SELECT key_id,count(*) FROM ai_provider WHERE key_cipher IS NOT NULL GROUP BY key_id",
		"SELECT key_id,count(*) FROM cloudflare_connections GROUP BY key_id",
	} {
		for kid := range countKid(t, a, sql) {
			if kid != a.cfg.KeyID {
				return false
			}
		}
	}
	return true
}

// TestKeyRotationRefusesRemovedKey proves the fail-closed startup check: with
// rows sealed under an unconfigured identifier, initialization fails naming
// the tables and the identifier; configuring the ring lifts the refusal.
func TestKeyRotationRefusesRemovedKey(t *testing.T) {
	cfg := testDB(t)
	primary, old, ringJSON := rotationKeyPair()
	seed := rotationApp(t, cfg, "old", old, "")
	if e := seed.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	seedSealedRows(t, seed, old, 2)
	seed.Close()

	rotated := rotationApp(t, cfg, "new", primary, "")
	e := rotated.initialize(context.Background())
	if e == nil {
		t.Fatal("initialization must fail while rows use an unconfigured key")
	}
	msg := e.Error()
	for _, want := range []string{"unconfigured encryption keys", "certificates", `"old"`} {
		if !strings.Contains(msg, want) {
			t.Fatalf("refusal %q lacks %q", msg, want)
		}
	}
	rotated.rotationCycle(context.Background(), []string{})
	status := rotated.keyRotationStatus()
	unknown, ok := status["unknown_key_ids"].(map[string]map[string]int64)
	if !ok {
		t.Fatalf("status unknown_key_ids %v", status["unknown_key_ids"])
	}
	if unknown["certificates"]["old"] != 3 {
		t.Fatalf("status unknown_key_ids %v", unknown)
	}

	healed := rotationApp(t, cfg, "new", primary, ringJSON)
	if e := healed.initialize(context.Background()); e != nil {
		t.Fatalf("ring must lift the refusal: %v", e)
	}
}

// TestKeyRotationDrainsUnderConcurrentTraffic runs the worker while a reader
// loop refreshes the snapshot and a writer stores a new secret sealed with the
// primary key; the drain finishes and every row becomes primary-sealed, after
// which a ringless deployment may initialize.
func TestKeyRotationDrainsUnderConcurrentTraffic(t *testing.T) {
	cfg := testDB(t)
	primary, old, ringJSON := rotationKeyPair()
	seed := rotationApp(t, cfg, "old", old, "")
	if e := seed.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	seedSealedRows(t, seed, old, 5)
	seed.Close()

	rot := rotationApp(t, cfg, "new", primary, ringJSON)
	if e := rot.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := rot.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rot.runKeyRotation(ctx)

	stop := make(chan struct{})
	readErr := make(chan error, 1)
	go func() {
		defer close(readErr)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if e := rot.refresh(ctx); e != nil {
				readErr <- e
				return
			}
			var id int64
			var cipher []byte
			var kid string
			if e := rot.db.QueryRow(ctx, "SELECT id,secret_cipher,key_id FROM identity_providers ORDER BY id LIMIT 1").Scan(&id, &cipher, &kid); e == nil {
				if _, e := rot.identitySecret(storedIdentityProvider{ID: id, Cipher: cipher, KeyID: kid}); e != nil {
					readErr <- e
					return
				}
			}
		}
	}()
	fresh := mustSeal(t, primary, "new:dns-credential", "fresh-token")
	if _, e := rot.db.Exec(ctx, "INSERT INTO dns_credentials(name,token_cipher,key_id) VALUES('fresh',$1,'new')", fresh); e != nil {
		t.Fatal(e)
	}

	eventually(t, func() bool { return drained(t, rot) })
	close(stop)
	if e := <-readErr; e != nil {
		t.Fatalf("reads failed during rotation: %v", e)
	}
	status := rot.keyRotationStatus()
	if resealed, ok := status["resealed_total"].(int64); !ok || resealed == 0 {
		t.Fatalf("no rows resealed: %v", status)
	}
	if dns := countKid(t, rot, "SELECT key_id,count(*) FROM dns_credentials GROUP BY key_id"); dns["new"] != 6 || dns["old"] != 0 {
		t.Fatalf("dns credentials after drain %v", dns)
	}
	cancel()

	clean := rotationApp(t, cfg, "new", primary, "")
	if e := clean.initialize(context.Background()); e != nil {
		t.Fatalf("removal must be permitted once drained: %v", e)
	}
	if e := clean.refresh(context.Background()); e != nil {
		t.Fatalf("rows unreadable after removal: %v", e)
	}
}

// TestKeyRotationResumesAfterInterruption cancels the worker mid-drain after
// the first batch commits, then restarts it and proves the remainder moves.
func TestKeyRotationResumesAfterInterruption(t *testing.T) {
	cfg := testDB(t)
	primary, old, ringJSON := rotationKeyPair()
	seed := rotationApp(t, cfg, "old", old, "")
	if e := seed.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	seedSealedRows(t, seed, old, resealBatchSize+30)
	seed.Close()

	rot := rotationApp(t, cfg, "new", primary, ringJSON)
	if e := rot.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go rot.runKeyRotation(ctx)
	eventually(t, func() bool {
		rot.rotation.mu.Lock()
		defer rot.rotation.mu.Unlock()
		return rot.rotation.resealed >= resealBatchSize
	})
	cancel()
	dns := countKid(t, rot, "SELECT key_id,count(*) FROM dns_credentials GROUP BY key_id")
	if dns["new"] < resealBatchSize {
		t.Fatalf("first batch did not commit: %v", dns)
	}

	resume, rcancel := context.WithCancel(context.Background())
	go rot.runKeyRotation(resume)
	eventually(t, func() bool { return drained(t, rot) })
	rcancel()
	dns = countKid(t, rot, "SELECT key_id,count(*) FROM dns_credentials GROUP BY key_id")
	if dns["new"] != resealBatchSize+30 || dns["old"] != 0 {
		t.Fatalf("resume left rows behind: %v", dns)
	}
}

// TestKeyRotationRollback flips the old key back to primary with the new key
// ringed; rows sealed during rotation stay readable because the ring resolves
// them.
func TestKeyRotationRollback(t *testing.T) {
	cfg := testDB(t)
	primary, old, ringJSON := rotationKeyPair()
	seed := rotationApp(t, cfg, "old", old, "")
	if e := seed.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	seedSealedRows(t, seed, old, 2)
	seed.Close()

	rot := rotationApp(t, cfg, "new", primary, ringJSON)
	if e := rot.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go rot.runKeyRotation(ctx)
	eventually(t, func() bool { return drained(t, rot) })
	cancel()

	rolled := rotationApp(t, cfg, "old", old, "new:"+b64key(1))
	if e := rolled.initialize(context.Background()); e != nil {
		t.Fatalf("rollback with ringed new key must initialize: %v", e)
	}
	if e := rolled.refresh(context.Background()); e != nil {
		t.Fatalf("rows sealed by the retired key must stay readable: %v", e)
	}
}

// TestKeyRotationMidRotationBackupRestore snapshots sealed tables before the
// drain, restores them after it, and proves the restored old-key rows are
// readable through the ring and then drained again.
func TestKeyRotationMidRotationBackupRestore(t *testing.T) {
	cfg := testDB(t)
	primary, old, ringJSON := rotationKeyPair()
	seed := rotationApp(t, cfg, "old", old, "")
	if e := seed.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	seedSealedRows(t, seed, old, 3)
	ctx := context.Background()
	if _, e := seed.db.Exec(ctx, "CREATE TABLE rotation_bak_certificates AS SELECT * FROM certificates"); e != nil {
		t.Fatal(e)
	}
	if _, e := seed.db.Exec(ctx, "CREATE TABLE rotation_bak_dns AS SELECT * FROM dns_credentials"); e != nil {
		t.Fatal(e)
	}
	seed.Close()

	rot := rotationApp(t, cfg, "new", primary, ringJSON)
	if e := rot.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	wctx, cancel := context.WithCancel(context.Background())
	go rot.runKeyRotation(wctx)
	eventually(t, func() bool { return drained(t, rot) })
	cancel()

	if _, e := rot.db.Exec(ctx, "DELETE FROM certificates"); e != nil {
		t.Fatal(e)
	}
	if _, e := rot.db.Exec(ctx, "DELETE FROM dns_credentials"); e != nil {
		t.Fatal(e)
	}
	if _, e := rot.db.Exec(ctx, "INSERT INTO certificates SELECT * FROM rotation_bak_certificates"); e != nil {
		t.Fatal(e)
	}
	if _, e := rot.db.Exec(ctx, "INSERT INTO dns_credentials SELECT * FROM rotation_bak_dns"); e != nil {
		t.Fatal(e)
	}
	if e := rot.refresh(ctx); e != nil {
		t.Fatalf("mid-rotation backup must restore readable: %v", e)
	}
	wctx2, cancel2 := context.WithCancel(context.Background())
	go rot.runKeyRotation(wctx2)
	eventually(t, func() bool { return drained(t, rot) })
	cancel2()
	if dns := countKid(t, rot, "SELECT key_id,count(*) FROM dns_credentials GROUP BY key_id"); dns["new"] != 3 || dns["old"] != 0 {
		t.Fatalf("restored rows did not drain: %v", dns)
	}
}

// TestKeyRotationStatusRoute proves the management route serves rotation
// state to an authenticated administrator. Sessions live in PostgreSQL, so a
// session opened against the seeding replica authorizes the rotated one.
func TestKeyRotationStatusRoute(t *testing.T) {
	cfg := testDB(t)
	primary, old, ringJSON := rotationKeyPair()
	seed := rotationApp(t, cfg, "old", old, "")
	if e := seed.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	seedServer := httptest.NewServer(seed.Management())
	t.Cleanup(seedServer.Close)
	c := adminClient(t, seedServer)
	drillLogin(t, &c, seed.cfg, "rotation-admin", "rotation-status-password")
	seedSealedRows(t, seed, old, 1)
	seed.Close()

	rotCfg := cfg
	rotCfg.Key, rotCfg.KeyID, rotCfg.PreviousKeys = primary, "new", nil
	ring, e := parsePreviousKeys(ringJSON, "new")
	if e != nil {
		t.Fatal(e)
	}
	rotCfg.PreviousKeys = ring
	rot := newTestReplica(t, rotCfg)
	server := httptest.NewServer(rot.Management())
	t.Cleanup(server.Close)
	c = testAPI{t, c.client, server.URL, c.csrf}
	data := c.call("GET", "/api/key-rotation", nil, 200)
	body := string(data)
	for _, want := range []string{"primary_key_id", "previous_key_ids", "rows_remaining", "unknown_key_ids", "resealed_total"} {
		if !strings.Contains(body, want) {
			t.Fatalf("status body %s lacks %q", body, want)
		}
	}
}
