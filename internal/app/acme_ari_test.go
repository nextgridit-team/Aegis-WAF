package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// rfc9773ExampleCertificate is the end-entity certificate from RFC 9773
// Appendix A. Its authority key identifier is
// 69885b6b87464041e1b37b847ba0ae2cde01c8d4 and its DER serial bytes are
// 0087654321, so its ARI certificate identifier is the vector below.
const rfc9773ExampleCertificate = `-----BEGIN CERTIFICATE-----
MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt
cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS
BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu
7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf
qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B
yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb
+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK
-----END CERTIFICATE-----`

func TestARICertIDMatchesRFC9773Example(t *testing.T) {
	t.Parallel()
	block, _ := pem.Decode([]byte(rfc9773ExampleCertificate))
	if block == nil {
		t.Fatal("example certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	id, err := ariCertID(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Fatalf("ARI certificate identifier = %q, want the RFC 9773 example", id)
	}
	if _, err := ariCertID(&x509.Certificate{SerialNumber: big.NewInt(1)}); err == nil {
		t.Fatal("a certificate without an authority key identifier must be refused")
	}
}

func TestARIRenewalTimeChoosesInsideWindow(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	futureStart, futureEnd := now.Add(2*time.Hour), now.Add(4*time.Hour)
	for range 32 {
		chosen := ariRenewalTime(now, futureStart, futureEnd)
		if chosen.Before(futureStart) || !chosen.Before(futureEnd) {
			t.Fatalf("chosen renewal time %s is outside [%s, %s)", chosen, futureStart, futureEnd)
		}
	}
	if chosen := ariRenewalTime(now, now.Add(-4*time.Hour), now.Add(-time.Hour)); !chosen.Equal(now) {
		t.Fatalf("a window that already passed must renew now, got %s", chosen)
	}
	partialStart, partialEnd := now.Add(-time.Hour), now.Add(time.Hour)
	for range 32 {
		chosen := ariRenewalTime(now, partialStart, partialEnd)
		if chosen.Before(now) || !chosen.Before(partialEnd) {
			t.Fatalf("partially passed window chose %s outside [%s, %s)", chosen, now, partialEnd)
		}
	}
	if chosen := ariRenewalTime(now, now, now); !chosen.Equal(now) {
		t.Fatalf("an empty window must renew now, got %s", chosen)
	}
}

func TestARIRetryAfterParsing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"", ariDefaultInterval},
		{"0", ariMinInterval},
		{"30", ariMinInterval},
		{"600", 10 * time.Minute},
		{"1000000", ariMaxInterval},
	} {
		got, err := ariRetryAfter(tc.value)
		if err != nil || got != tc.want {
			t.Fatalf("Retry-After %q = %v, %v; want %v", tc.value, got, err, tc.want)
		}
	}
	when := time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
	got, err := ariRetryAfter(when)
	if err != nil || got < ariMinInterval || got > 2*time.Minute {
		t.Fatalf("HTTP-date Retry-After = %v, %v; want within [1m, 2m]", got, err)
	}
	if _, err := ariRetryAfter("later"); err == nil {
		t.Fatal("invalid Retry-After must be refused")
	}
}

func TestACMEOrderSignatureAndPayload(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := acmeSignedOrder(acmeOrderSigning{Key: key, KID: "https://ca.example/acct/1", Nonce: "nonce-1", URL: "https://ca.example/new-order", Predecessor: "aki.serial"}, []string{"app.example.com", "www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &jws); err != nil {
		t.Fatal(err)
	}
	protectedBytes, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		t.Fatal(err)
	}
	var protected map[string]string
	if err := json.Unmarshal(protectedBytes, &protected); err != nil {
		t.Fatal(err)
	}
	if protected["alg"] != "ES256" || protected["kid"] != "https://ca.example/acct/1" || protected["nonce"] != "nonce-1" || protected["url"] != "https://ca.example/new-order" {
		t.Fatalf("protected header = %v", protected)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var payload acmeOrderRequest
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Replaces != "aki.serial" || len(payload.Identifiers) != 2 || payload.Identifiers[0].Value != "app.example.com" || payload.Identifiers[1].Type != "dns" {
		t.Fatalf("order payload = %+v", payload)
	}
	signature, err := base64.RawURLEncoding.DecodeString(jws.Signature)
	if err != nil || len(signature) != 64 {
		t.Fatalf("ES256 signature must be 64 raw bytes: len=%d err=%v", len(signature), err)
	}
	digest := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
		t.Fatal("ACME order signature does not verify")
	}
	plainRaw, err := acmeSignedOrder(acmeOrderSigning{Key: key, KID: "kid", Nonce: "n", URL: "https://ca.example/new-order"}, []string{"app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(plainRaw, &jws); err != nil {
		t.Fatal(err)
	}
	plainPayload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plainPayload), "replaces") {
		t.Fatalf("order without a predecessor must not carry replaces: %s", plainPayload)
	}
}

// ariTestChain creates a CA and a leaf certificate carrying an authority key
// identifier, returning the PEM chain and the parsed leaf.
func ariTestChain(t *testing.T, serial int64) (string, *x509.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ARI Test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "ari.example.com"}, DNSNames: []string{"ari.example.com"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(60 * 24 * time.Hour), AuthorityKeyId: caCert.SubjectKeyId, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return chain, leaf
}

func insertARICertificate(ctx context.Context, t *testing.T, a *App, directory, chain string) int64 {
	t.Helper()
	var account int64
	if err := a.db.QueryRow(ctx, "INSERT INTO acme_accounts(directory,email,key_cipher,key_id,account_url) VALUES($1,'ari@example.com',decode('00','hex'),'test',$2) ON CONFLICT(directory) DO UPDATE SET directory=EXCLUDED.directory RETURNING id", directory, directory+"/acct/1").Scan(&account); err != nil {
		t.Fatal(err)
	}
	var cert int64
	if err := a.db.QueryRow(ctx, "INSERT INTO certificates(name,origin,domains,chain_pem,not_before,not_after,issuer,account_id) VALUES('ARI certificate','acme',ARRAY['ari.example.com'],$1,now()-interval '1 day',now()+interval '44 days','Test CA',$2) RETURNING id", chain, account).Scan(&cert); err != nil {
		t.Fatal(err)
	}
	return cert
}

func readARIRow(ctx context.Context, t *testing.T, a *App, cert int64) (start, end, suggested, next *time.Time, failures int) {
	t.Helper()
	if err := a.db.QueryRow(ctx, "SELECT ari_window_start,ari_window_end,ari_suggested_at,ari_next_check_at,ari_failures FROM certificates WHERE id=$1", cert).Scan(&start, &end, &suggested, &next, &failures); err != nil {
		t.Fatal(err)
	}
	return start, end, suggested, next, failures
}

func readRenewalPlan(ctx context.Context, t *testing.T, a *App, cert int64) (time.Time, string) {
	t.Helper()
	var due time.Time
	var source string
	if err := a.db.QueryRow(ctx, "SELECT "+certificateRenewalDueSQL+","+certificateRenewalSourceSQL+" FROM certificates c WHERE c.id=$1", cert).Scan(&due, &source); err != nil {
		t.Fatal(err)
	}
	return due, source
}

// TestACMERenewalInformationPolling covers the ARI answer shapes: a normal
// future window shared by two replicas (one request), a window already in the
// past that renews at once with one replacement job, an invalid answer that
// falls back to the default timing, a temporary failure with backoff and
// recovery, and a CA that does not advertise ARI.
func TestACMERenewalInformationPolling(t *testing.T) {
	cfg := testDB(t)
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	ctx := context.Background()
	ca := newTestCA(t, a, b)
	defer ca.server.Close()
	swapDefaultTransport(t, ca.server.Client().Transport)
	ca.ariEnabled.Store(true)
	ca.ariRetry.Store("120")
	ca.ariStart.Store(time.Now().Add(2 * time.Hour).Unix())
	ca.ariEnd.Store(time.Now().Add(4 * time.Hour).Unix())
	chain, leaf := ariTestChain(t, 4242)
	directory := ca.server.URL + "/directory"
	expectedID, err := ariCertID(leaf)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("normal window shared by two replicas", func(t *testing.T) {
		cert := insertARICertificate(ctx, t, a, directory, chain)
		var wg sync.WaitGroup
		for _, replica := range []*App{a, b} {
			wg.Add(1)
			go func(app *App) { defer wg.Done(); app.pollARI(ctx) }(replica)
		}
		wg.Wait()
		if got := ca.ariRequests.Load(); got != 1 {
			t.Fatalf("two replicas made %d renewal information requests, want 1", got)
		}
		ca.mu.Lock()
		if len(ca.ariIDs) != 1 || ca.ariIDs[0] != expectedID {
			t.Fatalf("renewal information identifiers = %v, want %q", ca.ariIDs, expectedID)
		}
		ca.mu.Unlock()
		start, end, suggested, next, failures := readARIRow(ctx, t, a, cert)
		if start == nil || end == nil || suggested == nil || next == nil || failures != 0 {
			t.Fatalf("stored ARI answer incomplete: start=%v end=%v suggested=%v next=%v failures=%d", start, end, suggested, next, failures)
		}
		if start.Unix() != ca.ariStart.Load() || end.Unix() != ca.ariEnd.Load() {
			t.Fatalf("stored window [%s, %s] does not match the CA window", start, end)
		}
		if suggested.Before(*start) || !suggested.Before(*end) || !suggested.After(time.Now()) {
			t.Fatalf("suggested renewal %s is not inside the future window [%s, %s)", suggested, start, end)
		}
		if wait := time.Until(*next); wait < 90*time.Second || wait > 130*time.Second {
			t.Fatalf("next ARI check in %s, want about the 120s Retry-After", wait)
		}
		due, source := readRenewalPlan(ctx, t, a, cert)
		if source != "ca" || !due.Equal(*suggested) {
			t.Fatalf("planned renewal = %s from %q, want the CA suggestion %s", due, source, suggested)
		}
		// The CA may move the window: the next check follows Retry-After.
		ca.ariStart.Store(time.Now().Add(5 * time.Hour).Unix())
		ca.ariEnd.Store(time.Now().Add(7 * time.Hour).Unix())
		if _, err := b.db.Exec(ctx, "UPDATE certificates SET ari_next_check_at=now() WHERE id=$1", cert); err != nil {
			t.Fatal(err)
		}
		a.pollARI(ctx)
		if got := ca.ariRequests.Load(); got != 2 {
			t.Fatalf("renewal information requests after next check = %d, want 2", got)
		}
		_, _, moved, _, _ := readARIRow(ctx, t, a, cert)
		if moved == nil || moved.Unix() < ca.ariStart.Load() || moved.Unix() >= ca.ariEnd.Load() {
			t.Fatalf("moved window was not adopted: %v", moved)
		}
	})

	t.Run("past window renews immediately once across replicas", func(t *testing.T) {
		cert := insertARICertificate(ctx, t, a, directory, chain)
		ca.ariStart.Store(time.Now().Add(-3 * time.Hour).Unix())
		ca.ariEnd.Store(time.Now().Add(-time.Hour).Unix())
		ca.ariRetry.Store("600")
		a.pollARI(ctx)
		before := time.Now()
		_, _, suggested, _, failures := readARIRow(ctx, t, a, cert)
		if suggested == nil || suggested.After(before) || failures != 0 {
			t.Fatalf("past window did not schedule renewal now: suggested=%v failures=%d", suggested, failures)
		}
		due, source := readRenewalPlan(ctx, t, a, cert)
		if source != "ca" || due.After(before) {
			t.Fatalf("past window planned renewal = %s from %q, want now from ca", due, source)
		}
		var wg sync.WaitGroup
		for _, replica := range []*App{a, b} {
			wg.Add(1)
			go func(app *App) { defer wg.Done(); app.schedule(ctx) }(replica)
		}
		wg.Wait()
		var jobs int
		if err := a.db.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE certificate_id=$1", cert).Scan(&jobs); err != nil {
			t.Fatal(err)
		}
		if jobs != 1 {
			t.Fatalf("past window queued %d jobs across two replicas, want 1", jobs)
		}
	})

	t.Run("invalid answer falls back to the default timing", func(t *testing.T) {
		cert := insertARICertificate(ctx, t, a, directory, chain)
		ca.ariStart.Store(0)
		ca.ariEnd.Store(0)
		ca.ariRetry.Store("120")
		ca.ariRaw.Store(`{"suggestedWindow":{"start":"2026-01-02T00:00:00Z","end":"2026-01-01T00:00:00Z"}}`)
		a.pollARI(ctx)
		ca.ariRaw.Store("")
		start, end, suggested, next, failures := readARIRow(ctx, t, a, cert)
		if start != nil || end != nil || suggested != nil {
			t.Fatalf("invalid answer left ARI state behind: start=%v end=%v suggested=%v", start, end, suggested)
		}
		if failures != 1 || next == nil {
			t.Fatalf("invalid answer stored failures=%d next=%v", failures, next)
		}
		if wait := time.Until(*next); wait < 5*time.Hour || wait > 7*time.Hour {
			t.Fatalf("long-term failure next check in %s, want about six hours", wait)
		}
		due, source := readRenewalPlan(ctx, t, a, cert)
		if source != "default" {
			t.Fatalf("fallback renewal source = %q, want default", source)
		}
		if remaining := time.Until(due); remaining < 28*24*time.Hour || remaining > 30*24*time.Hour {
			t.Fatalf("fallback planned renewal in %s, want the 15-day window of a 45-day certificate", remaining)
		}
	})

	t.Run("unreachable answer backs off and recovers", func(t *testing.T) {
		cert := insertARICertificate(ctx, t, a, directory, chain)
		ca.ariStatus.Store(http.StatusInternalServerError)
		a.pollARI(ctx)
		_, _, suggested, next, failures := readARIRow(ctx, t, a, cert)
		if suggested != nil || failures != 1 || next == nil {
			t.Fatalf("server error stored suggested=%v failures=%d next=%v", suggested, failures, next)
		}
		if wait := time.Until(*next); wait < 45*time.Second || wait > 75*time.Second {
			t.Fatalf("temporary failure next check in %s, want about one minute", wait)
		}
		ca.ariStatus.Store(0)
		ca.ariRetry.Store("300")
		if _, err := a.db.Exec(ctx, "UPDATE certificates SET ari_next_check_at=now() WHERE id=$1", cert); err != nil {
			t.Fatal(err)
		}
		a.pollARI(ctx)
		_, _, suggested, next, failures = readARIRow(ctx, t, a, cert)
		if suggested == nil || failures != 0 || next == nil {
			t.Fatalf("recovery stored suggested=%v failures=%d next=%v", suggested, failures, next)
		}
	})

	t.Run("CA without ARI keeps the default timing", func(t *testing.T) {
		cert := insertARICertificate(ctx, t, a, directory, chain)
		ca.ariEnabled.Store(false)
		requests := ca.ariRequests.Load()
		a.pollARI(ctx)
		ca.ariEnabled.Store(true)
		if got := ca.ariRequests.Load(); got != requests {
			t.Fatalf("CA without ARI received %d renewal information requests", got-requests)
		}
		_, _, suggested, next, failures := readARIRow(ctx, t, a, cert)
		if suggested != nil || failures != 1 || next == nil {
			t.Fatalf("missing ARI stored suggested=%v failures=%d next=%v", suggested, failures, next)
		}
		if wait := time.Until(*next); wait < 23*time.Hour || wait > 25*time.Hour {
			t.Fatalf("CA without ARI rechecked in %s, want daily", wait)
		}
		due, source := readRenewalPlan(ctx, t, a, cert)
		if source != "default" || time.Until(due) < 28*24*time.Hour || time.Until(due) > 30*24*time.Hour {
			t.Fatalf("CA without ARI planned renewal = %s from %q, want the default window", due, source)
		}
	})
}

// TestACMEARIOrderReplaces renews a test-CA certificate on two replicas at
// once and proves one order is sent, it names the predecessor certificate and
// the replacement carries a new private key; a CA that answers alreadyReplaced
// gets a plain order instead.
func TestACMEARIOrderReplaces(t *testing.T) {
	cfg := testDB(t)
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	ctx := context.Background()
	ca := newTestCA(t, a, b)
	defer ca.server.Close()
	swapDefaultTransport(t, ca.server.Client().Transport)
	ca.ariEnabled.Store(true)
	material, _, err := privateKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := seal(cfg.Key, cfg.KeyID+":account", material)
	if err != nil {
		t.Fatal(err)
	}
	var account int64
	if err := a.db.QueryRow(ctx, "INSERT INTO acme_accounts(directory,email,key_cipher,key_id,account_url) VALUES($1,'ops@example.com',$2,$3,$4) RETURNING id", ca.server.URL+"/directory", sealed, cfg.KeyID, ca.server.URL+"/account/1").Scan(&account); err != nil {
		t.Fatal(err)
	}
	var cert int64
	if err := a.db.QueryRow(ctx, "INSERT INTO certificates(name,origin,domains,challenge_type,account_id) VALUES('ARI order','acme',ARRAY['acme.example.com'],'http-01',$1) RETURNING id", account).Scan(&cert); err != nil {
		t.Fatal(err)
	}
	var job int64
	if err := a.db.QueryRow(ctx, "INSERT INTO jobs(certificate_id) VALUES($1) RETURNING id", cert).Scan(&job); err != nil {
		t.Fatal(err)
	}
	a.runJob(ctx, job, cert)
	var chain, status, message string
	var keyCipher []byte
	if err := a.db.QueryRow(ctx, "SELECT chain_pem,key_cipher,status,error FROM jobs JOIN certificates ON certificates.id=jobs.certificate_id WHERE jobs.id=$1", job).Scan(&chain, &keyCipher, &status, &message); err != nil {
		t.Fatal(err)
	}
	if status != "succeeded" || chain == "" {
		t.Fatalf("initial issuance status=%q error=%q", status, message)
	}
	oldLeaf, err := pemLeaf(chain)
	if err != nil {
		t.Fatal(err)
	}
	expectedID, err := ariCertID(oldLeaf)
	if err != nil {
		t.Fatal(err)
	}
	var renewJob int64
	if err := a.db.QueryRow(ctx, "INSERT INTO jobs(certificate_id) VALUES($1) RETURNING id", cert).Scan(&renewJob); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, replica := range []*App{a, b} {
		wg.Add(1)
		go func(app *App) { defer wg.Done(); app.runJob(ctx, renewJob, cert) }(replica)
	}
	wg.Wait()
	var newChain string
	var newKey []byte
	if err := b.db.QueryRow(ctx, "SELECT j.status,j.error,c.chain_pem,c.key_cipher FROM jobs j JOIN certificates c ON c.id=j.certificate_id WHERE j.id=$1", renewJob).Scan(&status, &message, &newChain, &newKey); err != nil {
		t.Fatal(err)
	}
	if status != "succeeded" {
		t.Fatalf("renewal status=%q error=%q", status, message)
	}
	if orders := ca.orders.Load(); orders != 2 {
		t.Fatalf("two replicas placed %d orders, want 2 (one issue and one replacement)", orders)
	}
	replaces := ca.recordedReplaces()
	if len(replaces) != 2 || replaces[0] != "" || replaces[1] != expectedID {
		t.Fatalf("order replaces values = %v, want [\"\", %q]", replaces, expectedID)
	}
	if newChain == chain || bytes.Equal(newKey, keyCipher) {
		t.Fatal("replacement did not install new certificate material and a new private key")
	}
	ca.ariReplaced.Store(true)
	var thirdJob int64
	if err := a.db.QueryRow(ctx, "INSERT INTO jobs(certificate_id) VALUES($1) RETURNING id", cert).Scan(&thirdJob); err != nil {
		t.Fatal(err)
	}
	a.runJob(ctx, thirdJob, cert)
	if err := a.db.QueryRow(ctx, "SELECT status,error FROM jobs WHERE id=$1", thirdJob).Scan(&status, &message); err != nil {
		t.Fatal(err)
	}
	if status != "succeeded" {
		t.Fatalf("alreadyReplaced fallback status=%q error=%q", status, message)
	}
	replaces = ca.recordedReplaces()
	if len(replaces) != 4 || replaces[2] == "" || replaces[3] != "" {
		t.Fatalf("alreadyReplaced fallback order replaces = %v, want a replaced order then a plain one", replaces)
	}
}
