package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// decodeCacheApp builds the bare replica a snapshot-cache decode test needs:
// sealed identity and no database.
func decodeCacheApp(t *testing.T, maxAge time.Duration) *App {
	t.Helper()
	return &App{cfg: Config{Key: make([]byte, 32), KeyID: "primary", DatabaseURL: "postgres://decode-cache-test", SnapshotCacheMaxAge: maxAge}}
}

// decodeCacheBase returns the smallest valid cached snapshot: every section
// is empty so one test can add only the field it exercises.
func decodeCacheBase(now time.Time) cachedSnapshot {
	return cachedSnapshot{
		Format: snapshotCacheFormat, At: now, Version: 2,
		EdgeBlocks:          map[int64]cachedEdgeBlock{},
		Canaries:            map[int64]cachedCanary{},
		RuleSetWatches:      map[int64]cachedRuleSetWatch{},
		ManagedSets:         map[string]signatureSet{},
		Declarations:        map[int64][]fieldDeclaration{},
		Contracts:           map[int64]json.RawMessage{},
		Certificates:        map[int64]cachedCertificate{},
		Sites:               []Site{},
		Rules:               map[int64][]cachedRule{},
		Capture:             map[int64]TrafficSettings{},
		Protection:          map[int64]ProtectionSettings{},
		Bindings:            map[int64][]cachedBinding{},
		TemporaryBlocks:     map[int64][]cachedTemporaryBlock{},
		EmergencyRules:      map[int64][]cachedEmergencyRule{},
		ContractEnforcement: map[int64]contractEnforcementSettings{},
	}
}

func decodeCacheSeal(t *testing.T, a *App, cache cachedSnapshot) []byte {
	t.Helper()
	raw, e := json.Marshal(cache)
	if e != nil {
		t.Fatal(e)
	}
	sealed, e := seal(a.cfg.Key, a.cacheAAD(), raw)
	if e != nil {
		t.Fatal(e)
	}
	return sealed
}

func decodeCacheAccepts(t *testing.T, a *App, cache cachedSnapshot, now time.Time) *snapshot {
	t.Helper()
	restored, e := a.decodeSnapshot(decodeCacheSeal(t, a, cache), now)
	if e != nil {
		t.Fatalf("decode refused a valid cache: %s", e)
	}
	return restored
}

func decodeCacheRefuses(t *testing.T, a *App, cache cachedSnapshot, now time.Time, want string) {
	t.Helper()
	_, e := a.decodeSnapshot(decodeCacheSeal(t, a, cache), now)
	if e == nil {
		t.Fatalf("decode accepted cache; want error %q", want)
	}
	if want != "" && !strings.Contains(e.Error(), want) {
		t.Fatalf("decode error = %q; want %q", e.Error(), want)
	}
}

func decodeCacheSite(id int64, host string) Site {
	return Site{ID: id, Hostnames: []string{host}, Upstream: "http://127.0.0.1:9"}
}

func decodeCacheBinding(id int64) cachedBinding {
	return cachedBinding{ID: id, Revision: 1, Name: "Baseline", Priority: 10000, Protection: defaultProtection()}
}

func decodeCacheRule() cachedRule {
	return cachedRule{ID: 1, Spec: probeRule("path", "", "equals", "/.env"), Expires: time.Now().Add(time.Hour)}
}

func decodeCacheCertificate(t *testing.T, host string) cachedCertificate {
	t.Helper()
	now := time.Now()
	chain, key := testCertificate(t, []string{host}, 1, now.Add(-time.Hour), now.Add(time.Hour))
	pair, e := tls.X509KeyPair([]byte(chain), []byte(key))
	if e != nil {
		t.Fatal(e)
	}
	plain, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	return cachedCertificate{Chain: [][]byte{pair.Certificate[0]}, Key: plain}
}

func decodeCacheIdentityKey(t *testing.T, kid string, active bool) cachedIdentitySigningKey {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	plain, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return cachedIdentitySigningKey{KID: kid, Key: plain, Active: active, VerifyUntil: time.Now().Add(time.Hour)}
}

func decodeCacheSignatureSet(t *testing.T) (signatureSet, managedSignatureOptions, string) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		t.Fatal(e)
	}
	return set, options, managedEngineKey(validated)
}

func TestDecodeSnapshotFreshness(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, 0)
	for name, at := range map[string]time.Time{
		"current":       now,
		"oldest exact":  now.Add(-24 * time.Hour),
		"future exact":  now.Add(5 * time.Minute),
		"old accepted":  now.Add(-23 * time.Hour),
		"future inside": now.Add(4 * time.Minute),
	} {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			cache.At = at
			restored := decodeCacheAccepts(t, a, cache, now)
			if restored.version != 2 {
				t.Fatalf("restored version = %d; want 2", restored.version)
			}
		})
	}
	for name, at := range map[string]time.Time{
		"too old":        now.Add(-24*time.Hour - time.Second),
		"too far future": now.Add(5*time.Minute + time.Second),
	} {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			cache.At = at
			decodeCacheRefuses(t, a, cache, now, "snapshot cache format or freshness rejected")
		})
	}
	short := decodeCacheApp(t, time.Hour)
	for name, mutate := range map[string]func(*cachedSnapshot){
		"format":   func(c *cachedSnapshot) { c.Format = snapshotCacheFormat - 1 },
		"version":  func(c *cachedSnapshot) { c.Version = 0 },
		"zero at":  func(c *cachedSnapshot) { c.At = time.Time{} },
		"over age": func(c *cachedSnapshot) { c.At = now.Add(-time.Hour - time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			mutate(&cache)
			decodeCacheRefuses(t, short, cache, now, "snapshot cache format or freshness rejected")
		})
	}
	cache := decodeCacheBase(now)
	cache.At = now.Add(-30 * time.Minute)
	decodeCacheAccepts(t, short, cache, now)
}

func TestDecodeSnapshotBrokenInput(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	if _, e := a.decodeSnapshot([]byte("short"), now); e == nil || !strings.Contains(e.Error(), "invalid encrypted material") {
		t.Fatalf("short ciphertext error = %v", e)
	}
	sealed := decodeCacheSeal(t, a, decodeCacheBase(now))
	tampered := append([]byte{}, sealed...)
	tampered[len(tampered)-1] ^= 1
	if _, e := a.decodeSnapshot(tampered, now); e == nil || !strings.Contains(e.Error(), "message authentication failed") {
		t.Fatalf("tampered ciphertext error = %v", e)
	}
	for name, raw := range map[string][]byte{
		"malformed json": []byte("{not json"),
		"empty json":     {},
	} {
		t.Run(name, func(t *testing.T) {
			bad, e := seal(a.cfg.Key, a.cacheAAD(), raw)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = a.decodeSnapshot(bad, now); e == nil {
				t.Fatal("malformed plaintext accepted")
			}
		})
	}
}

func TestDecodeSnapshotIdentityKeys(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	t.Run("capacity", func(t *testing.T) {
		cache := decodeCacheBase(now)
		cache.IdentitySigningKeys = make([]cachedIdentitySigningKey, identitySigningKeyMax+1)
		decodeCacheRefuses(t, a, cache, now, "cached identity signing key capacity exceeded")
	})
	t.Run("invalid", func(t *testing.T) {
		cache := decodeCacheBase(now)
		cache.IdentitySigningKeys = []cachedIdentitySigningKey{{KID: "kid", Key: []byte("bad")}}
		decodeCacheRefuses(t, a, cache, now, "cached identity signing key is invalid")
	})
	t.Run("valid", func(t *testing.T) {
		key := decodeCacheIdentityKey(t, "kid-1", true)
		cache := decodeCacheBase(now)
		cache.IdentitySigningKeys = []cachedIdentitySigningKey{key}
		restored := decodeCacheAccepts(t, a, cache, now)
		if len(restored.identitySigningKeys) != 1 {
			t.Fatalf("restored keys = %d; want 1", len(restored.identitySigningKeys))
		}
		got := restored.identitySigningKeys[0]
		if got.kid != "kid-1" || !got.active || !got.verifyUntil.Equal(key.VerifyUntil) || got.key == nil {
			t.Fatalf("restored key = %+v", got)
		}
	})
}

func TestDecodeSnapshotTemporaryBlocks(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	expires := now.Add(time.Hour)
	cases := map[string]struct {
		blocks []cachedTemporaryBlock
		want   string
	}{
		"capacity":     {make([]cachedTemporaryBlock, maxActiveTemporaryBlocks+1), "cached temporary block capacity exceeded"},
		"invalid id":   {[]cachedTemporaryBlock{{ID: 0, SiteID: 1, ExpiresAt: expires}}, "invalid cached temporary block"},
		"invalid path": {[]cachedTemporaryBlock{{ID: 1, SiteID: 1, PathPrefix: "docs", ExpiresAt: expires}}, "invalid cached temporary block path"},
		"invalid cidr": {[]cachedTemporaryBlock{{ID: 1, SiteID: 1, SourceCIDRs: []string{"bad"}, ExpiresAt: expires}}, "temporary block 1: invalid source CIDR"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			cache.TemporaryBlocks[1] = tc.blocks
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	cache := decodeCacheBase(now)
	cache.TemporaryBlocks[1] = []cachedTemporaryBlock{{ID: 1, SiteID: 1, SourceCIDRs: []string{"203.0.113.0/24"}, PathPrefix: "/private/", ExpiresAt: expires}}
	restored := decodeCacheAccepts(t, a, cache, now)
	block := restored.temporaryBlocks[1][0]
	if block.ID != 1 || block.PathPrefix != "/private/" || len(block.SourceCIDRs) != 1 || !block.ExpiresAt.Equal(expires) {
		t.Fatalf("restored block = %+v", block)
	}
}

func TestDecodeSnapshotEmergencyRules(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	valid := func() cachedEmergencyRule {
		return cachedEmergencyRule{ID: 1, SiteID: 1, RuleID: 1, Spec: probeRule("path", "", "equals", "/.env"), ExpiresAt: now.Add(time.Hour)}
	}
	cases := map[string]struct {
		entries []cachedEmergencyRule
		want    string
	}{
		"capacity": {make([]cachedEmergencyRule, maxActiveEmergencyRules+1), "cached emergency rule capacity exceeded"},
		"invalid":  {[]cachedEmergencyRule{{ID: 0}}, "invalid cached emergency rule"},
		"bad spec": {[]cachedEmergencyRule{func() cachedEmergencyRule {
			r := valid()
			r.Spec.SchemaVersion = 0
			return r
		}()}, "schema_version must be 1"},
		"no expiry": {[]cachedEmergencyRule{func() cachedEmergencyRule {
			r := valid()
			r.ExpiresAt = time.Time{}
			return r
		}()}, "cached emergency rule has no expiry"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			cache.EmergencyRules[1] = tc.entries
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	permanent := valid()
	permanent.Permanent = true
	permanent.ExpiresAt = time.Time{}
	cache := decodeCacheBase(now)
	cache.EmergencyRules[1] = []cachedEmergencyRule{permanent}
	restored := decodeCacheAccepts(t, a, cache, now)
	if entry := restored.emergencyRules[1][0]; !entry.Permanent || entry.RuleID != 1 {
		t.Fatalf("restored emergency rule = %+v", entry)
	}
}

func TestDecodeSnapshotDeclarationsAndContracts(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"declaration invalid": {func(c *cachedSnapshot) {
			c.Declarations[1] = []fieldDeclaration{{PathPrefix: "", FieldName: "field"}}
		}, "field declarations require a path prefix starting with / that fits 1024 bytes"},
		"declaration count": {func(c *cachedSnapshot) {
			c.Declarations[1] = make([]fieldDeclaration, declarationLimit+1)
		}, "at most 32 field declarations per application"},
		"contract array": {func(c *cachedSnapshot) {
			c.Contracts[1] = json.RawMessage(`[]`)
		}, "invalid cached API contract"},
		"contract paths shape": {func(c *cachedSnapshot) {
			c.Contracts[1] = json.RawMessage(`{"paths":5}`)
		}, "invalid cached API contract"},
		"enforcement mode": {func(c *cachedSnapshot) {
			c.ContractEnforcement[1] = contractEnforcementSettings{SchemaViolations: "bogus"}
		}, "invalid cached API contract enforcement"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	cache := decodeCacheBase(now)
	cache.Declarations[1] = []fieldDeclaration{{PathPrefix: "/x", FieldName: "field"}}
	cache.Contracts[1] = json.RawMessage(`{"openapi":"3.0.3","paths":{"/x":{"get":{"responses":{}}}}}`)
	cache.ContractEnforcement[1] = contractEnforcementSettings{}
	restored := decodeCacheAccepts(t, a, cache, now)
	declaration := restored.siteDeclarations[1][0]
	if declaration.Location != "form" || declaration.ContentType != "rich-text" {
		t.Fatalf("declaration defaults = %+v", declaration)
	}
	if restored.contracts[1] == nil {
		t.Fatal("restored API contract missing")
	}
	enforcement := restored.contractEnforcement[1]
	if enforcement.SchemaViolations != contractEnforcementObserve || enforcement.UndeclaredEndpoints != contractEnforcementObserve {
		t.Fatalf("enforcement defaults = %+v", enforcement)
	}
}

func TestDecodeSnapshotRateStateManagedSetsAndCertificates(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	set, _, _ := decodeCacheSignatureSet(t)
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"rate namespace": {func(c *cachedSnapshot) {
			c.RateState = &storedRateState{}
		}, "invalid rate-state namespace"},
		"rate settings": {func(c *cachedSnapshot) {
			c.RateState = &storedRateState{Namespace: "ns", Settings: rateStateSettings{Backend: "bogus"}}
		}, "backend must be memory or redis (Redis/Dragonfly compatible)"},
		"rate unknown key": {func(c *cachedSnapshot) {
			c.RateState = &storedRateState{Namespace: "ns", Cipher: []byte{1}, KeyID: "missing"}
		}, "unknown rate-state encryption key"},
		"rate cipher": {func(c *cachedSnapshot) {
			c.RateState = &storedRateState{Namespace: "ns", Cipher: []byte("short"), KeyID: "primary"}
		}, "invalid encrypted material"},
		"set id mismatch": {func(c *cachedSnapshot) {
			c.ManagedSets["other"] = set
		}, "cached signature set integrity rejected"},
		"set no files": {func(c *cachedSnapshot) {
			c.ManagedSets["x"] = signatureSet{ID: "x"}
		}, "invalid signature bundle file count"},
		"certificate empty": {func(c *cachedSnapshot) {
			c.Certificates[1] = cachedCertificate{}
		}, "failed to find any PEM data"},
		"certificate key": {func(c *cachedSnapshot) {
			cert := decodeCacheCertificate(t, "cached.test")
			cert.Key = []byte("bad")
			c.Certificates[1] = cert
		}, "failed to parse private key"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	cache := decodeCacheBase(now)
	cache.RateState = &storedRateState{Namespace: "ns"}
	cache.ManagedSets[set.ID] = set
	cache.Certificates[1] = decodeCacheCertificate(t, "cached.test")
	restored := decodeCacheAccepts(t, a, cache, now)
	if restored.rateState == nil || restored.rateState.stored.Settings.Backend != "memory" || restored.rateState.stored.Settings.TimeoutMS != 100 || restored.rateState.password != "" {
		t.Fatalf("restored rate state = %+v", restored.rateState)
	}
	if len(restored.managedSets) != 1 || restored.managedSets[set.ID].ID != set.ID {
		t.Fatalf("restored managed sets = %+v", restored.managedSets)
	}
	if restored.certificates[1] == nil || restored.certificates[1].Leaf == nil {
		t.Fatalf("restored certificate = %+v", restored.certificates[1])
	}
}

func TestDecodeSnapshotSites(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	cert := decodeCacheCertificate(t, "cached.test")
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"bad upstream parse": {func(c *cachedSnapshot) {
			site := decodeCacheSite(1, "cached.test")
			site.Upstream = "://bad"
			c.Sites = []Site{site}
		}, "invalid cached upstream"},
		"bad upstream scheme": {func(c *cachedSnapshot) {
			site := decodeCacheSite(1, "cached.test")
			site.Upstream = "ftp://127.0.0.1:9"
			c.Sites = []Site{site}
		}, "invalid cached upstream"},
		"bad upstream host": {func(c *cachedSnapshot) {
			site := decodeCacheSite(1, "cached.test")
			site.Upstream = "http:///path"
			c.Sites = []Site{site}
		}, "invalid cached upstream"},
		"bad headers": {func(c *cachedSnapshot) {
			site := decodeCacheSite(1, "cached.test")
			site.Headers = &HeaderSettings{ForwardedHeaders: "bogus"}
			c.Sites = []Site{site}
		}, "forwarded_headers must be standard or off"},
		"bad traffic profile": {func(c *cachedSnapshot) {
			site := decodeCacheSite(1, "cached.test")
			site.TrafficProfile = "bogus"
			c.Sites = []Site{site}
		}, "traffic_profile must be web, api or streaming"},
		"bad stream window": {func(c *cachedSnapshot) {
			site := decodeCacheSite(1, "cached.test")
			site.StreamWindowBytes = 1
			c.Sites = []Site{site}
		}, "stream_window_bytes must be 4096–65536"},
		"missing certificate": {func(c *cachedSnapshot) {
			site := decodeCacheSite(1, "cached.test")
			site.CertificateID = ptrInt64(99)
			c.Sites = []Site{site}
		}, "missing cached certificate"},
		"certificate coverage": {func(c *cachedSnapshot) {
			c.Certificates[1] = decodeCacheCertificate(t, "other.test")
			site := decodeCacheSite(1, "cached.test")
			site.CertificateID = ptrInt64(1)
			c.Sites = []Site{site}
		}, "cached hostname coverage rejected"},
		"invalid hostname case": {func(c *cachedSnapshot) {
			c.Sites = []Site{decodeCacheSite(1, "Cached.Test")}
		}, "invalid cached hostname"},
		"empty hostname": {func(c *cachedSnapshot) {
			c.Sites = []Site{decodeCacheSite(1, "")}
		}, "invalid cached hostname"},
		"duplicate hostname": {func(c *cachedSnapshot) {
			c.Sites = []Site{decodeCacheSite(1, "cached.test"), decodeCacheSite(2, "cached.test")}
		}, "duplicate cached hostname"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	cache := decodeCacheBase(now)
	site := decodeCacheSite(1, "cached.test")
	site.CertificateID = ptrInt64(1)
	cache.Certificates[1] = cert
	cache.Sites = []Site{site}
	restored := decodeCacheAccepts(t, a, cache, now)
	route := restored.routes["cached.test"]
	if route == nil || route.proxy == nil || route.cert == nil {
		t.Fatalf("restored route = %+v", route)
	}
	if route.site.TrafficProfile != "web" || route.site.StreamWindowBytes != 8192 || route.site.Headers == nil || route.site.Headers.ForwardedHeaders != "standard" {
		t.Fatalf("restored site defaults = %+v", route.site)
	}
}

func TestDecodeSnapshotPolicies(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	validCapture := func() TrafficSettings {
		return TrafficSettings{RedactPatterns: []string{"x"}, QueryKeys: []string{}, HeaderKeys: []string{}, JSONBodyKeys: []string{}, SampleEvery: 1, MaxPerMinute: 1, RetentionHours: 1}
	}
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"rule invalid": {func(c *cachedSnapshot) {
			rule := decodeCacheRule()
			rule.Spec.SchemaVersion = 0
			c.Rules[1] = []cachedRule{rule}
		}, "schema_version must be 1"},
		"rule capacity": {func(c *cachedSnapshot) {
			c.Rules[1] = make([]cachedRule, maxRulesTotal+1)
		}, "cache rule capacity exceeded"},
		"capture arrays": {func(c *cachedSnapshot) {
			c.Capture[1] = TrafficSettings{}
		}, "capture allowlists must be arrays; use [] for empty lists"},
		"capture sample": {func(c *cachedSnapshot) {
			settings := validCapture()
			settings.SampleEvery = 0
			c.Capture[1] = settings
		}, "sample_every must be 1–10000"},
		"protection mode": {func(c *cachedSnapshot) {
			c.Protection[1] = ProtectionSettings{}
		}, "mode must be off, observe or block"},
		"protection client ip header": {func(c *cachedSnapshot) {
			settings := defaultProtection()
			settings.ClientIPHeader = "bad"
			c.Protection[1] = settings
		}, "client_ip_header must be x-forwarded-for, x-real-ip or cf-connecting-ip"},
		"edge invalid prefix": {func(c *cachedSnapshot) {
			c.EdgeBlocks[1] = cachedEdgeBlock{Blocked: []string{"bad"}}
		}, "invalid cached Cloudflare edge blocklist"},
		"edge allowlist empty": {func(c *cachedSnapshot) {
			c.EdgeBlocks[1] = cachedEdgeBlock{AllowlistOnly: true}
		}, "invalid cached Cloudflare edge blocklist"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	cache := decodeCacheBase(now)
	cache.Rules[1] = []cachedRule{decodeCacheRule()}
	cache.Capture[1] = validCapture()
	protection := defaultProtection()
	protection.ClientIPHeader = ""
	cache.Protection[1] = protection
	cache.EdgeBlocks[1] = cachedEdgeBlock{Blocked: []string{"203.0.113.0/24"}}
	restored := decodeCacheAccepts(t, a, cache, now)
	if len(restored.rules[1]) != 1 || restored.rules[1][0].ID != 1 {
		t.Fatalf("restored rules = %+v", restored.rules[1])
	}
	if restored.capture[1] == nil || restored.capture[1].budget == nil || len(restored.capture[1].redactors) != 1 {
		t.Fatalf("restored capture = %+v", restored.capture[1])
	}
	if restored.protection[1] == nil || restored.protection[1].ClientIPHeader != "x-forwarded-for" {
		t.Fatalf("restored protection = %+v", restored.protection[1])
	}
	if restored.edgeBlocks[1] == nil {
		t.Fatal("restored edge block policy missing")
	}
}

func TestDecodeSnapshotBindingProtectionValidation(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"protection mode": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Protection = ProtectionSettings{}
			c.Bindings[1] = []cachedBinding{binding}
		}, "mode must be off, observe or block"},
		"connection limits": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.ConnectionLimits = &connectionLimitSettings{MaxConcurrent: -1}
			c.Bindings[1] = []cachedBinding{binding}
		}, "connection limits require 1–10000 concurrent requests"},
		"connection mode": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.ConnectionLimits = &connectionLimitSettings{}
			binding.ConnectionMode = "bogus"
			c.Bindings[1] = []cachedBinding{binding}
		}, "invalid cached connection mode"},
		"websocket mode": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Websocket = &compiledWebsocket{Mode: "bogus"}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached websocket mode is invalid"},
		"websocket limits": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Websocket = &compiledWebsocket{Mode: "block"}
			c.Bindings[1] = []cachedBinding{binding}
		}, "websocket message size must be 1024–16777216 bytes"},
		"network mode": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.NetworkMode = "bogus"
			c.Bindings[1] = []cachedBinding{binding}
		}, "invalid network policy mode"},
		"managed options": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.ManagedOptions = managedSignatureOptions{Mode: "bogus"}
			c.Bindings[1] = []cachedBinding{binding}
		}, "managed signature mode must be off, observe or block"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
}

func TestDecodeSnapshotBindingDeceptionValidation(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"endpoint pattern": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.EndpointRates = []compiledEndpointRate{{Pattern: "bad"}}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached endpoint rate pattern is invalid"},
		"trap pattern": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Traps = []compiledTrap{{Pattern: "/"}}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached deception trap is invalid"},
		"decoy status": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Decoy = compiledDecoy{Status: http.StatusInternalServerError}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached deception decoy is invalid"},
		"decoy content": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Decoy = compiledDecoy{Status: http.StatusNotFound, Body: "x"}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached deception decoy content is invalid"},
		"robots": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Robots = &compiledRobots{Refresh: time.Second}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached deception robots_txt setting is invalid"},
		"hidden link": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.HiddenLink = &compiledHiddenLink{Routes: []compiledLinkRoute{{Pattern: "/"}}}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached deception hidden_link is invalid"},
		"honeypot field": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.HoneypotField = &compiledHoneypotField{Routes: []compiledHoneypotRoute{{Pattern: "/"}}}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached deception honeypot_field is invalid"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
}

func TestDecodeSnapshotBindingCompositionErrors(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"capacity": {func(c *cachedSnapshot) {
			c.Bindings[1] = make([]cachedBinding, 11)
		}, "cache policy capacity exceeded"},
		"contributor capacity": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Contributors = []composedPolicyRef{{ID: 3, Revision: 1}, {ID: 4}, {ID: 5}, {ID: 6}, {ID: 7}}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached policy composition capacity exceeded"},
		"contributor order": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Contributors = []composedPolicyRef{{ID: 9, Revision: 1}}
			c.Bindings[1] = []cachedBinding{binding}
		}, "invalid cached policy composition order"},
		"canary hash": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.CanaryCredentials = []cachedCanaryCredential{{ID: 1, Placement: "p", Hash: []byte{1}}}
			c.Bindings[1] = []cachedBinding{binding}
		}, "invalid cached canary credential hash"},
		"priority ordering": {func(c *cachedSnapshot) {
			first := decodeCacheBinding(3)
			second := decodeCacheBinding(4)
			second.Priority = 9000
			second.CIDRs = []string{"203.0.113.0/24"}
			c.Bindings[1] = []cachedBinding{first, second}
		}, "invalid cached policy ordering"},
		"cidr parse": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.CIDRs = []string{"bad"}
			c.Bindings[1] = []cachedBinding{binding}
		}, "invalid cached policy CIDR"},
		"cidr all addresses": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.CIDRs = []string{"0.0.0.0/0"}
			c.Bindings[1] = []cachedBinding{binding}
		}, "invalid cached policy CIDR"},
		"default priority": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.Priority = 9999
			c.Bindings[1] = []cachedBinding{binding}
		}, "invalid cached default policy"},
		"fallback missing": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.CIDRs = []string{"203.0.113.0/24"}
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached policy fallback missing"},
		"two defaults": {func(c *cachedSnapshot) {
			c.Bindings[1] = []cachedBinding{decodeCacheBinding(3), decodeCacheBinding(4)}
		}, "cached policy fallback missing"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
}

func TestDecodeSnapshotBindingManagedRulesAndDeceptionErrors(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	set, options, _ := decodeCacheSignatureSet(t)
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"signature set missing": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.ManagedOptions = options
			binding.ManagedOptions.SetID = "missing"
			binding.ManagedSetID = "missing"
			c.Bindings[1] = []cachedBinding{binding}
		}, "cached signature set missing"},
		"signature option invalid": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.ManagedOptions = options
			binding.ManagedOptions.Exclusions = []int{999999}
			c.ManagedSets[set.ID] = set
			c.Bindings[1] = []cachedBinding{binding}
		}, "rule 999999 is not in this signature set"},
		"binding rule invalid": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			rule := decodeCacheRule()
			rule.Spec.SchemaVersion = 0
			binding.Rules = []cachedRule{rule}
			c.Bindings[1] = []cachedBinding{binding}
		}, "schema_version must be 1"},
		"deception tarpit": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.DeceptionActions = &deceptionActionSettings{TarpitSeconds: 301}
			c.Bindings[1] = []cachedBinding{binding}
		}, "deception tarpit_seconds must be between 1 and 300"},
		"deception divert": {func(c *cachedSnapshot) {
			binding := decodeCacheBinding(3)
			binding.DeceptionActions = &deceptionActionSettings{DivertUpstream: "ftp://example.com"}
			c.Bindings[1] = []cachedBinding{binding}
		}, "deception divert_upstream must be an absolute http or https URL"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
}

func TestDecodeSnapshotBindingDefaultsAndWiring(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	set, options, key := decodeCacheSignatureSet(t)
	cache := decodeCacheBase(now)
	cache.Bindings[1] = []cachedBinding{decodeCacheBinding(3)}
	restored := decodeCacheAccepts(t, a, cache, now)
	binding := restored.policyBindings[1][0]
	if len(binding.Contributors) != 1 || binding.Contributors[0] != (composedPolicyRef{ID: 3, Revision: 1, Name: "Baseline", Priority: 10000}) {
		t.Fatalf("binding contributor default = %+v", binding.Contributors)
	}
	if binding.ManagedOptions.Mode != "off" || binding.Protection.decoy.Status != http.StatusNotFound || len(binding.CIDRs) != 0 || binding.DeceptionActions != nil || binding.canaries != nil {
		t.Fatalf("binding defaults = %+v", binding)
	}
	cache = decodeCacheBase(now)
	expiry := now.Add(time.Hour)
	firstHash, secondHash := bytes32(1), bytes32(2)
	credential := decodeCacheBinding(3)
	credential.CanaryCredentials = []cachedCanaryCredential{{ID: 1, Placement: "decoy", Hash: firstHash[:], Expires: &expiry}, {ID: 2, Placement: "header", Hash: secondHash[:]}}
	cache.Bindings[1] = []cachedBinding{credential}
	restored = decodeCacheAccepts(t, a, cache, now)
	restoredCredentials := restored.policyBindings[1][0].canaries
	if ref, ok := restoredCredentials[firstHash]; !ok || ref.id != 1 || ref.placement != "decoy" || !ref.expires.Equal(expiry) {
		t.Fatalf("restored expiring credential = %+v", ref)
	}
	if ref, ok := restoredCredentials[secondHash]; !ok || !ref.expires.IsZero() {
		t.Fatalf("restored open-ended credential = %+v", ref)
	}
	cache = decodeCacheBase(now)
	selected := decodeCacheBinding(3)
	selected.ManagedOptions = options
	selected.ManagedSetID = set.ID
	selected.Websocket = &compiledWebsocket{Mode: "off"}
	selected.DeceptionActions = &deceptionActionSettings{TarpitSeconds: 5}
	cache.ManagedSets[set.ID] = set
	cache.Bindings[1] = []cachedBinding{selected}
	restored = decodeCacheAccepts(t, a, cache, now)
	binding = restored.policyBindings[1][0]
	if binding.ManagedSet == nil || binding.ManagedSet.ID != set.ID || binding.ManagedKey != key || binding.ManagedOptions.Mode != "observe" {
		t.Fatalf("restored binding engine = %+v", binding)
	}
	if binding.Protection.websocket != nil {
		t.Fatalf("restored disabled websocket = %+v", binding.Protection.websocket)
	}
	if binding.DeceptionActions == nil || binding.DeceptionActions.Settings.TarpitSeconds != 5 || binding.DeceptionActions.Settings.TarpitMaxConcurrent != defaultTarpitMaxConcurrent || binding.DeceptionActions.Settings.TarpitMaxPerClient != defaultTarpitMaxPerClient {
		t.Fatalf("restored deception actions = %+v", binding.DeceptionActions)
	}
	cache = decodeCacheBase(now)
	emptyActions := decodeCacheBinding(3)
	emptyActions.DeceptionActions = &deceptionActionSettings{}
	cache.Bindings[1] = []cachedBinding{emptyActions}
	restored = decodeCacheAccepts(t, a, cache, now)
	if restored.policyBindings[1][0].DeceptionActions != nil {
		t.Fatalf("empty deception actions restored: %+v", restored.policyBindings[1][0].DeceptionActions)
	}
	cache = decodeCacheBase(now)
	cache.Sites = []Site{decodeCacheSite(1, "cached.test")}
	divert := decodeCacheBinding(3)
	divert.DeceptionActions = &deceptionActionSettings{DivertUpstream: "http://127.0.0.1:9", DivertSeconds: 5}
	cache.Bindings[1] = []cachedBinding{divert}
	restored = decodeCacheAccepts(t, a, cache, now)
	actions := restored.policyBindings[1][0].DeceptionActions
	if actions == nil || actions.DivertTarget == nil || actions.Proxy == nil {
		t.Fatalf("restored divert wiring = %+v", actions)
	}
}

func bytes32(v byte) [32]byte {
	var out [32]byte
	out[0] = v
	return out
}

func TestDecodeSnapshotRuleSetWatches(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	set, options, key := decodeCacheSignatureSet(t)
	badOptions := options
	badOptions.Exclusions = []int{999999}
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"normalize": {func(c *cachedSnapshot) {
			c.RuleSetWatches[1] = cachedRuleSetWatch{ManagedOptions: managedSignatureOptions{Mode: "bogus"}}
		}, "managed signature mode must be off, observe or block"},
		"set missing": {func(c *cachedSnapshot) {
			watch := cachedRuleSetWatch{WatchID: 5, ManagedOptions: options, ManagedSetID: "missing"}
			c.RuleSetWatches[1] = watch
		}, "cached rule set watch signature set missing"},
		"options invalid": {func(c *cachedSnapshot) {
			c.ManagedSets[set.ID] = set
			c.RuleSetWatches[1] = cachedRuleSetWatch{WatchID: 5, ManagedOptions: badOptions, ManagedSetID: set.ID, ManagedKey: key}
		}, "rule 999999 is not in this signature set"},
		"key mismatch": {func(c *cachedSnapshot) {
			c.ManagedSets[set.ID] = set
			c.RuleSetWatches[1] = cachedRuleSetWatch{WatchID: 5, ManagedOptions: options, ManagedSetID: set.ID, ManagedKey: key + "-wrong"}
		}, "cached rule set watch engine key mismatch"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	cache := decodeCacheBase(now)
	cache.RuleSetWatches[1] = cachedRuleSetWatch{WatchID: 7}
	restored := decodeCacheAccepts(t, a, cache, now)
	shadow := restored.ruleSetWatches[1]
	if shadow == nil || shadow.WatchID != 7 || shadow.ManagedSet != nil || shadow.ManagedKey != "" || shadow.ManagedOptions.Mode != "off" {
		t.Fatalf("restored watch defaults = %+v", shadow)
	}
	cache = decodeCacheBase(now)
	cache.ManagedSets[set.ID] = set
	cache.RuleSetWatches[1] = cachedRuleSetWatch{WatchID: 5, FromSetID: "a", ToSetID: "b", WindowEnd: now.Add(time.Hour), MinCompared: 3, AllowedResult: "pass", ManagedOptions: options, ManagedSetID: set.ID, ManagedKey: key}
	restored = decodeCacheAccepts(t, a, cache, now)
	shadow = restored.ruleSetWatches[1]
	if shadow == nil || shadow.WatchID != 5 || shadow.PolicyID != 1 || shadow.FromSetID != "a" || shadow.ToSetID != "b" || shadow.MinCompared != 3 || shadow.AllowedResult != "pass" || shadow.ManagedSet == nil || shadow.ManagedSet.ID != set.ID || shadow.ManagedKey != key || shadow.ManagedOptions.Mode != "observe" {
		t.Fatalf("restored watch = %+v", shadow)
	}
}

func TestDecodeSnapshotCanaries(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	set, options, key := decodeCacheSignatureSet(t)
	badOptions := options
	badOptions.Exclusions = []int{999999}
	cases := map[string]struct {
		mutate func(*cachedSnapshot)
		want   string
	}{
		"normalize": {func(c *cachedSnapshot) {
			c.Canaries[7] = cachedCanary{ManagedOptions: managedSignatureOptions{Mode: "bogus"}}
		}, "managed signature mode must be off, observe or block"},
		"rules invalid": {func(c *cachedSnapshot) {
			rule := decodeCacheRule()
			rule.Spec.SchemaVersion = 0
			c.Canaries[7] = cachedCanary{Rules: []cachedRule{rule}}
		}, "cached canary policy rules are invalid"},
		"site rules invalid": {func(c *cachedSnapshot) {
			rule := decodeCacheRule()
			rule.Spec.SchemaVersion = 0
			c.Canaries[7] = cachedCanary{SiteRules: map[int64][]cachedRule{1: {rule}}}
		}, "cached canary policy rules are invalid"},
		"set missing": {func(c *cachedSnapshot) {
			c.Canaries[7] = cachedCanary{ManagedOptions: options, ManagedSetID: "missing"}
		}, "cached canary signature set missing"},
		"options invalid": {func(c *cachedSnapshot) {
			c.ManagedSets[set.ID] = set
			c.Canaries[7] = cachedCanary{ManagedOptions: badOptions, ManagedSetID: set.ID, ManagedKey: key}
		}, "rule 999999 is not in this signature set"},
		"key mismatch": {func(c *cachedSnapshot) {
			c.ManagedSets[set.ID] = set
			c.Canaries[7] = cachedCanary{ManagedOptions: options, ManagedSetID: set.ID, ManagedKey: key + "-wrong"}
		}, "cached canary engine key mismatch"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			tc.mutate(&cache)
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	cache := decodeCacheBase(now)
	cache.Canaries[7] = cachedCanary{PriorRevision: 1, PendingRevision: 2, WindowEnd: now.Add(time.Hour), AutoPromote: true, RulesReady: true}
	restored := decodeCacheAccepts(t, a, cache, now)
	shadow := restored.canaries[7]
	if shadow == nil || shadow.PolicyID != 7 || shadow.PriorRevision != 1 || shadow.PendingRevision != 2 || !shadow.AutoPromote || !shadow.RulesReady || !shadow.WindowEnd.Equal(now.Add(time.Hour)) || shadow.ManagedSet != nil || shadow.ManagedKey != "" || shadow.ManagedOptions.Mode != "off" || shadow.Rules == nil || shadow.SiteRules == nil {
		t.Fatalf("restored canary defaults = %+v", shadow)
	}
	cache = decodeCacheBase(now)
	cache.ManagedSets[set.ID] = set
	cache.Canaries[7] = cachedCanary{PriorRevision: 1, PendingRevision: 2, WindowEnd: now.Add(time.Hour), ManagedOptions: options, ManagedSetID: set.ID, ManagedKey: key}
	restored = decodeCacheAccepts(t, a, cache, now)
	shadow = restored.canaries[7]
	if shadow == nil || shadow.ManagedSet == nil || shadow.ManagedSet.ID != set.ID || shadow.ManagedKey != key || shadow.ManagedOptions.Mode != "observe" {
		t.Fatalf("restored canary engine = %+v", shadow)
	}
}

func decodeCachePrefixMap(n int) map[netip.Prefix]bool {
	out := map[netip.Prefix]bool{}
	for i := 0; i < n; i++ {
		addr := netip.AddrFrom4([4]byte{10, byte(i / 256), byte(i % 256), 0})
		out[netip.PrefixFrom(addr, 24).Masked()] = true
	}
	return out
}

func TestDecodeSnapshotGeoAndLocalLocation(t *testing.T) {
	now := time.Now()
	a := decodeCacheApp(t, time.Hour)
	t.Run("geo invalid", func(t *testing.T) {
		cache := decodeCacheBase(now)
		cache.Geo = []byte("not a maxmind database")
		decodeCacheRefuses(t, a, cache, now, "")
	})
	t.Run("geo valid", func(t *testing.T) {
		raw, e := os.ReadFile("testdata/geolocation/GeoIP2-City-Test.mmdb")
		if e != nil {
			t.Fatal(e)
		}
		cache := decodeCacheBase(now)
		cache.Geo = raw
		restored := decodeCacheAccepts(t, a, cache, now)
		if restored.geo == nil || len(restored.geoData) == 0 {
			t.Fatal("restored geo database missing")
		}
	})
	cases := map[string]struct {
		local *localGeoPolicy
		want  string
	}{
		"public ip invalid": {&localGeoPolicy{PublicIP: "10.0.0.1"}, "provide one public IPv4/IPv6 address; leave empty to clear the location reference"},
		"prefix count":      {&localGeoPolicy{Prefixes: decodeCachePrefixMap(1025)}, "invalid cached local object count"},
		"prefix all":        {&localGeoPolicy{Prefixes: map[netip.Prefix]bool{netip.MustParsePrefix("0.0.0.0/0"): true}}, "invalid cached local object"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cache := decodeCacheBase(now)
			cache.LocalGeo = tc.local
			decodeCacheRefuses(t, a, cache, now, tc.want)
		})
	}
	cache := decodeCacheBase(now)
	cache.LocalGeo = &localGeoPolicy{PublicIP: "203.0.113.10", Prefixes: map[netip.Prefix]bool{netip.MustParsePrefix("203.0.113.0/24"): true}}
	restored := decodeCacheAccepts(t, a, cache, now)
	if restored.localGeo == nil || restored.localGeo.PublicIP != "203.0.113.10" || !restored.localGeo.Prefixes[netip.MustParsePrefix("203.0.113.0/24")] || restored.localGeo.reader != restored.geo {
		t.Fatalf("restored local location = %+v", restored.localGeo)
	}
	cache = decodeCacheBase(now)
	cache.LocalGeo = &localGeoPolicy{PublicIP: "", Prefixes: map[netip.Prefix]bool{}}
	restored = decodeCacheAccepts(t, a, cache, now)
	if restored.localGeo == nil || restored.localGeo.PublicIP != "" {
		t.Fatalf("restored empty local location = %+v", restored.localGeo)
	}
}
