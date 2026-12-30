package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type testIdentityTokenClaims struct {
	jwt.Claims
	Username string   `json:"preferred_username"`
	Email    string   `json:"email"`
	Groups   []string `json:"groups"`
}

func configureIdentityToken(t *testing.T, f *identityHeadersFixture, token identityTokenSettings, headers identityHeaderSettings, exceptions ...applicationAccessException) {
	t.Helper()
	input := f.accessInput(headers)
	tokenCopy := token
	input.IdentityToken = &tokenCopy
	input.Exceptions = exceptions
	f.api.call("PUT", fmt.Sprintf("/api/application-access/%d", f.site), input, 200)
	f.refresh()
}

func fetchIdentityJWKS(t *testing.T, f *identityHeadersFixture) (jose.JSONWebKeySet, *httptest.ResponseRecorder) {
	t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://bot.test"+applicationJWKSPath, nil)
	request.TLS = &tls.ConnectionState{ServerName: "bot.test"}
	request.RemoteAddr = "198.51.100.5:3000"
	recorder := httptest.NewRecorder()
	f.app.Public(recorder, request)
	select {
	case <-f.app.access:
	case <-time.After(2 * time.Second):
		t.Fatal("missing jwks access event")
	}
	var set jose.JSONWebKeySet
	if e := json.Unmarshal(recorder.Body.Bytes(), &set); e != nil {
		t.Fatalf("decode jwks: %v body=%s", e, recorder.Body.String())
	}
	return set, recorder
}

func tokenSigningKID(t *testing.T, raw string) string {
	t.Helper()
	parsed, e := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if e != nil || len(parsed.Headers) != 1 {
		t.Fatalf("parse token header: %v headers=%d", e, len(parsed.Headers))
	}
	if parsed.Headers[0].Algorithm != string(jose.ES256) || parsed.Headers[0].KeyID == "" {
		t.Fatalf("token header = %+v", parsed.Headers[0])
	}
	typ, ok := parsed.Headers[0].ExtraHeaders[jose.HeaderKey("typ")].(string)
	if !ok || typ != "JWT" {
		t.Fatalf("token typ = %q", typ)
	}
	return parsed.Headers[0].KeyID
}

func verifyIdentityToken(raw string, set jose.JSONWebKeySet, issuer, audience string, at time.Time) (testIdentityTokenClaims, error) {
	var claims testIdentityTokenClaims
	parsed, e := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if e != nil || len(parsed.Headers) != 1 {
		return claims, errors.New("token is not an ES256 JWT")
	}
	var key *jose.JSONWebKey
	for i := range set.Keys {
		if set.Keys[i].KeyID == parsed.Headers[0].KeyID {
			key = &set.Keys[i]
			break
		}
	}
	if key == nil {
		return claims, errors.New("token key identifier is not published")
	}
	if e = parsed.Claims(key.Key, &claims); e != nil {
		return claims, e
	}
	if e = claims.ValidateWithLeeway(jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{audience}, Time: at}, 0); e != nil {
		return claims, e
	}
	return claims, nil
}

func TestIdentityTokenSettingsNormalization(t *testing.T) {
	valid := applicationAccessSettings{Enabled: true, ProviderID: 1, PublicOrigin: "https://app.example.test", AllowedGroups: []string{"finance"}}
	off, e := normalizeApplicationAccess(valid)
	if e != nil || off.IdentityToken.Enabled || off.IdentityToken.Header != identityTokenHeaderDefault || off.IdentityToken.TTLSeconds != 60 {
		t.Fatal("default identity token settings not off with fixed defaults", off.IdentityToken, e)
	}
	disabled := valid
	disabled.Enabled = false
	disabled.ProviderID = 0
	disabled.AllowedGroups = nil
	disabled.IdentityToken = identityTokenSettings{Enabled: true}
	if _, e = normalizeApplicationAccess(disabled); e == nil {
		t.Fatal("identity token enabled without sign-in accepted")
	}
	custom := valid
	custom.IdentityToken = identityTokenSettings{Enabled: true, Header: "x-aegis-signed", TTLSeconds: 15}
	normalized, e := normalizeApplicationAccess(custom)
	if e != nil || normalized.IdentityToken.Header != "X-Aegis-Signed" || normalized.IdentityToken.TTLSeconds != 15 {
		t.Fatal("custom identity token settings rejected", normalized.IdentityToken, e)
	}
	custom.IdentityToken.TTLSeconds = 300
	if _, e = normalizeApplicationAccess(custom); e != nil {
		t.Fatal("maximum identity token lifetime rejected", e)
	}
	for _, name := range []string{"Host", "Cookie", "Authorization", "Forwarded", "X-Forwarded-For", "X-Aegis-Identity-Other", "Remote User", "Remote_User:bad", strings.Repeat("X-", 70)} {
		candidate := valid
		candidate.IdentityToken = identityTokenSettings{Enabled: true, Header: name, TTLSeconds: 60}
		if _, e = normalizeApplicationAccess(candidate); e == nil {
			t.Fatal("unsafe token header accepted", name)
		}
	}
	for _, ttl := range []int{-1, 14, 301} {
		candidate := valid
		candidate.IdentityToken = identityTokenSettings{Enabled: true, Header: identityTokenHeaderDefault, TTLSeconds: ttl}
		if _, e = normalizeApplicationAccess(candidate); e == nil {
			t.Fatal("out-of-range identity token lifetime accepted", ttl)
		}
	}
	duplicate := valid
	duplicate.IdentityHeaders = identityHeaderSettings{Username: identityHeaderField{Enabled: true, Header: "Remote-User"}}
	duplicate.IdentityToken = identityTokenSettings{Enabled: true, Header: "Remote-User", TTLSeconds: 60}
	if _, e = normalizeApplicationAccess(duplicate); e == nil {
		t.Fatal("token header colliding with an identity header field accepted")
	}
}

func TestIdentityTokenHeaderConflicts(t *testing.T) {
	token := identityTokenSettings{Enabled: true, Header: "X-Aegis-Signed", TTLSeconds: 60}
	collide := HeaderSettings{RequestSet: map[string]string{"X-Aegis-Signed": "fixed"}}
	underscore := HeaderSettings{RequestSet: map[string]string{"X_Aegis_Signed": "fixed"}}
	if e := validateIdentityTokenConflicts(token, collide); e == nil {
		t.Fatal("token header colliding with request_set accepted")
	}
	if e := validateIdentityTokenConflicts(token, underscore); e == nil {
		t.Fatal("underscore spelling of token header accepted")
	}
	if e := validateIdentityTokenSiteSettings(token, collide); e == nil {
		t.Fatal("site header setting colliding with token header accepted")
	}
	if e := validateIdentityTokenSiteSettings(token, underscore); e == nil {
		t.Fatal("site underscore spelling of token header accepted")
	}
	if e := validateIdentityTokenConflicts(token, HeaderSettings{RequestSet: map[string]string{"X-Other": "fixed"}}); e != nil {
		t.Fatal("unrelated request_set rejected", e)
	}
	disabled := identityTokenSettings{Header: "X-Aegis-Signed"}
	if e := validateIdentityTokenConflicts(disabled, collide); e == nil {
		t.Fatal("disabled token header colliding with request_set accepted")
	}
}

func TestIdentityTokenConflictRefusedOnSave(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	sitePath := fmt.Sprintf("/api/sites/%d", f.site)
	siteBody := func(headers HeaderSettings) map[string]any {
		return map[string]any{
			"name": "Identity app", "hostnames": []string{"bot.test"}, "upstream": f.upstream.URL,
			"enabled": true, "redirect_https": false, "protection": defaultProtection(), "headers": headers,
		}
	}
	token := identityTokenSettings{Enabled: true, Header: "X-Aegis-Signed", TTLSeconds: 60}
	f.api.call("PUT", sitePath, siteBody(HeaderSettings{RequestSet: map[string]string{"X-Aegis-Signed": "fixed"}}), 200)
	input := f.accessInput(identityHeaderSettings{})
	tokenCopy := token
	input.IdentityToken = &tokenCopy
	accessPath := fmt.Sprintf("/api/application-access/%d", f.site)
	if resp := string(f.api.call("PUT", accessPath, input, 400)); !strings.Contains(resp, "already used by another header setting") {
		t.Fatalf("token access save refusal = %s", resp)
	}
	f.api.call("PUT", sitePath, siteBody(HeaderSettings{RequestSet: map[string]string{"X-Other": "fixed"}}), 200)
	configureIdentityToken(t, f, token, identityHeaderSettings{})
	if resp := string(f.api.call("PUT", sitePath, siteBody(HeaderSettings{RequestSet: map[string]string{"X-Aegis-Signed": "fixed"}}), 400)); !strings.Contains(resp, "conflicts with an identity header name") {
		t.Fatalf("site header save refusal = %s", resp)
	}
}

func TestIdentityTokenOptionalBlockShapes(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	accessPath := fmt.Sprintf("/api/application-access/%d", f.site)
	read := func() applicationAccess {
		var current applicationAccess
		if e := json.Unmarshal(f.api.call("GET", accessPath, nil, 200), &current); e != nil {
			t.Fatal(e)
		}
		return current
	}
	input := f.accessInput(identityHeaderSettings{})
	input.IdentityToken = nil
	f.api.call("PUT", accessPath, input, 200)
	f.refresh()
	created := read()
	if created.Settings.IdentityToken.Enabled || created.Settings.IdentityToken.Header != identityTokenHeaderDefault || created.Settings.IdentityToken.TTLSeconds != 60 {
		t.Fatalf("create without token block did not get defaults: %+v", created.Settings.IdentityToken)
	}
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: "X-Aegis-Signed", TTLSeconds: 120}, identityHeaderSettings{})
	omit := f.accessInput(identityHeaderSettings{})
	if omit.IdentityToken != nil {
		t.Fatal("test input unexpectedly carries a token block")
	}
	f.api.call("PUT", accessPath, omit, 200)
	f.refresh()
	inherited := read()
	if !inherited.Settings.IdentityToken.Enabled || inherited.Settings.IdentityToken.Header != "X-Aegis-Signed" || inherited.Settings.IdentityToken.TTLSeconds != 120 {
		t.Fatalf("update omitting token block did not inherit stored settings: %+v", inherited.Settings.IdentityToken)
	}
	if _, e := f.app.db.Exec(context.Background(), "UPDATE application_access SET settings = settings - 'identity_token' WHERE site_id=$1", f.site); e != nil {
		t.Fatal(e)
	}
	legacy := read()
	if legacy.Settings.IdentityToken.Enabled || legacy.Settings.IdentityToken.Header != identityTokenHeaderDefault || legacy.Settings.IdentityToken.TTLSeconds != 60 {
		t.Fatalf("legacy record without token block did not normalize to off defaults: %+v", legacy.Settings.IdentityToken)
	}
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: "X-Aegis-Signed", TTLSeconds: 120}, identityHeaderSettings{})
	off := identityTokenSettings{Enabled: false}
	explicit := f.accessInput(identityHeaderSettings{})
	explicit.IdentityToken = &off
	f.api.call("PUT", accessPath, explicit, 200)
	f.refresh()
	if read().Settings.IdentityToken.Enabled {
		t.Fatal("explicit off token block did not disable the stored token")
	}
}

func TestIdentityTokenIssuedAndVerified(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	token := identityTokenSettings{Enabled: true, Header: "X-Aegis-Signed-Identity", TTLSeconds: 120}
	configureIdentityToken(t, f, token, identityHeaderSettings{}, applicationAccessException{Match: "exact", Path: "/public", Methods: []string{"GET"}})
	identity := applicationIdentity{Subject: "alice-subject", Username: "alice", Email: "alice@example.test", Groups: []string{"finance", "ops"}}
	session := f.mintSession(identity)
	recorder, event := f.request("/private", func(r *http.Request) {
		r.Header.Add("X-Aegis-Signed-Identity", "spoofed-custom")
		r.Header.Add("X_Aegis_Signed_Identity", "spoofed-underscore")
		r.Header.Add("X-Aegis-Identity-Token", "spoofed-default")
		r.Header.Add("X_Aegis_Identity_Token", "spoofed-default-underscore")
	}, session)
	if recorder.Code != http.StatusOK {
		t.Fatalf("signed-in request failed: %d %s", recorder.Code, recorder.Body.String())
	}
	captured := f.requests()
	if len(captured) != 1 {
		t.Fatalf("upstream requests = %d", len(captured))
	}
	values := captured[0].Header.Values("X-Aegis-Signed-Identity")
	if len(values) != 1 || values[0] == "" || strings.HasPrefix(values[0], "spoofed") {
		t.Fatalf("token header = %v", values)
	}
	for _, name := range []string{identityHeaderSubject, identityHeaderUser, identityHeaderEmail, identityHeaderGroups, "X-Aegis-Identity-Token"} {
		if got := captured[0].Header.Values(name); len(got) != 0 {
			t.Fatalf("token-only request carried %s = %v", name, got)
		}
	}
	raw := values[0]
	kid := tokenSigningKID(t, raw)
	set, response := fetchIdentityJWKS(t, f)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(response.Header().Get("Cache-Control"), "max-age=") {
		t.Fatalf("jwks response = %d %v", response.Code, response.Header())
	}
	claims, e := verifyIdentityToken(raw, set, "https://bot.test", "https://bot.test", time.Now())
	if e != nil {
		t.Fatalf("verify issued token: %v", e)
	}
	if claims.Subject != identity.Subject || claims.Username != identity.Username || claims.Email != identity.Email || strings.Join(claims.Groups, ",") != "finance,ops" {
		t.Fatalf("token claims = %+v", claims)
	}
	if claims.Issuer != "https://bot.test" || len(claims.Audience) != 1 || claims.Audience[0] != "https://bot.test" {
		t.Fatalf("token issuer/audience = %q %v", claims.Issuer, claims.Audience)
	}
	if claims.Expiry == nil || claims.IssuedAt == nil || claims.Expiry.Time().Unix()-claims.IssuedAt.Time().Unix() != 120 {
		t.Fatalf("token times = %v %v", claims.IssuedAt, claims.Expiry)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != kid || set.Keys[0].Algorithm != string(jose.ES256) || set.Keys[0].Use != "sig" {
		t.Fatalf("jwks keys = %+v", set.Keys)
	}
	if _, e = verifyIdentityToken(raw, set, "https://bot.test", "https://other.example.test", time.Now()); e == nil {
		t.Fatal("token accepted for another audience")
	}
	if _, e = verifyIdentityToken(raw, set, "https://other.example.test", "https://bot.test", time.Now()); e == nil {
		t.Fatal("token accepted for another issuer")
	}
	if _, e = verifyIdentityToken(raw, set, "https://bot.test", "https://bot.test", claims.Expiry.Time().Add(time.Second)); e == nil {
		t.Fatal("expired token accepted")
	}
	if _, e = verifyIdentityToken(raw, set, "https://bot.test", "https://bot.test", claims.Expiry.Time()); e != nil {
		t.Fatalf("token rejected at expiry instant: %v", e)
	}
	tampered := raw[:len(raw)-1] + string(raw[len(raw)-1]^1)
	if _, e = verifyIdentityToken(tampered, set, "https://bot.test", "https://bot.test", time.Now()); e == nil {
		t.Fatal("tampered token accepted")
	}
	logged := fmt.Sprintf("%+v", event)
	for _, secret := range []string{raw, identity.Subject, identity.Username, identity.Email, "finance"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("identity token data leaked into access log event: %s", logged)
		}
	}
	// A signed-in visitor on an exception path gets no token, and every
	// spoofed token spelling is still stripped before forwarding.
	f.request("/public", func(r *http.Request) {
		r.Header.Add("X-Aegis-Signed-Identity", "spoofed-exception")
		r.Header.Add("X_Aegis_Signed_Identity", "spoofed-exception-underscore")
		r.Header.Add("X-Aegis-Identity-Token", "spoofed-exception-default")
	}, session)
	captured = f.requests()
	if len(captured) != 2 {
		t.Fatalf("exception upstream requests = %d", len(captured))
	}
	for name := range captured[1].Header {
		if identityHeaderMatches(name, []string{"X-Aegis-Signed-Identity"}) {
			t.Fatalf("exception path forwarded token header %q = %v", name, captured[1].Header[name])
		}
	}
}

func TestIdentityTokenAlongsideIdentityHeaders(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	headers := allIdentityFields()
	headers.Username.Header = "Remote-User"
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: identityTokenHeaderDefault, TTLSeconds: 60}, headers)
	session := f.mintSession(applicationIdentity{Subject: "alice-subject", Username: "alice", Email: "alice@example.test", Groups: []string{"finance"}})
	recorder, _ := f.request("/private", nil, session)
	if recorder.Code != http.StatusOK {
		t.Fatalf("request failed: %d %s", recorder.Code, recorder.Body.String())
	}
	captured := f.requests()[0].Header
	if captured.Get("Remote-User") != "alice" || captured.Get(identityHeaderSubject) != "alice-subject" {
		t.Fatalf("plain identity headers missing: %v", captured)
	}
	if raw := captured.Get(identityTokenHeaderDefault); raw == "" {
		t.Fatal("signed token missing alongside identity headers")
	}
}

func TestIdentityTokenKeyRotation(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: identityTokenHeaderDefault, TTLSeconds: 60}, identityHeaderSettings{})
	session := f.mintSession(applicationIdentity{Subject: "alice", Username: "alice", Groups: []string{"finance"}})
	f.request("/first", nil, session)
	first := f.requests()[0].Header.Get(identityTokenHeaderDefault)
	firstKID := tokenSigningKID(t, first)
	if _, e := f.app.db.Exec(context.Background(), "UPDATE application_identity_signing_keys SET expires_at=now()-interval '1 minute'"); e != nil {
		t.Fatal(e)
	}
	if e := f.app.ensureApplicationIdentitySigningKey(context.Background()); e != nil {
		t.Fatal(e)
	}
	f.refresh()
	f.request("/second", nil, session)
	second := f.requests()[1].Header.Get(identityTokenHeaderDefault)
	secondKID := tokenSigningKID(t, second)
	if firstKID == secondKID {
		t.Fatal("rotation did not switch to a new signing key")
	}
	set, _ := fetchIdentityJWKS(t, f)
	if len(set.Keys) != 2 {
		t.Fatalf("jwks after rotation has %d keys, want 2", len(set.Keys))
	}
	if _, e := verifyIdentityToken(first, set, "https://bot.test", "https://bot.test", time.Now()); e != nil {
		t.Fatalf("pre-rotation token does not verify during overlap: %v", e)
	}
	if _, e := verifyIdentityToken(second, set, "https://bot.test", "https://bot.test", time.Now()); e != nil {
		t.Fatalf("post-rotation token does not verify: %v", e)
	}
	if _, e := f.app.db.Exec(context.Background(), "UPDATE application_identity_signing_keys SET verify_until=now()-interval '1 minute' WHERE kid=$1", firstKID); e != nil {
		t.Fatal(e)
	}
	if _, e := f.app.db.Exec(context.Background(), "UPDATE config_version SET version=version+1"); e != nil {
		t.Fatal(e)
	}
	f.refresh()
	set, _ = fetchIdentityJWKS(t, f)
	if len(set.Keys) != 1 || set.Keys[0].KeyID != secondKID {
		t.Fatalf("expired signing key still published: %+v", set.Keys)
	}
	if _, e := verifyIdentityToken(first, set, "https://bot.test", "https://bot.test", time.Now()); e == nil {
		t.Fatal("token verified after its signing key left the published set")
	}
}

func TestIdentityTokenLimitsRefuseRequest(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: identityTokenHeaderDefault, TTLSeconds: 60}, identityHeaderSettings{})
	groups := make([]string, identityHeaderGroupMax)
	for i := range groups {
		groups[i] = fmt.Sprintf("group-%d", i)
	}
	groups = append(groups, "finance")
	session := f.mintSession(applicationIdentity{Subject: "alice", Groups: groups})
	recorder, _ := f.request("/private", nil, session)
	if recorder.Code != http.StatusForbidden || len(f.requests()) != 0 {
		t.Fatalf("over-limit token groups were forwarded or did not fail closed: %d", recorder.Code)
	}
	large := make([]string, 5)
	for i := range large {
		large[i] = strings.Repeat("a", 2048)
	}
	large = append(large, "finance")
	session = f.mintSession(applicationIdentity{Subject: "alice", Groups: large})
	recorder, _ = f.request("/private", nil, session)
	if recorder.Code != http.StatusForbidden || len(f.requests()) != 0 {
		t.Fatalf("over-limit token group bytes were forwarded: %d", recorder.Code)
	}
	session = f.mintSession(applicationIdentity{Subject: strings.Repeat("a", identityHeaderValueMax+1), Groups: []string{"finance"}})
	recorder, _ = f.request("/private", nil, session)
	if recorder.Code != http.StatusForbidden || len(f.requests()) != 0 {
		t.Fatalf("over-limit token subject was forwarded: %d", recorder.Code)
	}
}

func TestIdentityTokenStrippedForDisabledToken(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	configureIdentityToken(t, f, identityTokenSettings{Header: "X-Aegis-Signed-Identity", TTLSeconds: 60}, identityHeaderSettings{})
	probe := httptest.NewRequestWithContext(context.Background(), "GET", "https://bot.test/", nil)
	probe.Header.Add("X-Aegis-Signed-Identity", "spoofed")
	probe.Header.Add("X_Aegis_Signed_Identity", "spoofed-underscore")
	probe.Header.Add(identityTokenHeaderDefault, "spoofed-default")
	probe.Header.Add("X_Aegis_Identity_Token", "spoofed-default-underscore")
	probe.Trailer = http.Header{"X-Aegis-Signed-Identity": {"trailer-spoof"}}
	probe.Header.Add("Trailer", "X-Aegis-Signed-Identity, X-Keep")
	configured := applicationIdentityHeaderNames(applicationAccessSettings{IdentityToken: identityTokenSettings{Header: "X-Aegis-Signed-Identity"}})
	stripIdentityHeaders(probe, configured)
	for name := range probe.Header {
		if identityHeaderMatches(name, configured) {
			t.Fatalf("disabled token header not stripped: %q", name)
		}
	}
	if len(probe.Trailer) != 0 {
		t.Fatalf("token trailer reached upstream: %v", probe.Trailer)
	}
	if values := probe.Header.Values("Trailer"); len(values) != 1 || values[0] != "X-Keep" {
		t.Fatalf("Trailer declaration = %v, want [X-Keep]", values)
	}
}

func TestIdentityTokenExcludedFromSamplesAndExport(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: "X-Aegis-Signed", TTLSeconds: 60}, identityHeaderSettings{})
	traffic := defaultTrafficSettings()
	traffic.Enabled = true
	traffic.HeaderKeys = []string{"x-aegis-signed"}
	f.api.call("PUT", fmt.Sprintf("/api/traffic-settings/%d", f.site), traffic, 200)
	f.refresh()
	session := f.mintSession(applicationIdentity{Subject: "alice-subject", Username: "alice-username", Groups: []string{"finance"}})
	recorder, event := f.request("/private", func(r *http.Request) {
		r.Header.Add("X-Aegis-Signed", "spoofed-token")
		r.Header.Add(identityTokenHeaderDefault, "spoofed-default")
	}, session)
	if recorder.Code != http.StatusOK || event.prepareEvidence == nil {
		t.Fatalf("request failed or sample missing: %d", recorder.Code)
	}
	sample := event.prepareEvidence()
	if event.releaseEvidence != nil {
		defer event.releaseEvidence()
	}
	raw := f.requests()[0].Header.Get("X-Aegis-Signed")
	for _, secret := range []string{"spoofed-token", raw, "alice-subject", "alice-username", "finance"} {
		if strings.Contains(string(sample.data), secret) {
			t.Fatalf("identity token data leaked into request sample: %s", sample.data)
		}
	}
	exported := string(f.api.call("GET", "/api/config-export", nil, 200))
	if strings.Contains(exported, "identity_token") || strings.Contains(exported, "X-Aegis-Signed") {
		t.Fatalf("configuration export carries identity token settings: %s", exported)
	}
	rejected := defaultTrafficSettings()
	rejected.Enabled = true
	rejected.HeaderKeys = []string{"x-aegis-identity-token"}
	if resp := string(f.api.call("PUT", fmt.Sprintf("/api/traffic-settings/%d", f.site), rejected, 400)); !strings.Contains(resp, "non-sensitive") {
		t.Fatalf("default token header was accepted as a capture field: %s", resp)
	}
}

func TestIdentityTokenSnapshotCacheRoundTrip(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: identityTokenHeaderDefault, TTLSeconds: 60}, identityHeaderSettings{})
	before := f.app.active.Load()
	if len(before.identitySigningKeys) != 1 {
		t.Fatalf("active signing keys = %d, want 1", len(before.identitySigningKeys))
	}
	sealed, e := f.app.archiveSnapshot(before, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	restored, e := f.app.decodeSnapshot(sealed, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if len(restored.identitySigningKeys) != 1 || restored.identitySigningKeys[0].kid != before.identitySigningKeys[0].kid {
		t.Fatalf("restored signing keys = %+v", restored.identitySigningKeys)
	}
	key, ok := restored.activeIdentitySigningKey()
	if !ok || !key.key.PublicKey.Equal(&before.identitySigningKeys[0].key.PublicKey) {
		t.Fatal("restored signing key material differs")
	}
}

func TestIdentityTokenJWKSMethodsAndHosts(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: identityTokenHeaderDefault, TTLSeconds: 60}, identityHeaderSettings{})
	post := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://bot.test"+applicationJWKSPath, nil)
	post.TLS = &tls.ConnectionState{ServerName: "bot.test"}
	recorder := httptest.NewRecorder()
	f.app.Public(recorder, post)
	select {
	case <-f.app.access:
	case <-time.After(2 * time.Second):
		t.Fatal("missing jwks access event")
	}
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("jwks POST status = %d", recorder.Code)
	}
	unknown := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://unknown.test"+applicationJWKSPath, nil)
	unknown.TLS = &tls.ConnectionState{ServerName: "unknown.test"}
	recorder = httptest.NewRecorder()
	f.app.Public(recorder, unknown)
	select {
	case <-f.app.access:
	case <-time.After(2 * time.Second):
		t.Fatal("missing jwks access event")
	}
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("jwks unknown host status = %d", recorder.Code)
	}
	head := httptest.NewRequestWithContext(context.Background(), http.MethodHead, "https://bot.test"+applicationJWKSPath, nil)
	head.TLS = &tls.ConnectionState{ServerName: "bot.test"}
	recorder = httptest.NewRecorder()
	f.app.Public(recorder, head)
	select {
	case <-f.app.access:
	case <-time.After(2 * time.Second):
		t.Fatal("missing jwks access event")
	}
	if recorder.Code != http.StatusOK || recorder.Body.Len() != 0 {
		t.Fatalf("jwks HEAD = %d body=%d", recorder.Code, recorder.Body.Len())
	}
}

// TestIdentityTokenSigningKeySkippedWhenUnused proves the background check
// creates no signing key while no application enables tokens, and stops
// rotating one after every application turns tokens off.
func TestIdentityTokenSigningKeySkippedWhenUnused(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	if _, e := f.app.db.Exec(context.Background(), "DELETE FROM application_identity_signing_keys"); e != nil {
		t.Fatal(e)
	}
	if e := f.app.ensureApplicationIdentitySigningKey(context.Background()); e != nil {
		t.Fatal(e)
	}
	var count int
	if e := f.app.db.QueryRow(context.Background(), "SELECT count(*) FROM application_identity_signing_keys").Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count != 0 {
		t.Fatalf("signing keys with no token-enabled application = %d, want 0", count)
	}
	configureIdentityToken(t, f, identityTokenSettings{Enabled: true, Header: identityTokenHeaderDefault, TTLSeconds: 60}, identityHeaderSettings{})
	var kid string
	if e := f.app.db.QueryRow(context.Background(), "SELECT kid FROM application_identity_signing_keys WHERE retired_at IS NULL").Scan(&kid); e != nil {
		t.Fatal(e)
	}
	configureIdentityToken(t, f, identityTokenSettings{Enabled: false, Header: identityTokenHeaderDefault, TTLSeconds: 60}, identityHeaderSettings{})
	if _, e := f.app.db.Exec(context.Background(), "UPDATE application_identity_signing_keys SET expires_at=now()-interval '1 minute'"); e != nil {
		t.Fatal(e)
	}
	if e := f.app.ensureApplicationIdentitySigningKey(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := f.app.db.QueryRow(context.Background(), "SELECT count(*) FROM application_identity_signing_keys WHERE kid=$1 AND retired_at IS NULL", kid).Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count != 1 {
		t.Fatalf("expired key rotated with no token-enabled application: active rows = %d, want 1", count)
	}
	if e := f.app.db.QueryRow(context.Background(), "SELECT count(*) FROM application_identity_signing_keys").Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count != 1 {
		t.Fatalf("signing keys after disabled-app check = %d, want 1", count)
	}
}
