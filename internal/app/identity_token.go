package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
)

// Signed application identity token settings and signing-key bounds. Issued
// tokens and identity claims are personal data: they are placed only in the
// upstream request header and never recorded in access logs, request samples
// or configuration exports.
const (
	identityTokenHeaderDefault   = "X-Aegis-Identity-Token"
	identityTokenTTLDefault      = 60
	identityTokenTTLMin          = 15
	identityTokenTTLMax          = 300
	identityTokenValueMax        = 16384
	identitySigningKeyLifetime   = 24 * time.Hour
	identitySigningKeyRetention  = 2 * time.Hour
	identitySigningKeyMax        = 16
	applicationJWKSPath          = applicationAuthPrefix + "jwks"
	applicationJWKSMaxAge        = 300
	applicationJWKSSource        = "application_jwks"
	identitySigningKeyLockNumber = 700042
)

var (
	errIdentityTokenLimit      = errors.New("identity token exceeds forwarding limits")
	errIdentityTokenSigningKey = errors.New("identity token signing key unavailable")
)

type identityTokenSettings struct {
	Enabled    bool   `json:"enabled"`
	Header     string `json:"header"`
	TTLSeconds int    `json:"ttl_seconds"`
}

func defaultIdentityTokenSettings() identityTokenSettings {
	return identityTokenSettings{Header: identityTokenHeaderDefault, TTLSeconds: identityTokenTTLDefault}
}

func normalizeIdentityTokenDefaults(s identityTokenSettings) identityTokenSettings {
	defaults := defaultIdentityTokenSettings()
	if s.Header == "" {
		s.Header = defaults.Header
	}
	if s.TTLSeconds == 0 {
		s.TTLSeconds = defaults.TTLSeconds
	}
	return s
}

func identityTokenEffectiveHeader(s identityTokenSettings) string {
	if s.Header == "" {
		return identityTokenHeaderDefault
	}
	return s.Header
}

func normalizeIdentityTokenSettings(s identityTokenSettings) (identityTokenSettings, error) {
	s = normalizeIdentityTokenDefaults(s)
	name, e := validateIdentityHeaderName(s.Header, identityTokenHeaderDefault, "identity_token")
	if e != nil {
		return s, e
	}
	s.Header = name
	if s.TTLSeconds < identityTokenTTLMin || s.TTLSeconds > identityTokenTTLMax {
		return s, refused("identity token lifetime must be between 15 and 300 seconds", refusalProblem{Code: codeOutOfRange, Field: "identity_token.ttl_seconds", Received: s.TTLSeconds, Limit: rangeLimit(identityTokenTTLMin, identityTokenTTLMax), Hint: "set ttl_seconds between 15 and 300"})
	}
	return s, nil
}

// applicationIdentityHeaderNames lists every header name carrying signed-in
// identity data — selected for forwarding or not — that is stripped from
// incoming requests in every spelling.
func applicationIdentityHeaderNames(s applicationAccessSettings) []string {
	names := identityHeaderNames(s.IdentityHeaders)
	return append(names, http.CanonicalHeaderKey(identityTokenEffectiveHeader(s.IdentityToken)))
}

// validateIdentityTokenConflicts rejects a token header name that the
// application's request or response header operations also name, whether the
// token option is on or off.
func validateIdentityTokenConflicts(s identityTokenSettings, h HeaderSettings) error {
	name := http.CanonicalHeaderKey(identityTokenEffectiveHeader(s))
	if side, ok := headerSettingNames(h)[normalizeIdentityHeaderName(name)]; ok {
		problem := refusalProblem{Code: codeConflict, Field: "identity_token.header", Received: name, Hint: "remove " + name + " from headers." + side + " or choose another token header name"}
		return refused(refusalDetailMessage("an identity header name is already used by another header setting", []refusalProblem{problem}), problem)
	}
	return nil
}

// validateIdentityTokenSiteSettings rejects application header operations
// that would collide with the token header name stripped from requests.
func validateIdentityTokenSiteSettings(s identityTokenSettings, h HeaderSettings) error {
	name := http.CanonicalHeaderKey(identityTokenEffectiveHeader(s))
	if side, ok := headerSettingNames(h)[normalizeIdentityHeaderName(name)]; ok {
		problem := refusalProblem{Code: codeConflict, Field: "headers." + side, Received: name, Hint: "remove " + name + " from headers." + side + " or change the application's identity token header"}
		return refused(refusalDetailMessage("a header operation conflicts with an identity header name", []refusalProblem{problem}), problem)
	}
	return nil
}

func validateIdentityTokenFieldConflict(token identityTokenSettings, fields identityHeaderSettings) error {
	name := identityTokenEffectiveHeader(token)
	normalized := normalizeIdentityHeaderName(name)
	for _, item := range identityHeaderFieldSettings(fields) {
		if normalizeIdentityHeaderName(identityHeaderEffectiveName(item.field, item.fallback)) != normalized {
			continue
		}
		problem := refusalProblem{Code: codeDuplicate, Field: "identity_token.header", Received: name, Hint: "choose a token header name different from the one used by identity_headers." + item.key}
		return refused(refusalDetailMessage("identity header names must be distinct", []refusalProblem{problem}), problem)
	}
	return nil
}

type applicationIdentitySigningKey struct {
	kid         string
	key         *ecdsa.PrivateKey
	active      bool
	verifyUntil time.Time
}

func (s *snapshot) activeIdentitySigningKey() (applicationIdentitySigningKey, bool) {
	if s == nil {
		return applicationIdentitySigningKey{}, false
	}
	for _, key := range s.identitySigningKeys {
		if key.active {
			return key, true
		}
	}
	return applicationIdentitySigningKey{}, false
}

func (s *snapshot) identityJWKS(now time.Time) jose.JSONWebKeySet {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	if s == nil {
		return set
	}
	for _, key := range s.identitySigningKeys {
		if !key.verifyUntil.After(now) {
			continue
		}
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &key.key.PublicKey, KeyID: key.kid, Algorithm: string(jose.ES256), Use: "sig"})
	}
	return set
}

type applicationIdentityTokenClaims struct {
	Issuer    string   `json:"iss"`
	Audience  string   `json:"aud"`
	Subject   string   `json:"sub"`
	Username  string   `json:"preferred_username,omitempty"`
	Email     string   `json:"email,omitempty"`
	Groups    []string `json:"groups"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
}

func applicationIdentityTokenClaimsFor(access applicationAccess, identity applicationIdentity, now time.Time) (applicationIdentityTokenClaims, error) {
	origin := access.Settings.PublicOrigin
	claims := applicationIdentityTokenClaims{Issuer: origin, Audience: origin, Subject: identity.Subject, Username: identity.Username, Email: identity.Email, Groups: []string{}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Duration(access.Settings.IdentityToken.TTLSeconds) * time.Second).Unix()}
	if origin == "" || claims.Subject == "" {
		return claims, errIdentityTokenSigningKey
	}
	if len(claims.Subject) > identityHeaderValueMax || len(claims.Username) > identityHeaderValueMax || len(claims.Email) > identityHeaderValueMax {
		return claims, errIdentityTokenLimit
	}
	groups, e := boundedIdentityTokenGroups(identity.Groups)
	if e != nil {
		return claims, e
	}
	claims.Groups = groups
	return claims, nil
}

func boundedIdentityTokenGroups(raw []string) ([]string, error) {
	if len(raw) > identityHeaderGroupMax {
		return nil, errIdentityTokenLimit
	}
	groups := make([]string, 0, len(raw))
	for _, group := range raw {
		if group != "" {
			groups = append(groups, group)
		}
	}
	encoded, e := json.Marshal(groups)
	if e != nil {
		return nil, errIdentityTokenLimit
	}
	if len(encoded) > identityGroupValueMax {
		return nil, errIdentityTokenLimit
	}
	return groups, nil
}

// signApplicationIdentityToken issues a short-lived ES256 JWT for one signed-in
// application request, signed with the active snapshot key.
func (a *App) signApplicationIdentityToken(access applicationAccess, identity applicationIdentity, now time.Time) (string, error) {
	claims, e := applicationIdentityTokenClaimsFor(access, identity, now)
	if e != nil {
		return "", e
	}
	key, ok := a.active.Load().activeIdentitySigningKey()
	if !ok || !key.verifyUntil.After(now) {
		return "", errIdentityTokenSigningKey
	}
	payload, e := json.Marshal(claims)
	if e != nil {
		return "", errIdentityTokenSigningKey
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key.key}, (&jose.SignerOptions{}).WithType(jose.ContentType("JWT")).WithHeader(jose.HeaderKey("kid"), key.kid))
	if e != nil {
		return "", errIdentityTokenSigningKey
	}
	signed, e := signer.Sign(payload)
	if e != nil {
		return "", errIdentityTokenSigningKey
	}
	raw, e := signed.CompactSerialize()
	if e != nil {
		return "", errIdentityTokenSigningKey
	}
	if len(raw) > identityTokenValueMax {
		return "", errIdentityTokenLimit
	}
	return raw, nil
}

// loadApplicationIdentitySigningKeys loads every published signing key into
// the active snapshot. Retired keys remain published until verify_until.
func (a *App) loadApplicationIdentitySigningKeys(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	rows, e := tx.Query(ctx, "SELECT kid,key_id,private_key_cipher,(retired_at IS NULL),verify_until FROM application_identity_signing_keys WHERE verify_until>now() ORDER BY (retired_at IS NULL) DESC,created_at DESC,kid LIMIT $1", identitySigningKeyMax)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var kid, sealingID string
		var cipher []byte
		var active bool
		var verifyUntil time.Time
		if e = rows.Scan(&kid, &sealingID, &cipher, &active, &verifyUntil); e != nil {
			return e
		}
		key, err := a.openIdentitySigningKey(sealingID, kid, cipher)
		if err != nil {
			return err
		}
		next.identitySigningKeys = append(next.identitySigningKeys, applicationIdentitySigningKey{kid: kid, key: key, active: active, verifyUntil: verifyUntil})
	}
	return rows.Err()
}

func (a *App) openIdentitySigningKey(sealingID, kid string, cipher []byte) (*ecdsa.PrivateKey, error) {
	sealingKey, e := a.cfg.keyFor(sealingID)
	if e != nil {
		return nil, errIdentityTokenSigningKey
	}
	plain, e := open(sealingKey, sealingID+":application-identity-signing-key:"+kid, cipher)
	if e != nil {
		return nil, errIdentityTokenSigningKey
	}
	defer clear(plain)
	key, e := parseIdentitySigningKey(plain)
	if e != nil {
		return nil, errIdentityTokenSigningKey
	}
	return key, nil
}

func parseIdentitySigningKey(plain []byte) (*ecdsa.PrivateKey, error) {
	parsed, e := x509.ParsePKCS8PrivateKey(plain)
	if e != nil {
		return nil, e
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("unsupported signing key")
	}
	return key, nil
}

func init() {
	registerSnapshotSection(165, "application identity signing keys", (*App).loadApplicationIdentitySigningKeys)
}

// ensureApplicationIdentitySigningKey rotates the application identity token
// signing key when its lifetime has ended or creates the first one once any
// application enables tokens. The fast path is a read-only check.
func (a *App) ensureApplicationIdentitySigningKey(ctx context.Context) error {
	var ready bool
	e := a.db.QueryRow(ctx, "SELECT NOT EXISTS(SELECT 1 FROM application_access WHERE coalesce((settings->'identity_token'->>'enabled')::bool,false)) OR EXISTS(SELECT 1 FROM application_identity_signing_keys WHERE retired_at IS NULL AND expires_at>now())").Scan(&ready)
	if e != nil || ready {
		return e
	}
	return a.rotateApplicationIdentitySigningKey(ctx)
}

func (a *App) rotateApplicationIdentitySigningKey(ctx context.Context) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if re := tx.Rollback(ctx); re != nil && !errors.Is(re, pgx.ErrTxClosed) {
			slog.Warn("application identity signing key transaction rollback failed", "error", re)
		}
	}()
	if _, e = tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	changed, e := a.ensureIdentitySigningKeyTx(ctx, tx)
	if e != nil {
		return e
	}
	if changed {
		if _, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
			return e
		}
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	committed = true
	return nil
}

// ensureIdentitySigningKeyTx rotates or creates the active signing key inside
// an existing configuration transaction. Callers hold the config_version row
// lock first, matching the lock order every writer uses.
func (a *App) ensureIdentitySigningKeyTx(ctx context.Context, tx pgx.Tx) (bool, error) {
	if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", identitySigningKeyLockNumber); e != nil {
		return false, e
	}
	now := time.Now().UTC()
	var expires time.Time
	e := tx.QueryRow(ctx, "SELECT expires_at FROM application_identity_signing_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1").Scan(&expires)
	if e == nil && expires.After(now) {
		return false, pruneIdentitySigningKeys(ctx, tx, now)
	}
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return false, e
	}
	if e == nil {
		if _, e = tx.Exec(ctx, "UPDATE application_identity_signing_keys SET retired_at=$1, verify_until=GREATEST(verify_until,$2) WHERE retired_at IS NULL", now, now.Add(identitySigningKeyRetention)); e != nil {
			return false, e
		}
	}
	if e = a.insertIdentitySigningKey(ctx, tx, now); e != nil {
		return false, e
	}
	return true, pruneIdentitySigningKeys(ctx, tx, now)
}

func pruneIdentitySigningKeys(ctx context.Context, tx pgx.Tx, now time.Time) error {
	_, e := tx.Exec(ctx, "DELETE FROM application_identity_signing_keys WHERE retired_at IS NOT NULL AND verify_until<=$1", now)
	return e
}

func (a *App) insertIdentitySigningKey(ctx context.Context, tx pgx.Tx, now time.Time) error {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	plain, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return e
	}
	defer clear(plain)
	kid := token()
	cipher, e := seal(a.cfg.Key, a.cfg.KeyID+":application-identity-signing-key:"+kid, plain)
	if e != nil {
		return e
	}
	expires := now.Add(identitySigningKeyLifetime)
	_, e = tx.Exec(ctx, "INSERT INTO application_identity_signing_keys(kid,private_key_cipher,key_id,created_at,expires_at,verify_until) VALUES($1,$2,$3,$4,$5,$6)", kid, cipher, a.cfg.KeyID, now, expires, expires.Add(identitySigningKeyRetention))
	return e
}

// serveApplicationJWKS publishes the public keys an application uses to
// verify signed identity tokens. The key set is public and needs no sign-in.
func (a *App) serveApplicationJWKS(w http.ResponseWriter, r *http.Request, started time.Time, requestID string) {
	rec := &statusWriter{ResponseWriter: w, status: 200}
	defer func() {
		action := "allowed"
		if rec.status >= 400 {
			action = "blocked"
		}
		a.prom.recordHTTP(rec.status, applicationJWKSSource, action)
		a.logEarlyRequest(r, started, rec.status, applicationJWKSSource, "", requestID)
	}()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(rec, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s := a.active.Load()
	if s == nil {
		http.Error(rec, "configuration unavailable", http.StatusServiceUnavailable)
		return
	}
	if s.routes[requestHost(r.Host)] == nil {
		http.NotFound(rec, r)
		return
	}
	raw, e := json.Marshal(s.identityJWKS(time.Now()))
	if e != nil {
		http.Error(rec, "key set unavailable", http.StatusServiceUnavailable)
		return
	}
	rec.Header().Set("Content-Type", "application/json")
	rec.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(applicationJWKSMaxAge))
	rec.Header().Set("X-Content-Type-Options", "nosniff")
	rec.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		if _, e = rec.Write(raw); e != nil {
			slog.Warn("writing the application JWKS response failed", "error", e)
		}
	}
}
