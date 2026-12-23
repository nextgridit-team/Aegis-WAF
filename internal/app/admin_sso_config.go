package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

// Administrator single sign-on (OIDC): the provider configuration. One
// row, owner-only, sealed like the DNS credentials. See admin_sso.go for
// the flow itself and admin_sso_account.go for what a verified identity
// becomes.

const (
	// adminSSORoleClaimDefault names the ID-token claim an administrator
	// identity provider must set to owner, operator or read_only. It is
	// deliberately not "roles" or "groups": those commonly carry an
	// application's own group vocabulary, and a mis-mapped group must
	// not silently mint a workspace owner.
	adminSSORoleClaimDefault = "aegis_role"
)

// storedAdminSSO is the single provider configuration row. Exactly one
// provider exists; id=1 is enforced by the schema.
type storedAdminSSO struct {
	Issuer       string
	ClientID     string
	secretCipher []byte
	KeyID        string
	RoleClaim    string
	CAPEM        string
	Enabled      bool
}

// loadAdminSSO reads the provider row. A missing row is the zero value:
// SSO not configured, local sign-in only.
func (a *App) loadAdminSSO(ctx context.Context) (storedAdminSSO, error) {
	var s storedAdminSSO
	e := a.db.QueryRow(ctx, "SELECT issuer,client_id,client_secret_cipher,key_id,role_claim,coalesce(ca_pem,''),enabled FROM admin_sso WHERE id=1").Scan(&s.Issuer, &s.ClientID, &s.secretCipher, &s.KeyID, &s.RoleClaim, &s.CAPEM, &s.Enabled)
	if errors.Is(e, pgx.ErrNoRows) {
		return storedAdminSSO{RoleClaim: adminSSORoleClaimDefault}, nil
	}
	return s, e
}

// adminSSOSecret unseals the client secret with the key that sealed it.
func (a *App) adminSSOSecret(s storedAdminSSO) (string, error) {
	if s.KeyID != a.cfg.KeyID {
		return "", errors.New("admin SSO client secret was sealed with a key this deployment no longer has")
	}
	secret, e := open(a.cfg.Key, s.KeyID+":admin-sso-client-secret", s.secretCipher)
	if e != nil {
		return "", e
	}
	return string(secret), nil
}

// managementOrigin is the origin the administrator's browser used to
// reach the management plane. The sign-in redirect must return to that
// exact origin: the browser is already talking to it, and nothing else

// adminSSOProvider builds the OIDC provider and OAuth client for the
// stored configuration. Discovery, token and JWKS endpoints are
// constrained to the issuer's own origin, so a hostile discovery
// document cannot point the management plane elsewhere.
func (a *App) adminSSOProvider(ctx context.Context, s storedAdminSSO, r *http.Request) (*oidc.Provider, *oauth2.Config, context.Context, error) {
	u, e := providerURL(s.Issuer, false)
	if e != nil {
		return nil, nil, ctx, e
	}
	tlsConfig, e := identityTLS(s.CAPEM)
	if e != nil {
		return nil, nil, ctx, e
	}
	origins := map[string]bool{"https://" + strings.ToLower(u.Host): true}
	transport := &http.Transport{TLSClientConfig: tlsConfig, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second, DisableKeepAlives: true}
	var base http.RoundTripper = transport
	if a.identityHTTP != nil {
		base = a.identityHTTP
	}
	client := &http.Client{Transport: identityHTTPTransport{base: base, origins: origins}, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("OIDC redirects are not accepted") }}
	ctx = oidc.ClientContext(ctx, client)
	provider, e := oidc.NewProvider(ctx, s.Issuer)
	if e != nil {
		return nil, nil, ctx, e
	}
	endpoint := provider.Endpoint()
	var metadata struct {
		JWKS string `json:"jwks_uri"`
	}
	if e = provider.Claims(&metadata); e != nil {
		return nil, nil, ctx, e
	}
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.JWKS} {
		target, err := providerURL(raw, false)
		if err != nil || !origins["https://"+strings.ToLower(target.Host)] {
			return nil, nil, ctx, errors.New("OIDC discovery advertises an untrusted endpoint origin")
		}
	}
	secret, e := a.adminSSOSecret(s)
	if e != nil {
		return nil, nil, ctx, e
	}
	config := &oauth2.Config{ClientID: s.ClientID, ClientSecret: secret, Endpoint: endpoint, Scopes: []string{"openid"}, RedirectURL: managementOrigin(r) + "/api/login/sso/callback"}
	return provider, config, ctx, nil
}

// adminSSOConfigGet reads the provider configuration. The sealed
// client secret is never returned by reads.
func (a *App) adminSSOConfigGet(w http.ResponseWriter, r *http.Request, _ identity) error {
	s, e := a.loadAdminSSO(r.Context())
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"issuer": s.Issuer, "client_id": s.ClientID, "role_claim": s.RoleClaim, "ca_pem": s.CAPEM, "enabled": s.Enabled, "configured": len(s.secretCipher) > 0})
	return nil
}

// adminSSOConfigBody is the owner-facing provider configuration request.
type adminSSOConfigBody struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RoleClaim    string `json:"role_claim"`
	CAPEM        string `json:"ca_pem"`
	Enabled      bool   `json:"enabled"`
}

// validate checks the field shapes: an HTTPS issuer, a bounded client
// id, a bounded role-claim name, a bounded client secret and a CA bundle
// that parses when supplied.
func (b *adminSSOConfigBody) validate() error {
	if _, e := providerURL(b.Issuer, false); e != nil {
		return e
	}
	if len(b.Issuer) > 2048 || len(b.ClientID) < 1 || len(b.ClientID) > 128 {
		return invalid("issuer must be an HTTPS URL; client_id must be 1–128 bytes")
	}
	if b.RoleClaim == "" {
		b.RoleClaim = adminSSORoleClaimDefault
	}
	if len(b.RoleClaim) > 128 || !claimNameShape(b.RoleClaim) {
		return invalid("role claim must be 1–128 bytes of letters, digits, underscores and hyphens")
	}
	if b.ClientSecret != "" && len(b.ClientSecret) > 256 {
		return invalid("client secret must be at most 256 bytes")
	}
	_, e := identityTLS(b.CAPEM)
	return e
}

// adminSSOConfigSecret seals the supplied client secret, or keeps the
// stored one when the request omits it. A first configuration must carry
// the secret.
func (a *App) adminSSOConfigSecret(b adminSSOConfigBody, s storedAdminSSO) ([]byte, string, error) {
	if b.ClientSecret == "" {
		if len(s.secretCipher) == 0 {
			return nil, "", invalid("provide the client secret when configuring the provider")
		}
		return s.secretCipher, s.KeyID, nil
	}
	cipher, e := seal(a.cfg.Key, a.cfg.KeyID+":admin-sso-client-secret", []byte(b.ClientSecret))
	if e != nil {
		return nil, "", e
	}
	return cipher, a.cfg.KeyID, nil
}

// adminSSOConfigPut replaces the provider configuration. The client
// secret is optional on update: omitting it keeps the stored secret.
func (a *App) adminSSOConfigPut(w http.ResponseWriter, r *http.Request, i identity) error {
	var b adminSSOConfigBody
	if e := decode(w, r, &b); e != nil {
		return e
	}
	if e := b.validate(); e != nil {
		return e
	}
	s, e := a.loadAdminSSO(r.Context())
	if e != nil {
		return e
	}
	cipher, keyID, e := a.adminSSOConfigSecret(b, s)
	if e != nil {
		return e
	}
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer adminSSORollback(r.Context(), tx)
	if _, e = tx.Exec(r.Context(), `INSERT INTO admin_sso(id,issuer,client_id,client_secret_cipher,key_id,role_claim,ca_pem,enabled) VALUES(1,$1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO UPDATE SET issuer=$1,client_id=$2,client_secret_cipher=$3,key_id=$4,role_claim=$5,ca_pem=$6,enabled=$7,updated_at=now()`, b.Issuer, b.ClientID, cipher, keyID, b.RoleClaim, b.CAPEM, b.Enabled); e != nil {
		return e
	}
	if e = audit(r.Context(), tx, i.Username, "administrator.sso_configured", fmt.Sprintf("issuer=%s,enabled=%t", b.Issuer, b.Enabled)); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	respond(w, 200, map[string]any{"issuer": b.Issuer, "client_id": b.ClientID, "role_claim": b.RoleClaim, "enabled": b.Enabled})
	return nil
}

// claimNameShape accepts the OIDC claim-name grammar these settings need.
func claimNameShape(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}
