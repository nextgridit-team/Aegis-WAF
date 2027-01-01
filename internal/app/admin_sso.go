package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

// Administrator single sign-on (OIDC): the browser sign-in flow. The
// identity provider enforces multi-factor authentication; the management
// plane never sees a second factor for these accounts. Local password
// sign-in is not configurable away — it stays the recovery path
// (issue #100), and accounts provisioned over SSO carry no local
// password at all, so a local takeover of their username is impossible.

const adminSSOFlowCookie = "aegis_waf_sso_flow"

// adminSSORollback aborts an unfinished transaction. Rolling back after
// a commit fails with ErrTxClosed, which is expected and not logged.
func adminSSORollback(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.Warn("admin SSO transaction rollback failed", "error", e)
	}
}

// adminSSORoutes registers the public sign-in endpoints beside the local
// login, and the owner-only configuration endpoints beside the other
// administrator-account routes.
func adminSSORoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/login/sso", a.wrap(false, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		s, e := a.loadAdminSSO(r.Context())
		if e != nil {
			return e
		}
		respond(w, 200, map[string]bool{"enabled": s.Enabled})
		return nil
	}))
	m.HandleFunc("GET /api/login/sso/redirect", a.wrap(false, a.adminSSORedirect))
	m.HandleFunc("GET /api/login/sso/callback", a.wrap(false, a.adminSSOCallback))
	m.HandleFunc("GET /api/administrators/sso", a.wrap(true, a.adminSSOConfigGet))
	m.HandleFunc("PUT /api/administrators/sso", a.wrap(true, a.adminSSOConfigPut))
}

func init() { registerRoutes(adminSSORoutes) }

// loadAdminSSO reads the provider row. A missing row is the zero value:

// managementOrigin returns the origin this management request was
// served from, behind its proxy if it says so: the provider redirect
// must return to the origin the administrator's browser actually uses.
func managementOrigin(r *http.Request) string {
	if r.TLS == nil {
		h := requestHost(r.Host)
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return "http://" + r.Host
		}
	}
	return "https://" + r.Host
}

// adminSSOProvider builds the verifier and OAuth2 client for the
// configured provider, constraining discovery, token and key endpoints

// setAdminSSOFlowCookie binds the sign-in flow to this browser. An
// empty value with negative seconds clears it.
func setAdminSSOFlowCookie(w http.ResponseWriter, r *http.Request, value string, seconds int) {
	h := requestHost(r.Host)
	loopback := h == "localhost"
	if ip := net.ParseIP(h); ip != nil {
		loopback = ip.IsLoopback()
	}
	// Secure follows the session-cookie policy: set for TLS requests and
	// for plain HTTP that is not loopback, where the deployment is
	// expected to be TLS-terminated in front of the proxy.
	http.SetCookie(w, &http.Cookie{Name: adminSSOFlowCookie, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil || !loopback, MaxAge: seconds}) //nolint:gosec // conditional Secure matches sessionCookie
}

// adminSSORedirect starts the browser sign-in: one flow row, browser
// bound, PKCE and nonce, ten minutes, then a redirect to the provider.
func (a *App) adminSSORedirect(w http.ResponseWriter, r *http.Request, _ identity) error {
	if e := a.authLimit(r); e != nil {
		return e
	}
	s, e := a.loadAdminSSO(r.Context())
	if e != nil {
		return e
	}
	if !s.Enabled {
		return apiError{404, "single sign-on is not enabled"}
	}
	release, e := a.identityWork(r)
	if e != nil {
		return e
	}
	defer release()
	provider, config, _, e := a.adminSSOProvider(r.Context(), s, r)
	if e != nil {
		return e
	}
	var metadata struct {
		IssuerRequired bool `json:"authorization_response_iss_parameter_supported"`
	}
	if e = provider.Claims(&metadata); e != nil {
		return e
	}
	state, browser, nonce, verifier, e := a.adminSSOFlowInsert(r, metadata.IssuerRequired)
	if e != nil {
		return e
	}
	setAdminSSOFlowCookie(w, r, browser, 600)
	http.Redirect(w, r, config.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound) //nolint:gosec // G710: the authorization endpoint is discovery-validated to the configured issuer origin
	return nil
}

// adminSSOFlowInsert stores one sign-in flow: fresh state, browser
// token, nonce and PKCE verifier, expiring in ten minutes. Stale rows
// are pruned and the table is capped so the endpoint cannot be used to
// grow the database.
func (a *App) adminSSOFlowInsert(r *http.Request, issuerRequired bool) (state, browser, nonce, verifier string, e error) {
	state, browser, nonce, verifier = token(), token(), token(), oauth2.GenerateVerifier()
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return "", "", "", "", e
	}
	defer adminSSORollback(r.Context(), tx)
	if _, e = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(700041)"); e != nil {
		return "", "", "", "", e
	}
	if _, e = tx.Exec(r.Context(), "DELETE FROM admin_sso_flows WHERE expires_at<=now()"); e != nil {
		return "", "", "", "", e
	}
	var count int
	if e = tx.QueryRow(r.Context(), "SELECT count(*) FROM admin_sso_flows").Scan(&count); e != nil {
		return "", "", "", "", e
	}
	if count >= 256 {
		return "", "", "", "", apiError{503, "too many sign-in attempts; retry shortly"}
	}
	if _, e = tx.Exec(r.Context(), "INSERT INTO admin_sso_flows(state_hash,browser_hash,nonce,verifier,issuer_parameter_required,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '10 minutes')", hash(state), hash(browser), nonce, verifier, issuerRequired); e != nil {
		return "", "", "", "", e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return "", "", "", "", e
	}
	return state, browser, nonce, verifier, nil
}

// adminSSOCallbackQuery validates the callback request shape. A browser
// redirect carries no ambient authority: the flow row and its browser
// cookie do the binding.
func adminSSOCallbackQuery(r *http.Request) (url.Values, error) {
	if r.Method != http.MethodGet || r.URL.EscapedPath() != "/api/login/sso/callback" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.URL.RawQuery) > 16384 {
		return nil, apiError{400, "invalid sign-in callback request"}
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) > 32 {
		return nil, apiError{400, "invalid sign-in callback parameters"}
	}
	if e := adminSSOQueryParams(query); e != nil {
		return nil, e
	}
	return query, nil
}

// adminSSOQueryParams rejects ambiguous or oversized parameters, a
// missing or oversized state, and a callback that does not carry
// exactly one authorization code or provider error.
func adminSSOQueryParams(query url.Values) error {
	if e := adminSSOQueryPairs(query); e != nil {
		return e
	}
	if state := query.Get("state"); state == "" || len(state) > 128 {
		return apiError{400, "invalid sign-in callback state"}
	}
	if query.Has("code") == query.Has("error") {
		return apiError{400, "callback must contain one authorization code or provider error"}
	}
	if query.Get("code") == "" && query.Get("error") == "" {
		return apiError{400, "callback must contain one authorization code or provider error"}
	}
	return nil
}

// adminSSOQueryPairs rejects repeated, oversized or control-carrying
// callback parameters: a browser redirect is exactly one value per
// parameter, and none of them may smuggle headers.
func adminSSOQueryPairs(query url.Values) error {
	for name, values := range query {
		if name == "" || len(name) > 128 || len(values) != 1 || len(values[0]) > 8192 || strings.ContainsAny(name+values[0], "\x00\r\n") {
			return apiError{400, "ambiguous or invalid sign-in callback parameters"}
		}
	}
	return nil
}

// adminSSOCheckIssuer applies RFC 9207: an optional issuer parameter
// must still match the configured provider, and a provider that promises
// one must send it. Never discover a callback.
func adminSSOCheckIssuer(query url.Values, issuer string, flow adminSSOFlow) error {
	if query.Has("iss") && query.Get("iss") != issuer {
		return apiError{400, "callback issuer does not match the configured provider"}
	}
	if flow.IssuerParameterRequired && !query.Has("iss") {
		return apiError{400, "identity provider omitted its required callback issuer"}
	}
	return nil
}

// adminSSOCallback finishes the browser sign-in: redeem exactly one flow,
// exchange the code with PKCE, verify the ID token and nonce, map the
// identity to an administrator account, then mint the same session a
// local sign-in would.
func (a *App) adminSSOCallback(w http.ResponseWriter, r *http.Request, _ identity) error {
	query, e := adminSSOCallbackQuery(r)
	if e != nil {
		return e
	}
	s, e := a.loadAdminSSO(r.Context())
	if e != nil {
		return e
	}
	if !s.Enabled {
		return apiError{400, "single sign-on is not enabled"}
	}
	flow, e := a.adminSSOCallbackFlow(r, query)
	if e != nil {
		return e
	}
	setAdminSSOFlowCookie(w, r, "", -1)
	if e = a.adminSSOCallbackGuards(r, query, s.Issuer, flow); e != nil {
		return e
	}
	identity, role, e := a.adminSSOVerify(r, s, query.Get("code"), flow.Nonce, flow.Verifier)
	if e != nil {
		return e
	}
	session, e := a.adminSSOSignInAccount(r, s, identity, role)
	if e != nil {
		return e
	}
	http.SetCookie(w, sessionCookie(r, session.token, 43200))
	http.Redirect(w, r, "/", http.StatusFound)
	return nil
}

// adminSSOFlow is one stored sign-in flow, once redeemed.
type adminSSOFlow struct {
	Nonce                   string
	Verifier                string
	IssuerParameterRequired bool
}

// adminSSOFlowCookie reads the browser-binding cookie the redirect set.
func readAdminSSOFlowCookie(r *http.Request) (*http.Cookie, error) {
	cookie, e := r.Cookie(adminSSOFlowCookie)
	if e != nil || cookie.Value == "" || len(cookie.Value) > 128 {
		return nil, apiError{400, "invalid sign-in callback; start again"}
	}
	return cookie, nil
}

// adminSSOCallbackFlow reads the browser-binding cookie, throttles the
// request and consumes the one flow row this callback redeems.
func (a *App) adminSSOCallbackFlow(r *http.Request, query url.Values) (adminSSOFlow, error) {
	cookie, e := readAdminSSOFlowCookie(r)
	if e != nil {
		return adminSSOFlow{}, e
	}
	if e := a.authLimit(r); e != nil {
		return adminSSOFlow{}, e
	}
	return a.adminSSOConsumeFlow(r, query.Get("state"), cookie.Value)
}

// adminSSOCallbackGuards applies the RFC 9207 issuer checks and the
// provider's own error response. A provider error is audited.
func (a *App) adminSSOCallbackGuards(r *http.Request, query url.Values, issuer string, flow adminSSOFlow) error {
	if e := adminSSOCheckIssuer(query, issuer, flow); e != nil {
		return e
	}
	if query.Get("error") != "" {
		if e := a.auditProviderRefusal(r); e != nil {
			return e
		}
		return apiError{401, "identity provider did not complete sign-in"}
	}
	return nil
}

// adminSSOSignInAccount resolves the identity to its administrator
// account, mints the same session a local sign-in would, and commits.
func (a *App) adminSSOSignInAccount(r *http.Request, s storedAdminSSO, identity adminSSOIdentity, role string) (adminSession, error) {
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return adminSession{}, e
	}
	defer adminSSORollback(r.Context(), tx)
	adminID, e := a.adminSSOAccount(r, tx, s, identity, role)
	if e != nil {
		return adminSession{}, e
	}
	session, e := a.adminSSOSession(r.Context(), r, tx, adminID, identity.Username)
	if e != nil {
		return adminSession{}, e
	}
	return session, tx.Commit(r.Context())
}

// adminSSOConsumeFlow deletes the flow row matching the state and the
// browser token, returning its nonce and verifier. A row only ever
// matches once: replays and foreign browsers fail here.
func (a *App) adminSSOConsumeFlow(r *http.Request, state, browser string) (adminSSOFlow, error) {
	var flow adminSSOFlow
	row := a.db.QueryRow(r.Context(), `DELETE FROM admin_sso_flows WHERE state_hash=$1 AND browser_hash=$2 AND expires_at>now() RETURNING nonce,verifier,issuer_parameter_required`, hash(state), hash(browser))
	if e := row.Scan(&flow.Nonce, &flow.Verifier, &flow.IssuerParameterRequired); e != nil {
		return flow, apiError{400, "sign-in request expired or already used; start again"}
	}
	return flow, nil
}

// auditProviderRefusal records a refused provider sign-in. The flow row
// is already consumed, so the audit is written outside any transaction.
func (a *App) auditProviderRefusal(r *http.Request) error {
	_, e := a.db.Exec(r.Context(), "INSERT INTO audit_events(actor,action,resource) VALUES('unauthenticated','login.failed','management')")
	return e
}

// adminSSOVerify performs the code exchange and every ID-token check:
// PKCE verifier, signature, issuer, audience, expiry and nonce, then
