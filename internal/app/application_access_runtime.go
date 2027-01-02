package app

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type applicationAccessSnapshot struct {
	applicationAccess
	ProviderType    string
	ProviderEnabled bool
	Exceptions      []compiledApplicationAccessException
}

type applicationClientIPKey struct{}

func loadApplicationAccess(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	s.applicationAccess = map[int64]applicationAccessSnapshot{}
	rows, e := tx.Query(ctx, "SELECT a.site_id,a.revision,a.settings,coalesce(p.settings->>'type',''),coalesce((p.settings->>'enabled')::bool,false) FROM application_access a LEFT JOIN identity_providers p ON p.id=a.provider_id")
	if e != nil {
		return e
	}
	for rows.Next() {
		var value applicationAccessSnapshot
		var raw []byte
		if e = rows.Scan(&value.SiteID, &value.Revision, &raw, &value.ProviderType, &value.ProviderEnabled); e != nil {
			rows.Close()
			return e
		}
		if e = json.Unmarshal(raw, &value.Settings); e != nil {
			rows.Close()
			return e
		}
		if value.Settings, e = normalizeApplicationAccess(value.Settings); e != nil {
			rows.Close()
			return e
		}
		s.applicationAccess[value.SiteID] = value
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	if e = compileLoadedApplicationAccess(ctx, tx, s); e != nil {
		return e
	}
	for _, r := range s.routes {
		r.site.AccessRequired = s.applicationAccess[r.site.ID].Settings.Enabled
	}
	return nil
}

// compileLoadedApplicationAccess expands every stored exception's address
// selection once at snapshot build time for the request decision layers.
func compileLoadedApplicationAccess(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	needsCatalog := false
	for _, value := range s.applicationAccess {
		for _, exception := range value.Settings.Exceptions {
			if len(exception.Sources.ObjectIDs)+len(exception.Sources.GroupIDs) > 0 {
				needsCatalog = true
			}
		}
	}
	catalog := addressCatalog{}
	if needsCatalog {
		var e error
		if catalog, e = loadAddressCatalog(ctx, tx); e != nil {
			return e
		}
	}
	for id, value := range s.applicationAccess {
		compiled, e := catalog.accessExceptions(value.Settings.Exceptions)
		if e != nil {
			return e
		}
		value.Exceptions = compiled
		s.applicationAccess[id] = value
	}
	return nil
}

func safeApplicationReturn(raw string) string {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\r\n\x00") {
		return "/"
	}
	u, e := url.ParseRequestURI(raw)
	if e != nil || u.IsAbs() || u.Host != "" || strings.HasPrefix(u.Path, applicationAuthPrefix) || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\r\n\x00") {
		return "/"
	}
	return raw
}
func stripApplicationCredentials(r *http.Request, configured []string) {
	stripIdentityHeaders(r, configured)
	cookies := r.Cookies()
	owned := false
	for _, cookie := range cookies {
		if cookie.Name == applicationSessionCookie || isApplicationFlowCookieName(cookie.Name) {
			owned = true
			break
		}
	}
	if !owned {
		return
	}
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != applicationSessionCookie && !isApplicationFlowCookieName(cookie.Name) {
			r.AddCookie(cookie)
		}
	}
}
func applicationCookie(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: seconds})
}
func applicationAuthHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}

var applicationLoginTemplate = template.Must(template.New("login").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}} · Aegis</title><style>body{font:16px system-ui;background:#101827;color:#edf2fa;display:grid;place-items:center;min-height:90vh;margin:0;padding:1rem}main{width:min(100%,26rem)}label{display:block;margin:1rem 0}input,button{box-sizing:border-box;width:100%;padding:.8rem;border-radius:.5rem;border:1px solid #607086;font:inherit}button{background:#d8edff;color:#152437;cursor:pointer}p{line-height:1.5;color:#becbdd}h1{font-size:1.8rem}a{color:#a9d5ff}</style></head><body><main><p>Aegis · Application access</p><h1>{{.Title}}</h1><p>{{.Message}}</p>{{if .Action}}<form method="{{if .Retry}}get{{else}}post{{end}}" action="{{.Action}}">{{if not .Retry}}<input type="hidden" name="csrf" value="{{.CSRF}}">{{end}}<input type="hidden" name="return" value="{{.Return}}">{{if .Login}}<label>Username<input name="username" required maxlength="256" autocomplete="username" autofocus></label><label>Password<input name="password" type="password" required maxlength="4096" autocomplete="current-password"></label>{{end}}<button type="submit">{{.Button}}</button></form>{{end}}</main></body></html>`))

// applicationPageContent is the text and form state of one application
// login or sign-out page.
type applicationPageContent struct {
	title    string
	message  string
	action   string
	csrf     string
	returnTo string
	button   string
	login    bool
}

func applicationPage(w http.ResponseWriter, content applicationPageContent) {
	applicationAuthHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	values := map[string]any{
		"Title": content.title, "Message": content.message, "Action": content.action,
		"CSRF": content.csrf, "Return": content.returnTo, "Button": content.button, "Login": content.login,
	}
	if e := applicationLoginTemplate.Execute(w, values); e != nil {
		// Headers are already sent; a partial page can only be logged, not
		// replaced with an error response.
		slog.Warn("rendering the application login page failed", "error", e)
	}
}
func (a *App) logApplicationAuthRequest(r *http.Request, site Site, start time.Time, status int, requestID string) {
	peer := verifiedClientIP(r)
	event := accessEvent{at: time.Now(), host: hostField(r.Host), site: site.ID, siteName: site.Name, method: r.Method, status: status, duration: time.Since(start).Milliseconds(), peer: peer, responseSource: "application_auth", blocked: status >= 400, requestID: requestID}
	if r.URL != nil {
		event.pathClass = a.pathClasses.classify(site.ID, r.URL.Path)
	}
	if a.cfg.SecurityEventUserAgent {
		event.includeUserAgent = true
		event.userAgent = sanitizeSecurityEventUserAgent(r.UserAgent())
	}
	if status >= 400 {
		event.signals = []string{"application_auth"}
	}
	a.assignAccessSequence(&event)
	select {
	case a.access <- event:
	default:
		a.loss.recordQueueFull(1)
		a.stdoutDropped.Add(1)
	}
}
func (a *App) applicationAuthAudit(ctx context.Context, site, provider int64, action string, subject string) error {
	actor := "application-anonymous"
	if subject != "" {
		actor = "application-user:" + strconv.FormatInt(provider, 10) + ":" + hash(subject)
	}
	_, e := a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,$2,$3)", actor, action, strconv.FormatInt(site, 10))
	return e
}

// verifiedClientIP is the client address the request-path stages resolved from
// the trusted-proxy policy, falling back to the transport peer for paths that
// never resolved a policy (early responses and sites without protection
// settings, which never trust a header).
func verifiedClientIP(r *http.Request) string {
	if verified, ok := r.Context().Value(applicationClientIPKey{}).(string); ok {
		return verified
	}
	peer, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		return r.RemoteAddr
	}
	return peer
}
func (a *App) applicationLoginLimit(r *http.Request, provider int64, username string) error {
	// The peer bucket counts the per-client limit identity, so an IPv6
	// client cannot reset its sign-in budget by changing address within
	// its /64; the username bucket is unchanged.
	peer := clientLimitText(verifiedClientIP(r))
	if e := a.throttle(r.Context(), "application-auth-peer:"+hash(peer), 30, 5*time.Minute); e != nil {
		return e
	}
	if username != "" {
		return a.throttle(r.Context(), "application-auth-user:"+hash(fmt.Sprint(provider)+":"+strings.ToLower(username)), 15, 5*time.Minute)
	}
	return nil
}
func (a *App) createApplicationSession(ctx context.Context, access applicationAccess, p storedIdentityProvider, identity applicationIdentity, expiry time.Time) (string, error) {
	if !boundedApplicationIdentity(identity) || !identityAllowed(access.Settings, identity, p.Settings.Type) {
		return "", apiError{403, "identity does not belong to an allowed group"}
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return "", e
	}
	defer rollbackTx(ctx, tx, "application session creation")
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(700040)"); e != nil {
		return "", e
	}
	if _, e = tx.Exec(ctx, "DELETE FROM application_sessions WHERE expires_at<=now()"); e != nil {
		return "", e
	}
	var available bool
	if e = tx.QueryRow(ctx, "SELECT (SELECT count(*) FROM application_sessions)<10000 AND EXISTS(SELECT 1 FROM application_access a JOIN identity_providers p ON p.id=a.provider_id WHERE a.site_id=$1 AND a.revision=$2 AND p.id=$3 AND p.revision=$4 AND (a.settings->>'enabled')::bool AND (p.settings->>'enabled')::bool)", access.SiteID, access.Revision, p.ID, p.Revision).Scan(&available); e != nil {
		return "", e
	}
	if !available {
		return "", apiError{409, "authentication configuration changed or session capacity reached; sign in again"}
	}
	until := time.Now().Add(time.Duration(access.Settings.SessionMinutes) * time.Minute)
	if !expiry.IsZero() && expiry.Before(until) {
		until = expiry
	}
	if !until.After(time.Now()) {
		return "", apiError{401, "identity token expired"}
	}
	session := token()
	raw, e := json.Marshal(identity)
	if e != nil {
		return "", fmt.Errorf("encode application session identity: %w", e)
	}
	if _, e = tx.Exec(ctx, "INSERT INTO application_sessions(id,token_hash,site_id,provider_id,access_revision,provider_revision,identity,origin,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)", token(), hash(session), access.SiteID, p.ID, access.Revision, p.Revision, raw, access.Settings.PublicOrigin, until); e != nil {
		return "", e
	}
	if e = audit(ctx, tx, "application-user:"+strconv.FormatInt(p.ID, 10)+":"+hash(identity.Subject), "application_auth.succeeded", strconv.FormatInt(access.SiteID, 10)); e != nil {
		return "", e
	}
	if e = tx.Commit(ctx); e != nil {
		return "", e
	}
	return session, nil
}
func (a *App) validApplicationSession(ctx context.Context, r *http.Request, access applicationAccess, p storedIdentityProvider) (applicationIdentity, bool, error) {
	var identity applicationIdentity
	cookie, e := r.Cookie(applicationSessionCookie)
	if e != nil {
		cookie = &http.Cookie{}
	}
	if cookie.Value == "" || len(cookie.Value) > 128 {
		return identity, false, nil
	}
	var raw []byte
	e = a.db.QueryRow(ctx, `SELECT s.identity FROM application_sessions s JOIN application_access a ON a.site_id=s.site_id JOIN identity_providers p ON p.id=s.provider_id WHERE s.token_hash=$1 AND s.site_id=$2 AND s.provider_id=$3 AND s.origin=$4 AND s.expires_at>now() AND s.access_revision=a.revision AND s.provider_revision=p.revision AND a.revision=$5 AND p.revision=$6 AND (a.settings->>'enabled')::bool AND (p.settings->>'enabled')::bool`, hash(cookie.Value), access.SiteID, p.ID, access.Settings.PublicOrigin, access.Revision, p.Revision).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		e = nil
		return identity, false, e
	}
	if e != nil {
		return identity, false, e
	}
	if e = json.Unmarshal(raw, &identity); e != nil {
		return identity, false, e
	}
	return identity, identityAllowed(access.Settings, identity, p.Settings.Type), nil
}

// forwardApplicationIdentity prepares the signed-in visitor's identity headers
// and signed identity token, and audits a limit or signing refusal.
func (a *App) forwardApplicationIdentity(ctx context.Context, access applicationAccess, provider storedIdentityProvider, identity applicationIdentity, state *applicationIdentityHeaderState) error {
	settings := access.Settings.IdentityHeaders
	tokenSettings := access.Settings.IdentityToken
	if !settings.Enabled && !tokenSettings.Enabled {
		return nil
	}
	outgoing := map[string]string{}
	if settings.Enabled {
		built, e := identityForwardHeaders(identity, settings)
		if e != nil {
			return a.refuseApplicationIdentityForwarding(ctx, access, provider, identity, e)
		}
		outgoing = built
	}
	if tokenSettings.Enabled {
		raw, e := a.signApplicationIdentityToken(access, identity, time.Now())
		if e != nil {
			return a.refuseApplicationIdentityForwarding(ctx, access, provider, identity, e)
		}
		outgoing[http.CanonicalHeaderKey(identityTokenEffectiveHeader(tokenSettings))] = raw
	}
	state.Outgoing = outgoing
	return nil
}

func (a *App) refuseApplicationIdentityForwarding(ctx context.Context, access applicationAccess, provider storedIdentityProvider, identity applicationIdentity, cause error) error {
	if auditErr := a.applicationAuthAudit(ctx, access.SiteID, provider.ID, "application_auth.denied", identity.Subject); auditErr != nil {
		return auditErr
	}
	return cause
}

func writeApplicationIdentityHeaderError(w http.ResponseWriter, e error) {
	if errors.Is(e, errIdentityHeaderLimit) {
		http.Error(w, "identity headers exceed forwarding limits", http.StatusForbidden)
		return
	}
	if errors.Is(e, errIdentityTokenLimit) {
		http.Error(w, "identity token exceeds forwarding limits", http.StatusForbidden)
		return
	}
	http.Error(w, "application authentication unavailable; retry shortly", http.StatusServiceUnavailable)
}

func verifiedClientAddr(r *http.Request) netip.Addr {
	ip, e := netip.ParseAddr(verifiedClientIP(r))
	if e != nil {
		return netip.Addr{}
	}
	return ip
}

// Runs before request-body inspection: authentication credentials and callback
// codes can never reach traffic capture, native rules or the upstream proxy.
func (a *App) applicationAccessGate(w http.ResponseWriter, r *http.Request, site Site, secure bool) bool {
	if !site.AccessRequired && !strings.HasPrefix(r.URL.Path, applicationAuthPrefix) {
		return false
	}
	identityState := mutableApplicationIdentityHeaderState(r)
	start := time.Now()
	rec := &statusWriter{ResponseWriter: w, status: 200, beforeHeader: func(h http.Header) {
		applicationAuthHeaders(w)
		// Retain configured HSTS without letting application rewrites replace
		// login cookies, form policy or no-store headers.
		security := http.Header{}
		site.Headers.applyResponseSecurity(security, secure)
		if value := security.Get("Strict-Transport-Security"); value != "" {
			h.Set("Strict-Transport-Security", value)
		}
	}}
	handled := true
	defer func() {
		if handled {
			// The correlation ID was stamped on the response headers before
			// the gate ran, so the access row carries the same value the
			// visitor can quote from X-Request-ID — no independent backfill.
			a.logApplicationAuthRequest(r, site, start, rec.status, w.Header().Get("X-Request-Id"))
		}
	}()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	access, e := readApplicationAccess(ctx, a.db, site.ID)
	if e != nil {
		http.Error(rec, "application authentication unavailable", http.StatusServiceUnavailable)
		return true
	}
	if !access.Settings.Enabled {
		if strings.HasPrefix(r.URL.Path, applicationAuthPrefix) {
			http.NotFound(rec, r)
			return true
		}
		handled = false
		return false
	}
	identityState.Configured = applicationIdentityHeaderNames(access.Settings)
	if r.URL.Path == applicationAuthPrefix+"callback" {
		expected, err := url.Parse(access.Settings.PublicOrigin)
		if err != nil || !secure || r.Host != expected.Host || r.URL.EscapedPath() != applicationAuthPrefix+"callback" {
			http.Error(rec, "callback URL must exactly match the configured HTTPS application origin", http.StatusBadRequest)
			return true
		}
	}
	if !secure {
		if r.Method == "GET" || r.Method == "HEAD" {
			http.Redirect(rec, r, access.Settings.PublicOrigin+safeApplicationReturn(r.URL.RequestURI()), http.StatusPermanentRedirect) //nolint:gosec // G710: PublicOrigin is a validated HTTPS origin and safeApplicationReturn reduces the target to a same-origin path
		} else {
			http.Error(rec, "HTTPS is required for application authentication", http.StatusUpgradeRequired)
		}
		return true
	}
	expected, err := url.Parse(access.Settings.PublicOrigin)
	if err != nil || !strings.EqualFold(r.Host, expected.Host) {
		http.Redirect(rec, r, access.Settings.PublicOrigin+safeApplicationReturn(r.URL.RequestURI()), http.StatusPermanentRedirect) //nolint:gosec // G710: PublicOrigin is a validated HTTPS origin and safeApplicationReturn reduces the target to a same-origin path
		return true
	}
	if !strings.HasPrefix(r.URL.Path, applicationAuthPrefix) {
		matched, err := applicationAccessExceptionForRequest(ctx, a.db, access.Settings, r, verifiedClientAddr(r))
		if err != nil {
			http.Error(rec, "application authentication unavailable", http.StatusServiceUnavailable)
			return true
		}
		if matched {
			if mark, ok := ctx.Value(applicationAccessExceptionMarkKey{}).(*applicationAccessExceptionMark); ok {
				mark.matched = true
			}
			handled = false
			return false
		}
	}
	provider, e := readIdentityProvider(ctx, a.db, access.Settings.ProviderID)
	if e != nil || !provider.Settings.Enabled {
		http.Error(rec, "application identity provider unavailable", http.StatusServiceUnavailable)
		return true
	}
	switch r.URL.Path {
	case applicationAuthPrefix + "login":
		if classifyApplicationRequest(r) == applicationRequestSubresource {
			respond(rec, 401, map[string]string{"error": "authentication_required", "login_url": access.Settings.PublicOrigin + applicationAuthPrefix + "login"})
			return true
		}
		if provider.Settings.Type == "oidc" {
			if r.Method != "GET" {
				http.Error(rec, "method not allowed", http.StatusMethodNotAllowed)
				return true
			}
			e = a.startOIDC(rec, r, access, provider)
		} else {
			e = a.serveLDAPLogin(rec, r, access, provider)
		}
	case applicationAuthPrefix + "callback":
		if r.Method != "GET" || provider.Settings.Type != "oidc" {
			http.Error(rec, "method not allowed", http.StatusMethodNotAllowed)
			return true
		}
		e = a.finishOIDC(rec, r, access, provider)
	case applicationAuthPrefix + "logout":
		e = a.serveApplicationLogout(rec, r, access)
	default:
		if strings.HasPrefix(r.URL.Path, applicationAuthPrefix) {
			http.NotFound(rec, r)
			return true
		}
		var valid bool
		var sessionIdentity applicationIdentity
		sessionIdentity, valid, e = a.validApplicationSession(ctx, r, access, provider)
		if e == nil && valid {
			identityState.SignedIn = true
			if e = a.forwardApplicationIdentity(ctx, access, provider, sessionIdentity, identityState); e != nil {
				writeApplicationIdentityHeaderError(rec, e)
				return true
			}
			handled = false
			return false
		}
		if e == nil {
			applicationCookie(rec, applicationSessionCookie, "", -1)
			kind := classifyApplicationRequest(r)
			if kind != applicationRequestSubresource && !site.machineEndpoint() && (r.Method == "GET" || r.Method == "HEAD") && !strings.Contains(r.Header.Get("Accept"), "application/json") {
				http.Redirect(rec, r, applicationAuthPrefix+"login?return="+url.QueryEscape(safeApplicationReturn(r.URL.RequestURI())), http.StatusFound)
			} else {
				respond(rec, 401, map[string]string{"error": "authentication_required", "login_url": access.Settings.PublicOrigin + applicationAuthPrefix + "login"})
			}
			return true
		}
	}
	if e != nil {
		var limited throttleError
		if errors.As(e, &limited) {
			seconds := int((limited.retryAfter + time.Second - 1) / time.Second)
			if seconds < 1 {
				seconds = 1
			}
			rec.Header().Set("Retry-After", strconv.Itoa(seconds))
			if auditErr := a.applicationAuthAudit(ctx, site.ID, provider.ID, "application_auth.denied", ""); auditErr != nil {
				slog.Warn("application auth audit failed", "error", auditErr)
			}
			applicationRetryPage(rec, applicationReturnCandidate(r), seconds)
			return true
		}
		status, message := 503, "application authentication unavailable; retry shortly"
		var api apiError
		if errors.As(e, &api) {
			status, message = api.status, api.message
		}
		if auditErr := a.applicationAuthAudit(ctx, site.ID, provider.ID, "application_auth.denied", ""); auditErr != nil {
			slog.Warn("application auth audit failed", "error", auditErr)
		}
		http.Error(rec, message, status)
	}
	return true
}
func (a *App) serveLDAPLogin(w http.ResponseWriter, r *http.Request, access applicationAccess, p storedIdentityProvider) error {
	if r.Method == "GET" {
		if e := a.applicationLoginLimit(r, p.ID, ""); e != nil {
			return e
		}
		browser := token()
		setApplicationFlowCookies(w, applicationFlowKey(browser), browser)
		applicationPage(w, applicationPageContent{title: "Sign in", message: p.Settings.Name, action: applicationAuthPrefix + "login", csrf: hash(browser), returnTo: safeApplicationReturn(r.URL.Query().Get("return")), button: "Sign in", login: true})
		return nil
	}
	if r.Method != "POST" {
		return apiError{405, "method not allowed"}
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if e := r.ParseForm(); e != nil {
		return apiError{400, "invalid login form"}
	}
	cookie, ok := applicationFlowCookieMatching(r, r.PostForm.Get("csrf"))
	if !ok || r.Header.Get("Origin") != access.Settings.PublicOrigin {
		return apiError{403, "login request expired; reload the sign-in page"}
	}
	username, password := r.PostForm.Get("username"), r.PostForm.Get("password")
	if e := a.applicationLoginLimit(r, p.ID, username); e != nil {
		return e
	}
	release, e := a.identityWork(r)
	if e != nil {
		return e
	}
	defer release()
	identity, e := a.ldapIdentity(r.Context(), p, username, password)
	r.PostForm.Del("password")
	r.Form.Del("password")
	if e != nil {
		return apiError{401, "sign-in failed; check your credentials or contact the application administrator"}
	}
	session, e := a.createApplicationSession(r.Context(), access, p, identity, time.Time{})
	if e != nil {
		return e
	}
	applicationCookie(w, applicationSessionCookie, session, access.Settings.SessionMinutes*60)
	applicationCookie(w, cookie.Name, "", -1)
	http.Redirect(w, r, access.Settings.PublicOrigin+safeApplicationReturn(r.PostForm.Get("return")), http.StatusSeeOther) //nolint:gosec // G710: PublicOrigin is a validated HTTPS origin and safeApplicationReturn reduces the target to a same-origin path
	return nil
}
func (a *App) serveApplicationLogout(w http.ResponseWriter, r *http.Request, access applicationAccess) error {
	cookie, e := r.Cookie(applicationSessionCookie)
	if e == nil {
		return a.finishApplicationLogout(w, r, access, cookie)
	}
	// An absent session cookie is already the signed-out state; show the
	// signed-out page rather than reporting a request error.
	applicationPage(w, applicationPageContent{title: "Signed out", message: "Your application session has ended."})
	return nil
}

func (a *App) finishApplicationLogout(w http.ResponseWriter, r *http.Request, access applicationAccess, cookie *http.Cookie) error {
	if r.Method == "GET" {
		applicationPage(w, applicationPageContent{title: "Sign out", message: "End this application's session. Your identity provider session is managed separately.", action: applicationAuthPrefix + "logout", csrf: hash(cookie.Value + ":logout"), returnTo: "/", button: "Sign out"})
		return nil
	}
	if r.Method != "POST" {
		return apiError{405, "method not allowed"}
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if e := r.ParseForm(); e != nil {
		return invalid("invalid sign-out form")
	}
	if r.Header.Get("Origin") != access.Settings.PublicOrigin || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(hash(cookie.Value+":logout"))) != 1 {
		return apiError{403, "invalid sign-out request"}
	}
	if _, e := a.db.Exec(r.Context(), "DELETE FROM application_sessions WHERE token_hash=$1 AND site_id=$2", hash(cookie.Value), access.SiteID); e != nil {
		return e
	}
	applicationCookie(w, applicationSessionCookie, "", -1)
	applicationPage(w, applicationPageContent{title: "Signed out", message: "Your application session has ended."})
	return nil
}

func init() {
	registerSnapshotSection(160, "application access", appSnapshotSection(loadApplicationAccess))
}
