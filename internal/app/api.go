package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

//go:embed assets/*
var assets embed.FS

func respond(w http.ResponseWriter, status int, v any) {
	data, e := json.Marshal(v)
	if e != nil {
		slog.Error("encode management response failed", "error", e)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		if _, we := w.Write([]byte("{\"error\":\"internal error\"}\n")); we != nil {
			slog.Warn("write management error response failed", "error", we)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, e = w.Write(append(data, '\n')); e != nil {
		slog.Warn("write management response failed", "error", e)
	}
}

// remotePeerHost returns the host part of a RemoteAddr-style address. A value
// without a port is kept as-is so a malformed peer address still lands in its
// own limit bucket instead of the empty bucket shared by every peer.
func remotePeerHost(addr string) string {
	host, _, e := net.SplitHostPort(addr)
	if e != nil {
		return addr
	}
	return host
}

// jsonTypeName describes a Go type with JSON vocabulary so decode errors
// never leak internal package or struct names.
func jsonTypeName(t reflect.Type) string {
	if t == nil {
		return "a JSON value"
	}
	switch t.Kind() {
	case reflect.Pointer:
		return jsonTypeName(t.Elem())
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return "a string"
		}
		return "an array"
	case reflect.Map, reflect.Struct:
		return "an object"
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "a boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "an integer"
	case reflect.Float32, reflect.Float64:
		return "a number"
	}
	return "a JSON value"
}

func (a *App) wrap(auth bool, fn endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		r = r.WithContext(ctx)
		w.Header().Set("Cache-Control", "no-store")
		var who identity
		var e error
		invocation, internal := ctx.Value(agentInvocationKey{}).(agentInvocation)
		proposal, applying := ctx.Value(proposalApplyKey{}).(proposalApply)
		if internal {
			if !auth || r.Pattern != invocation.Pattern || !agentInvocationPermitted(invocation) {
				respond(w, 403, map[string]string{"error": "agent operation rejected"})
				return
			}
			// Key boundaries (#224) sit beside the scope check, before any
			// handler, exactly like the administrator application-scope
			// check below: application scope, tighten-only and caps load
			// with the key on every request, and refusals are audited.
			if e := a.authorizeAgentInvocation(ctx, r, invocation.Principal); e != nil {
				var refusal agentRefusedError
				if errors.As(e, &refusal) {
					a.auditAgentRefusal(ctx, invocation.Principal, refusal, r.Pattern)
					respond(w, 403, refusal.payload())
					return
				}
				respond(w, 503, map[string]string{"error": "operation failed; database or certificate authority unavailable"})
				return
			}
			who = identity{Username: fmt.Sprintf("agent-key:%d", invocation.Principal.ID), ApplicationScope: invocation.Principal.ApplicationScope, TightenOnly: invocation.Principal.TightenOnly, AgentCaps: invocation.Principal.Caps}
		} else if applying {
			// An approved proposal applies as the approving administrator:
			// the target route runs the same role and application-scope
			// checks as a console save, under the proposal's transaction.
			if !auth {
				respond(w, 403, map[string]string{"error": "administrator session required"})
				return
			}
			who = proposal.Approver
			if !roleAtLeast(who.Role, adminRouteRole(r.Pattern)) {
				respond(w, 403, map[string]string{"error": "insufficient administrator role for this operation"})
				return
			}
			if !a.authorizeAdminScope(ctx, r, who) {
				respond(w, 403, map[string]string{"error": "operation is outside this administrator's application scope"})
				return
			}
		}
		if auth && !internal && !applying {
			var cookie *http.Cookie
			cookie, e = r.Cookie("aegis_waf_session")
			if e != nil {
				respond(w, 401, map[string]string{"error": "authentication required"})
				return
			}
			var rawScope []byte
			e = a.db.QueryRow(ctx, "SELECT a.id,a.username,a.role,a.mfa_enrolled_at IS NOT NULL,s.csrf,a.application_scope FROM sessions s JOIN administrators a ON a.id=s.admin_id WHERE s.token_hash=$1 AND s.expires_at>now()", hash(cookie.Value)).Scan(&who.ID, &who.Username, &who.Role, &who.MFAEnabled, &who.CSRF, &rawScope)
			if errors.Is(e, pgx.ErrNoRows) {
				respond(w, 401, map[string]string{"error": "session expired"})
				return
			}
			if e != nil {
				respond(w, 503, map[string]string{"error": "session store unavailable"})
				return
			}
			// A scope that fails to parse denies everything except
			// self-service: the column only ever holds validated values, so
			// an unparseable one means the record was tampered with.
			who.ApplicationScope = parseApplicationScope(rawScope)
			// Role enforcement lives here, before any handler runs, so the
			// operation-domain matrix applies to every route registration and
			// cannot be bypassed by an individual handler or the dashboard.
			// Agent-key invocations keep their own scope check instead.
			if !roleAtLeast(who.Role, adminRouteRole(r.Pattern)) {
				respond(w, 403, map[string]string{"error": "insufficient administrator role for this operation"})
				return
			}
			// Application-scope enforcement sits beside the role check in the
			// same middleware: a scoped administrator cannot reach
			// out-of-scope applications or workspace-wide authorities through
			// any route registration, and unrecognized requests fail closed.
			if !a.authorizeAdminScope(ctx, r, who) {
				respond(w, 403, map[string]string{"error": "operation is outside this administrator's application scope"})
				return
			}
			// Session inventory accounting: a best-effort last-seen refresh,
			// throttled to one write per session per 30 seconds. A failure
			// here never affects the authenticated request.
			_, _ = a.db.Exec(ctx, "UPDATE sessions SET last_seen_at=now() WHERE token_hash=$1 AND last_seen_at<now()-interval '30 seconds'", hash(cookie.Value)) //nolint:errcheck // best-effort last-seen refresh; a failure never affects the authenticated request
		}
		if !internal && !applying && r.Method != "GET" && r.Method != "HEAD" {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, er := url.Parse(origin)
				if er != nil || u.Host != r.Host || (u.Scheme != "http" && u.Scheme != "https") {
					respond(w, 403, map[string]string{"error": "origin rejected"})
					return
				}
			}
			if r.Header.Get("X-Requested-With") != "aegis-waf" {
				respond(w, 403, map[string]string{"error": "same-origin request header required"})
				return
			}
			if auth && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(who.CSRF)) != 1 {
				respond(w, 403, map[string]string{"error": "CSRF token rejected"})
				return
			}
		}
		e = fn(w, r, who)
		if e != nil {
			var re *refusalError
			if errors.As(e, &re) {
				respond(w, re.status, re.payload())
				return
			}
			var ae apiError
			if errors.As(e, &ae) {
				respondOperatorError(w, ae.status, ae.message)
			} else {
				respond(w, 503, map[string]string{"error": "operation failed; database or certificate authority unavailable"})
			}
		}
	}
}
func (a *App) Management() http.Handler {
	m := http.NewServeMux()
	for _, register := range routeRegistrars {
		register(a, m)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		m.ServeHTTP(w, r)
	})
}

func (a *App) throttle(ctx context.Context, bucket string, limit int, window time.Duration) error {
	var n int
	var remaining int64
	e := a.db.QueryRow(ctx, `INSERT INTO login_limits(bucket,attempts,expires_at) VALUES($1,1,now()+$2::interval) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN login_limits.expires_at<now() THEN 1 ELSE login_limits.attempts+1 END,expires_at=CASE WHEN login_limits.expires_at<now() THEN excluded.expires_at ELSE login_limits.expires_at END RETURNING attempts,GREATEST(1,CEIL(EXTRACT(EPOCH FROM (expires_at-now()))))::bigint`, bucket, fmt.Sprintf("%d seconds", int(window.Seconds()))).Scan(&n, &remaining)
	if e != nil {
		return e
	}
	if n > limit {
		return throttleError{retryAfter: time.Duration(remaining) * time.Second}
	}
	return nil
}
func (a *App) authLimit(r *http.Request) error {
	peer := remotePeerHost(r.RemoteAddr)
	// The peer bucket counts the per-client limit identity, so an IPv6
	// peer cannot reset its sign-in budget by changing address within its /64.
	if e := a.throttle(r.Context(), "peer:"+hash(clientLimitText(peer)), 20, 10*time.Minute); e != nil {
		return e
	}
	return a.throttle(r.Context(), "global", 200, time.Minute)
}
func audit(ctx context.Context, tx pgx.Tx, actor, action, resource string) error {
	// A receipt-backed live mutation records which simulation authorized it.
	// The stamp is derived from the invocation the proxy validated against:
	// rows for simulation-scoped mutations only persist when consumeSimulation
	// succeeded inside the same transaction, so the link is never forged.
	if invocation, ok := ctx.Value(agentInvocationKey{}).(agentInvocation); ok && invocation.SimulationID != "" && requiresRuleSimulation(invocation.Pattern) {
		resource += " simulation=" + receiptIdentifier(invocation.SimulationID)
	}
	// A change applied from an approved proposal names both people: the
	// administrator is the actor and the proposing key is part of the subject.
	if proposal, ok := ctx.Value(proposalApplyKey{}).(proposalApply); ok {
		resource += " proposal=" + strconv.FormatInt(proposal.ProposalID, 10) + " proposed_by=agent-key:" + strconv.FormatInt(proposal.ProposerID, 10)
	}
	_, e := tx.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,$2,$3)", actor, action, resource)
	return e
}
func (a *App) setup(w http.ResponseWriter, r *http.Request, _ identity) error {
	if e := a.authLimit(r); e != nil {
		return e
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Secret   string `json:"secret"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	// Deployment secret files already trim surrounding whitespace; pasted codes do too.
	provided, expected := sha256.Sum256([]byte(strings.TrimSpace(body.Secret))), sha256.Sum256([]byte(a.cfg.BootstrapSecret))
	if subtle.ConstantTimeCompare(provided[:], expected[:]) != 1 {
		return apiError{403, "setup code rejected"}
	}
	if len(body.Username) < 3 || len(body.Username) > 64 || strings.TrimSpace(body.Username) != body.Username || len(body.Password) < 14 || len(body.Password) > 72 {
		return invalid("username must be 3–64 characters; password must be 14–72 bytes")
	}
	pw, e := bcrypt.GenerateFromPassword([]byte(body.Password), a.passwordCost())
	if e != nil {
		return e
	}
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer rollbackTx(r.Context(), tx, "initial administrator setup")
	if _, e = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(700011)"); e != nil {
		return e
	}
	var n int
	if e = tx.QueryRow(r.Context(), "SELECT count(*) FROM administrators").Scan(&n); e != nil {
		return e
	}
	if n > 0 {
		return apiError{409, "administrator setup is already complete"}
	}
	if _, e = tx.Exec(r.Context(), "INSERT INTO administrators(username,password_hash) VALUES($1,$2)", body.Username, string(pw)); e != nil {
		return e
	}
	if e = audit(r.Context(), tx, body.Username, "administrator.bootstrap", "administrator"); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	respond(w, 201, map[string]bool{"created": true})
	return nil
}

// The dummy hash equalizes unknown-username login timing; it keeps the
// production cost because it is generated before any configuration is read.
var dummyPassword = func() []byte {
	hashed, e := bcrypt.GenerateFromPassword([]byte("invalid-login-timing-placeholder"), 12)
	if e != nil {
		panic("dummy login timing hash generation failed: " + e.Error())
	}
	return hashed
}()

func (a *App) login(w http.ResponseWriter, r *http.Request, _ identity) error {
	if e := a.authLimit(r); e != nil {
		return e
	}
	var b struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if e := decode(w, r, &b); e != nil {
		return e
	}
	if len(b.Username) > 64 || len(b.Password) > 72 {
		return apiError{401, "invalid credentials"}
	}
	var id int64
	var pw string
	var mfaEnrolled bool
	// Accounts provisioned over SSO carry no local password; they are
	// skipped exactly like unknown usernames so a local takeover of their
	// name is impossible.
	e := a.db.QueryRow(r.Context(), "SELECT id,password_hash,mfa_enrolled_at IS NOT NULL FROM administrators WHERE username=$1 AND password_hash IS NOT NULL", b.Username).Scan(&id, &pw, &mfaEnrolled)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	if errors.Is(e, pgx.ErrNoRows) {
		pw = string(dummyPassword)
	}
	match := bcrypt.CompareHashAndPassword([]byte(pw), []byte(b.Password))
	if e != nil || match != nil {
		_, er := a.db.Exec(r.Context(), "INSERT INTO audit_events(actor,action,resource) VALUES('unauthenticated','login.failed','management')")
		if er != nil {
			return er
		}
		return apiError{401, "invalid credentials"}
	}
	// An enrolled administrator never receives a session from the password
	// step alone: login pauses at a short-lived, attempt-bounded ticket that
	// only a valid second factor can redeem.
	if mfaEnrolled {
		t := token()
		if _, e = a.db.Exec(r.Context(), "DELETE FROM admin_mfa_pending WHERE expires_at<now()"); e != nil {
			return e
		}
		if _, e = a.db.Exec(r.Context(), "INSERT INTO admin_mfa_pending(token_hash,admin_id,expires_at) VALUES($1,$2,$3)", hash(t), id, time.Now().Add(mfaTicketLifetime)); e != nil {
			return e
		}
		respond(w, 200, map[string]any{"mfa_required": true, "ticket": t})
		return nil
	}
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer rollbackTx(r.Context(), tx, "administrator login")
	csrf, e := a.createAdminSession(r.Context(), r, tx, id)
	if e != nil {
		return e
	}
	if e = audit(r.Context(), tx, b.Username, "login.succeeded", "management"); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	http.SetCookie(w, sessionCookie(r, csrf.token, 43200))
	respond(w, 200, map[string]string{"csrf": csrf.csrf, "username": b.Username, "role": a.adminRoleOf(r.Context(), id)})
	return nil
}
func sessionCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	h := requestHost(r.Host)
	loopback := h == "localhost"
	if ip := net.ParseIP(h); ip != nil {
		loopback = ip.IsLoopback()
	}
	return &http.Cookie{Name: "aegis_waf_session", Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || !loopback, MaxAge: maxAge} //nolint:gosec // G124: Secure is set for TLS requests and for non-loopback plain HTTP, matching the session-cookie policy
}
func (a *App) logout(w http.ResponseWriter, r *http.Request, i identity) error {
	c, cookieErr := r.Cookie("aegis_waf_session")
	if cookieErr != nil {
		return apiError{401, "authentication required"}
	}
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer rollbackTx(r.Context(), tx, "logout")
	if _, e = tx.Exec(r.Context(), "DELETE FROM sessions WHERE token_hash=$1", hash(c.Value)); e != nil {
		return e
	}
	if e = audit(r.Context(), tx, i.Username, "logout", "management"); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	http.SetCookie(w, sessionCookie(r, "", -1))
	respond(w, 200, map[string]bool{"logged_out": true})
	return nil
}
func (a *App) list(w http.ResponseWriter, r *http.Request, sql string) error {
	var data []byte
	if e := a.db.QueryRow(r.Context(), "SELECT coalesce(jsonb_agg(x),'[]'::jsonb) FROM ("+sql+") x").Scan(&data); e != nil {
		return e
	}
	respond(w, 200, json.RawMessage(data))
	return nil
}

// listArgs is list with bind parameters — used by the scoped list
// endpoints that filter on an agent key's application scope (#224).
func (a *App) listArgs(w http.ResponseWriter, r *http.Request, sql string, args ...any) error {
	var data []byte
	if e := a.db.QueryRow(r.Context(), "SELECT coalesce(jsonb_agg(x),'[]'::jsonb) FROM ("+sql+") x", args...).Scan(&data); e != nil {
		return e
	}
	respond(w, 200, json.RawMessage(data))
	return nil
}

func resourceID(r *http.Request) (int64, error) {
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || id < 1 {
		return 0, refused("invalid resource id", refusalProblem{Code: codeInvalidValue, Field: "id", Hint: "use a positive integer id in the path"})
	}
	return id, nil
}
func (a *App) change(ctx context.Context, fn func(pgx.Tx) error) error {
	if simulated, ok := ctx.Value(simulationTransactionKey{}).(pgx.Tx); ok {
		return fn(simulated)
	}

	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer rollbackTx(ctx, tx, "transactional change")
	if _, e = tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	if invocation, ok := ctx.Value(agentInvocationKey{}).(agentInvocation); ok && requiresRuleSimulation(invocation.Pattern) {
		if e = a.consumeSimulation(ctx, tx, invocation); e != nil {
			return e
		}
	}
	if e = fn(tx); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// siteSaveInput is the application save payload, including the create-only
// initial policy and the optional upstream TLS override.
type siteSaveInput struct {
	Site
	InitialPolicyID *int64               `json:"initial_policy_id"`
	UpstreamTLS     *upstreamTLSSettings `json:"upstream_tls"`
}

// siteSave carries one application save through the transaction steps.
type siteSave struct {
	input  siteSaveInput
	site   Site
	method string
	actor  string
}

func (a *App) saveSite(w http.ResponseWriter, r *http.Request, i identity) error {
	var input siteSaveInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	site, e := prepareSiteSave(input, r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	save := &siteSave{input: input, site: site, method: r.Method, actor: i.Username}
	if e = a.change(ctx, func(tx pgx.Tx) error {
		return persistSiteSave(ctx, tx, save)
	}); e != nil {
		return e
	}
	respond(w, 200, save.site)
	return nil
}

// prepareSiteSave validates and normalizes the request in the same order as
// the original handler: recovery state, upstream TLS override, traffic
// settings, technologies, initial policy, header and protection blocks, name,
// hostnames, upstream, redirect and resource id.
func prepareSiteSave(input siteSaveInput, r *http.Request) (Site, error) {
	s := input.Site
	if e := validateSiteSaveRecovery(s); e != nil {
		return Site{}, e
	}
	if input.UpstreamTLS != nil {
		s.UpstreamTLS = *input.UpstreamTLS
	}
	if e := normalizeSiteForSave(&s, r.Method); e != nil {
		return Site{}, e
	}
	if e := validateSiteSaveInitialPolicy(input.InitialPolicyID, r.Method); e != nil {
		return Site{}, e
	}
	if e := normalizeSiteSaveBlocks(&s); e != nil {
		return Site{}, e
	}
	if e := validateSiteSaveFields(&s, r); e != nil {
		return Site{}, e
	}
	return s, nil
}

func validateSiteSaveRecovery(s Site) error {
	if s.RecoveryPending || len(s.RecoveryDependencies) > 0 {
		return refused("recovery state is read-only; restore the missing dependencies or use the site recovery waiver route", refusalProblem{Code: codeConflict, Field: "recovery_pending", Received: s.RecoveryPending, Hint: "omit recovery fields and restore dependencies or use the site recovery waiver route"})
	}
	return nil
}

func normalizeSiteForSave(s *Site, method string) error {
	if e := normalizeSiteTraffic(s); e != nil {
		return e
	}
	return normalizeSiteSaveTechnologies(s, method)
}

func normalizeSiteSaveTechnologies(s *Site, method string) error {
	if s.Technologies != nil {
		normalized, e := normalizeTechnologyLabels(s.Technologies)
		if e != nil {
			return e
		}
		s.Technologies = normalized
	} else if method != "PUT" {
		s.Technologies = []string{}
	}
	return nil
}

func validateSiteSaveInitialPolicy(initialPolicyID *int64, method string) error {
	if initialPolicyID != nil && (*initialPolicyID < 0 || (method != "POST" && *initialPolicyID != 0)) {
		return refused("initial policy is only supported when creating an application", refusalProblem{Code: codeInvalidValue, Field: "initial_policy_id", Received: *initialPolicyID, Hint: "set initial_policy_id only when creating an application with POST /api/sites"})
	}
	return nil
}

func normalizeSiteSaveBlocks(s *Site) error {
	if s.Headers != nil {
		normalized, e := normalizeHeaders(*s.Headers)
		if e != nil {
			return prefixedRefusal(e, "headers")
		}
		s.Headers = &normalized
	}
	if s.Protection != nil {
		compiled, e := compileProtection(*s.Protection)
		if e != nil {
			return prefixedRefusal(e, "protection")
		}
		s.Protection = &compiled.ProtectionSettings
	}
	return nil
}

func validateSiteSaveFields(s *Site, r *http.Request) error {
	if e := validateSiteSaveName(s.Name); e != nil {
		return e
	}
	return validateSiteSaveTarget(s, r)
}

func validateSiteSaveName(name string) error {
	if len(strings.TrimSpace(name)) == 0 || len(name) > 120 {
		problem := refusalProblem{Code: codeMissingField, Field: "name", Hint: "give the application a name of 1–120 bytes"}
		if len(name) > 120 {
			problem = refusalProblem{Code: codeTooLarge, Field: "name", Received: len(name), Limit: maxLimit(120, "bytes"), Hint: "shorten the name to at most 120 bytes"}
		}
		return refused("site name must be 1–120 characters", problem)
	}
	return nil
}

func validateSiteSaveTarget(s *Site, r *http.Request) error {
	var e error
	s.Hostnames, e = domains(s.Hostnames)
	if e != nil {
		return e
	}
	if e = validateUpstream(s.Upstream); e != nil {
		return e
	}
	if s.RedirectHTTPS && s.CertificateID == nil {
		return refused("attach a valid certificate before enabling HTTPS redirect", refusalProblem{Code: codeMissingField, Field: "certificate_id", Hint: "attach a valid certificate or disable redirect_https"})
	}
	if r.Method == "PUT" {
		s.ID, e = resourceID(r)
		if e != nil {
			return e
		}
	} else {
		s.ID = 0
	}
	return nil
}

// persistSiteSave runs every application save transaction step in order: the
// stored optional fields an update inherits, recovery and access gates, the
// certificate and hostname checks, the site row and its child rows, the
// create-only initial policy, the workspace invariants and the audit row.
func persistSiteSave(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	steps := []func(context.Context, pgx.Tx, *siteSave) error{
		inheritSiteSaveStored,
		checkSiteSaveRecovery,
		checkSiteSaveAccessOrigin,
		validateSiteSaveCertificate,
		checkSiteSaveHostnameConflicts,
		writeSiteSaveSite,
		rewriteSiteHostnames,
		writeSiteSaveProtection,
		writeSiteSaveHeaders,
		assignSiteSaveInitialPolicy,
	}
	for _, step := range steps {
		if e := step(ctx, tx, save); e != nil {
			return e
		}
	}
	// The save path (including PUT) can activate configurations by flipping a
	// site to enabled, so the assignment invariants are checked against the
	// post-save state on every site save, not only when an initial policy is
	// attached. The site row above is already updated, so the distinct-active-
	// config and capacity counts see this change.
	if e := checkPolicyAssignments(ctx, tx); e != nil {
		return e
	}
	if e := validateAddressConsumers(ctx, tx); e != nil {
		return e
	}
	return audit(ctx, tx, save.actor, "site.saved", strconv.FormatInt(save.site.ID, 10))
}

func inheritSiteSaveStored(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if e := inheritSiteSaveUpstreamTLS(ctx, tx, save); e != nil {
		return e
	}
	return inheritSiteSaveTechnologies(ctx, tx, save)
}

func inheritSiteSaveUpstreamTLS(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if save.site.ID == 0 || save.input.UpstreamTLS != nil {
		return nil
	}
	var raw []byte
	e := tx.QueryRow(ctx, "SELECT upstream_tls FROM sites WHERE id=$1", save.site.ID).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: save.site.ID, Hint: "list applications to find a current application id"})
	}
	if e != nil {
		return e
	}
	if save.site.UpstreamTLS, e = decodeUpstreamTLS(raw); e != nil {
		return e
	}
	return nil
}

func inheritSiteSaveTechnologies(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if save.site.ID == 0 || save.site.Technologies != nil {
		return nil
	}
	// An update that omits technologies keeps the stored labels;
	// an explicit empty list clears them.
	e := tx.QueryRow(ctx, "SELECT technologies FROM sites WHERE id=$1", save.site.ID).Scan(&save.site.Technologies)
	if errors.Is(e, pgx.ErrNoRows) {
		return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: save.site.ID, Hint: "list applications to find a current application id"})
	}
	return e
}

func checkSiteSaveRecovery(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if save.site.ID == 0 {
		return nil
	}
	if e := reconcileSiteRecovery(ctx, tx, save.site.ID); e != nil {
		return e
	}
	if !save.site.Enabled {
		return nil
	}
	pending, deps, e := siteRecoveryState(ctx, tx, save.site.ID)
	if e != nil {
		return e
	}
	if pending {
		return refusedAt(409, "application is recovery pending: missing "+recoverySummary(deps)+"; restore each missing dependency or waive it before enabling", refusalProblem{Code: codeConflict, Field: "enabled", Received: save.site.Enabled, Hint: "restore each missing dependency or waive it before enabling the application"})
	}
	return nil
}

func checkSiteSaveAccessOrigin(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if save.site.ID == 0 {
		return nil
	}
	access, e := readApplicationAccess(ctx, tx, save.site.ID)
	if e != nil {
		return e
	}
	if !access.Settings.Enabled || siteHostnamesCoverOrigin(save.site.Hostnames, access.Settings.PublicOrigin) {
		return nil
	}
	return refused("update application access before removing its public hostname", refusalProblem{Code: codeConflict, Field: "hostnames", Hint: "update application access to a new public_origin or keep the current hostname"})
}

func siteHostnamesCoverOrigin(hostnames []string, publicOrigin string) bool {
	origin, e := url.Parse(publicOrigin)
	if e != nil {
		return false
	}
	for _, hostname := range hostnames {
		if hostname == origin.Hostname() {
			return true
		}
	}
	return false
}

func validateSiteSaveCertificate(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if save.site.CertificateID == nil {
		return nil
	}
	var chain string
	e := tx.QueryRow(ctx, "SELECT chain_pem FROM certificates WHERE id=$1", *save.site.CertificateID).Scan(&chain)
	if errors.Is(e, pgx.ErrNoRows) {
		return refused("certificate not found", refusalProblem{Code: codeNotFound, Field: "certificate_id", Received: *save.site.CertificateID, Hint: "list certificates and attach an existing certificate id"})
	}
	if e != nil {
		return e
	}
	b, leafErr := pemLeaf(chain)
	if leafErr != nil || b == nil || time.Now().Before(b.NotBefore) || !time.Now().Before(b.NotAfter) {
		return refused("attach a currently valid certificate", refusalProblem{Code: codeInvalidValue, Field: "certificate_id", Received: *save.site.CertificateID, Hint: "attach a certificate that is currently within its validity period"})
	}
	if e = covers(b, save.site.Hostnames); e != nil {
		return refused(e.Error(), refusalProblem{Code: codeInvalidValue, Field: "certificate_id", Received: *save.site.CertificateID, Hint: "choose a certificate whose DNS names cover every hostname, or update hostnames"})
	}
	return nil
}

func checkSiteSaveHostnameConflicts(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	for _, h := range save.site.Hostnames {
		var exists bool
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM site_hosts WHERE hostname=$1 AND site_id<>$2)", h, save.site.ID).Scan(&exists); e != nil {
			return e
		}
		if exists {
			return refusedAt(409, "hostname is already assigned to another site", refusalProblem{Code: codeConflict, Field: "hostnames", Received: h, Hint: "remove the hostname from the other application first"})
		}
	}
	return nil
}

func writeSiteSaveSite(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	s := &save.site
	if s.ID == 0 {
		return tx.QueryRow(ctx, "INSERT INTO sites(name,hostnames,technologies,upstream,certificate_id,redirect_https,preserve_host,enabled,traffic_profile,stream_window_bytes,upstream_tls,block_title,block_contact,block_reference) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id", s.Name, s.Hostnames, s.Technologies, s.Upstream, s.CertificateID, s.RedirectHTTPS, s.PreserveHost, s.Enabled, s.TrafficProfile, s.StreamWindowBytes, marshalUpstreamTLS(s.UpstreamTLS), s.BlockTitle, s.BlockContact, s.BlockReference).Scan(&s.ID)
	}
	tag, e := tx.Exec(ctx, "UPDATE sites SET name=$2,hostnames=$3,technologies=$16,upstream=$4,certificate_id=$5,redirect_https=$6,preserve_host=$7,enabled=$8,traffic_profile=$9,stream_window_bytes=$10,upstream_tls=CASE WHEN $12 THEN $11::jsonb ELSE upstream_tls END,block_title=$13,block_contact=$14,block_reference=$15 WHERE id=$1", s.ID, s.Name, s.Hostnames, s.Upstream, s.CertificateID, s.RedirectHTTPS, s.PreserveHost, s.Enabled, s.TrafficProfile, s.StreamWindowBytes, marshalUpstreamTLS(s.UpstreamTLS), save.input.UpstreamTLS != nil, s.BlockTitle, s.BlockContact, s.BlockReference, s.Technologies)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: s.ID, Hint: "list applications to find a current application id"})
	}
	return nil
}

func rewriteSiteHostnames(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if _, e := tx.Exec(ctx, "DELETE FROM site_hosts WHERE site_id=$1", save.site.ID); e != nil {
		return e
	}
	for _, h := range save.site.Hostnames {
		if _, e := tx.Exec(ctx, "INSERT INTO site_hosts(hostname,site_id) VALUES($1,$2)", h, save.site.ID); e != nil {
			return e
		}
	}
	return nil
}

func writeSiteSaveProtection(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if save.site.Protection == nil {
		return nil
	}
	raw, marshalErr := json.Marshal(save.site.Protection)
	if marshalErr != nil {
		return marshalErr
	}
	if _, e := tx.Exec(ctx, "INSERT INTO protection_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", save.site.ID, raw); e != nil {
		return e
	}
	return audit(ctx, tx, save.actor, "protection.saved", strconv.FormatInt(save.site.ID, 10))
}

func writeSiteSaveHeaders(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if save.site.Headers == nil {
		return nil
	}
	if e := validateSiteIdentityHeaderConflicts(ctx, tx, save.site.ID, *save.site.Headers); e != nil {
		return e
	}
	raw, marshalErr := json.Marshal(save.site.Headers)
	if marshalErr != nil {
		return marshalErr
	}
	if e := storeHeaderSettings(ctx, tx, save.site.ID, raw); e != nil {
		return e
	}
	return audit(ctx, tx, save.actor, "proxy.headers.saved", strconv.FormatInt(save.site.ID, 10))
}

func assignSiteSaveInitialPolicy(ctx context.Context, tx pgx.Tx, save *siteSave) error {
	if save.method != "POST" {
		return nil
	}
	initialPolicy, e := resolveInitialPolicyID(ctx, tx, save.input.InitialPolicyID)
	if e != nil {
		return e
	}
	if initialPolicy == 0 {
		return nil
	}
	return assignInitialPolicy(ctx, tx, save.site.ID, initialPolicy, save.actor)
}

func (a *App) deleteSite(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, "DELETE FROM sites WHERE id=$1", id)
		if e != nil {
			return e
		}
		if tag.RowsAffected() == 0 {
			return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list applications to find a current application id"})
		}
		return audit(ctx, tx, i.Username, "site.deleted", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"deleted": true})
	return nil
}
