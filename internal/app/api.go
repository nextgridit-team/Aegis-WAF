package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

type apiError struct {
	status  int
	message string
}

func (e apiError) Error() string { return e.message }
func invalid(s string) error     { return apiError{400, s} }
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// respondOperatorError answers with a sentence Aegis wrote for the operator.
// The additive operator_message field marks it so the dashboard shows the
// sentence on any status, while a proxy page or an unexpected internal
// failure (which never carries the field) keeps the general message.
func respondOperatorError(w http.ResponseWriter, status int, message string) {
	respond(w, status, map[string]any{"error": message, "operator_message": true})
}
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		return refusedAt(415, "Content-Type must be application/json", refusalProblem{Code: codeInvalidValue, Field: "content_type", Hint: "send the request body as application/json"})
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return refused("invalid JSON request: "+decodeFailure(e), decodeProblem(e))
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return refused("provide one JSON object", refusalProblem{Code: codeInvalidValue, Field: "body", Hint: "send one JSON object"})
	}
	return nil
}

// decodeFailure names a JSON decoding problem without echoing request
// values: the unknown field name, the field path and types for a wrong
// type, or the byte offset of malformed JSON. Names, paths, JSON type
// words and offsets are the only request-derived content it reports.
func decodeFailure(e error) string {
	var syntax *json.SyntaxError
	if errors.As(e, &syntax) {
		return fmt.Sprintf("malformed JSON at byte offset %d: %s", syntax.Offset, syntax.Error())
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(e, &typeErr) {
		field := typeErr.Field
		if field == "" {
			field = "the request body"
		}
		return fmt.Sprintf("field %q has the wrong type: expected %s, got %s", field, jsonTypeName(typeErr.Type), typeErr.Value)
	}
	var maxBytes *http.MaxBytesError
	if errors.As(e, &maxBytes) {
		return "request body exceeds the size limit"
	}
	if errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) {
		return "request body is empty or truncated"
	}
	if field, ok := unknownJSONField(e); ok {
		return fmt.Sprintf("unknown field %q", field)
	}
	return "provide a single JSON object of the expected shape"
}

// unknownJSONField extracts the field name Go's decoder reports for
// DisallowUnknownFields rejections (`json: unknown field "x"`).
func unknownJSONField(e error) (string, bool) {
	quoted, ok := strings.CutPrefix(e.Error(), "json: unknown field ")
	if !ok {
		return "", false
	}
	name, err := strconv.Unquote(quoted)
	if err != nil {
		return "", false
	}
	return name, true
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
func hash(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }

type identity struct {
	ID                   int64
	Username, CSRF, Role string
	MFAEnabled           bool
	// ApplicationScope is the administrator's per-application authority set.
	// nil means "all applications" — the default for every administrator
	// unless an explicit scope is recorded. Agent-key invocations also carry
	// nil: they are not administrator sessions and keep their own scope
	// model in agentAccess.
	ApplicationScope []int64
	// TightenOnly and AgentCaps carry an agent key's boundary (#224) onto
	// the shared handlers, which enforce ownership, TTLs, caps and policy
	// deltas. Both stay zero for administrator sessions.
	TightenOnly bool
	AgentCaps   agentCaps
}
type endpoint func(http.ResponseWriter, *http.Request, identity) error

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
			_, _ = a.db.Exec(ctx, "UPDATE sessions SET last_seen_at=now() WHERE token_hash=$1 AND last_seen_at<now()-interval '30 seconds'", hash(cookie.Value))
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
	applicationAccessAPI(a, m)
	applicationDeclarationsAPI(a, m)
	m.Handle("GET /metrics", a.metricsHandler())
	m.HandleFunc("GET /api/metrics", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error { a.serveMetrics(w, r); return nil }))
	alertAPI(a, m)
	changesAPI(a, m)
	rateStateAPI(a, m)
	fieldLearningRoutes(a, m)
	clientRiskAPI(a, m)
	canaryAPI(a, m)
	logSettingsAPI(a, m)
	dashboardAPI(a, m)
	signatureAPI(a, m)
	aiAPI(a, m)
	cloudflareEdgeAPI(a, m)
	agentAPI(a, m)
	agentProposalAPI(a, m)
	policyAPI(a, m)
	temporaryBlockAPI(a, m)
	emergencyRuleAPI(a, m)
	suggestionAPI(a, m)
	feedAPI(a, m)
	catalogueAPI(a, m)
	m.HandleFunc("GET /livez", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, map[string]bool{"alive": true}) })
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !a.ready() {
			respond(w, 503, map[string]bool{"ready": false})
			return
		}
		respond(w, 200, map[string]bool{"ready": true})
	})
	m.HandleFunc("GET /api/setup", a.wrap(false, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		var count int
		e := a.db.QueryRow(r.Context(), "SELECT count(*) FROM administrators").Scan(&count)
		if e != nil {
			return e
		}
		respond(w, 200, map[string]bool{"setup_required": count == 0})
		return nil
	}))
	m.HandleFunc("POST /api/setup", a.wrap(false, a.setup))
	m.HandleFunc("POST /api/login", a.wrap(false, a.login))
	adminAPI(a, m)
	adminSSORoutes(a, m)
	m.HandleFunc("POST /api/logout", a.wrap(true, a.logout))
	m.HandleFunc("GET /api/me", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		respond(w, 200, map[string]any{"username": i.Username, "csrf": i.CSRF, "role": i.Role, "mfa_enabled": i.MFAEnabled})
		return nil
	}))
	m.HandleFunc("GET /api/status", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		var v int64
		if s := a.active.Load(); s != nil {
			v = s.version
		}
		storage := a.storageStatusForEndpoint(r.Context())
		respond(w, 200, map[string]any{"configuration_version": v, "database_available": a.dbOK.Load(), "propagation_seconds": a.cfg.Refresh.Seconds(), "dropped_evidence_samples": a.evidenceDropped.Load(), "background_worker_panics": a.workerPanics.Load(), "snapshot_cache_enabled": a.cfg.SnapshotCacheFile != "", "snapshot_cache_available": a.cacheAvailable.Load(), "snapshot_cache_restored": a.cacheRestored.Load(), "dropped_access_logs": a.loss.total(), "dropped_access_logs_by_cause": a.loss.snapshot(), "access_events_generated": a.accessSequence.Load(), "dropped_stdout_logs": a.stdoutDropped.Load(), "access_spool": a.spool.Snapshot(), "dropped_spool_overflow": a.spoolOverflow.Load(), "dropped_spool_expired": a.spoolExpired.Load(), "dropped_spool_corrupt": a.spoolCorrupt.Load(), "dropped_spool_write_failed": a.spoolWriteFailed.Load(), "management_plaintext_non_loopback": a.cfg.ManagementPlaintextNonLoopback(), "storage": storage, "connections": a.connectionStatus()})
		return nil
	}))
	m.HandleFunc("GET /api/key-rotation", a.wrap(true, a.serveKeyRotation))
	m.HandleFunc("GET /api/sites", a.wrap(true, a.listSites))
	m.HandleFunc("GET /api/config-export", a.wrap(true, a.exportConfig))
	m.HandleFunc("POST /api/config-import", a.wrap(true, a.importConfig))
	m.HandleFunc("POST /api/upstreams/test", a.wrap(true, a.testUpstream))
	m.HandleFunc("POST /api/sites", a.wrap(true, a.saveSite))
	m.HandleFunc("PUT /api/sites/{id}", a.wrap(true, a.saveSite))
	m.HandleFunc("POST /api/sites/{id}/protection/fix", a.wrap(true, a.fixProtection))
	m.HandleFunc("DELETE /api/sites/{id}", a.wrap(true, a.deleteSite))
	m.HandleFunc("POST /api/sites/{id}/recovery/waive", a.wrap(true, a.waiveSiteRecovery))
	m.HandleFunc("GET /api/sites/{id}/api-contract", a.wrap(true, a.apiContractCurrent))
	m.HandleFunc("POST /api/sites/{id}/api-contract", a.wrap(true, a.apiContractImport))
	m.HandleFunc("GET /api/sites/{id}/api-contract/endpoints", a.wrap(true, a.apiContractEndpoints))
	m.HandleFunc("GET /api/certificates", a.wrap(true, a.listCertificates))
	m.HandleFunc("POST /api/certificates", a.wrap(true, a.upload))
	m.HandleFunc("PUT /api/certificates/{id}", a.wrap(true, a.upload))
	m.HandleFunc("DELETE /api/certificates/{id}", a.wrap(true, a.deleteCertificate))
	m.HandleFunc("GET /api/acme/directory", a.wrap(true, a.directoryTerms))
	m.HandleFunc("GET /api/acme/accounts", a.wrap(true, a.listAccounts))
	m.HandleFunc("POST /api/acme/accounts", a.wrap(true, a.registerAccount))
	m.HandleFunc("POST /api/acme/certificates", a.wrap(true, a.issue))
	m.HandleFunc("POST /api/certificates/{id}/renew", a.wrap(true, a.renewCertificate))
	m.HandleFunc("PUT /api/certificates/{id}/renewal", a.wrap(true, a.updateCertificateRenewal))
	m.HandleFunc("GET /api/acme/jobs", a.wrap(true, a.listJobs))
	m.HandleFunc("POST /api/acme/jobs/{id}/retry", a.wrap(true, a.retryJob))
	m.HandleFunc("GET /api/audit", a.wrap(true, a.listAudit))
	savedSearchAPI(a, m)
	m.HandleFunc("GET /api/access-logs", a.wrap(true, a.listAccess))
	m.HandleFunc("GET /api/access-logs/export", a.wrap(true, a.exportAccessLogs))
	m.HandleFunc("GET /api/access-logs/{id}", a.wrap(true, a.requestDetails))
	explainAPI(a, m)
	m.HandleFunc("GET /api/endpoint-costs", a.wrap(true, a.endpointCosts))
	addressAPI(a, m)
	ruleAPI(a, m)
	dnsAPI(a, m)
	m.Handle("GET /", embeddedConsole())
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
	e := a.db.QueryRow(ctx, `INSERT INTO login_limits(bucket,attempts,expires_at) VALUES($1,1,now()+$2::interval) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN login_limits.expires_at<now() THEN 1 ELSE login_limits.attempts+1 END,expires_at=CASE WHEN login_limits.expires_at<now() THEN excluded.expires_at ELSE login_limits.expires_at END RETURNING attempts`, bucket, fmt.Sprintf("%d seconds", int(window.Seconds()))).Scan(&n)
	if e != nil {
		return e
	}
	if n > limit {
		return apiError{429, "too many attempts; try again later"}
	}
	return nil
}
func (a *App) authLimit(r *http.Request) error {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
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
		return apiError{403, "bootstrap secret rejected"}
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
	defer tx.Rollback(r.Context())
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
var dummyPassword, _ = bcrypt.GenerateFromPassword([]byte("invalid-login-timing-placeholder"), 12)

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
	defer tx.Rollback(r.Context())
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
	return &http.Cookie{Name: "aegis_waf_session", Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || !loopback, MaxAge: maxAge}
}
func (a *App) logout(w http.ResponseWriter, r *http.Request, i identity) error {
	c, _ := r.Cookie("aegis_waf_session")
	tx, e := a.db.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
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

// siteListColumns is the sites projection for application list reads. It
// names every column a client may see; recovery_enable is internal restore
// intent and stays out of the management API (#410).
const siteListColumns = "s.id,s.name,s.hostnames,s.technologies,s.upstream,s.certificate_id,s.redirect_https,s.preserve_host,s.enabled,s.traffic_profile,s.stream_window_bytes,s.upstream_tls,s.block_title,s.block_contact,s.block_reference,s.recovery_pending,s.recovery_dependencies"

func (a *App) listSites(w http.ResponseWriter, r *http.Request, i identity) error {
	return a.serveSiteList(w, r, i.ApplicationScope)
}
func (a *App) listCertificates(w http.ResponseWriter, r *http.Request, _ identity) error {
	return a.list(w, r, `SELECT c.id,c.name,c.origin,c.domains,c.issuer,c.not_before,c.not_after,c.account_id,c.challenge_type,c.dns_credential_id,c.renew_before_days,CASE WHEN c.origin='acme' AND c.not_after IS NOT NULL THEN `+certificateRenewalDueSQL+` END AS renewal_due_at,CASE WHEN c.origin='acme' AND c.not_after IS NOT NULL THEN `+certificateRenewalSourceSQL+` END AS renewal_source,c.updated_at,EXISTS(SELECT 1 FROM dns_challenges d JOIN jobs j ON j.id=d.job_id WHERE j.certificate_id=c.id) AS pending_dns_cleanup,CASE WHEN c.not_before IS NULL THEN 'pending' WHEN now()<c.not_before THEN 'not yet valid' WHEN now()>=c.not_after THEN 'expired' ELSE 'valid' END AS validity,coalesce((SELECT jsonb_agg(jsonb_build_object('id',s.id,'name',s.name)) FROM sites s WHERE s.certificate_id=c.id),'[]'::jsonb) AS assigned_sites FROM certificates c ORDER BY c.id`)
}
func (a *App) listAccounts(w http.ResponseWriter, r *http.Request, _ identity) error {
	return a.list(w, r, "SELECT id,directory,email,account_url,tos_accepted_at FROM acme_accounts ORDER BY id")
}
func (a *App) listJobs(w http.ResponseWriter, r *http.Request, _ identity) error {
	return a.list(w, r, `SELECT j.id,j.certificate_id,c.name,j.status,j.attempts,j.next_attempt,j.error,j.updated_at,coalesce((SELECT jsonb_agg(jsonb_build_object('url',o.url,'status',o.status,'error',o.error)) FROM acme_orders o WHERE o.job_id=j.id),'[]'::jsonb) AS orders FROM jobs j JOIN certificates c ON c.id=j.certificate_id ORDER BY j.id DESC LIMIT 100`)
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
	defer tx.Rollback(ctx)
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

// resolveInitialPolicyID picks the default Observe baseline when the create
// request omits initial_policy_id. An explicit 0 keeps the pre-default
// behaviour and an explicit id is used as given.
func resolveInitialPolicyID(ctx context.Context, tx pgx.Tx, requested *int64) (int64, error) {
	if requested != nil {
		return *requested, nil
	}
	var id *int64
	e := tx.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key=$1", baselineObservePolicyKey).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) || (e == nil && id == nil) {
		return 0, refusedAt(409, "the baseline Observe policy is unavailable; choose an initial policy or create the application without a policy", refusalProblem{Code: codeConflict, Field: "initial_policy_id", Hint: "choose an existing initial_policy_id or send 0 to create the application without a policy"})
	}
	if e != nil {
		return 0, e
	}
	return *id, nil
}

// assignInitialPolicy attaches a policy as the application's default scope in
// the same transaction as its creation.
func assignInitialPolicy(ctx context.Context, tx pgx.Tx, siteID, policyID int64, actor string) error {
	var revision int64
	var raw []byte
	e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", policyID).Scan(&revision, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return refused("selected initial policy no longer exists", refusalProblem{Code: codeNotFound, Field: "initial_policy_id", Received: policyID, Hint: "list policies and choose a current policy id"})
	}
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,'{}',10000)", policyID, siteID); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE policies SET revision=revision+1 WHERE id=$1", policyID); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,$2,$3,$4)", policyID, revision+1, raw, actor); e != nil {
		return e
	}
	return audit(ctx, tx, actor, "policy.application_assigned", strconv.FormatInt(policyID, 10))
}

func (a *App) saveSite(w http.ResponseWriter, r *http.Request, i identity) error {
	var input struct {
		Site
		InitialPolicyID *int64               `json:"initial_policy_id"`
		UpstreamTLS     *upstreamTLSSettings `json:"upstream_tls"`
	}
	if e := decode(w, r, &input); e != nil {
		return e
	}
	s := input.Site
	if s.RecoveryPending || len(s.RecoveryDependencies) > 0 {
		return refused("recovery state is read-only; restore the missing dependencies or use the site recovery waiver route", refusalProblem{Code: codeConflict, Field: "recovery_pending", Received: s.RecoveryPending, Hint: "omit recovery fields and restore dependencies or use the site recovery waiver route"})
	}
	if input.UpstreamTLS != nil {
		s.UpstreamTLS = *input.UpstreamTLS
	}
	if e := normalizeSiteTraffic(&s); e != nil {
		return e
	}
	if s.Technologies != nil {
		normalized, e := normalizeTechnologyLabels(s.Technologies)
		if e != nil {
			return e
		}
		s.Technologies = normalized
	} else if r.Method != "PUT" {
		s.Technologies = []string{}
	}
	if input.InitialPolicyID != nil && (*input.InitialPolicyID < 0 || (r.Method != "POST" && *input.InitialPolicyID != 0)) {
		return refused("initial policy is only supported when creating an application", refusalProblem{Code: codeInvalidValue, Field: "initial_policy_id", Received: *input.InitialPolicyID, Hint: "set initial_policy_id only when creating an application with POST /api/sites"})
	}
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
	if len(strings.TrimSpace(s.Name)) == 0 || len(s.Name) > 120 {
		problem := refusalProblem{Code: codeMissingField, Field: "name", Hint: "give the application a name of 1–120 bytes"}
		if len(s.Name) > 120 {
			problem = refusalProblem{Code: codeTooLarge, Field: "name", Received: len(s.Name), Limit: maxLimit(120, "bytes"), Hint: "shorten the name to at most 120 bytes"}
		}
		return refused("site name must be 1–120 characters", problem)
	}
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
	e = a.change(r.Context(), func(tx pgx.Tx) error {
		if s.ID != 0 && input.UpstreamTLS == nil {
			var raw []byte
			e := tx.QueryRow(r.Context(), "SELECT upstream_tls FROM sites WHERE id=$1", s.ID).Scan(&raw)
			if errors.Is(e, pgx.ErrNoRows) {
				return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: s.ID, Hint: "list applications to find a current application id"})
			}
			if e != nil {
				return e
			}
			if s.UpstreamTLS, e = decodeUpstreamTLS(raw); e != nil {
				return e
			}
		}
		if s.ID != 0 && s.Technologies == nil {
			// An update that omits technologies keeps the stored labels;
			// an explicit empty list clears them.
			e := tx.QueryRow(r.Context(), "SELECT technologies FROM sites WHERE id=$1", s.ID).Scan(&s.Technologies)
			if errors.Is(e, pgx.ErrNoRows) {
				return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: s.ID, Hint: "list applications to find a current application id"})
			}
			if e != nil {
				return e
			}
		}
		if s.ID != 0 {
			if e := reconcileSiteRecovery(r.Context(), tx, s.ID); e != nil {
				return e
			}
			if s.Enabled {
				pending, deps, e := siteRecoveryState(r.Context(), tx, s.ID)
				if e != nil {
					return e
				}
				if pending {
					return refusedAt(409, "application is recovery pending: missing "+recoverySummary(deps)+"; restore each missing dependency or waive it before enabling", refusalProblem{Code: codeConflict, Field: "enabled", Received: s.Enabled, Hint: "restore each missing dependency or waive it before enabling the application"})
				}
			}
		}
		if s.ID != 0 {
			access, err := readApplicationAccess(r.Context(), tx, s.ID)
			if err != nil {
				return err
			}
			if access.Settings.Enabled {
				origin, _ := url.Parse(access.Settings.PublicOrigin)
				found := false
				for _, hostname := range s.Hostnames {
					if hostname == origin.Hostname() {
						found = true
					}
				}
				if !found {
					return refused("update application access before removing its public hostname", refusalProblem{Code: codeConflict, Field: "hostnames", Hint: "update application access to a new public_origin or keep the current hostname"})
				}
			}
		}
		if s.CertificateID != nil {
			var chain string
			e := tx.QueryRow(r.Context(), "SELECT chain_pem FROM certificates WHERE id=$1", *s.CertificateID).Scan(&chain)
			if errors.Is(e, pgx.ErrNoRows) {
				return refused("certificate not found", refusalProblem{Code: codeNotFound, Field: "certificate_id", Received: *s.CertificateID, Hint: "list certificates and attach an existing certificate id"})
			}
			if e != nil {
				return e
			}
			b, _ := pemLeaf(chain)
			if b == nil || time.Now().Before(b.NotBefore) || !time.Now().Before(b.NotAfter) {
				return refused("attach a currently valid certificate", refusalProblem{Code: codeInvalidValue, Field: "certificate_id", Received: *s.CertificateID, Hint: "attach a certificate that is currently within its validity period"})
			}
			if e = covers(b, s.Hostnames); e != nil {
				return refused(e.Error(), refusalProblem{Code: codeInvalidValue, Field: "certificate_id", Received: *s.CertificateID, Hint: "choose a certificate whose DNS names cover every hostname, or update hostnames"})
			}
		}
		for _, h := range s.Hostnames {
			var exists bool
			if e := tx.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM site_hosts WHERE hostname=$1 AND site_id<>$2)", h, s.ID).Scan(&exists); e != nil {
				return e
			}
			if exists {
				return refusedAt(409, "hostname is already assigned to another site", refusalProblem{Code: codeConflict, Field: "hostnames", Received: h, Hint: "remove the hostname from the other application first"})
			}
		}
		if s.ID == 0 {
			if e := tx.QueryRow(r.Context(), "INSERT INTO sites(name,hostnames,technologies,upstream,certificate_id,redirect_https,preserve_host,enabled,traffic_profile,stream_window_bytes,upstream_tls,block_title,block_contact,block_reference) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id", s.Name, s.Hostnames, s.Technologies, s.Upstream, s.CertificateID, s.RedirectHTTPS, s.PreserveHost, s.Enabled, s.TrafficProfile, s.StreamWindowBytes, marshalUpstreamTLS(s.UpstreamTLS), s.BlockTitle, s.BlockContact, s.BlockReference).Scan(&s.ID); e != nil {
				return e
			}
		} else {
			tag, e := tx.Exec(r.Context(), "UPDATE sites SET name=$2,hostnames=$3,technologies=$16,upstream=$4,certificate_id=$5,redirect_https=$6,preserve_host=$7,enabled=$8,traffic_profile=$9,stream_window_bytes=$10,upstream_tls=CASE WHEN $12 THEN $11::jsonb ELSE upstream_tls END,block_title=$13,block_contact=$14,block_reference=$15 WHERE id=$1", s.ID, s.Name, s.Hostnames, s.Upstream, s.CertificateID, s.RedirectHTTPS, s.PreserveHost, s.Enabled, s.TrafficProfile, s.StreamWindowBytes, marshalUpstreamTLS(s.UpstreamTLS), input.UpstreamTLS != nil, s.BlockTitle, s.BlockContact, s.BlockReference, s.Technologies)
			if e != nil {
				return e
			}
			if tag.RowsAffected() == 0 {
				return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: s.ID, Hint: "list applications to find a current application id"})
			}
		}
		if _, e := tx.Exec(r.Context(), "DELETE FROM site_hosts WHERE site_id=$1", s.ID); e != nil {
			return e
		}
		for _, h := range s.Hostnames {
			if _, e := tx.Exec(r.Context(), "INSERT INTO site_hosts(hostname,site_id) VALUES($1,$2)", h, s.ID); e != nil {
				return e
			}
		}
		if s.Protection != nil {
			raw, _ := json.Marshal(s.Protection)
			if _, e := tx.Exec(r.Context(), "INSERT INTO protection_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", s.ID, raw); e != nil {
				return e
			}
			if e := audit(r.Context(), tx, i.Username, "protection.saved", strconv.FormatInt(s.ID, 10)); e != nil {
				return e
			}
		}
		if s.Headers != nil {
			raw, _ := json.Marshal(s.Headers)
			if e := storeHeaderSettings(r.Context(), tx, s.ID, raw); e != nil {
				return e
			}
			if e := audit(r.Context(), tx, i.Username, "proxy.headers.saved", strconv.FormatInt(s.ID, 10)); e != nil {
				return e
			}
		}
		if r.Method == "POST" {
			initialPolicy, e := resolveInitialPolicyID(r.Context(), tx, input.InitialPolicyID)
			if e != nil {
				return e
			}
			if initialPolicy != 0 {
				if e := assignInitialPolicy(r.Context(), tx, s.ID, initialPolicy, i.Username); e != nil {
					return e
				}
			}
		}
		// The save path (including PUT) can activate configurations by
		// flipping a site to enabled, so the assignment invariants are checked
		// against the post-save state on every site save, not only when an
		// initial policy is attached. The site row above is already updated,
		// so the distinct-active-config and capacity counts see this change.
		if e := checkPolicyAssignments(r.Context(), tx); e != nil {
			return e
		}
		if e := validateAddressConsumers(r.Context(), tx); e != nil {
			return e
		}
		return audit(r.Context(), tx, i.Username, "site.saved", strconv.FormatInt(s.ID, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, s)
	return nil
}
func (a *App) deleteSite(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	e = a.change(r.Context(), func(tx pgx.Tx) error {
		tag, e := tx.Exec(r.Context(), "DELETE FROM sites WHERE id=$1", id)
		if e != nil {
			return e
		}
		if tag.RowsAffected() == 0 {
			return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list applications to find a current application id"})
		}
		return audit(r.Context(), tx, i.Username, "site.deleted", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"deleted": true})
	return nil
}
