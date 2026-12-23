package app

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// adminSSOIdP is a minimal OIDC identity provider: discovery, keys and a
// token endpoint that checks the client, the redirect URI and PKCE, then
// issues an ID token carrying the test's claims. MFA is what the provider
// enforces, which the test models by simply completing authentication.
type adminSSOIdP struct {
	server       *httptest.Server
	signer       jose.Signer
	key          *rsa.PrivateKey
	issuer       string
	caPEM        string
	claims       map[string]any
	challenge    string
	verifierSeen bool
	redirectSeen string
}

// encode writes v as JSON, failing the test on the first error.
func adminSSOEncode(t *testing.T, w io.Writer, v any) {
	t.Helper()
	if e := json.NewEncoder(w).Encode(v); e != nil {
		t.Error(e)
	}
}

// signIDToken produces the compact JWT the token endpoint returns.
func (idp *adminSSOIdP) signIDToken(t *testing.T) string {
	t.Helper()
	raw, e := json.Marshal(idp.claims)
	if e != nil {
		t.Error(e)
		return ""
	}
	signed, e := idp.signer.Sign(raw)
	if e != nil {
		t.Error(e)
		return ""
	}
	jwt, e := signed.CompactSerialize()
	if e != nil {
		t.Error(e)
		return ""
	}
	return jwt
}

func newAdminSSOIdP(t *testing.T) *adminSSOIdP {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
	if e != nil {
		t.Fatal(e)
	}
	idp := &adminSSOIdP{signer: signer, key: key, claims: map[string]any{}}
	var lock sync.Mutex
	idp.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			adminSSOEncode(t, w, map[string]any{"issuer": idp.issuer, "authorization_endpoint": idp.issuer + "/authorize", "token_endpoint": idp.issuer + "/token", "jwks_uri": idp.issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}, "authorization_response_iss_parameter_supported": true})
		case "/keys":
			adminSSOEncode(t, w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &idp.key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			adminSSOIdPToken(t, idp, w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.server.Close)
	idp.issuer = idp.server.URL
	idp.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.server.Certificate().Raw}))
	return idp
}

// adminSSOIdPToken is the provider's token endpoint: it checks the
// client credentials, the registered redirect URI, the grant type and
// the PKCE challenge before issuing the ID token.
func adminSSOIdPToken(t *testing.T, idp *adminSSOIdP, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if e := r.ParseForm(); e != nil {
		t.Error(e)
	}
	client, secret, _ := r.BasicAuth()
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	idp.redirectSeen = r.Form.Get("redirect_uri")
	idp.verifierSeen = r.Form.Get("code_verifier") != ""
	if client != "aegis-admin" || secret != "test-secret" || base64.RawURLEncoding.EncodeToString(sum[:]) != idp.challenge || r.Form.Get("grant_type") != "authorization_code" {
		t.Errorf("invalid exchange: client=%q verifier=%q", client, r.Form.Get("code_verifier"))
		http.Error(w, "bad exchange", 400)
		return
	}
	adminSSOEncode(t, w, map[string]any{"access_token": "unused", "token_type": "Bearer", "expires_in": 600, "id_token": idp.signIDToken(t)})
}

// adminSSOBrowser performs the browser half of the sign-in: the redirect
// hop, then the callback with the flow cookie still on the jar.
func adminSSOBrowser(t *testing.T, server *httptest.Server) (*http.Client, url.Values) {
	t.Helper()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res := adminSSOGet(t, client, server.URL+"/api/login/sso/redirect")
	defer func() {
		if e := res.Body.Close(); e != nil {
			t.Error(e)
		}
	}()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("redirect: got %d: %s", res.StatusCode, adminSSORead(t, res.Body))
	}
	target, e := url.Parse(res.Header.Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	return client, target.Query()
}

// adminSSOGet issues a context-carrying GET through client.
func adminSSOGet(t *testing.T, client *http.Client, target string) *http.Response {
	t.Helper()
	req, e := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	return res
}

// adminSSORead reads and returns the body, failing the test on error.
func adminSSORead(t *testing.T, body io.Reader) string {
	t.Helper()
	data, e := io.ReadAll(body)
	if e != nil {
		t.Fatal(e)
	}
	return string(data)
}

// adminSSOSignIn drives one full sign-in against the fake provider and
// returns the session cookie's raw token.
func adminSSOSignIn(t *testing.T, server *httptest.Server, idp *adminSSOIdP, role any, subject string) string {
	t.Helper()
	client, q := adminSSOBrowser(t, server)
	adminSSOPrepare(t, idp, q, role, subject)
	callback := server.URL + "/api/login/sso/callback?state=" + url.QueryEscape(q.Get("state")) + "&code=valid-code&iss=" + url.QueryEscape(idp.issuer)
	res := adminSSOGet(t, client, callback)
	defer func() {
		if e := res.Body.Close(); e != nil {
			t.Error(e)
		}
	}()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("callback: got %d: %s", res.StatusCode, adminSSORead(t, res.Body))
	}
	for _, c := range res.Cookies() {
		if c.Name == "aegis_waf_session" && c.Value != "" {
			return c.Value
		}
	}
	t.Fatal("callback did not set an administrator session cookie")
	return ""
}

// adminSSOPrepare stages the provider's response for one flow.
func adminSSOPrepare(t *testing.T, idp *adminSSOIdP, q url.Values, role any, subject string) {
	t.Helper()
	idp.challenge = q.Get("code_challenge")
	idp.claims = map[string]any{"iss": idp.issuer, "aud": "aegis-admin", "sub": subject, "preferred_username": "idp-" + subject, "aegis_role": role, "iat": time.Now().Unix(), "exp": time.Now().Add(10 * time.Minute).Unix(), "nonce": q.Get("nonce")}
}

// adminSSOCallbackURL builds the callback the browser is sent to.
func adminSSOCallbackURL(server *httptest.Server, idp *adminSSOIdP, q url.Values) string {
	return server.URL + "/api/login/sso/callback?state=" + url.QueryEscape(q.Get("state")) + "&code=valid-code&iss=" + url.QueryEscape(idp.issuer)
}

func adminSSOConfigure(t *testing.T, owner testAPI, issuer, ca string, enabled bool) {
	t.Helper()
	owner.call("PUT", "/api/administrators/sso", map[string]any{"issuer": issuer, "client_id": "aegis-admin", "client_secret": "test-secret", "ca_pem": ca, "enabled": enabled}, 200)
}

// adminSSOMe reads the caller's own account with the SSO session.
func adminSSOMe(t *testing.T, s *httptest.Server, token string) map[string]any {
	t.Helper()
	req, e := http.NewRequestWithContext(context.Background(), http.MethodGet, s.URL+"/api/me", nil)
	if e != nil {
		t.Fatal(e)
	}
	req.AddCookie(&http.Cookie{Name: "aegis_waf_session", Value: token})
	res, e := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := res.Body.Close(); e != nil {
			t.Error(e)
		}
	}()
	data := adminSSORead(t, res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/me with SSO session: got %d: %s", res.StatusCode, data)
	}
	var out map[string]any
	if e := json.Unmarshal([]byte(data), &out); e != nil {
		t.Fatal(e)
	}
	return out
}

// adminSSOSession is an authenticated SSO client for one token.
type adminSSOSession struct {
	t     *testing.T
	s     *httptest.Server
	token string
	csrf  string
}

// call performs one authorized JSON request and asserts the status.
func (c adminSSOSession) call(method, path, body string, want int) {
	c.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, e := http.NewRequestWithContext(context.Background(), method, c.s.URL+path, reader)
	if e != nil {
		c.t.Fatal(e)
	}
	req.AddCookie(&http.Cookie{Name: "aegis_waf_session", Value: c.token})
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "aegis-waf")
	req.Header.Set("X-CSRF-Token", c.csrf)
	res, e := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if e != nil {
		c.t.Fatal(e)
	}
	defer func() {
		if e := res.Body.Close(); e != nil {
			c.t.Error(e)
		}
	}()
	if res.StatusCode != want {
		c.t.Fatalf("%s %s with SSO session: got %d want %d: %s", method, path, res.StatusCode, want, adminSSORead(c.t, res.Body))
	}
}

func TestAdminSSOSignInRolesAndRecovery(t *testing.T) {
	t.Parallel()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	csrf, ok := adminLogin(t, owner, "owner-admin", adminOwnerPW)["csrf"].(string)
	if !ok {
		t.Fatal("local sign-in returned no csrf token")
	}
	owner.csrf = csrf

	idp := newAdminSSOIdP(t)

	// SSO is off before configuration.
	var status map[string]any
	if e := json.Unmarshal(owner.call("GET", "/api/login/sso", nil, 200), &status); e != nil {
		t.Fatal(e)
	}
	if status["enabled"] != false {
		t.Fatal("SSO must read disabled before configuration")
	}
	adminSSOConfigure(t, owner, idp.issuer, idp.caPEM, true)

	// The configuration never returns the client secret.
	var read map[string]any
	if e := json.Unmarshal(owner.call("GET", "/api/administrators/sso", nil, 200), &read); e != nil {
		t.Fatal(e)
	}
	if _, has := read["client_secret"]; has {
		t.Fatal("configuration response must not carry the client secret")
	}
	if read["configured"] != true || read["enabled"] != true {
		t.Fatalf("configuration read back wrong: %v", read)
	}

	// One full sign-in: the browser lands on / with an administrator
	// session, provisioned from the provider's role claim.
	token := adminSSOSignIn(t, s, idp, "operator", "user-1")
	if idp.redirectSeen != s.URL+"/api/login/sso/callback" {
		t.Fatalf("redirect_uri %q is not the management origin callback", idp.redirectSeen)
	}
	if !idp.verifierSeen {
		t.Fatal("the token exchange did not carry a PKCE verifier")
	}
	me := adminSSOMe(t, s, token)
	if me["username"] != "idp-user-1" || me["role"] != "operator" {
		t.Fatalf("operator sign-in produced %v", me)
	}

	// The provisioned account has no local password, so the local sign-in
	// path treats it exactly like an unknown username.
	local := adminClient(t, s)
	local.call("POST", "/api/login", map[string]string{"username": "idp-user-1", "password": "an entirely wrong password"}, 401)

	// The local recovery account keeps working beside SSO.
	adminLogin(t, local, "owner-admin", adminOwnerPW)

	// Roles apply exactly as to local administrators: an operator over SSO
	// is refused the owner-only account routes.
	adminSSOSession{t: t, s: s, token: token}.call(http.MethodPost, "/api/administrators", `{"username":"nope","password":"12345678901234","role":"operator"}`, 403)

	// A role change at the provider takes effect at the next sign-in.
	token = adminSSOSignIn(t, s, idp, "read_only", "user-1")
	me = adminSSOMe(t, s, token)
	if me["role"] != "read_only" {
		t.Fatalf("role change did not follow the provider: %v", me)
	}

	// A single-element role array is accepted.
	token = adminSSOSignIn(t, s, idp, []any{"operator"}, "user-1")
	me = adminSSOMe(t, s, token)
	if me["role"] != "operator" {
		t.Fatalf("array role claim not applied: %v", me)
	}

	// An unrecognized role is refused: no session, audited failure.
	client, q := adminSSOBrowser(t, s)
	adminSSOPrepare(t, idp, q, "superadmin", "user-1")
	res := adminSSOGet(t, client, adminSSOCallbackURL(s, idp, q))
	if e := res.Body.Close(); e != nil {
		t.Error(e)
	}
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("unrecognized role: got %d", res.StatusCode)
	}
	var failures int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE actor='unauthenticated' AND action='login.failed'").Scan(&failures); e != nil {
		t.Fatal(e)
	}
	if failures == 0 {
		t.Fatal("the refused sign-in was not audited")
	}
}

func TestAdminSSOLastOwnerAndReplay(t *testing.T) {
	t.Parallel()
	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	csrf, ok := adminLogin(t, owner, "owner-admin", adminOwnerPW)["csrf"].(string)
	if !ok {
		t.Fatal("local sign-in returned no csrf token")
	}
	owner.csrf = csrf
	idp := newAdminSSOIdP(t)
	adminSSOConfigure(t, owner, idp.issuer, idp.caPEM, true)

	// The provider owner signs in and uses its owner session to demote
	// the local owner, leaving the SSO account as the workspace's only
	// owner.
	bossToken := adminSSOSignIn(t, s, idp, "owner", "boss")
	bossMe := adminSSOMe(t, s, bossToken)
	bossCSRF, ok := bossMe["csrf"].(string)
	if !ok {
		t.Fatal("owner sign-in returned no csrf token")
	}
	boss := adminSSOSession{t: t, s: s, token: bossToken, csrf: bossCSRF}
	var admins []map[string]any
	if e := json.Unmarshal(owner.call("GET", "/api/administrators", nil, 200), &admins); e != nil {
		t.Fatal(e)
	}
	for _, row := range admins {
		if row["username"] == "owner-admin" {
			boss.call(http.MethodPut, fmt.Sprintf("/api/administrators/%v/role", row["id"]), `{"role":"operator"}`, 200)
		}
	}

	// Demoting the last owner over SSO is refused.
	client, q := adminSSOBrowser(t, s)
	adminSSOPrepare(t, idp, q, "operator", "boss")
	res := adminSSOGet(t, client, adminSSOCallbackURL(s, idp, q))
	if e := res.Body.Close(); e != nil {
		t.Error(e)
	}
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("last-owner demotion: got %d", res.StatusCode)
	}

	// A flow row is single-use: replaying the same callback fails.
	res2 := adminSSOGet(t, client, adminSSOCallbackURL(s, idp, q))
	if e := res2.Body.Close(); e != nil {
		t.Error(e)
	}
	if res2.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback: got %d", res2.StatusCode)
	}

	// Disabling the provider restores local-only sign-in; the boss session
	// is the remaining owner and performs it.
	boss.call(http.MethodPut, "/api/administrators/sso", fmt.Sprintf(`{"issuer":%q,"client_id":"aegis-admin","enabled":false}`, idp.issuer), 200)
	res3 := adminSSOGet(t, client, s.URL+"/api/login/sso/redirect")
	if e := res3.Body.Close(); e != nil {
		t.Error(e)
	}
	if res3.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled provider: got %d", res3.StatusCode)
	}
}

// The application sign-in is a different plane: an application session
// cookie value can never satisfy administrator authentication.
func TestAdminSSOApplicationSessionNeverAdmin(t *testing.T) {
	t.Parallel()
	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	csrf, ok := adminLogin(t, owner, "owner-admin", adminOwnerPW)["csrf"].(string)
	if !ok {
		t.Fatal("local sign-in returned no csrf token")
	}
	owner.csrf = csrf
	idp := newAdminSSOIdP(t)
	adminSSOConfigure(t, owner, idp.issuer, idp.caPEM, true)
	token := adminSSOSignIn(t, s, idp, "operator", "user-1")

	req, e := http.NewRequestWithContext(context.Background(), http.MethodGet, s.URL+"/api/me", nil)
	if e != nil {
		t.Fatal(e)
	}
	req.AddCookie(&http.Cookie{Name: applicationSessionCookie, Value: token})
	req.AddCookie(&http.Cookie{Name: adminSSOFlowCookie, Value: token})
	res, e := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	if e := res.Body.Close(); e != nil {
		t.Error(e)
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("application session cookies must not authenticate an administrator: got %d", res.StatusCode)
	}
}
