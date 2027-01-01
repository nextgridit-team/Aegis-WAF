package app

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

type applicationOIDCCredential struct {
	nonce     string
	challenge string
}

type applicationOIDCFixture struct {
	a         *App
	b         *App
	issuer    string
	forwarded *atomic.Int64
	mu        sync.Mutex
	codes     map[string]applicationOIDCCredential
	tokenHits int
	signer    jose.Signer
}

func (f *applicationOIDCFixture) addCode(code, nonce, challenge string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes[code] = applicationOIDCCredential{nonce: nonce, challenge: challenge}
}

func (f *applicationOIDCFixture) tokenCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenHits
}

func writeApplicationTestJSON(w http.ResponseWriter, value any) {
	if e := json.NewEncoder(w).Encode(value); e != nil {
		http.Error(w, "encode failed", http.StatusInternalServerError)
	}
}

func applicationOIDCLoginFixture(t *testing.T) *applicationOIDCFixture {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
	if e != nil {
		t.Fatal(e)
	}
	f := &applicationOIDCFixture{codes: map[string]applicationOIDCCredential{}, signer: signer}
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeApplicationTestJSON(w, map[string]any{"issuer": f.issuer, "authorization_endpoint": f.issuer + "/authorize", "token_endpoint": f.issuer + "/token", "jwks_uri": f.issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}, "authorization_response_iss_parameter_supported": true})
		case "/keys":
			writeApplicationTestJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			if parseErr := r.ParseForm(); parseErr != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			f.mu.Lock()
			f.tokenHits++
			credential, ok := f.codes[r.Form.Get("code")]
			f.mu.Unlock()
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			client, secret, _ := r.BasicAuth()
			if !ok || r.Form.Get("redirect_uri") != "https://bot.test/__aegis/auth/callback" || base64.RawURLEncoding.EncodeToString(sum[:]) != credential.challenge || client != "aegis" || secret != "test-secret" {
				http.Error(w, "bad exchange", http.StatusBadRequest)
				return
			}
			raw, marshalErr := json.Marshal(map[string]any{"iss": f.issuer, "aud": "aegis", "sub": "user-1", "preferred_username": "alice", "email": "alice@example.test", "groups": []string{"finance"}, "iat": time.Now().Unix(), "exp": time.Now().Add(10 * time.Minute).Unix(), "nonce": credential.nonce})
			if marshalErr != nil {
				http.Error(w, "encode failed", http.StatusInternalServerError)
				return
			}
			f.mu.Lock()
			signed, signErr := f.signer.Sign(raw)
			f.mu.Unlock()
			if signErr != nil {
				http.Error(w, "sign failed", http.StatusInternalServerError)
				return
			}
			jwt, serializeErr := signed.CompactSerialize()
			if serializeErr != nil {
				http.Error(w, "serialize failed", http.StatusInternalServerError)
				return
			}
			writeApplicationTestJSON(w, map[string]any{"access_token": "unused-access-token", "token_type": "Bearer", "expires_in": 600, "id_token": jwt})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)
	f.issuer = idp.URL
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}))
	a, b, api, site, forwarded := captchaFixture(t)
	f.a, f.b, f.forwarded = a, b, forwarded
	input := identityProviderInput{identityProviderSettings: identityProviderSettings{Name: "Test OIDC", Type: "oidc", Enabled: true, CAPEM: ca, OIDC: &oidcSettings{Issuer: f.issuer, ClientID: "aegis"}}, Secret: "test-secret"}
	provider := mustID(t, api.call("POST", "/api/identity-providers", input, 200))
	old, e := readApplicationAccess(context.Background(), a.db, site)
	if e != nil {
		t.Fatal(e)
	}
	api.call("PUT", fmt.Sprintf("/api/application-access/%d", site), applicationAccessInput{Revision: old.Revision, applicationAccessSettings: applicationAccessSettings{Enabled: true, ProviderID: provider, PublicOrigin: "https://bot.test", AllowedGroups: []string{"finance"}, SessionMinutes: 30}}, 200)
	for _, app := range []*App{a, b} {
		if e = app.refresh(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	return f
}

func applicationOIDCLoginStart(a *App, returnPath string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://bot.test"+applicationAuthPrefix+"login?return="+url.QueryEscape(returnPath), nil)
	r.TLS = &tls.ConnectionState{ServerName: "bot.test"}
	r.RemoteAddr = "198.51.100.5:3000"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	w := httptest.NewRecorder()
	a.Public(w, r)
	return w
}

func drainApplicationProbes(t *testing.T, a *App, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		select {
		case <-a.access:
		case <-time.After(time.Second):
			t.Fatal("missing access event")
		}
	}
}

func TestApplicationLoginConcurrentTabsOIDC(t *testing.T) {
	t.Parallel()
	f := applicationOIDCLoginFixture(t)
	returns := []string{"/private/tab-1", "/private/tab-2", "/private/tab-3"}
	starts := make([]*httptest.ResponseRecorder, len(returns))
	var wg sync.WaitGroup
	for i, returnPath := range returns {
		wg.Add(1)
		go func(i int, returnPath string) {
			defer wg.Done()
			starts[i] = applicationOIDCLoginStart(f.a, returnPath)
		}(i, returnPath)
	}
	wg.Wait()
	drainApplicationProbes(t, f.a, len(returns))
	type tab struct {
		state, nonce, challenge, code, returnPath string
	}
	tabs := make([]tab, len(returns))
	jar := map[string]*http.Cookie{}
	for i, w := range starts {
		if w.Code != http.StatusFound {
			t.Fatalf("tab %d start = %d: %s", i, w.Code, w.Body.String())
		}
		dest, e := url.Parse(w.Header().Get("Location"))
		if e != nil {
			t.Fatal(e)
		}
		q := dest.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
			t.Fatalf("tab %d missing OIDC protections: %v", i, q)
		}
		tabs[i] = tab{state: q.Get("state"), nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), code: fmt.Sprintf("code-%d", i), returnPath: returns[i]}
		if _, ok := jar[applicationFlowCookieName(applicationFlowKey(tabs[i].state))]; ok {
			t.Fatalf("tab %d reused another tab's flow cookie name", i)
		}
		for _, cookie := range w.Result().Cookies() {
			jar[cookie.Name] = cookie
			if isApplicationFlowCookieName(cookie.Name) && (!cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "") {
				t.Fatalf("unsafe flow cookie %q", cookie.Name)
			}
		}
		if _, ok := jar[applicationFlowCookieName(applicationFlowKey(tabs[i].state))]; !ok {
			t.Fatalf("tab %d has no state-bound flow cookie", i)
		}
		f.addCode(tabs[i].code, tabs[i].nonce, tabs[i].challenge)
	}
	cookies := make([]*http.Cookie, 0, len(jar))
	for _, cookie := range jar {
		cookies = append(cookies, cookie)
	}
	callbacks := make([]*httptest.ResponseRecorder, len(tabs))
	for i, current := range tabs {
		wg.Add(1)
		go func(i int, current tab) {
			defer wg.Done()
			path := applicationAuthPrefix + "callback?state=" + url.QueryEscape(current.state) + "&code=" + current.code + "&iss=" + url.QueryEscape(f.issuer)
			r := httptest.NewRequestWithContext(context.Background(), "GET", "https://bot.test"+path, nil)
			r.TLS = &tls.ConnectionState{ServerName: "bot.test"}
			r.RemoteAddr = "198.51.100.5:3000"
			r.Header.Set("User-Agent", "Mozilla/5.0")
			r.Header.Set("Accept", "text/html")
			for _, cookie := range cookies {
				r.AddCookie(cookie)
			}
			w := httptest.NewRecorder()
			f.b.Public(w, r)
			callbacks[i] = w
		}(i, current)
	}
	wg.Wait()
	drainApplicationProbes(t, f.b, len(tabs))
	for i, w := range callbacks {
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://bot.test"+tabs[i].returnPath {
			t.Fatalf("tab %d callback = %d location %q body %s", i, w.Code, w.Header().Get("Location"), w.Body.String())
		}
		var session *http.Cookie
		for _, cookie := range w.Result().Cookies() {
			if cookie.Name == applicationSessionCookie {
				session = cookie
			}
		}
		if session == nil {
			t.Fatalf("tab %d has no session cookie", i)
		}
		probe := applicationProbe(t, f.a, applicationGet(tabs[i].returnPath, map[string]string{"Accept": "text/html"}, session))
		if probe.Code != http.StatusOK {
			t.Fatalf("tab %d session rejected: %d", i, probe.Code)
		}
	}
	var remaining int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM application_auth_flows").Scan(&remaining); e != nil || remaining != 0 {
		t.Fatalf("remaining OIDC flows = %d, error %v", remaining, e)
	}
	if f.tokenCalls() != len(tabs) {
		t.Fatalf("token endpoint calls = %d, want %d", f.tokenCalls(), len(tabs))
	}
}

func TestApplicationLoginCallbackLimitStillApplies(t *testing.T) {
	t.Parallel()
	f := applicationOIDCLoginFixture(t)
	bucket := "application-auth-peer:" + hash(clientLimitText("198.51.100.5"))
	if _, e := f.a.db.Exec(context.Background(), `INSERT INTO login_limits(bucket,attempts,expires_at) VALUES($1,30,now()+interval '120 seconds') ON CONFLICT(bucket) DO UPDATE SET attempts=30,expires_at=excluded.expires_at`, bucket); e != nil {
		t.Fatal(e)
	}
	path := applicationAuthPrefix + "callback?state=state-value&code=code-value&iss=" + url.QueryEscape(f.issuer)
	cookie := &http.Cookie{Name: applicationFlowCookie, Value: "browser-token"}
	w := applicationProbe(t, f.a, applicationGet(path, map[string]string{"Accept": "text/html"}, cookie))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "Too many sign-in attempts.") || !strings.Contains(w.Body.String(), "Try again") {
		t.Fatalf("limited callback = %d retry %q body %s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	if f.tokenCalls() != 0 {
		t.Fatal("limited callback contacted the provider")
	}
}

func TestApplicationLoginConcurrentTabsLDAP(t *testing.T) {
	t.Parallel()
	a, _, _ := applicationLDAPFixture(t)
	returns := []string{"/private/tab-1", "/private/tab-2", "/private/tab-3"}
	pages := make([]*httptest.ResponseRecorder, len(returns))
	var wg sync.WaitGroup
	for i, returnPath := range returns {
		wg.Add(1)
		go func(i int, returnPath string) {
			defer wg.Done()
			r := httptest.NewRequestWithContext(context.Background(), "GET", "https://bot.test"+applicationAuthPrefix+"login?return="+url.QueryEscape(returnPath), nil)
			r.TLS = &tls.ConnectionState{ServerName: "bot.test"}
			r.RemoteAddr = "198.51.100.5:3000"
			r.Header.Set("User-Agent", "Mozilla/5.0")
			r.Header.Set("Accept", "text/html")
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
			w := httptest.NewRecorder()
			a.Public(w, r)
			pages[i] = w
		}(i, returnPath)
	}
	wg.Wait()
	drainApplicationProbes(t, a, len(returns))
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	jar := map[string]*http.Cookie{}
	tokens := make([]string, len(returns))
	for i, w := range pages {
		if w.Code != http.StatusOK {
			t.Fatalf("tab %d login page = %d", i, w.Code)
		}
		match := csrf.FindStringSubmatch(w.Body.String())
		if len(match) != 2 {
			t.Fatalf("tab %d login page has no csrf token", i)
		}
		tokens[i] = match[1]
		for _, cookie := range w.Result().Cookies() {
			jar[cookie.Name] = cookie
		}
	}
	cookies := make([]*http.Cookie, 0, len(jar))
	for _, cookie := range jar {
		cookies = append(cookies, cookie)
	}
	for i, returnPath := range returns {
		form := url.Values{"username": {"alice"}, "password": {"wonderland"}, "csrf": {tokens[i]}, "return": {returnPath}}
		w := applicationProbe(t, a, applicationRequest{method: "POST", path: applicationAuthPrefix + "login", form: form.Encode(), headers: map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Accept": "text/html"}, cookies: cookies})
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://bot.test"+returnPath {
			t.Fatalf("tab %d login = %d location %q body %s", i, w.Code, w.Header().Get("Location"), w.Body.String())
		}
		var session *http.Cookie
		for _, cookie := range w.Result().Cookies() {
			if cookie.Name == applicationSessionCookie {
				session = cookie
			}
		}
		if session == nil {
			t.Fatalf("tab %d has no session", i)
		}
		probe := applicationProbe(t, a, applicationGet(returnPath, map[string]string{"Accept": "text/html"}, session))
		if probe.Code != http.StatusOK {
			t.Fatalf("tab %d session rejected: %d", i, probe.Code)
		}
	}
}
