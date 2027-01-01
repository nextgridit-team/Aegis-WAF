package app

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type applicationRequest struct {
	method, path, form string
	headers            map[string]string
	cookies            []*http.Cookie
}

func applicationGet(path string, headers map[string]string, cookies ...*http.Cookie) applicationRequest {
	return applicationRequest{method: "GET", path: path, headers: headers, cookies: cookies}
}

func applicationLDAPFixture(t *testing.T) (*App, int64, *atomic.Int64) {
	t.Helper()
	a, b, api, site, forwarded := captchaFixture(t)
	address, ca := testLDAPDirectory(t, false)
	input := identityProviderInput{identityProviderSettings: identityProviderSettings{Name: "Directory", Type: "ldap", Enabled: true, CAPEM: ca, LDAP: &ldapSettings{URL: address, BindDN: "cn=reader,dc=example,dc=test", UserBaseDN: "ou=people,dc=example,dc=test", GroupBaseDN: "ou=groups,dc=example,dc=test"}}, Secret: "read-secret"}
	provider := mustID(t, api.call("POST", "/api/identity-providers", input, 200))
	old, e := readApplicationAccess(context.Background(), a.db, site)
	if e != nil {
		t.Fatal(e)
	}
	api.call("PUT", fmt.Sprintf("/api/application-access/%d", site), applicationAccessInput{Revision: old.Revision, applicationAccessSettings: applicationAccessSettings{Enabled: true, ProviderID: provider, PublicOrigin: "https://bot.test", AllowedGroups: []string{"CN=finance,OU=groups,DC=example,DC=test"}, SessionMinutes: 30}}, 200)
	for _, app := range []*App{a, b} {
		if e = app.refresh(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	return a, provider, forwarded
}

func applicationProbe(t *testing.T, a *App, req applicationRequest) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), req.method, "https://bot.test"+req.path, strings.NewReader(req.form))
	r.TLS = &tls.ConnectionState{ServerName: "bot.test"}
	r.RemoteAddr = "198.51.100.5:3000"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	for name, value := range req.headers {
		r.Header.Set(name, value)
	}
	if req.method == "POST" {
		if _, ok := req.headers["Origin"]; !ok {
			r.Header.Set("Origin", "https://bot.test")
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range req.cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case <-a.access:
	case <-time.After(time.Second):
		t.Fatal("missing access event")
	}
	return w
}

func applicationLoginAttempts(t *testing.T, a *App) int {
	t.Helper()
	var total int
	if e := a.db.QueryRow(context.Background(), "SELECT coalesce(sum(attempts),0) FROM login_limits WHERE bucket LIKE 'application-auth-%'").Scan(&total); e != nil {
		t.Fatal(e)
	}
	return total
}

func TestApplicationLoginRequestClassification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    applicationRequestKind
	}{
		{"navigate document", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, applicationRequestNavigation},
		{"iframe navigation", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}, applicationRequestSubresource},
		{"image", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}, applicationRequestSubresource},
		{"script", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script"}, applicationRequestSubresource},
		{"style", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "style"}, applicationRequestSubresource},
		{"font", map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "font"}, applicationRequestSubresource},
		{"media", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "video"}, applicationRequestSubresource},
		{"data", map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, applicationRequestSubresource},
		{"only mode", map[string]string{"Sec-Fetch-Mode": "navigate"}, applicationRequestUnclear},
		{"only dest", map[string]string{"Sec-Fetch-Dest": "document"}, applicationRequestUnclear},
		{"accept html", map[string]string{"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, applicationRequestNavigation},
		{"accept xhtml", map[string]string{"Accept": "application/xhtml+xml"}, applicationRequestNavigation},
		{"accept image", map[string]string{"Accept": "image/avif,image/webp,*/*;q=0.8"}, applicationRequestSubresource},
		{"accept css", map[string]string{"Accept": "text/css,*/*;q=0.1"}, applicationRequestSubresource},
		{"accept json", map[string]string{"Accept": "application/json"}, applicationRequestSubresource},
		{"accept wildcard", map[string]string{"Accept": "*/*"}, applicationRequestUnclear},
		{"accept empty", map[string]string{"Accept": ""}, applicationRequestUnclear},
		{"accept malformed", map[string]string{"Accept": "text/html;q=bad"}, applicationRequestUnclear},
		{"accept zero html then image", map[string]string{"Accept": "text/html;q=0,image/png"}, applicationRequestSubresource},
		{"accept zero html then wildcard", map[string]string{"Accept": "text/html;q=0,*/*"}, applicationRequestUnclear},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(context.Background(), "GET", "https://bot.test/", nil)
			for name, value := range tc.headers {
				r.Header.Set(name, value)
			}
			if got := classifyApplicationRequest(r); got != tc.want {
				t.Fatalf("kind = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestApplicationLoginManyFilesDoesNotStartSignIn(t *testing.T) {
	t.Parallel()
	a, _, forwarded := applicationLDAPFixture(t)
	expired := &http.Cookie{Name: applicationSessionCookie, Value: "expired-session"}
	navigation := map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
	w := applicationProbe(t, a, applicationGet("/private/media", navigation, expired))
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), applicationAuthPrefix+"login?return=") {
		t.Fatalf("page navigation = %d location %q", w.Code, w.Header().Get("Location"))
	}
	if attempts := applicationLoginAttempts(t, a); attempts != 0 {
		t.Fatalf("redirect started %d sign-in attempts", attempts)
	}
	w = applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate%2Fmedia", navigation, expired))
	if w.Code != http.StatusOK {
		t.Fatalf("login page = %d: %s", w.Code, w.Body.String())
	}
	if attempts := applicationLoginAttempts(t, a); attempts != 1 {
		t.Fatalf("one sign-in start recorded %d attempts", attempts)
	}
	flowCookies := w.Result().Cookies()
	subresources := []map[string]string{
		{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image", "Accept": "image/avif,image/webp,*/*;q=0.8"},
		{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script", "Accept": "*/*"},
		{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "style", "Accept": "text/css,*/*;q=0.1"},
		{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "video", "Accept": "video/webm,video/ogg,*/*"},
		{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "font", "Accept": "*/*"},
		{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
		{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "frame", "Accept": "text/html"},
		{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Accept": "application/json"},
		{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Accept": "*/*"},
	}
	for i := 0; i < 100; i++ {
		cookies := append([]*http.Cookie{expired}, flowCookies...)
		w := applicationProbe(t, a, applicationGet(fmt.Sprintf("/private/media/file-%d", i), subresources[i%len(subresources)], cookies...))
		if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" {
			t.Fatalf("file %d returned %d location %q", i, w.Code, w.Header().Get("Location"))
		}
		for _, cookie := range w.Result().Cookies() {
			if isApplicationFlowCookieName(cookie.Name) {
				t.Fatalf("file %d started a sign-in flow cookie %q", i, cookie.Name)
			}
		}
	}
	if forwarded.Load() != 0 {
		t.Fatal("unauthenticated files reached the upstream")
	}
	if attempts := applicationLoginAttempts(t, a); attempts != 1 {
		t.Fatalf("100 file requests changed sign-in attempts to %d", attempts)
	}
}

func TestApplicationLoginWithoutFetchMetadataFallsBackToAccept(t *testing.T) {
	t.Parallel()
	a, _, _ := applicationLDAPFixture(t)
	expired := &http.Cookie{Name: applicationSessionCookie, Value: "expired-session"}
	w := applicationProbe(t, a, applicationGet("/private/page", map[string]string{"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, expired))
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), applicationAuthPrefix+"login?return=") {
		t.Fatalf("html page without Sec-Fetch = %d location %q", w.Code, w.Header().Get("Location"))
	}
	for _, accept := range []string{"image/png,image/*;q=0.9,*/*;q=0.8", "text/css,*/*;q=0.1", "application/json"} {
		w := applicationProbe(t, a, applicationGet("/private/data", map[string]string{"Accept": accept}, expired))
		if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" {
			t.Fatalf("Accept %q returned %d location %q", accept, w.Code, w.Header().Get("Location"))
		}
	}
	w = applicationProbe(t, a, applicationGet("/private/ambiguous", map[string]string{"Accept": "*/*"}, expired))
	if w.Code != http.StatusFound {
		t.Fatalf("ambiguous Accept kept status %d, want today's redirect", w.Code)
	}
	if attempts := applicationLoginAttempts(t, a); attempts != 0 {
		t.Fatalf("subresources used %d sign-in attempts", attempts)
	}
	w = applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate", map[string]string{"Accept": "image/png"}))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("subresource login request = %d, want 401", w.Code)
	}
	if attempts := applicationLoginAttempts(t, a); attempts != 0 {
		t.Fatalf("subresource login request used %d sign-in attempts", attempts)
	}
	w = applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate", map[string]string{"Accept": "text/html"}))
	if w.Code != http.StatusOK {
		t.Fatalf("login page without Sec-Fetch = %d: %s", w.Code, w.Body.String())
	}
}

func TestApplicationLoginLimitPageOffersRetry(t *testing.T) {
	t.Parallel()
	a, _, _ := applicationLDAPFixture(t)
	headers := map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Accept": "text/html"}
	w := applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate", headers))
	if w.Code != http.StatusOK {
		t.Fatalf("login page = %d", w.Code)
	}
	bucket := "application-auth-peer:" + hash(clientLimitText("198.51.100.5"))
	if _, e := a.db.Exec(context.Background(), `INSERT INTO login_limits(bucket,attempts,expires_at) VALUES($1,30,now()+interval '120 seconds') ON CONFLICT(bucket) DO UPDATE SET attempts=30,expires_at=excluded.expires_at`, bucket); e != nil {
		t.Fatal(e)
	}
	w = applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate", headers))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("limited login = %d: %s", w.Code, w.Body.String())
	}
	retry, e := strconv.Atoi(w.Header().Get("Retry-After"))
	if e != nil || retry < 1 || retry > 121 {
		t.Fatalf("Retry-After = %q", w.Header().Get("Retry-After"))
	}
	body := w.Body.String()
	for _, want := range []string{"Too many sign-in attempts.", "Try again in 2 minutes.", `method="get"`, `action="/__aegis/auth/login"`, `name="return" value="/private"`, `<button type="submit">Try again</button>`} {
		if !strings.Contains(body, want) {
			t.Fatalf("wait page missing %q: %s", want, body)
		}
	}
	if w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("wait page content type %q", w.Header().Get("Content-Type"))
	}
	if _, e := a.db.Exec(context.Background(), "UPDATE login_limits SET expires_at=now()-interval '1 second' WHERE bucket=$1", bucket); e != nil {
		t.Fatal(e)
	}
	w = applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate", headers))
	if w.Code != http.StatusOK || w.Header().Get("Retry-After") != "" {
		t.Fatalf("retry after wait = %d retry-after %q", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestApplicationLoginFlowCookiesAreStripped(t *testing.T) {
	request := httptest.NewRequestWithContext(context.Background(), "GET", "https://bot.test/", nil)
	request.Header.Set("Cookie", "normal=keep; "+applicationFlowCookie+"=base; "+applicationFlowCookieName("0123456789abcdef")+"=tab; "+applicationSessionCookie+"=session")
	stripApplicationCredentials(request, nil)
	if request.Header.Get("Cookie") != "normal=keep" {
		t.Fatalf("application login cookies leaked: %q", request.Header.Get("Cookie"))
	}
}

func TestApplicationLoginForgedHeadersStayLimited(t *testing.T) {
	t.Parallel()
	a, provider, forwarded := applicationLDAPFixture(t)
	expired := &http.Cookie{Name: applicationSessionCookie, Value: "expired-session"}
	w := applicationProbe(t, a, applicationGet("/private/page", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Accept": "text/html"}, expired))
	if w.Code != http.StatusFound || forwarded.Load() != 0 {
		t.Fatalf("forged navigation = %d forwarded %d", w.Code, forwarded.Load())
	}
	w = applicationProbe(t, a, applicationGet("/private/page", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image", "Accept": "text/html"}, expired))
	if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" || forwarded.Load() != 0 {
		t.Fatalf("forged subresource = %d location %q forwarded %d", w.Code, w.Header().Get("Location"), forwarded.Load())
	}
	w = applicationProbe(t, a, applicationRequest{method: "POST", path: "/private/page", form: "x=1", headers: map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Accept": "text/html"}, cookies: []*http.Cookie{expired}})
	if w.Code != http.StatusUnauthorized || forwarded.Load() != 0 {
		t.Fatalf("forged POST navigation = %d forwarded %d", w.Code, forwarded.Load())
	}
	w = applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate", map[string]string{"Accept": "text/html"}))
	if w.Code != http.StatusOK {
		t.Fatalf("login page = %d", w.Code)
	}
	browser := cookieNamed(t, w, applicationFlowCookie)
	bucket := "application-auth-user:" + hash(fmt.Sprint(provider)+":"+strings.ToLower("alice"))
	if _, e := a.db.Exec(context.Background(), `INSERT INTO login_limits(bucket,attempts,expires_at) VALUES($1,15,now()+interval '120 seconds') ON CONFLICT(bucket) DO UPDATE SET attempts=15,expires_at=excluded.expires_at`, bucket); e != nil {
		t.Fatal(e)
	}
	form := url.Values{"username": {"alice"}, "password": {"wrong"}, "csrf": {hash(browser.Value)}, "return": {"/private"}}
	w = applicationProbe(t, a, applicationRequest{method: "POST", path: applicationAuthPrefix + "login", form: form.Encode(), headers: map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Accept": "text/html"}, cookies: []*http.Cookie{browser}})
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "Try again in 2 minutes.") {
		t.Fatalf("limited password login = %d retry %q body %s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	peerBucket := "application-auth-peer:" + hash(clientLimitText("198.51.100.5"))
	if _, e := a.db.Exec(context.Background(), `INSERT INTO login_limits(bucket,attempts,expires_at) VALUES($1,30,now()+interval '120 seconds') ON CONFLICT(bucket) DO UPDATE SET attempts=30,expires_at=excluded.expires_at`, peerBucket); e != nil {
		t.Fatal(e)
	}
	for _, headers := range []map[string]string{
		{"Accept": "text/html"},
		{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Accept": "text/html"},
	} {
		w = applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate", headers))
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Fatalf("limited login with headers %v = %d retry %q", headers, w.Code, w.Header().Get("Retry-After"))
		}
	}
	w = applicationProbe(t, a, applicationGet(applicationAuthPrefix+"login?return=%2Fprivate", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image", "Accept": "image/png"}))
	if w.Code != http.StatusUnauthorized || w.Header().Get("Retry-After") != "" {
		t.Fatalf("forged subresource login = %d retry %q", w.Code, w.Header().Get("Retry-After"))
	}
	if forwarded.Load() != 0 {
		t.Fatal("forged headers reached the upstream")
	}
}
