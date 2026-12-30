package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type identityCapturedRequest struct {
	Header  http.Header
	Trailer http.Header
}

type identityHeadersFixture struct {
	t        *testing.T
	app      *App
	api      testAPI
	site     int64
	provider int64
	upstream *httptest.Server
	mu       sync.Mutex
	captured []identityCapturedRequest
}

func newIdentityHeadersFixture(t *testing.T) *identityHeadersFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "identity headers test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "identity headers test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	f := &identityHeadersFixture{t: t, app: a, api: api}
	f.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.captured = append(f.captured, identityCapturedRequest{Header: r.Header.Clone(), Trailer: r.Trailer.Clone()})
		f.mu.Unlock()
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("writing fixture response: %v", e)
		}
	}))
	t.Cleanup(f.upstream.Close)
	f.site = mustID(t, api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "Identity app", "hostnames": []string{"bot.test"},
		"upstream": f.upstream.URL, "enabled": true, "redirect_https": false, "protection": defaultProtection(),
	}, 200))
	f.provider = mustID(t, api.call("POST", "/api/identity-providers", identityProviderInput{identityProviderSettings: identityProviderSettings{
		Name: "Identity provider", Type: "oidc", Enabled: true,
		OIDC: &oidcSettings{Issuer: "https://identity.example.test", ClientID: "aegis"},
	}}, 200))
	f.refresh()
	return f
}

func (f *identityHeadersFixture) refresh() {
	f.t.Helper()
	if e := f.app.refresh(context.Background()); e != nil {
		f.t.Fatal(e)
	}
}

func (f *identityHeadersFixture) accessInput(headers identityHeaderSettings) applicationAccessInput {
	var current applicationAccess
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/application-access/%d", f.site), nil, 200), &current); e != nil {
		f.t.Fatal(e)
	}
	return applicationAccessInput{
		applicationAccessSettings: applicationAccessSettings{
			Enabled: true, ProviderID: f.provider, PublicOrigin: "https://bot.test",
			AllowedGroups: []string{"finance"}, SessionMinutes: 30, IdentityHeaders: headers,
		},
		Revision: current.Revision,
	}
}

func (f *identityHeadersFixture) configure(headers identityHeaderSettings) {
	f.t.Helper()
	f.api.call("PUT", fmt.Sprintf("/api/application-access/%d", f.site), f.accessInput(headers), 200)
	f.refresh()
}

func (f *identityHeadersFixture) configureWithExceptions(headers identityHeaderSettings, exceptions []applicationAccessException) {
	f.t.Helper()
	input := f.accessInput(headers)
	input.Exceptions = exceptions
	f.api.call("PUT", fmt.Sprintf("/api/application-access/%d", f.site), input, 200)
	f.refresh()
}

func (f *identityHeadersFixture) mintSession(identity applicationIdentity) *http.Cookie {
	f.t.Helper()
	ctx := context.Background()
	access, e := readApplicationAccess(ctx, f.app.db, f.site)
	if e != nil {
		f.t.Fatal(e)
	}
	provider, e := readIdentityProvider(ctx, f.app.db, f.provider)
	if e != nil {
		f.t.Fatal(e)
	}
	raw, e := json.Marshal(identity)
	if e != nil {
		f.t.Fatal(e)
	}
	value := token()
	if _, e = f.app.db.Exec(ctx, `INSERT INTO application_sessions(id,token_hash,site_id,provider_id,access_revision,provider_revision,identity,origin,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '10 minutes')`, token(), hash(value), f.site, f.provider, access.Revision, provider.Revision, raw, access.Settings.PublicOrigin); e != nil {
		f.t.Fatal(e)
	}
	return &http.Cookie{Name: applicationSessionCookie, Value: value}
}

func (f *identityHeadersFixture) requests() []identityCapturedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]identityCapturedRequest, len(f.captured))
	copy(out, f.captured)
	return out
}

func (f *identityHeadersFixture) request(path string, mutate func(*http.Request), cookies ...*http.Cookie) (*httptest.ResponseRecorder, accessEvent) {
	f.t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://bot.test"+path, nil)
	request.TLS = &tls.ConnectionState{ServerName: "bot.test"}
	request.RemoteAddr = "198.51.100.5:3000"
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	if mutate != nil {
		mutate(request)
	}
	recorder := httptest.NewRecorder()
	f.app.Public(recorder, request)
	select {
	case event := <-f.app.access:
		return recorder, event
	case <-time.After(2 * time.Second):
		f.t.Fatal("missing access event")
	}
	return nil, accessEvent{}
}

func allIdentityFields() identityHeaderSettings {
	return identityHeaderSettings{
		Enabled:  true,
		Subject:  identityHeaderField{Enabled: true},
		Username: identityHeaderField{Enabled: true},
		Email:    identityHeaderField{Enabled: true},
		Groups:   identityHeaderField{Enabled: true},
	}
}

func TestIdentityHeaderSettingsNormalization(t *testing.T) {
	validAccess := applicationAccessSettings{Enabled: true, ProviderID: 1, PublicOrigin: "https://app.example.test", AllowedGroups: []string{"finance"}}
	off, e := normalizeApplicationAccess(validAccess)
	if e != nil || off.IdentityHeaders.Enabled || off.IdentityHeaders.Username.Header != identityHeaderUser {
		t.Fatal("default identity headers not off with fixed names", off.IdentityHeaders, e)
	}
	bad := validAccess
	bad.Enabled = false
	bad.ProviderID = 0
	bad.AllowedGroups = nil
	bad.IdentityHeaders = allIdentityFields()
	if _, e = normalizeApplicationAccess(bad); e == nil {
		t.Fatal("forwarding enabled without sign-in accepted")
	}
	noFields := validAccess
	noFields.IdentityHeaders.Enabled = true
	if _, e = normalizeApplicationAccess(noFields); e == nil {
		t.Fatal("forwarding with no selected field accepted")
	}
	custom := validAccess
	headers := allIdentityFields()
	headers.Username.Header = "Remote-User"
	headers.Email.Header = "Remote-Email"
	custom.IdentityHeaders = headers
	normalized, e := normalizeApplicationAccess(custom)
	if e != nil || normalized.IdentityHeaders.Username.Header != "Remote-User" || normalized.IdentityHeaders.Subject.Header != identityHeaderSubject {
		t.Fatal("custom header names rejected", normalized.IdentityHeaders, e)
	}
	for _, name := range []string{"Host", "Cookie", "Authorization", "Forwarded", "X-Forwarded-For", "X_Forwarded_For", "Transfer_Encoding", "Connection", "Transfer-Encoding", "Upgrade", "Sec-WebSocket-Key", "X-Aegis-Identity-Email", "Remote User", "Remote_User:bad", strings.Repeat("X-", 70)} {
		candidate := allIdentityFields()
		candidate.Username.Header = name
		input := validAccess
		input.IdentityHeaders = candidate
		if _, e = normalizeApplicationAccess(input); e == nil {
			t.Fatal("unsafe custom identity header accepted", name)
		}
	}
	duplicate := allIdentityFields()
	duplicate.Username.Header = "X-Remote"
	duplicate.Email.Header = "X-Remote"
	input := validAccess
	input.IdentityHeaders = duplicate
	if _, e = normalizeApplicationAccess(input); e == nil {
		t.Fatal("duplicate identity header names accepted")
	}
	underscoreDuplicate := allIdentityFields()
	underscoreDuplicate.Username.Header = "X-Remote"
	underscoreDuplicate.Email.Header = "X_Remote"
	input.IdentityHeaders = underscoreDuplicate
	if _, e = normalizeApplicationAccess(input); e == nil {
		t.Fatal("duplicate identity header names differing only by underscore accepted")
	}
	siteHeaders := HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}}
	if e = validateIdentityHeaderConflicts(normalized.IdentityHeaders, siteHeaders); e == nil {
		t.Fatal("identity header colliding with request_set accepted")
	}
	if e = validateIdentityHeaderConflicts(normalized.IdentityHeaders, HeaderSettings{RequestSet: map[string]string{"X-Other": "fixed"}}); e != nil {
		t.Fatal("unrelated request_set rejected", e)
	}
	if e = validateIdentityHeaderSiteSettings(normalized.IdentityHeaders, HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}}); e == nil {
		t.Fatal("site header setting colliding with identity header accepted")
	}
	if e = validateIdentityHeaderSiteSettings(identityHeaderSettings{}, HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}}); e != nil {
		t.Fatal("disabled identity forwarding conflicted with existing header settings", e)
	}
}

// TestIdentityHeaderConflictCoversEveryConfiguredName pins that a header
// operation naming any field's configured identity header is refused, whether
// the field is selected for forwarding or not, because the runtime strips the
// configured name of every field from incoming requests.
func TestIdentityHeaderConflictCoversEveryConfiguredName(t *testing.T) {
	settings := allIdentityFields()
	settings.Username.Enabled = false
	settings.Username.Header = "Remote-User"
	collide := HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}}
	if e := validateIdentityHeaderConflicts(settings, collide); e == nil {
		t.Fatal("disabled identity field name colliding with request_set accepted")
	}
	if e := validateIdentityHeaderSiteSettings(settings, collide); e == nil {
		t.Fatal("site header setting colliding with a disabled identity field name accepted")
	}
	if e := validateIdentityHeaderConflicts(settings, HeaderSettings{RequestSet: map[string]string{"X-Other": "fixed"}}); e != nil {
		t.Fatalf("unrelated header settings refused: %v", e)
	}
	if e := validateIdentityHeaderSiteSettings(identityHeaderSettings{}, HeaderSettings{RequestSet: map[string]string{"X-Aegis-Identity-User": "fixed"}}); e == nil {
		t.Fatal("default identity header name colliding with header settings accepted")
	}
	settings.Enabled = false
	if e := validateIdentityHeaderConflicts(settings, collide); e == nil {
		t.Fatal("identity field name colliding while forwarding is off accepted")
	}
	if e := validateIdentityHeaderSiteSettings(settings, collide); e == nil {
		t.Fatal("site header setting colliding while forwarding is off accepted")
	}
	underscore := HeaderSettings{RequestSet: map[string]string{"Remote_User": "fixed"}}
	if e := validateIdentityHeaderConflicts(settings, underscore); e == nil {
		t.Fatal("underscore spelling of a configured identity header accepted")
	}
	if e := validateIdentityHeaderSiteSettings(settings, underscore); e == nil {
		t.Fatal("site header setting naming an underscore spelling of a configured identity header accepted")
	}
	mirrored := allIdentityFields()
	mirrored.Username.Header = "Remote_User"
	hyphen := HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}}
	if e := validateIdentityHeaderConflicts(mirrored, hyphen); e == nil {
		t.Fatal("hyphen spelling of an underscore identity header accepted")
	}
	if e := validateIdentityHeaderSiteSettings(mirrored, hyphen); e == nil {
		t.Fatal("site header setting naming a hyphen spelling of an underscore identity header accepted")
	}
}

// TestIdentityHeaderConflictRefusedOnSave covers both save paths through the
// management API: a disabled field's custom name cannot be paired with a
// header operation that the runtime strip would silently remove.
func TestIdentityHeaderConflictRefusedOnSave(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	sitePath := fmt.Sprintf("/api/sites/%d", f.site)
	body := func(headers HeaderSettings) map[string]any {
		return map[string]any{
			"name": "Identity app", "hostnames": []string{"bot.test"}, "upstream": f.upstream.URL,
			"enabled": true, "redirect_https": false, "protection": defaultProtection(), "headers": headers,
		}
	}
	collide := HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}}
	f.api.call("PUT", sitePath, body(collide), 200)
	settings := allIdentityFields()
	settings.Username.Enabled = false
	settings.Username.Header = "Remote-User"
	mirrored := settings
	mirrored.Username.Header = "Remote_User"
	accessPath := fmt.Sprintf("/api/application-access/%d", f.site)
	f.api.call("PUT", sitePath, body(collide), 200)
	if resp := string(f.api.call("PUT", accessPath, f.accessInput(settings), 400)); !strings.Contains(resp, "already used by another header setting") {
		t.Fatalf("access save refusal = %s", resp)
	}
	if resp := string(f.api.call("PUT", accessPath, f.accessInput(mirrored), 400)); !strings.Contains(resp, "already used by another header setting") {
		t.Fatalf("mirrored access save refusal = %s", resp)
	}
	f.api.call("PUT", sitePath, body(HeaderSettings{}), 200)
	underscore := HeaderSettings{RequestSet: map[string]string{"Remote_User": "fixed"}}
	f.api.call("PUT", sitePath, body(underscore), 200)
	if resp := string(f.api.call("PUT", accessPath, f.accessInput(settings), 400)); !strings.Contains(resp, "already used by another header setting") {
		t.Fatalf("underscore access save refusal = %s", resp)
	}
	f.api.call("PUT", sitePath, body(HeaderSettings{}), 200)
	f.configure(settings)
	if resp := string(f.api.call("PUT", sitePath, body(collide), 400)); !strings.Contains(resp, "conflicts with an identity header name") {
		t.Fatalf("site header save refusal = %s", resp)
	}
	if resp := string(f.api.call("PUT", sitePath, body(underscore), 400)); !strings.Contains(resp, "conflicts with an identity header name") {
		t.Fatalf("underscore site header save refusal = %s", resp)
	}
	f.configure(mirrored)
	if resp := string(f.api.call("PUT", sitePath, body(collide), 400)); !strings.Contains(resp, "conflicts with an identity header name") {
		t.Fatalf("mirrored site header save refusal = %s", resp)
	}
}

func TestIdentityHeaderValueEncodingAndLimits(t *testing.T) {
	settings := allIdentityFields()
	settings.Username.Header = "Remote-User"
	identity := applicationIdentity{Subject: "cn=alice", Username: "José\nAdmin", Email: "", Groups: []string{"finance", "ops,team", "R&D"}}
	headers, e := identityForwardHeaders(identity, settings)
	if e != nil {
		t.Fatal(e)
	}
	if headers["Remote-User"] != "Jos%C3%A9%0AAdmin" || headers[identityHeaderSubject] != "cn=alice" || headers[identityHeaderEmail] != "" || headers[identityHeaderGroups] != "finance,ops%2Cteam,R&D" {
		t.Fatal("identity headers not encoded or selected as documented", headers)
	}
	settings.Email.Enabled = false
	identity.Email = "alice@example.test"
	headers, e = identityForwardHeaders(identity, settings)
	if e != nil {
		t.Fatal(e)
	}
	if headers[identityHeaderEmail] != "" {
		t.Fatal("disabled field sent", headers)
	}
	settings.Groups.Enabled = true
	settings.Groups.Header = identityHeaderGroups
	many := applicationIdentity{Subject: "alice", Groups: make([]string, identityHeaderGroupMax+1)}
	for i := range many.Groups {
		many.Groups[i] = fmt.Sprintf("group-%d", i)
	}
	if _, e = identityForwardHeaders(many, settings); e == nil {
		t.Fatal("groups over the count limit were forwarded")
	}
	large := applicationIdentity{Subject: "alice", Groups: make([]string, 5)}
	for i := range large.Groups {
		large.Groups[i] = strings.Repeat("a", 2048)
	}
	if _, e = identityForwardHeaders(large, settings); e == nil {
		t.Fatal("groups over the byte limit were forwarded")
	}
	tooLong := applicationIdentity{Subject: strings.Repeat("a", identityHeaderValueMax+1)}
	if _, e = identityForwardHeaders(tooLong, settings); e == nil {
		t.Fatal("oversized value was forwarded")
	}
}

func TestIdentityHeadersStrippedFromIncomingRequests(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	var defaults applicationAccess
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/application-access/%d", f.site), nil, 200), &defaults); e != nil {
		t.Fatal(e)
	}
	if defaults.Settings.IdentityHeaders.Enabled || defaults.Settings.IdentityHeaders.Username.Header != identityHeaderUser {
		t.Fatal("identity headers not off by default", defaults.Settings.IdentityHeaders)
	}
	spellings := []string{
		"X-Aegis-Identity-User", "x-aegis-identity-user", "X-Aegis-Identity-Email", "X-Aegis-Identity-Groups",
		"X-Aegis-Identity-Subject", "X_Aegis-Identity-User", "X-Aegis_Identity-Email", "X_Aegis_Identity_Groups",
		"X-Aegis-Identity-Subject", "X_aegis-identity-subject",
	}
	recorder, _ := f.request("/app", func(r *http.Request) {
		for _, name := range spellings {
			r.Header.Add(name, "spoofed-"+name)
			r.Header.Add(name, "second-"+name)
		}
		r.Header["X_Aegis_Identity_User"] = []string{"raw-underscore"}
		r.Trailer = http.Header{"X-Aegis-Identity-User": {"trailer-spoof"}}
		r.Header.Add("Trailer", "X-Aegis-Identity-User, X-Keep")
	})
	if recorder.Code != 200 {
		t.Fatalf("public application request failed: %d %s", recorder.Code, recorder.Body.String())
	}
	captured := f.requests()
	if len(captured) != 1 {
		t.Fatalf("upstream requests = %d", len(captured))
	}
	for name := range captured[0].Header {
		if identityHeaderMatches(name, nil) {
			t.Fatalf("spoofed identity header reached upstream: %q", name)
		}
	}
	if len(captured[0].Trailer) != 0 {
		t.Fatalf("identity trailer reached upstream: %v", captured[0].Trailer)
	}
	probe := httptest.NewRequestWithContext(context.Background(), "GET", "https://bot.test/", nil)
	probe.Header["X_Aegis_Identity_User"] = []string{"raw-underscore"}
	probe.Header.Add("Remote-User", "spoofed")
	probe.Trailer = http.Header{"X-Aegis-Identity-User": {"trailer-spoof"}, "X-Keep": {"kept"}}
	probe.Header.Add("Trailer", "X-Aegis-Identity-User, X-Keep")
	stripIdentityHeaders(probe, []string{"Remote-User"})
	for name := range probe.Header {
		if identityHeaderMatches(name, []string{"Remote-User"}) {
			t.Fatalf("header not stripped: %q", name)
		}
	}
	if len(probe.Trailer) != 1 || len(probe.Trailer["X-Keep"]) != 1 {
		t.Fatalf("identity trailer not stripped or unrelated trailer lost: %v", probe.Trailer)
	}
	if values := probe.Header.Values("Trailer"); len(values) != 1 || values[0] != "X-Keep" {
		t.Fatalf("Trailer declaration = %v, want [X-Keep]", values)
	}
}

func TestIdentityHeadersStrippedForDisabledForwarding(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	settings := allIdentityFields()
	settings.Enabled = false
	settings.Username.Header = "Remote-User"
	f.configure(settings)
	if _, e := f.app.db.Exec(context.Background(), "UPDATE application_access SET settings = settings - 'identity_headers' WHERE site_id=$1", f.site); e != nil {
		t.Fatal(e)
	}
	var listed []applicationAccess
	if e := json.Unmarshal(f.api.call("GET", "/api/application-access", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	if len(listed) != 1 || listed[0].Settings.IdentityHeaders.Enabled || listed[0].Settings.IdentityHeaders.Username.Header != identityHeaderUser {
		t.Fatal("legacy settings without identity_headers not normalized in list", listed)
	}
	f.configure(settings)
	session := f.mintSession(applicationIdentity{Subject: "alice-subject", Username: "alice", Groups: []string{"finance"}})
	recorder, _ := f.request("/app", func(r *http.Request) {
		r.Header.Add("Remote-User", "spoofed")
		r.Header.Add("Remote_User", "spoofed-underscore")
		r.Header.Add("X-Aegis-Identity-User", "spoofed-fixed")
	}, session)
	if recorder.Code != 200 {
		t.Fatalf("signed-in request failed: %d %s", recorder.Code, recorder.Body.String())
	}
	captured := f.requests()
	if len(captured) != 1 {
		t.Fatalf("upstream requests = %d", len(captured))
	}
	for _, name := range []string{"Remote-User", "Remote_User", "X-Aegis-Identity-User"} {
		if len(captured[0].Header.Values(name)) != 0 {
			t.Fatalf("spoofed or disabled identity header reached upstream: %q", name)
		}
	}
}

func TestIdentityHeadersSentOnlyToAllowedSignedInVisitor(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	settings := allIdentityFields()
	settings.Username.Header = "Remote-User"
	settings.Email.Header = "Remote-Email"
	f.configure(settings)
	session := f.mintSession(applicationIdentity{
		Subject: "cn=alice,ou=people", Username: "alice", Email: "alice@example.test",
		Groups: []string{"finance", "ops,team"},
	})
	recorder, event := f.request("/private?token=hidden", func(r *http.Request) {
		r.Header.Add("Remote-User", "spoofed")
		r.Header.Add("X-Aegis-Identity-User", "spoofed")
		r.Header.Add("X-Aegis-Identity-Subject", "spoofed")
	}, session)
	if recorder.Code != 200 {
		t.Fatalf("signed-in request failed: %d %s", recorder.Code, recorder.Body.String())
	}
	captured := f.requests()
	if len(captured) != 1 {
		t.Fatalf("upstream requests = %d", len(captured))
	}
	want := map[string]string{
		"Remote-User": "alice", "Remote-Email": "alice@example.test",
		identityHeaderSubject: "cn=alice,ou=people", identityHeaderGroups: "finance,ops%2Cteam",
	}
	for name, value := range want {
		values := captured[0].Header.Values(name)
		if len(values) != 1 || values[0] != value {
			t.Fatalf("%s = %v, want [%s]", name, values, value)
		}
	}
	logged := fmt.Sprintf("%+v", event)
	for _, secret := range []string{"cn=alice,ou=people", "alice@example.test", "ops,team", "Remote-User"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("identity data leaked into access log event: %s", logged)
		}
	}
	before := len(f.requests())
	unsigned, _ := f.request("/private", nil)
	if unsigned.Code != http.StatusFound || len(f.requests()) != before {
		t.Fatalf("unsigned visitor was forwarded: %d", unsigned.Code)
	}
	outsider := f.mintSession(applicationIdentity{Subject: "bob", Username: "bob", Groups: []string{"engineering"}})
	denied, _ := f.request("/private", nil, outsider)
	if denied.Code != http.StatusFound || len(f.requests()) != before {
		t.Fatalf("unassigned identity was forwarded: %d", denied.Code)
	}
}

// TestIdentityHeadersAbsentOnSignInExceptionPath pins that a valid session on
// an application sign-in exception path receives no forwarded identity and has
// every spoofed identity spelling stripped, while the same session on a
// protected path still receives Aegis's own identity values.
func TestIdentityHeadersAbsentOnSignInExceptionPath(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	settings := allIdentityFields()
	settings.Username.Header = "Remote-User"
	settings.Email.Header = "Remote-Email"
	f.configureWithExceptions(settings, []applicationAccessException{{Match: "exact", Path: "/public", Methods: []string{"GET"}}})
	session := f.mintSession(applicationIdentity{
		Subject: "alice-subject", Username: "alice", Email: "alice@example.test", Groups: []string{"finance"},
	})
	recorder, _ := f.request("/public", func(r *http.Request) {
		r.Header.Add("Remote-User", "spoofed")
		r.Header.Add("Remote_User", "spoofed-underscore")
		r.Header.Add("Remote-Email", "spoofed-email")
		r.Header.Add("X-Aegis-Identity-User", "spoofed-fixed")
		r.Header.Add("X-Aegis-Identity-Subject", "spoofed-subject")
	}, session)
	if recorder.Code != 200 {
		t.Fatalf("exception path request failed: %d %s", recorder.Code, recorder.Body.String())
	}
	captured := f.requests()
	if len(captured) != 1 {
		t.Fatalf("upstream requests = %d", len(captured))
	}
	for _, name := range []string{"Remote-User", "Remote_User", "Remote-Email", "Remote_Email", "X-Aegis-Identity-User", "X-Aegis-Identity-Subject", "X-Aegis-Identity-Email", "X-Aegis-Identity-Groups"} {
		if values := captured[0].Header.Values(name); len(values) != 0 {
			t.Fatalf("identity header reached upstream on an exception path: %q = %v", name, values)
		}
	}
	control, _ := f.request("/private", nil, session)
	if control.Code != 200 {
		t.Fatalf("protected path request failed: %d %s", control.Code, control.Body.String())
	}
	captured = f.requests()
	if len(captured) != 2 {
		t.Fatalf("upstream requests = %d", len(captured))
	}
	if got := captured[1].Header.Get("Remote-User"); got != "alice" {
		t.Fatalf("protected path identity = %q", got)
	}
	if got := captured[1].Header.Get(identityHeaderSubject); got != "alice-subject" {
		t.Fatalf("protected path subject = %q", got)
	}
}

func TestIdentityHeaderForwardingLimitRefusesRequest(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	settings := allIdentityFields()
	f.configure(settings)
	groups := make([]string, identityHeaderGroupMax)
	for i := range groups {
		groups[i] = fmt.Sprintf("group-%d", i)
	}
	groups = append(groups, "finance")
	session := f.mintSession(applicationIdentity{Subject: "alice", Groups: groups})
	recorder, _ := f.request("/private", nil, session)
	if recorder.Code != http.StatusForbidden || len(f.requests()) != 0 {
		t.Fatalf("over-limit groups were forwarded or did not fail closed: %d", recorder.Code)
	}
	exact := make([]string, identityHeaderGroupMax-1)
	for i := range exact {
		exact[i] = fmt.Sprintf("group-%d", i)
	}
	exact = append(exact, "finance")
	allowed := f.mintSession(applicationIdentity{Subject: "alice", Groups: exact})
	recorder, _ = f.request("/private", nil, allowed)
	if recorder.Code != 200 || len(f.requests()) != 1 {
		t.Fatalf("at-limit groups rejected: %d %s", recorder.Code, recorder.Body.String())
	}
	captured := f.requests()[0].Header.Get(identityHeaderGroups)
	if len(strings.Split(captured, ",")) != identityHeaderGroupMax {
		t.Fatalf("group header count = %d", len(strings.Split(captured, ",")))
	}
}

func closeNetConn(t *testing.T, conn net.Conn) {
	t.Helper()
	if e := conn.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
		t.Errorf("closing connection: %v", e)
	}
}

func TestIdentityHeadersOnWebsocketOpeningRequest(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	ups := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.captured = append(f.captured, identityCapturedRequest{Header: r.Header.Clone(), Trailer: r.Trailer.Clone()})
		f.mu.Unlock()
		conn, buffer, e := http.NewResponseController(w).Hijack()
		if e != nil {
			return
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil {
				t.Errorf("closing hijacked connection: %v", closeErr)
			}
		}()
		if _, e = io.WriteString(buffer, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); e != nil {
			t.Errorf("writing upgrade response: %v", e)
			return
		}
		if e = buffer.Flush(); e != nil {
			t.Errorf("flushing upgrade response: %v", e)
			return
		}
		if _, copyErr := io.Copy(conn, conn); copyErr != nil {
			return
		}
	}))
	defer ups.Close()
	api := f.api
	api.call("PUT", fmt.Sprintf("/api/sites/%d", f.site), map[string]any{
		"name": "Identity app", "hostnames": []string{"bot.test"}, "upstream": ups.URL,
		"enabled": true, "redirect_https": false, "protection": defaultProtection(),
	}, 200)
	settings := allIdentityFields()
	settings.Username.Header = "Remote-User"
	f.configure(settings)
	session := f.mintSession(applicationIdentity{Subject: "alice-subject", Username: "alice", Email: "alice@example.test", Groups: []string{"finance"}})
	front := httptest.NewTLSServer(http.HandlerFunc(f.app.Public))
	defer front.Close()
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true, ServerName: "bot.test"}}
	conn, e := dialer.DialContext(context.Background(), "tcp", front.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer closeNetConn(t, conn)
	if e = conn.SetDeadline(time.Now().Add(5 * time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e = fmt.Fprintf(conn, "GET /socket HTTP/1.1\r\nHost: bot.test\r\nCookie: %s=%s\r\nRemote-User: spoofed\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", applicationSessionCookie, session.Value); e != nil {
		t.Fatal(e)
	}
	reader := bufio.NewReader(conn)
	response, e := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if e != nil || response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket upgrade failed: %v %v", response, e)
	}
	if e = response.Body.Close(); e != nil {
		t.Fatal(e)
	}
	closeNetConn(t, conn)
	captured := f.requests()
	if len(captured) != 1 {
		t.Fatalf("upstream requests = %d", len(captured))
	}
	if got := captured[0].Header.Get("Remote-User"); got != "alice" {
		t.Fatalf("websocket opening request identity = %q", got)
	}
	if got := captured[0].Header.Get(identityHeaderSubject); got != "alice-subject" {
		t.Fatalf("websocket opening request subject = %q", got)
	}
	select {
	case event := <-f.app.access:
		if event.status != http.StatusSwitchingProtocols {
			t.Fatalf("websocket upgrade logged %d", event.status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("websocket upgrade did not finish")
	}
}

func TestIdentityHeadersAbsentFromRequestSamples(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	settings := allIdentityFields()
	settings.Username.Header = "Remote-User"
	f.configure(settings)
	traffic := defaultTrafficSettings()
	traffic.Enabled = true
	traffic.HeaderKeys = []string{"x-aegis-identity-user", "remote-user"}
	f.api.call("PUT", fmt.Sprintf("/api/traffic-settings/%d", f.site), traffic, 200)
	f.refresh()
	session := f.mintSession(applicationIdentity{Subject: "alice-subject", Username: "alice-username", Groups: []string{"finance"}})
	recorder, event := f.request("/private", func(r *http.Request) {
		r.Header.Add("Remote-User", "spoofed-remote")
		r.Header.Add("X-Aegis-Identity-User", "spoofed-fixed")
	}, session)
	if recorder.Code != 200 {
		t.Fatalf("signed-in request failed: %d %s", recorder.Code, recorder.Body.String())
	}
	if event.prepareEvidence == nil {
		t.Fatal("request sample was not prepared")
	}
	sample := event.prepareEvidence()
	if event.releaseEvidence != nil {
		defer event.releaseEvidence()
	}
	if sample == nil {
		t.Fatal("missing request sample")
	}
	for _, secret := range []string{"spoofed-remote", "spoofed-fixed", "alice-subject", "alice-username", "finance"} {
		if strings.Contains(string(sample.data), secret) {
			t.Fatalf("identity data leaked into request sample: %s", sample.data)
		}
	}
}

func TestIdentityHeadersExcludedFromConfigExport(t *testing.T) {
	t.Parallel()
	f := newIdentityHeadersFixture(t)
	settings := allIdentityFields()
	settings.Username.Header = "Remote-User"
	f.configure(settings)
	exported := string(f.api.call("GET", "/api/config-export", nil, 200))
	if strings.Contains(exported, "identity_headers") || strings.Contains(exported, "Remote-User") {
		t.Fatal("configuration export carries application identity header settings", exported)
	}
}

// TestDocumentedIdentityHeaderExamples validates the two self-hosted
// application examples in docs/application-access.md against the validator.
func TestDocumentedIdentityHeaderExamples(t *testing.T) {
	base := applicationAccessSettings{Enabled: true, ProviderID: 1, PublicOrigin: "https://app.example.test", AllowedGroups: []string{"staff"}}
	grafana := base
	grafana.IdentityHeaders = identityHeaderSettings{
		Enabled:  true,
		Username: identityHeaderField{Enabled: true, Header: "X-WEBAUTH-USER"},
		Email:    identityHeaderField{Enabled: true, Header: "X-WEBAUTH-EMAIL"},
		Groups:   identityHeaderField{Enabled: true, Header: "X-WEBAUTH-ROLE"},
	}
	normalized, e := normalizeApplicationAccess(grafana)
	if e != nil || !strings.EqualFold(normalized.IdentityHeaders.Username.Header, "X-WEBAUTH-USER") {
		t.Fatal("Grafana example rejected", e)
	}
	jenkins := base
	jenkins.IdentityHeaders = identityHeaderSettings{
		Enabled:  true,
		Username: identityHeaderField{Enabled: true, Header: "X-Remote-User"},
		Email:    identityHeaderField{Enabled: true, Header: "X-Remote-Email"},
		Groups:   identityHeaderField{Enabled: true, Header: "X-Remote-Groups"},
	}
	if _, e = normalizeApplicationAccess(jenkins); e != nil {
		t.Fatal("Jenkins custom header example rejected", e)
	}
}
