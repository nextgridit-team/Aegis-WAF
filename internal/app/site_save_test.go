package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// siteSaveFixture starts a fresh deployment with a signed-in workspace owner.
func siteSaveFixture(t *testing.T) (*App, testAPI) {
	t.Helper()
	cfg, a, s := adminFixture(t)
	c := adminClient(t, s)
	c.call("POST", "/api/setup", map[string]string{"username": "site-admin", "password": "site save fixture password", "secret": cfg.BootstrapSecret}, 201)
	c.csrf = adminScopeCSRF(t, adminLogin(t, c, "site-admin", "site save fixture password"))
	return a, c
}

// siteSaveBody is the smallest accepted application create payload.
func siteSaveBody() map[string]any {
	return map[string]any{
		"initial_policy_id": 0,
		"name":              "Save app",
		"hostnames":         []string{"app.example.com"},
		"upstream":          "http://127.0.0.1:9",
		"enabled":           false,
	}
}

type siteSaveRequest struct {
	method string
	path   string
	body   any
	status int
}

type saveSiteRefusalBody struct {
	Error    string        `json:"error"`
	Code     string        `json:"code"`
	Field    string        `json:"field"`
	Received any           `json:"received"`
	Hint     string        `json:"hint"`
	Limit    *refusalLimit `json:"limit"`
	Allowed  []string      `json:"allowed"`
}

type saveSiteRefusalWant struct {
	message string
	code    string
	field   string
	hint    string
}

func refuseSiteSave(t *testing.T, c testAPI, r siteSaveRequest) saveSiteRefusalBody {
	t.Helper()
	data := c.call(r.method, r.path, r.body, r.status)
	var out saveSiteRefusalBody
	if e := json.Unmarshal(data, &out); e != nil {
		t.Fatalf("refusal response: %v: %s", e, data)
	}
	if out.Error == "" {
		t.Fatalf("refusal response has no error sentence: %s", data)
	}
	return out
}

func checkSaveSiteRefusal(t *testing.T, got saveSiteRefusalBody, want saveSiteRefusalWant) {
	t.Helper()
	if got.Error != want.message || got.Code != want.code || got.Field != want.field || got.Hint != want.hint {
		t.Fatalf("refusal = %+v, want message %q code %s field %s hint %q", got, want.message, want.code, want.field, want.hint)
	}
}

type rawSiteRequest struct {
	method      string
	path        string
	contentType string
	body        string
}

func rawSiteSave(t *testing.T, c testAPI, r rawSiteRequest) (int, []byte) {
	t.Helper()
	req, e := http.NewRequestWithContext(context.Background(), r.method, c.base+r.path, bytes.NewReader([]byte(r.body)))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", r.contentType)
	req.Header.Set("X-Requested-With", "aegis-waf")
	req.Header.Set("X-CSRF-Token", c.csrf)
	res, e := c.client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	data, e := io.ReadAll(res.Body)
	if e != nil {
		t.Fatal(e)
	}
	return res.StatusCode, data
}

func saveSiteAuditCount(t *testing.T, a *App, action, resource string) int {
	t.Helper()
	var n int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action=$1 AND resource=$2", action, resource).Scan(&n); e != nil {
		t.Fatalf("audit count for %s: %v", action, e)
	}
	return n
}

func TestSaveSiteDefaultsAndInitialPolicy(t *testing.T) {
	t.Parallel()
	a, c := siteSaveFixture(t)
	ctx := context.Background()
	var baselineID int64
	if e := a.db.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key=$1", baselineObservePolicyKey).Scan(&baselineID); e != nil {
		t.Fatalf("baseline observe policy: %v", e)
	}
	// Posting without initial_policy_id assigns the baseline Observe policy and
	// fills every default: web traffic profile, 8192-byte stream window, empty
	// technologies, no optional blocks, HTTPS redirect and preserve-host off.
	var created struct {
		ID                int64               `json:"id"`
		Name              string              `json:"name"`
		Hostnames         []string            `json:"hostnames"`
		Technologies      []string            `json:"technologies"`
		Upstream          string              `json:"upstream"`
		TrafficProfile    string              `json:"traffic_profile"`
		StreamWindowBytes int                 `json:"stream_window_bytes"`
		Enabled           bool                `json:"enabled"`
		RedirectHTTPS     bool                `json:"redirect_https"`
		PreserveHost      bool                `json:"preserve_host"`
		UpstreamTLS       upstreamTLSSettings `json:"upstream_tls"`
		BlockTitle        string              `json:"block_title"`
		BlockContact      string              `json:"block_contact"`
		BlockReference    string              `json:"block_reference"`
		CertificateID     *int64              `json:"certificate_id"`
		Protection        *ProtectionSettings `json:"protection"`
		Headers           *HeaderSettings     `json:"headers"`
	}
	data := c.call("POST", "/api/sites", map[string]any{
		"name":      "Default app",
		"hostnames": []string{"Default.Example.COM.", "default.example.com"},
		"upstream":  "http://127.0.0.1:9",
	}, 200)
	if e := json.Unmarshal(data, &created); e != nil {
		t.Fatalf("create response: %v: %s", e, data)
	}
	if created.ID < 1 || created.Name != "Default app" || created.Upstream != "http://127.0.0.1:9" {
		t.Fatalf("created site = %+v", created)
	}
	if len(created.Hostnames) != 1 || created.Hostnames[0] != "default.example.com" {
		t.Fatalf("hostnames not normalized and deduplicated: %q", created.Hostnames)
	}
	if created.Technologies == nil || len(created.Technologies) != 0 {
		t.Fatalf("technologies default = %#v, want non-nil empty list", created.Technologies)
	}
	if created.TrafficProfile != "web" || created.StreamWindowBytes != 8192 {
		t.Fatalf("traffic defaults = %q %d", created.TrafficProfile, created.StreamWindowBytes)
	}
	if created.Enabled || created.RedirectHTTPS || created.PreserveHost || created.CertificateID != nil || created.Protection != nil || created.Headers != nil {
		t.Fatalf("boolean or optional defaults = %+v", created)
	}
	if created.UpstreamTLS.ServerName != "" || created.UpstreamTLS.TrustedCertsPEM != "" || created.BlockTitle != "" || created.BlockContact != "" || created.BlockReference != "" {
		t.Fatalf("empty block defaults = %+v", created)
	}
	var assigned int64
	if e := a.db.QueryRow(ctx, "SELECT policy_id FROM policy_assignments WHERE site_id=$1", created.ID).Scan(&assigned); e != nil || assigned != baselineID {
		t.Fatalf("default initial policy = %d (%v), want baseline %d", assigned, e, baselineID)
	}
	if n := saveSiteAuditCount(t, a, "site.saved", fmt.Sprint(created.ID)); n != 1 {
		t.Fatalf("site.saved rows = %d, want 1", n)
	}
	if n := saveSiteAuditCount(t, a, "policy.application_assigned", fmt.Sprint(baselineID)); n != 1 {
		t.Fatalf("policy.application_assigned rows = %d, want 1", n)
	}

	// An explicit 0 keeps the pre-default behavior: no policy attached.
	noPolicy := siteSaveBody()
	noPolicy["name"] = "No policy app"
	noPolicy["hostnames"] = []string{"no-policy.example.com"}
	noPolicyID := mustID(t, c.call("POST", "/api/sites", noPolicy, 200))
	var assignments int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM policy_assignments WHERE site_id=$1", noPolicyID).Scan(&assignments); e != nil || assignments != 0 {
		t.Fatalf("explicit zero initial policy assignments = %d (%v)", assignments, e)
	}

	// An explicit id attaches that policy as the application default.
	attached := siteSaveBody()
	attached["name"] = "Attached policy app"
	attached["hostnames"] = []string{"attached.example.com"}
	attached["initial_policy_id"] = baselineID
	attachedID := mustID(t, c.call("POST", "/api/sites", attached, 200))
	if e := a.db.QueryRow(ctx, "SELECT policy_id FROM policy_assignments WHERE site_id=$1", attachedID).Scan(&assigned); e != nil || assigned != baselineID {
		t.Fatalf("explicit initial policy = %d (%v), want %d", assigned, e, baselineID)
	}
	if n := saveSiteAuditCount(t, a, "policy.application_assigned", fmt.Sprint(baselineID)); n != 2 {
		t.Fatalf("policy.application_assigned rows = %d, want 2", n)
	}

	// The traffic profile and stream window bounds are accepted and echoed;
	// technology labels are trimmed and kept in order.
	profile := siteSaveBody()
	profile["name"] = "Profile app"
	profile["hostnames"] = []string{"profile.example.com"}
	profile["traffic_profile"] = "api"
	profile["stream_window_bytes"] = 4096
	profile["technologies"] = []string{" php ", "nodejs"}
	var profiled struct {
		TrafficProfile    string   `json:"traffic_profile"`
		StreamWindowBytes int      `json:"stream_window_bytes"`
		Technologies      []string `json:"technologies"`
	}
	data = c.call("POST", "/api/sites", profile, 200)
	if e := json.Unmarshal(data, &profiled); e != nil {
		t.Fatalf("profile response: %v: %s", e, data)
	}
	if profiled.TrafficProfile != "api" || profiled.StreamWindowBytes != 4096 || len(profiled.Technologies) != 2 || profiled.Technologies[0] != "php" || profiled.Technologies[1] != "nodejs" {
		t.Fatalf("profile response = %+v", profiled)
	}
	profile = siteSaveBody()
	profile["name"] = "Upper window app"
	profile["hostnames"] = []string{"upper-window.example.com"}
	profile["stream_window_bytes"] = 65536
	data = c.call("POST", "/api/sites", profile, 200)
	if e := json.Unmarshal(data, &profiled); e != nil {
		t.Fatalf("upper window response: %v: %s", e, data)
	}
	if profiled.StreamWindowBytes != 65536 {
		t.Fatalf("upper stream window = %d", profiled.StreamWindowBytes)
	}
}

func TestSaveSiteInputRefusals(t *testing.T) {
	t.Parallel()
	_, c := siteSaveFixture(t)
	badHSTS := HeaderSettings{HSTS: &HSTSSettings{Enabled: true, MaxAgeSeconds: -1}}
	badForwarded := HeaderSettings{ForwardedHeaders: "proxy"}
	badMode := defaultProtection()
	badMode.Mode = "bogus"
	badHeader := defaultProtection()
	badHeader.ClientIPHeader = "x-bad"
	badBudget := defaultProtection()
	badBudget.RequestsPerSecond = 0
	manyTech := make([]string, 17)
	for n := range manyTech {
		manyTech[n] = fmt.Sprintf("tech%d", n)
	}
	manyHosts := make([]string, 101)
	for n := range manyHosts {
		manyHosts[n] = fmt.Sprintf("h%d.example.com", n)
	}
	recoveryDeps := []map[string]string{{"kind": recoveryKindAccessGate, "detail": "access gate missing", "action": "configure the gate"}}
	cases := []struct {
		name   string
		method string
		path   string
		mutate func(map[string]any)
		want   saveSiteRefusalWant
	}{
		{"blank name", "", "", func(b map[string]any) { b["name"] = "   " }, saveSiteRefusalWant{"site name must be 1–120 characters", codeMissingField, "name", "give the application a name of 1–120 bytes"}},
		{"name over limit", "", "", func(b map[string]any) { b["name"] = strings.Repeat("a", 121) }, saveSiteRefusalWant{"site name must be 1–120 characters", codeTooLarge, "name", "shorten the name to at most 120 bytes"}},
		{"traffic profile invalid", "", "", func(b map[string]any) { b["traffic_profile"] = "ftp" }, saveSiteRefusalWant{"traffic_profile must be web, api or streaming", codeInvalidValue, "traffic_profile", "set traffic_profile to web, api or streaming"}},
		{"stream window below range", "", "", func(b map[string]any) { b["stream_window_bytes"] = 4095 }, saveSiteRefusalWant{"stream_window_bytes must be 4096–65536", codeOutOfRange, "stream_window_bytes", "set stream_window_bytes between 4096 and 65536"}},
		{"stream window above range", "", "", func(b map[string]any) { b["stream_window_bytes"] = 65537 }, saveSiteRefusalWant{"stream_window_bytes must be 4096–65536", codeOutOfRange, "stream_window_bytes", "set stream_window_bytes between 4096 and 65536"}},
		{"upstream tls server name with port", "", "", func(b map[string]any) {
			b["upstream_tls"] = upstreamTLSSettings{ServerName: "upstream.example.com:443"}
		}, saveSiteRefusalWant{"upstream TLS server name must be a hostname or IP without a port", codeInvalidValue, "upstream_tls.server_name", "use an upstream TLS server name that is a hostname or IP without a port"}},
		{"upstream tls non certificate trust", "", "", func(b map[string]any) { b["upstream_tls"] = upstreamTLSSettings{TrustedCertsPEM: "not a certificate"} }, saveSiteRefusalWant{"upstream trust accepts PEM certificates only, never private keys", codeInvalidValue, "upstream_tls.trusted_certificates_pem", "provide PEM certificates only, never private keys"}},
		{"block title over limit", "", "", func(b map[string]any) { b["block_title"] = strings.Repeat("t", 81) }, saveSiteRefusalWant{"block_title must be at most 80 bytes", codeTooLarge, "block_title", "shorten block_title to at most 80 bytes"}},
		{"block title control character", "", "", func(b map[string]any) { b["block_title"] = "line\nbreak" }, saveSiteRefusalWant{"block_title must be plain text without control characters", codeInvalidValue, "block_title", "remove control characters from block_title"}},
		{"too many technologies", "", "", func(b map[string]any) { b["technologies"] = manyTech }, saveSiteRefusalWant{"at most 16 technologies", codeTooMany, "technologies", "list at most 16 technologies"}},
		{"empty technology label", "", "", func(b map[string]any) { b["technologies"] = []string{" "} }, saveSiteRefusalWant{"technology labels must be 1-64 bytes", codeInvalidValue, "technologies[0]", "use technology labels of 1-64 bytes"}},
		{"long technology label", "", "", func(b map[string]any) { b["technologies"] = []string{strings.Repeat("a", 65)} }, saveSiteRefusalWant{"technology labels must be 1-64 bytes", codeInvalidValue, "technologies[0]", "use technology labels of 1-64 bytes"}},
		{"duplicate technology label", "", "", func(b map[string]any) { b["technologies"] = []string{"php", " php "} }, saveSiteRefusalWant{"select each technology only once", codeDuplicate, "technologies[1]", "list each technology label once"}},
		{"negative initial policy", "", "", func(b map[string]any) { b["initial_policy_id"] = -1 }, saveSiteRefusalWant{"initial policy is only supported when creating an application", codeInvalidValue, "initial_policy_id", "set initial_policy_id only when creating an application with POST /api/sites"}},
		{"initial policy on update", "PUT", "/api/sites/1", func(b map[string]any) { b["initial_policy_id"] = 5 }, saveSiteRefusalWant{"initial policy is only supported when creating an application", codeInvalidValue, "initial_policy_id", "set initial_policy_id only when creating an application with POST /api/sites"}},
		{"headers hsts range", "", "", func(b map[string]any) { b["headers"] = badHSTS }, saveSiteRefusalWant{"HSTS max age must be 0–63072000 seconds", codeOutOfRange, "headers.hsts.max_age_seconds", "set hsts.max_age_seconds between 0 and 63072000"}},
		{"headers forwarded invalid", "", "", func(b map[string]any) { b["headers"] = badForwarded }, saveSiteRefusalWant{"forwarded_headers must be standard or off", codeInvalidValue, "headers.forwarded_headers", "set forwarded_headers to standard or off"}},
		{"protection mode invalid", "", "", func(b map[string]any) { b["protection"] = badMode }, saveSiteRefusalWant{"mode must be off, observe or block", codeInvalidValue, "protection.mode", "set mode to off, observe or block"}},
		{"protection budget invalid", "", "", func(b map[string]any) { b["protection"] = badBudget }, saveSiteRefusalWant{"provide positive limits and bursts at least as large as the requests per second limit", codeOutOfRange, "protection.requests_per_second", "use 1–100000"}},
		{"protection client header invalid", "", "", func(b map[string]any) { b["protection"] = badHeader }, saveSiteRefusalWant{"client_ip_header must be x-forwarded-for, x-real-ip or cf-connecting-ip", codeInvalidValue, "protection.client_ip_header", "choose one supported client address header, or clear trusted proxies"}},
		{"recovery pending supplied", "", "", func(b map[string]any) { b["recovery_pending"] = true }, saveSiteRefusalWant{"recovery state is read-only; restore the missing dependencies or use the site recovery waiver route", codeConflict, "recovery_pending", "omit recovery fields and restore dependencies or use the site recovery waiver route"}},
		{"recovery dependencies supplied", "", "", func(b map[string]any) { b["recovery_dependencies"] = recoveryDeps }, saveSiteRefusalWant{"recovery state is read-only; restore the missing dependencies or use the site recovery waiver route", codeConflict, "recovery_pending", "omit recovery fields and restore dependencies or use the site recovery waiver route"}},
		{"no hostnames", "", "", func(b map[string]any) { b["hostnames"] = []string{} }, saveSiteRefusalWant{"provide 1–100 hostnames", codeInvalidValue, "hostnames", "provide between 1 and 100 hostnames"}},
		{"too many hostnames", "", "", func(b map[string]any) { b["hostnames"] = manyHosts }, saveSiteRefusalWant{"provide 1–100 hostnames", codeInvalidValue, "hostnames", "provide between 1 and 100 hostnames"}},
		{"hostname bad characters", "", "", func(b map[string]any) { b["hostnames"] = []string{"bad_host.example.com"} }, saveSiteRefusalWant{"invalid DNS hostname; use ASCII/punycode", codeInvalidValue, "hostnames[0]", "invalid DNS hostname; use ASCII/punycode"}},
		{"hostname not qualified", "", "", func(b map[string]any) { b["hostnames"] = []string{"localhost"} }, saveSiteRefusalWant{"use a fully qualified DNS hostname", codeInvalidValue, "hostnames[0]", "use a fully qualified DNS hostname"}},
		{"hostname ip address", "", "", func(b map[string]any) { b["hostnames"] = []string{"127.0.0.1"} }, saveSiteRefusalWant{"use a DNS hostname", codeInvalidValue, "hostnames[0]", "use a DNS hostname"}},
		{"upstream scheme", "", "", func(b map[string]any) { b["upstream"] = "ftp://example.com" }, saveSiteRefusalWant{"upstream must be an http(s) URL without credentials, query or fragment", codeInvalidValue, "upstream", "use an http(s)://host:port URL without credentials, query or fragment"}},
		{"upstream credentials", "", "", func(b map[string]any) { b["upstream"] = "http://user:pass@example.com" }, saveSiteRefusalWant{"upstream must be an http(s) URL without credentials, query or fragment", codeInvalidValue, "upstream", "use an http(s)://host:port URL without credentials, query or fragment"}},
		{"redirect without certificate", "", "", func(b map[string]any) { b["redirect_https"] = true }, saveSiteRefusalWant{"attach a valid certificate before enabling HTTPS redirect", codeMissingField, "certificate_id", "attach a valid certificate or disable redirect_https"}},
		{"update resource id invalid", "PUT", "/api/sites/not-a-number", func(map[string]any) {}, saveSiteRefusalWant{"invalid resource id", codeInvalidValue, "id", "use a positive integer id in the path"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			method := tc.method
			if method == "" {
				method = "POST"
			}
			path := tc.path
			if path == "" {
				path = "/api/sites"
			}
			body := siteSaveBody()
			tc.mutate(body)
			got := refuseSiteSave(t, c, siteSaveRequest{method: method, path: path, body: body, status: 400})
			checkSaveSiteRefusal(t, got, tc.want)
		})
	}
}

func TestSaveSiteBrokenRequestBodies(t *testing.T) {
	t.Parallel()
	_, c := siteSaveFixture(t)
	cases := []struct {
		name        string
		request     rawSiteRequest
		status      int
		message     string
		code        string
		field       string
		hint        string
		messageFrom string
	}{
		{
			name:    "empty body",
			request: rawSiteRequest{"POST", "/api/sites", "application/json", ""},
			status:  400,
			message: "invalid JSON request: request body is empty or truncated",
			code:    codeMissingField, field: "body", hint: "send one JSON object",
		},
		{
			name:    "unknown field",
			request: rawSiteRequest{"POST", "/api/sites", "application/json", `{"name":"x","bogus":1}`},
			status:  400,
			message: `invalid JSON request: unknown field "bogus"`,
			code:    codeUnknownField, field: "bogus", hint: "remove the unknown field",
		},
		{
			name:    "wrong field type",
			request: rawSiteRequest{"POST", "/api/sites", "application/json", `{"initial_policy_id":"five"}`},
			status:  400,
			message: `invalid JSON request: field "initial_policy_id" has the wrong type: expected an integer, got string`,
			code:    codeInvalidType, field: "initial_policy_id", hint: "provide an integer",
		},
		{
			name:    "malformed json",
			request: rawSiteRequest{"POST", "/api/sites", "application/json", `{"name":}`},
			status:  400,
			message: "invalid JSON request: malformed JSON at byte offset ",
			code:    codeMalformedJSON, field: "body", hint: "send one well-formed JSON object",
			messageFrom: "invalid JSON request: malformed JSON at byte offset ",
		},
		{
			name:    "trailing object",
			request: rawSiteRequest{"POST", "/api/sites", "application/json", `{"name":"x"}{"name":"y"}`},
			status:  400,
			message: "provide one JSON object",
			code:    codeInvalidValue, field: "body", hint: "send one JSON object",
		},
		{
			name:    "wrong content type",
			request: rawSiteRequest{"POST", "/api/sites", "text/plain", `{}`},
			status:  415,
			message: "Content-Type must be application/json",
			code:    codeInvalidValue, field: "content_type", hint: "send the request body as application/json",
		},
		{
			name:    "body over size limit",
			request: rawSiteRequest{"POST", "/api/sites", "application/json", `{"name":"` + strings.Repeat("a", 2<<20) + `"}`},
			status:  400,
			message: "invalid JSON request: request body exceeds the size limit",
			code:    codeTooLarge, field: "body", hint: "reduce the request body",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, data := rawSiteSave(t, c, tc.request)
			if status != tc.status {
				t.Fatalf("status = %d, want %d: %s", status, tc.status, data)
			}
			var got saveSiteRefusalBody
			if e := json.Unmarshal(data, &got); e != nil {
				t.Fatalf("refusal response: %v: %s", e, data)
			}
			if tc.messageFrom != "" {
				if !strings.HasPrefix(got.Error, tc.messageFrom) {
					t.Fatalf("error = %q, want prefix %q", got.Error, tc.messageFrom)
				}
				got.Error = tc.message
			}
			checkSaveSiteRefusal(t, got, saveSiteRefusalWant{tc.message, tc.code, tc.field, tc.hint})
		})
	}
}

func TestSaveSiteUpdateKeepsAndReplacesOptionalBlocks(t *testing.T) {
	t.Parallel()
	a, c := siteSaveFixture(t)
	ctx := context.Background()
	protection := defaultProtection()
	protection.Mode = "observe"
	headers := HeaderSettings{ResponseSet: map[string]string{"X-Site-Note": "kept"}}
	body := siteSaveBody()
	body["name"] = "Update app"
	body["hostnames"] = []string{"update.example.com"}
	body["technologies"] = []string{"php", " nodejs "}
	body["upstream_tls"] = upstreamTLSSettings{ServerName: "backend.example.com"}
	body["protection"] = protection
	body["headers"] = headers
	var created struct {
		ID           int64               `json:"id"`
		Technologies []string            `json:"technologies"`
		UpstreamTLS  upstreamTLSSettings `json:"upstream_tls"`
	}
	data := c.call("POST", "/api/sites", body, 200)
	if e := json.Unmarshal(data, &created); e != nil {
		t.Fatalf("create response: %v: %s", e, data)
	}
	if created.ID < 1 || len(created.Technologies) != 2 || created.Technologies[1] != "nodejs" || created.UpstreamTLS.ServerName != "backend.example.com" {
		t.Fatalf("created site = %+v", created)
	}
	resource := fmt.Sprint(created.ID)
	if n := saveSiteAuditCount(t, a, "protection.saved", resource); n != 1 {
		t.Fatalf("protection.saved rows = %d, want 1", n)
	}
	if n := saveSiteAuditCount(t, a, "proxy.headers.saved", resource); n != 1 {
		t.Fatalf("proxy.headers.saved rows = %d, want 1", n)
	}
	if n := saveSiteAuditCount(t, a, "site.saved", resource); n != 1 {
		t.Fatalf("site.saved rows = %d, want 1", n)
	}

	// A PUT that omits technologies and upstream_tls keeps the stored values,
	// and omitting protection and headers leaves their stored rows untouched.
	update := map[string]any{"name": "Update app renamed", "hostnames": []string{"update.example.com"}, "upstream": "http://127.0.0.1:9"}
	var kept struct {
		Name         string              `json:"name"`
		Technologies []string            `json:"technologies"`
		UpstreamTLS  upstreamTLSSettings `json:"upstream_tls"`
	}
	data = c.call("PUT", fmt.Sprintf("/api/sites/%d", created.ID), update, 200)
	if e := json.Unmarshal(data, &kept); e != nil {
		t.Fatalf("update response: %v: %s", e, data)
	}
	if kept.Name != "Update app renamed" || len(kept.Technologies) != 2 || kept.Technologies[0] != "php" || kept.UpstreamTLS.ServerName != "backend.example.com" {
		t.Fatalf("kept site = %+v", kept)
	}
	var storedProtection ProtectionSettings
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT settings FROM protection_settings WHERE site_id=$1", created.ID).Scan(&raw); e != nil {
		t.Fatalf("stored protection: %v", e)
	}
	if e := json.Unmarshal(raw, &storedProtection); e != nil || storedProtection.Mode != "observe" {
		t.Fatalf("stored protection = %+v (%v)", storedProtection, e)
	}
	var storedHeaders HeaderSettings
	if e := a.db.QueryRow(ctx, "SELECT settings FROM proxy_headers WHERE site_id=$1", created.ID).Scan(&raw); e != nil {
		t.Fatalf("stored headers: %v", e)
	}
	if e := json.Unmarshal(raw, &storedHeaders); e != nil || storedHeaders.ResponseSet["X-Site-Note"] != "kept" {
		t.Fatalf("stored headers = %+v (%v)", storedHeaders, e)
	}
	if n := saveSiteAuditCount(t, a, "protection.saved", resource); n != 1 {
		t.Fatalf("protection.saved rows after plain update = %d, want 1", n)
	}
	if n := saveSiteAuditCount(t, a, "proxy.headers.saved", resource); n != 1 {
		t.Fatalf("proxy.headers.saved rows after plain update = %d, want 1", n)
	}
	if n := saveSiteAuditCount(t, a, "site.saved", resource); n != 2 {
		t.Fatalf("site.saved rows after plain update = %d, want 2", n)
	}

	// An explicit empty technologies list clears the stored labels, and an
	// explicit upstream_tls block replaces the stored one.
	replaced := map[string]any{"name": "Update app renamed", "hostnames": []string{"update.example.com"}, "upstream": "http://127.0.0.1:9", "technologies": []string{}, "upstream_tls": upstreamTLSSettings{ServerName: "next.example.com"}}
	data = c.call("PUT", fmt.Sprintf("/api/sites/%d", created.ID), replaced, 200)
	if e := json.Unmarshal(data, &kept); e != nil {
		t.Fatalf("replaced response: %v: %s", e, data)
	}
	if kept.Technologies == nil || len(kept.Technologies) != 0 || kept.UpstreamTLS.ServerName != "next.example.com" {
		t.Fatalf("replaced site = %+v", kept)
	}

	// Explicit protection and headers replace the stored rows and write their
	// own audit entries.
	protection.Mode = "off"
	headers.ResponseSet["X-Site-Note"] = "updated"
	replaced["protection"] = protection
	replaced["headers"] = headers
	c.call("PUT", fmt.Sprintf("/api/sites/%d", created.ID), replaced, 200)
	if e := a.db.QueryRow(ctx, "SELECT settings FROM protection_settings WHERE site_id=$1", created.ID).Scan(&raw); e != nil {
		t.Fatalf("replaced protection: %v", e)
	}
	if e := json.Unmarshal(raw, &storedProtection); e != nil || storedProtection.Mode != "off" {
		t.Fatalf("replaced protection = %+v (%v)", storedProtection, e)
	}
	if e := a.db.QueryRow(ctx, "SELECT settings FROM proxy_headers WHERE site_id=$1", created.ID).Scan(&raw); e != nil {
		t.Fatalf("replaced headers: %v", e)
	}
	if e := json.Unmarshal(raw, &storedHeaders); e != nil || storedHeaders.ResponseSet["X-Site-Note"] != "updated" {
		t.Fatalf("replaced headers = %+v (%v)", storedHeaders, e)
	}
	if n := saveSiteAuditCount(t, a, "protection.saved", resource); n != 2 {
		t.Fatalf("protection.saved rows after replace = %d, want 2", n)
	}
	if n := saveSiteAuditCount(t, a, "proxy.headers.saved", resource); n != 2 {
		t.Fatalf("proxy.headers.saved rows after replace = %d, want 2", n)
	}
}

func TestSaveSiteHeadersIdentityConflictRollsBack(t *testing.T) {
	t.Parallel()
	a, c := siteSaveFixture(t)
	body := siteSaveBody()
	body["name"] = "Identity clash app"
	body["hostnames"] = []string{"identity-clash.example.com"}
	body["headers"] = HeaderSettings{ResponseSet: map[string]string{"X-Aegis-Identity-User": "spoofed"}}
	got := refuseSiteSave(t, c, siteSaveRequest{method: "POST", path: "/api/sites", body: body, status: 400})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{
		message: "a header operation conflicts with an identity header name: headers.response_set received X-Aegis-Identity-User",
		code:    codeConflict,
		field:   "headers.response_set",
		hint:    "remove X-Aegis-Identity-User from headers.response_set or change the application's identity header name",
	})
	var sites, hosts int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM sites WHERE name=$1", "Identity clash app").Scan(&sites); e != nil || sites != 0 {
		t.Fatalf("rolled back sites = %d (%v), want 0", sites, e)
	}
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM site_hosts WHERE hostname=$1", "identity-clash.example.com").Scan(&hosts); e != nil || hosts != 0 {
		t.Fatalf("rolled back site_hosts = %d (%v), want 0", hosts, e)
	}
}

func TestSaveSiteCertificateRefusals(t *testing.T) {
	t.Parallel()
	a, c := siteSaveFixture(t)
	ctx := context.Background()
	now := time.Now()
	chain, key := testCertificate(t, []string{"cert.example.com"}, 801, now.Add(-time.Hour), now.Add(48*time.Hour))
	certID := mustID(t, c.call("POST", "/api/certificates", map[string]string{"name": "Site cert", "chain_pem": chain, "private_key_pem": key}, 200))

	// A valid covering certificate attaches and allows HTTPS redirect.
	body := siteSaveBody()
	body["name"] = "Certificate app"
	body["hostnames"] = []string{"cert.example.com"}
	body["certificate_id"] = certID
	body["redirect_https"] = true
	var created struct {
		CertificateID *int64 `json:"certificate_id"`
		RedirectHTTPS bool   `json:"redirect_https"`
	}
	data := c.call("POST", "/api/sites", body, 200)
	if e := json.Unmarshal(data, &created); e != nil {
		t.Fatalf("certificate response: %v: %s", e, data)
	}
	if created.CertificateID == nil || *created.CertificateID != certID || !created.RedirectHTTPS {
		t.Fatalf("created site = %+v", created)
	}

	// A referenced certificate that does not exist is refused.
	missing := siteSaveBody()
	missing["name"] = "Missing cert app"
	missing["hostnames"] = []string{"missing-cert.example.com"}
	missing["certificate_id"] = int64(999999)
	got := refuseSiteSave(t, c, siteSaveRequest{method: "POST", path: "/api/sites", body: missing, status: 400})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"certificate not found", codeNotFound, "certificate_id", "list certificates and attach an existing certificate id"})

	// Expired, not-yet-valid and unparseable stored chains all hit the
	// currently-valid check.
	expired, _ := testCertificate(t, []string{"cert.example.com"}, 802, now.Add(-2*time.Hour), now.Add(-time.Hour))
	future, _ := testCertificate(t, []string{"cert.example.com"}, 803, now.Add(time.Hour), now.Add(2*time.Hour))
	for n, stored := range []string{expired, future, "not a certificate"} {
		if _, e := a.db.Exec(ctx, "UPDATE certificates SET chain_pem=$2 WHERE id=$1", certID, stored); e != nil {
			t.Fatalf("store chain %d: %v", n, e)
		}
		body = siteSaveBody()
		body["name"] = fmt.Sprintf("Validity app %d", n)
		body["hostnames"] = []string{fmt.Sprintf("validity%d.example.com", n)}
		body["certificate_id"] = certID
		got = refuseSiteSave(t, c, siteSaveRequest{method: "POST", path: "/api/sites", body: body, status: 400})
		checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"attach a currently valid certificate", codeInvalidValue, "certificate_id", "attach a certificate that is currently within its validity period"})
	}
	if _, e := a.db.Exec(ctx, "UPDATE certificates SET chain_pem=$2 WHERE id=$1", certID, chain); e != nil {
		t.Fatalf("restore chain: %v", e)
	}

	// A valid certificate that does not cover one of the hostnames is refused.
	otherChain, otherKey := testCertificate(t, []string{"other.example.com"}, 804, now.Add(-time.Hour), now.Add(48*time.Hour))
	otherID := mustID(t, c.call("POST", "/api/certificates", map[string]string{"name": "Other cert", "chain_pem": otherChain, "private_key_pem": otherKey}, 200))
	uncovered := siteSaveBody()
	uncovered["name"] = "Uncovered app"
	uncovered["hostnames"] = []string{"uncovered.example.com"}
	uncovered["certificate_id"] = otherID
	got = refuseSiteSave(t, c, siteSaveRequest{method: "POST", path: "/api/sites", body: uncovered, status: 400})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"certificate does not cover uncovered.example.com", codeInvalidValue, "certificate_id", "choose a certificate whose DNS names cover every hostname, or update hostnames"})
}

func TestSaveSiteHostnameAndAccessChecks(t *testing.T) {
	t.Parallel()
	a, c := siteSaveFixture(t)
	ctx := context.Background()
	first := siteSaveBody()
	first["name"] = "First app"
	first["hostnames"] = []string{"shared.example.com"}
	firstID := mustID(t, c.call("POST", "/api/sites", first, 200))

	// The same hostname on another application is refused.
	conflict := siteSaveBody()
	conflict["name"] = "Second app"
	conflict["hostnames"] = []string{"shared.example.com"}
	got := refuseSiteSave(t, c, siteSaveRequest{method: "POST", path: "/api/sites", body: conflict, status: 409})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"hostname is already assigned to another site", codeConflict, "hostnames", "remove the hostname from the other application first"})
	if got.Received != "shared.example.com" {
		t.Fatalf("conflict received = %#v, want shared.example.com", got.Received)
	}
	second := siteSaveBody()
	second["name"] = "Second app"
	second["hostnames"] = []string{"second.example.com"}
	secondID := mustID(t, c.call("POST", "/api/sites", second, 200))
	takeover := map[string]any{"name": "Second app", "hostnames": []string{"shared.example.com"}, "upstream": "http://127.0.0.1:9"}
	got = refuseSiteSave(t, c, siteSaveRequest{method: "PUT", path: fmt.Sprintf("/api/sites/%d", secondID), body: takeover, status: 409})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"hostname is already assigned to another site", codeConflict, "hostnames", "remove the hostname from the other application first"})

	// Re-saving an application with its own hostname is allowed.
	own := map[string]any{"name": "First app", "hostnames": []string{"shared.example.com"}, "upstream": "http://127.0.0.1:9"}
	c.call("PUT", fmt.Sprintf("/api/sites/%d", firstID), own, 200)

	// An enabled access gate pins the public hostname. Removing it, or storing
	// an unparseable public origin, is refused with the same message.
	access := siteSaveBody()
	access["name"] = "Access app"
	access["hostnames"] = []string{"access.example.com"}
	accessID := mustID(t, c.call("POST", "/api/sites", access, 200))
	providerID := mustID(t, c.call("POST", "/api/identity-providers", map[string]any{
		"name": "Site login", "type": "oidc", "enabled": true, "revision": 0,
		"oidc": map[string]any{"issuer": "https://idp.example.com", "client_id": "aegis-app", "scopes": []string{"openid", "profile"}, "groups_claim": "groups"},
	}, 200))
	c.call("PUT", fmt.Sprintf("/api/application-access/%d", accessID), map[string]any{
		"revision": 0, "enabled": true, "provider_id": providerID, "public_origin": "https://access.example.com",
		"allowed_groups": []string{"ops"}, "allow_any_authenticated": false, "session_minutes": 30,
	}, 200)
	keepHost := map[string]any{"name": "Access app renamed", "hostnames": []string{"access.example.com"}, "upstream": "http://127.0.0.1:9"}
	c.call("PUT", fmt.Sprintf("/api/sites/%d", accessID), keepHost, 200)
	removeHost := map[string]any{"name": "Access app renamed", "hostnames": []string{"moved.example.com"}, "upstream": "http://127.0.0.1:9"}
	got = refuseSiteSave(t, c, siteSaveRequest{method: "PUT", path: fmt.Sprintf("/api/sites/%d", accessID), body: removeHost, status: 400})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"update application access before removing its public hostname", codeConflict, "hostnames", "update application access to a new public_origin or keep the current hostname"})
	var storedHosts []string
	if e := a.db.QueryRow(ctx, "SELECT hostnames FROM sites WHERE id=$1", accessID).Scan(&storedHosts); e != nil || len(storedHosts) != 1 || storedHosts[0] != "access.example.com" {
		t.Fatalf("hostnames after refused removal = %q (%v)", storedHosts, e)
	}
	if _, e := a.db.Exec(ctx, "UPDATE application_access SET settings=jsonb_set(settings,'{public_origin}',to_jsonb('://bad'::text)) WHERE site_id=$1", accessID); e != nil {
		t.Fatalf("store bad public origin: %v", e)
	}
	got = refuseSiteSave(t, c, siteSaveRequest{method: "PUT", path: fmt.Sprintf("/api/sites/%d", accessID), body: removeHost, status: 400})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"update application access before removing its public hostname", codeConflict, "hostnames", "update application access to a new public_origin or keep the current hostname"})

	// Without an enabled access gate the hostname can be replaced.
	unlocked := siteSaveBody()
	unlocked["name"] = "Unlocked app"
	unlocked["hostnames"] = []string{"unlocked.example.com"}
	unlockedID := mustID(t, c.call("POST", "/api/sites", unlocked, 200))
	moved := map[string]any{"name": "Unlocked app", "hostnames": []string{"unlocked-new.example.com"}, "upstream": "http://127.0.0.1:9"}
	c.call("PUT", fmt.Sprintf("/api/sites/%d", unlockedID), moved, 200)
	if e := a.db.QueryRow(ctx, "SELECT hostnames FROM sites WHERE id=$1", unlockedID).Scan(&storedHosts); e != nil || len(storedHosts) != 1 || storedHosts[0] != "unlocked-new.example.com" {
		t.Fatalf("unlocked hostnames = %q (%v)", storedHosts, e)
	}
}

func TestSaveSiteRecoveryPendingEnableRefusal(t *testing.T) {
	t.Parallel()
	a, c := siteSaveFixture(t)
	ctx := context.Background()
	body := siteSaveBody()
	body["name"] = "Pending app"
	body["hostnames"] = []string{"pending.example.com"}
	id := mustID(t, c.call("POST", "/api/sites", body, 200))
	deps := `[{"kind":"certificate_key","detail":"certificate key missing","action":"attach a keyed certificate"}]`
	if _, e := a.db.Exec(ctx, "UPDATE sites SET recovery_pending=true, recovery_dependencies=$2::jsonb WHERE id=$1", id, deps); e != nil {
		t.Fatalf("seed recovery state: %v", e)
	}
	enable := map[string]any{"name": "Pending app", "hostnames": []string{"pending.example.com"}, "upstream": "http://127.0.0.1:9", "enabled": true}
	got := refuseSiteSave(t, c, siteSaveRequest{method: "PUT", path: fmt.Sprintf("/api/sites/%d", id), body: enable, status: 409})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"application is recovery pending: missing certificate private key; restore each missing dependency or waive it before enabling", codeConflict, "enabled", "restore each missing dependency or waive it before enabling the application"})
	var enabled, pending bool
	if e := a.db.QueryRow(ctx, "SELECT enabled,recovery_pending FROM sites WHERE id=$1", id).Scan(&enabled, &pending); e != nil || enabled || !pending {
		t.Fatalf("state after refused enable = enabled %v pending %v (%v)", enabled, pending, e)
	}
	// A save that keeps the application disabled is accepted and leaves the
	// recovery state pending.
	keepDisabled := map[string]any{"name": "Pending app renamed", "hostnames": []string{"pending.example.com"}, "upstream": "http://127.0.0.1:9", "enabled": false}
	c.call("PUT", fmt.Sprintf("/api/sites/%d", id), keepDisabled, 200)
	if e := a.db.QueryRow(ctx, "SELECT enabled,recovery_pending FROM sites WHERE id=$1", id).Scan(&enabled, &pending); e != nil || enabled || !pending {
		t.Fatalf("state after disabled save = enabled %v pending %v (%v)", enabled, pending, e)
	}
}

func TestSaveSiteNotFoundAndInitialPolicyRefusals(t *testing.T) {
	t.Parallel()
	a, c := siteSaveFixture(t)
	ctx := context.Background()
	// An update of a missing site fails on the first stored-field read.
	put := map[string]any{"name": "Missing app", "hostnames": []string{"missing.example.com"}, "upstream": "http://127.0.0.1:9"}
	got := refuseSiteSave(t, c, siteSaveRequest{method: "PUT", path: "/api/sites/999999", body: put, status: 404})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"site not found", codeNotFound, "id", "list applications to find a current application id"})
	// With upstream_tls supplied, the stored technologies read reports the
	// same missing site.
	put["upstream_tls"] = upstreamTLSSettings{ServerName: "backend.example.com"}
	got = refuseSiteSave(t, c, siteSaveRequest{method: "PUT", path: "/api/sites/999999", body: put, status: 404})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"site not found", codeNotFound, "id", "list applications to find a current application id"})
	// With both stored fields supplied, the access read reports the missing
	// application.
	put["technologies"] = []string{}
	got = refuseSiteSave(t, c, siteSaveRequest{method: "PUT", path: "/api/sites/999999", body: put, status: 404})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"application not found", codeNotFound, "id", "list applications to find a current application id"})

	// An initial policy id that no longer exists is refused after the site
	// insert, and the transaction rolls the site back.
	missingPolicy := siteSaveBody()
	missingPolicy["name"] = "Missing policy app"
	missingPolicy["hostnames"] = []string{"missing-policy.example.com"}
	missingPolicy["initial_policy_id"] = 999999
	got = refuseSiteSave(t, c, siteSaveRequest{method: "POST", path: "/api/sites", body: missingPolicy, status: 400})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"selected initial policy no longer exists", codeNotFound, "initial_policy_id", "list policies and choose a current policy id"})
	var sites int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM sites WHERE name=$1", "Missing policy app").Scan(&sites); e != nil || sites != 0 {
		t.Fatalf("rolled back missing-policy sites = %d (%v), want 0", sites, e)
	}

	// Without the baseline Observe policy, a create that omits
	// initial_policy_id is refused, while an explicit 0 still saves.
	if _, e := a.db.Exec(ctx, "DELETE FROM built_in_policies"); e != nil {
		t.Fatalf("remove baseline markers: %v", e)
	}
	noDefault := map[string]any{"name": "No baseline app", "hostnames": []string{"no-baseline.example.com"}, "upstream": "http://127.0.0.1:9"}
	got = refuseSiteSave(t, c, siteSaveRequest{method: "POST", path: "/api/sites", body: noDefault, status: 409})
	checkSaveSiteRefusal(t, got, saveSiteRefusalWant{"the baseline Observe policy is unavailable; choose an initial policy or create the application without a policy", codeConflict, "initial_policy_id", "choose an existing initial_policy_id or send 0 to create the application without a policy"})
	explicitZero := siteSaveBody()
	explicitZero["name"] = "No baseline app"
	explicitZero["hostnames"] = []string{"no-baseline.example.com"}
	c.call("POST", "/api/sites", explicitZero, 200)
}
