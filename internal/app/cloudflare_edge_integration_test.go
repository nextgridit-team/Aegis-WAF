package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	cloudflareTestToken  = "cf_test_token_abcdefghijklmnopqrstuvwxyz0123456789"
	cloudflareTestToken2 = "cf_test_token_abcdefghijklmnopqrstuvwxyz012345678B"
)

type mockCloudflareList struct {
	ID          string
	Name        string
	Description string
	Kind        string
	Items       map[string]string
}

type mockCloudflareRuleState struct {
	ID          string
	Ref         string
	Description string
	Expression  string
	Action      string
	Enabled     bool
}

type mockCloudflareZoneRuleset struct {
	ID    string
	Rules []mockCloudflareRuleState
}

type cloudflareMock struct {
	t           *testing.T
	server      *httptest.Server
	mu          sync.Mutex
	requests    []string
	tokenStatus string
	accountSt   string
	expiresOn   *time.Time
	zones       []cloudflareZone
	records     map[string][]cloudflareDNSRecord
	deny        map[string]bool
	rateLimit   bool
	unreachable bool
	lastAuth    string
	lists       map[string]*mockCloudflareList
	zoneRules   map[string]*mockCloudflareZoneRuleset
	nextID      int
	listCreates int
	listDeletes int
	ruleCreates int
	ruleUpdates int
	ruleDeletes int
	itemAdds    int
	itemDeletes int
	writeStatus int
	security    map[string]string
	levelWrites int
}

func newCloudflareMock(t *testing.T) *cloudflareMock {
	t.Helper()
	zoneID := "zone0000000000000000000000000001"
	m := &cloudflareMock{
		t:           t,
		tokenStatus: "active",
		accountSt:   "active",
		zones: []cloudflareZone{{
			ID: zoneID, Name: "example.com", Status: "active",
			AccountID: "acct0000000000000000000000000001", AccountName: "Example account",
		}},
		records: map[string][]cloudflareDNSRecord{
			zoneID + "/portal.example.com": {{Proxied: true}},
			zoneID + "/direct.example.com": {{Proxied: false}},
			zoneID + "/second.example.com": {{Proxied: true}},
		},
		deny:      map[string]bool{},
		lists:     map[string]*mockCloudflareList{},
		zoneRules: map[string]*mockCloudflareZoneRuleset{},
		security:  map[string]string{zoneID: "medium"},
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.serve))
	t.Cleanup(m.server.Close)
	return m
}

func (m *cloudflareMock) setDeny(key string, value bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deny[key] = value
}

func (m *cloudflareMock) setTokenStatus(status string, expires *time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokenStatus = status
	m.expiresOn = expires
}

func (m *cloudflareMock) setZones(zones []cloudflareZone) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.zones = zones
}

func (m *cloudflareMock) setRateLimit(value bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rateLimit = value
}

func (m *cloudflareMock) setUnreachable(value bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unreachable = value
}

func (m *cloudflareMock) nextCloudflareID(prefix string) string {
	m.nextID++
	return fmt.Sprintf("%s%028d", prefix, m.nextID)
}

func (m *cloudflareMock) addOwnerList(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.nextCloudflareID("ownerlist")
	m.lists[id] = &mockCloudflareList{ID: id, Name: name, Description: "Owner list", Kind: "ip", Items: map[string]string{}}
}

func (m *cloudflareMock) addRecord(zoneID, hostname string, proxied bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[zoneID+"/"+hostname] = []cloudflareDNSRecord{{Proxied: proxied}}
}

func (m *cloudflareMock) listSnapshot() []mockCloudflareList {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []mockCloudflareList{}
	for _, list := range m.lists {
		copied := mockCloudflareList{ID: list.ID, Name: list.Name, Description: list.Description, Kind: list.Kind, Items: map[string]string{}}
		for id, ip := range list.Items {
			copied.Items[id] = ip
		}
		out = append(out, copied)
	}
	return out
}

func (m *cloudflareMock) zoneRuleset(zoneID string) (mockCloudflareZoneRuleset, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ruleset, ok := m.zoneRules[zoneID]
	if !ok {
		return mockCloudflareZoneRuleset{}, false
	}
	return mockCloudflareZoneRuleset{ID: ruleset.ID, Rules: append([]mockCloudflareRuleState(nil), ruleset.Rules...)}, true
}

func (m *cloudflareMock) corruptList() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, list := range m.lists {
		list.Items[m.nextCloudflareID("extra")] = "203.0.113.99"
	}
}

func (m *cloudflareMock) addOwnerRule(zoneID string) {
	m.addRule(zoneID, "owner_rule", "Owner rule")
}

func (m *cloudflareMock) addRule(zoneID, ref, description string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ruleset, ok := m.zoneRules[zoneID]
	if !ok {
		ruleset = &mockCloudflareZoneRuleset{ID: m.nextCloudflareID("ruleset")}
		m.zoneRules[zoneID] = ruleset
	}
	ruleset.Rules = append(ruleset.Rules, mockCloudflareRuleState{ID: m.nextCloudflareID("rule"), Ref: ref, Description: description, Expression: "true", Action: "block", Enabled: true})
}

func (m *cloudflareMock) corruptRule(zoneID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ruleset, ok := m.zoneRules[zoneID]; ok && len(ruleset.Rules) > 0 {
		ruleset.Rules[0].Expression = "true"
	}
}

func (m *cloudflareMock) setWriteStatus(status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeStatus = status
}

func (m *cloudflareMock) securityLevel(zoneID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if level := m.security[zoneID]; level != "" {
		return level
	}
	return "medium"
}

func (m *cloudflareMock) setSecurityLevel(level string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.security[cloudflareBlocklistTestZone] = level
}

func (m *cloudflareMock) securityWrites() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.levelWrites
}

func (m *cloudflareMock) counts() (int, int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listCreates, m.ruleCreates, m.ruleUpdates
}

func (m *cloudflareMock) assertReadOnly(t *testing.T) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, request := range m.requests {
		if !strings.HasPrefix(request, "GET /") {
			t.Errorf("Cloudflare received a non-read request: %s", request)
		}
	}
}

func (m *cloudflareMock) requestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

func (m *cloudflareMock) write(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if e := json.NewEncoder(w).Encode(payload); e != nil {
		m.t.Errorf("write mock Cloudflare response: %v", e)
	}
}

func (m *cloudflareMock) envelope(result any) map[string]any {
	return map[string]any{"success": true, "result": result, "errors": []any{}, "messages": []any{}, "result_info": map[string]int{"page": 1, "total_pages": 1}}
}

func (m *cloudflareMock) denied() map[string]any {
	return map[string]any{"success": false, "result": nil, "errors": []map[string]any{{"code": 9109, "message": "Unauthorized to access requested resource"}}, "messages": []any{}}
}

func (m *cloudflareMock) tokenResult(status string, expires *time.Time) map[string]any {
	result := map[string]any{"id": "token0000000000000000000000000000001", "status": status}
	if expires != nil {
		result["expires_on"] = expires.UTC().Format(time.RFC3339)
	}
	return result
}

func (m *cloudflareMock) serve(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.requests = append(m.requests, r.Method+" "+r.URL.Path)
	m.lastAuth = r.Header.Get("Authorization")
	rateLimit := m.rateLimit
	unreachable := m.unreachable
	tokenStatus := m.tokenStatus
	accountSt := m.accountSt
	expires := m.expiresOn
	zones := append([]cloudflareZone(nil), m.zones...)
	deny := map[string]bool{}
	for key, value := range m.deny {
		deny[key] = value
	}
	m.mu.Unlock()
	if unreachable {
		panic(http.ErrAbortHandler)
	}
	if rateLimit {
		m.write(w, http.StatusTooManyRequests, map[string]any{"success": false, "errors": []map[string]any{{"code": 10000, "message": "rate limited"}}})
		return
	}
	if tokenStatus == "invalid" {
		m.write(w, http.StatusUnauthorized, map[string]any{"success": false, "errors": []map[string]any{{"code": 1000, "message": "Invalid API Token"}}})
		return
	}
	if r.Method != http.MethodGet {
		m.serveWrite(w, r, deny)
		return
	}
	path := r.URL.Path
	switch {
	case path == "/user/tokens/verify":
		m.write(w, http.StatusOK, m.envelope(m.tokenResult(tokenStatus, expires)))
	case strings.HasSuffix(path, "/tokens/verify") && strings.HasPrefix(path, "/accounts/"):
		m.write(w, http.StatusOK, m.envelope(m.tokenResult(accountSt, expires)))
	case path == "/zones":
		if deny["zones"] {
			m.write(w, http.StatusForbidden, m.denied())
			return
		}
		list := make([]map[string]any, 0, len(zones))
		for _, zone := range zones {
			list = append(list, map[string]any{
				"id": zone.ID, "name": zone.Name, "status": zone.Status,
				"account": map[string]any{"id": zone.AccountID, "name": zone.AccountName},
			})
		}
		m.write(w, http.StatusOK, m.envelope(list))
	case strings.HasPrefix(path, "/accounts/") && strings.HasSuffix(path, "/rules/lists"):
		if deny["lists"] {
			m.write(w, http.StatusForbidden, m.denied())
			return
		}
		m.write(w, http.StatusOK, m.envelope(m.listPayload()))
	case strings.HasPrefix(path, "/accounts/") && strings.Contains(path, "/rules/lists/") && strings.HasSuffix(path, "/items"):
		if deny["lists"] {
			m.write(w, http.StatusForbidden, m.denied())
			return
		}
		parts := strings.Split(strings.Trim(path, "/"), "/")
		list, ok := m.getList(parts[4])
		if !ok {
			m.write(w, http.StatusNotFound, m.denied())
			return
		}
		m.write(w, http.StatusOK, m.envelope(m.itemsPayload(list)))
	case strings.HasPrefix(path, "/zones/") && strings.Contains(path, "/rulesets/phases/http_request_firewall_custom/entrypoint"):
		if deny["waf"] {
			m.write(w, http.StatusForbidden, m.denied())
			return
		}
		zoneID := strings.Split(strings.TrimPrefix(path, "/zones/"), "/")[0]
		ruleset, ok := m.zoneRuleset(zoneID)
		if !ok {
			m.write(w, http.StatusNotFound, map[string]any{"success": false, "errors": []map[string]any{{"code": 10003, "message": "not found"}}})
			return
		}
		m.write(w, http.StatusOK, m.envelope(m.rulesetPayload(ruleset)))
	case strings.HasPrefix(path, "/zones/") && strings.HasSuffix(path, "/settings/security_level"):
		if deny["zone_settings"] {
			m.write(w, http.StatusForbidden, m.denied())
			return
		}
		zoneID := strings.Split(strings.TrimPrefix(path, "/zones/"), "/")[0]
		m.write(w, http.StatusOK, m.envelope(map[string]any{"id": "security_level", "value": m.securityLevel(zoneID)}))
	case strings.HasPrefix(path, "/zones/") && strings.HasSuffix(path, "/dns_records"):
		if deny["dns"] {
			m.write(w, http.StatusForbidden, m.denied())
			return
		}
		zoneID := strings.TrimPrefix(path, "/zones/")
		zoneID = strings.Split(zoneID, "/")[0]
		list := []map[string]any{}
		for _, record := range m.records[zoneID+"/"+r.URL.Query().Get("name")] {
			list = append(list, map[string]any{"proxied": record.Proxied})
		}
		m.write(w, http.StatusOK, m.envelope(list))
	default:
		m.write(w, http.StatusNotFound, map[string]any{"success": false, "errors": []map[string]any{{"code": 7003, "message": "no route"}}})
	}
}

func (m *cloudflareMock) listPayload() []map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []map[string]any{}
	for _, list := range m.lists {
		out = append(out, map[string]any{"id": list.ID, "name": list.Name, "description": list.Description, "kind": list.Kind, "num_items": len(list.Items)})
	}
	return out
}

func (m *cloudflareMock) getList(listID string) (mockCloudflareList, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list, ok := m.lists[listID]
	if !ok || list == nil {
		return mockCloudflareList{}, false
	}
	items := map[string]string{}
	for id, ip := range list.Items {
		items[id] = ip
	}
	return mockCloudflareList{ID: list.ID, Name: list.Name, Description: list.Description, Kind: list.Kind, Items: items}, true
}

func (m *cloudflareMock) itemsPayload(list mockCloudflareList) []map[string]any {
	out := []map[string]any{}
	for id, ip := range list.Items {
		out = append(out, map[string]any{"id": id, "ip": ip})
	}
	return out
}

func (m *cloudflareMock) rulesetPayload(ruleset mockCloudflareZoneRuleset) map[string]any {
	rules := []map[string]any{}
	for _, rule := range ruleset.Rules {
		rules = append(rules, map[string]any{"id": rule.ID, "ref": rule.Ref, "description": rule.Description, "expression": rule.Expression, "action": rule.Action, "enabled": rule.Enabled})
	}
	return map[string]any{"id": ruleset.ID, "rules": rules}
}

type cloudflareFixture struct {
	a      *App
	cfg    Config
	api    testAPI
	mock   *cloudflareMock
	portal int64
	direct int64
	second int64
}

func newCloudflareFixture(t *testing.T) cloudflareFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	mock := newCloudflareMock(t)
	a.cloudflareAPIBase = mock.server.URL
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar, Timeout: 30 * time.Second}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "cloudflare edge test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "cloudflare edge test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	create := func(name, host string) int64 {
		return mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": name, "hostnames": []string{host}, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false}, 200))
	}
	return cloudflareFixture{
		a: a, cfg: cfg, api: api, mock: mock,
		portal: create("Portal", "portal.example.com"),
		direct: create("Direct", "direct.example.com"),
		second: create("Second", "second.example.com"),
	}
}

func decodeCloudflareView(t *testing.T, data []byte) cloudflareConnectionView {
	t.Helper()
	var view cloudflareConnectionView
	if e := json.Unmarshal(data, &view); e != nil {
		t.Fatal(e)
	}
	return view
}

func decodeCloudflareReport(t *testing.T, data []byte) cloudflareTestReport {
	t.Helper()
	var report cloudflareTestReport
	if e := json.Unmarshal(data, &report); e != nil {
		t.Fatal(e)
	}
	return report
}

func cloudflareStoredToken(t *testing.T, a *App) string {
	t.Helper()
	var cipher []byte
	var keyID string
	if e := a.db.QueryRow(context.Background(), "SELECT token_cipher,key_id FROM cloudflare_connections WHERE id").Scan(&cipher, &keyID); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(cipher, []byte(cloudflareTestToken)) || bytes.Contains(cipher, []byte(cloudflareTestToken2)) {
		t.Fatal("stored ciphertext contains the plain token")
	}
	plain, e := open(a.cfg.Key, keyID+cloudflareSealContext, cipher)
	if e != nil {
		t.Fatal(e)
	}
	return string(plain)
}

func TestCloudflareEdgeConnectionEncryptsTokenAndDisconnectCleansUp(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	view := decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if view.Configured || view.Revision != 0 || len(view.ApplicationIDs) != 0 {
		t.Fatalf("initial view = %+v", view)
	}
	f.api.call("POST", "/api/dns/credentials", map[string]string{"name": "Certificate token", "api_token": cloudflareTestToken2}, 200)
	f.api.call("POST", "/api/cloudflare/test", map[string]string{}, 400)
	f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": "Bearer " + cloudflareTestToken, "application_ids": []int64{}, "revision": 0}, 400)
	data := f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken, "application_ids": []int64{f.portal, f.second}, "revision": 0}, 200)
	if bytes.Contains(data, []byte(cloudflareTestToken)) {
		t.Fatal("save response returned the token")
	}
	view = decodeCloudflareView(t, data)
	if !view.Configured || view.Revision != 1 || view.AccountID != "acct0000000000000000000000000001" || view.AccountName != "Example account" || view.TokenStatus != "active" {
		t.Fatalf("saved view = %+v", view)
	}
	if len(view.ApplicationIDs) != 2 || len(view.Applications) != 2 || !view.Applications[0].Proxied || view.Applications[0].ZoneName != "example.com" {
		t.Fatalf("saved applications = %+v", view.Applications)
	}
	if token := cloudflareStoredToken(t, f.a); token != cloudflareTestToken {
		t.Fatalf("stored token = %q, want the submitted token", token)
	}
	var rowCount int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_applications").Scan(&rowCount); e != nil || rowCount != 2 {
		t.Fatalf("stored selection count = %d, err=%v", rowCount, e)
	}
	report := decodeCloudflareReport(t, f.api.call("POST", "/api/cloudflare/test", map[string]string{}, 200))
	if !report.OK || report.TokenStatus != "active" || report.Account == nil || report.Account.ID != view.AccountID {
		t.Fatalf("stored-token report = %+v", report)
	}
	for _, permission := range report.Permissions {
		if permission.Status != "ok" {
			t.Fatalf("permission %s = %q", permission.Key, permission.Status)
		}
	}
	if portal := cloudflareApplicationByID(t, report, f.portal); !portal.Proxied || !portal.Selected {
		t.Fatalf("portal report = %+v", portal)
	}
	if direct := cloudflareApplicationByID(t, report, f.direct); direct.Proxied || direct.Status != "not_proxied" {
		t.Fatalf("direct report = %+v", direct)
	}
	f.mock.assertReadOnly(t)
	var auditCount int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='cloudflare.connection.saved' AND resource='cloudflare'").Scan(&auditCount); e != nil || auditCount != 1 {
		t.Fatalf("saved audit count = %d, err=%v", auditCount, e)
	}
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='cloudflare.connection.tested' AND resource='cloudflare'").Scan(&auditCount); e != nil || auditCount != 1 {
		t.Fatalf("tested audit count = %d, err=%v", auditCount, e)
	}
	requestsBeforeDisconnect := f.mock.requestCount()
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": 1}, 200)
	if f.mock.requestCount() != requestsBeforeDisconnect {
		t.Fatal("disconnect made a Cloudflare request")
	}
	view = decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if view.Configured || view.Revision != 0 || len(view.ApplicationIDs) != 0 || len(view.Applications) != 0 {
		t.Fatalf("disconnected view = %+v", view)
	}
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_connections").Scan(&rowCount); e != nil || rowCount != 0 {
		t.Fatalf("connection rows after disconnect = %d, err=%v", rowCount, e)
	}
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_applications").Scan(&rowCount); e != nil || rowCount != 0 {
		t.Fatalf("application rows after disconnect = %d, err=%v", rowCount, e)
	}
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='cloudflare.connection.removed'").Scan(&auditCount); e != nil || auditCount != 1 {
		t.Fatalf("removed audit count = %d, err=%v", auditCount, e)
	}
	f.mock.assertReadOnly(t)
	if !strings.Contains(string(f.api.call("GET", "/api/audit?action=cloudflare.connection.saved", nil, 200)), "resource") {
		t.Fatal("audit listing lacks saved cloudflare connection")
	}
}

func TestCloudflareEdgeValidationAndFailureReports(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken, "application_ids": []int64{f.direct}, "revision": 0}, 400)
	data := f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken, "application_ids": []int64{999999}, "revision": 0}, 400)
	if !strings.Contains(string(data), "does not exist") {
		t.Fatalf("unknown application refusal = %s", data)
	}
	f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken, "application_ids": []int64{f.portal, f.portal}, "revision": 0}, 400)
	data = f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken, "application_ids": []int64{f.direct}, "revision": 0}, 400)
	if !strings.Contains(string(data), "not proxied by Cloudflare") {
		t.Fatalf("unproxied refusal = %s", data)
	}
	view := decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if view.Configured {
		t.Fatal("a refused save created a connection")
	}
	permissions := []struct {
		deny string
		name string
	}{
		{"zones", "Zone → Zone → Read"},
		{"dns", "Zone → DNS → Read"},
		{"waf", "Zone → Zone WAF → Edit"},
		{"lists", "Account → Account Filter Lists → Edit"},
	}
	for _, tc := range permissions {
		f.mock.setDeny(tc.deny, true)
		report := decodeCloudflareReport(t, f.api.call("POST", "/api/cloudflare/test", map[string]string{"api_token": cloudflareTestToken}, 200))
		if report.OK || cloudflarePermissionStatusByName(t, report, tc.name) != "missing" {
			t.Fatalf("denied %s report = %+v", tc.deny, report)
		}
		if !strings.Contains(strings.Join(report.Problems, " "), tc.name) {
			t.Fatalf("denied %s problems = %v", tc.deny, report.Problems)
		}
		f.mock.setDeny(tc.deny, false)
	}
	expired := time.Now().Add(-24 * time.Hour)
	f.mock.setTokenStatus("expired", &expired)
	report := decodeCloudflareReport(t, f.api.call("POST", "/api/cloudflare/test", map[string]string{"api_token": cloudflareTestToken}, 200))
	if report.OK || report.TokenStatus != "expired" || !strings.Contains(strings.Join(report.Problems, " "), "expired") {
		t.Fatalf("expired report = %+v", report)
	}
	data = f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken, "application_ids": []int64{}, "revision": 0}, 400)
	if !strings.Contains(string(data), "expired") {
		t.Fatalf("expired refusal = %s", data)
	}
	f.mock.setTokenStatus("invalid", nil)
	report = decodeCloudflareReport(t, f.api.call("POST", "/api/cloudflare/test", map[string]string{"api_token": cloudflareTestToken}, 200))
	if report.OK || report.TokenStatus != "invalid" || !strings.Contains(strings.Join(report.Problems, " "), "rejected") {
		t.Fatalf("invalid report = %+v", report)
	}
	f.mock.setTokenStatus("active", nil)
	f.mock.setRateLimit(true)
	data = f.api.call("POST", "/api/cloudflare/test", map[string]string{"api_token": cloudflareTestToken}, 502)
	if !strings.Contains(string(data), "rate-limited") {
		t.Fatalf("rate-limit response = %s", data)
	}
	f.mock.setRateLimit(false)
	f.mock.setUnreachable(true)
	data = f.api.call("POST", "/api/cloudflare/test", map[string]string{"api_token": cloudflareTestToken}, 502)
	f.mock.setUnreachable(false)
	if !strings.Contains(string(data), "Could not reach the Cloudflare API") {
		t.Fatalf("outage response = %s", data)
	}
	zones := []cloudflareZone{
		{ID: "zone0000000000000000000000000001", Name: "example.com", Status: "active", AccountID: "acct0000000000000000000000000001", AccountName: "Example account"},
		{ID: "zone0000000000000000000000000002", Name: "other.test", Status: "active", AccountID: "acct0000000000000000000000000002", AccountName: "Other account"},
	}
	f.mock.setZones(zones)
	report = decodeCloudflareReport(t, f.api.call("POST", "/api/cloudflare/test", map[string]string{"api_token": cloudflareTestToken}, 200))
	if report.OK || !strings.Contains(strings.Join(report.Problems, " "), "more than one Cloudflare account") {
		t.Fatalf("multi-account report = %+v", report)
	}
	f.mock.setZones(nil)
	report = decodeCloudflareReport(t, f.api.call("POST", "/api/cloudflare/test", map[string]string{"api_token": cloudflareTestToken}, 200))
	if report.OK || !strings.Contains(strings.Join(report.Problems, " "), "No Cloudflare zones") {
		t.Fatalf("no-zone report = %+v", report)
	}
	view = decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if view.Configured {
		t.Fatal("failed checks created a connection")
	}
	f.mock.assertReadOnly(t)
}

func TestCloudflareEdgeTokenRotationRevisionAndDisconnect(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken, "application_ids": []int64{f.portal}, "revision": 0}, 200)
	if token := cloudflareStoredToken(t, f.a); token != cloudflareTestToken {
		t.Fatalf("initial stored token mismatch")
	}
	view := decodeCloudflareView(t, f.api.call("PUT", "/api/cloudflare", map[string]any{"application_ids": []int64{f.portal, f.second}, "revision": 1}, 200))
	if view.Revision != 2 || len(view.ApplicationIDs) != 2 {
		t.Fatalf("selection update = %+v", view)
	}
	if token := cloudflareStoredToken(t, f.a); token != cloudflareTestToken {
		t.Fatal("omitted token did not keep the stored token")
	}
	f.api.call("PUT", "/api/cloudflare", map[string]any{"application_ids": []int64{f.portal}, "revision": 1}, 409)
	f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": "short", "application_ids": []int64{f.portal}, "revision": 2}, 400)
	view = decodeCloudflareView(t, f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken2, "application_ids": []int64{f.second}, "revision": 2}, 200))
	if view.Revision != 3 || len(view.ApplicationIDs) != 1 || view.ApplicationIDs[0] != f.second {
		t.Fatalf("rotated view = %+v", view)
	}
	if token := cloudflareStoredToken(t, f.a); token != cloudflareTestToken2 {
		t.Fatal("token rotation did not replace the stored token")
	}
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": 2}, 409)
	view = decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if !view.Configured || view.Revision != 3 {
		t.Fatalf("view after stale delete = %+v", view)
	}
	requestsBeforeDisconnect := f.mock.requestCount()
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": 3}, 200)
	if f.mock.requestCount() != requestsBeforeDisconnect {
		t.Fatal("disconnect made a Cloudflare request")
	}
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": 3}, 409)
	view = decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if view.Configured {
		t.Fatal("disconnect left the connection configured")
	}
	f.mock.assertReadOnly(t)
}

type mockCloudflareRuleBody struct {
	Ref         string                   `json:"ref"`
	Description string                   `json:"description"`
	Expression  string                   `json:"expression"`
	Action      string                   `json:"action"`
	Enabled     bool                     `json:"enabled"`
	Rules       []mockCloudflareRuleBody `json:"rules"`
}

func (m *cloudflareMock) serveWrite(w http.ResponseWriter, r *http.Request, deny map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeStatus != 0 {
		m.write(w, m.writeStatus, map[string]any{"success": false, "errors": []map[string]any{{"code": 12000, "message": "write refused"}}})
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) >= 4 && parts[0] == "accounts" && parts[2] == "rules" && parts[3] == "lists":
		m.serveWriteList(w, r, deny, parts)
	case len(parts) >= 3 && parts[0] == "zones" && parts[2] == "rulesets":
		m.serveWriteRule(w, r, deny, parts)
	case len(parts) == 4 && parts[0] == "zones" && parts[2] == "settings" && parts[3] == "security_level":
		m.serveWriteSecurityLevel(w, r, deny, parts[1])
	default:
		m.write(w, http.StatusNotFound, map[string]any{"success": false, "errors": []map[string]any{{"code": 7003, "message": "no route"}}})
	}
}

func (m *cloudflareMock) serveWriteList(w http.ResponseWriter, r *http.Request, deny map[string]bool, parts []string) {
	if deny["lists"] {
		m.write(w, http.StatusForbidden, m.denied())
		return
	}
	switch {
	case len(parts) == 4 && r.Method == http.MethodPost:
		var body struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Kind        string `json:"kind"`
		}
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
			m.write(w, http.StatusBadRequest, map[string]any{"success": false})
			return
		}
		id := m.nextCloudflareID("list")
		m.lists[id] = &mockCloudflareList{ID: id, Name: body.Name, Description: body.Description, Kind: body.Kind, Items: map[string]string{}}
		m.listCreates++
		m.write(w, http.StatusOK, m.envelope(map[string]any{"id": id, "name": body.Name, "description": body.Description, "kind": body.Kind}))
	case len(parts) == 5 && r.Method == http.MethodDelete:
		delete(m.lists, parts[4])
		m.listDeletes++
		m.write(w, http.StatusOK, m.envelope(map[string]any{"id": parts[4]}))
	case len(parts) == 6 && parts[5] == "items":
		m.serveWriteItems(w, r, parts[4])
	default:
		m.write(w, http.StatusNotFound, map[string]any{"success": false, "errors": []map[string]any{{"code": 7003, "message": "no route"}}})
	}
}

func (m *cloudflareMock) serveWriteItems(w http.ResponseWriter, r *http.Request, listID string) {
	list, ok := m.lists[listID]
	if !ok {
		m.write(w, http.StatusNotFound, m.denied())
		return
	}
	if r.Method == http.MethodPost {
		var items []struct {
			IP string `json:"ip"`
		}
		if e := json.NewDecoder(r.Body).Decode(&items); e != nil {
			m.write(w, http.StatusBadRequest, map[string]any{"success": false})
			return
		}
		for _, item := range items {
			list.Items[m.nextCloudflareID("item")] = item.IP
			m.itemAdds++
		}
		m.write(w, http.StatusOK, m.envelope(map[string]any{}))
		return
	}
	if r.Method == http.MethodDelete {
		var body struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
			m.write(w, http.StatusBadRequest, map[string]any{"success": false})
			return
		}
		for _, item := range body.Items {
			delete(list.Items, item.ID)
			m.itemDeletes++
		}
		m.write(w, http.StatusOK, m.envelope(map[string]any{}))
		return
	}
	m.write(w, http.StatusMethodNotAllowed, map[string]any{"success": false})
}

func (m *cloudflareMock) serveWriteSecurityLevel(w http.ResponseWriter, r *http.Request, deny map[string]bool, zoneID string) {
	if deny["zone_settings"] {
		m.write(w, http.StatusForbidden, m.denied())
		return
	}
	if r.Method != http.MethodPatch {
		m.write(w, http.StatusMethodNotAllowed, map[string]any{"success": false})
		return
	}
	var body struct {
		Value string `json:"value"`
	}
	if e := json.NewDecoder(r.Body).Decode(&body); e != nil || !cloudflareSecurityLevels[body.Value] {
		m.write(w, http.StatusBadRequest, map[string]any{"success": false})
		return
	}
	m.security[zoneID] = body.Value
	m.levelWrites++
	m.write(w, http.StatusOK, m.envelope(map[string]any{"id": "security_level", "value": body.Value}))
}

func (m *cloudflareMock) serveWriteRule(w http.ResponseWriter, r *http.Request, deny map[string]bool, parts []string) {
	if deny["waf"] {
		m.write(w, http.StatusForbidden, m.denied())
		return
	}
	zoneID := parts[1]
	switch {
	case len(parts) == 3 && r.Method == http.MethodPost:
		var body mockCloudflareRuleBody
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
			m.write(w, http.StatusBadRequest, map[string]any{"success": false})
			return
		}
		ruleset := &mockCloudflareZoneRuleset{ID: m.nextCloudflareID("ruleset")}
		rules := []map[string]any{}
		for _, rule := range body.Rules {
			stored := mockCloudflareRuleState{ID: m.nextCloudflareID("rule"), Ref: rule.Ref, Description: rule.Description, Expression: rule.Expression, Action: rule.Action, Enabled: rule.Enabled}
			ruleset.Rules = append(ruleset.Rules, stored)
			m.ruleCreates++
			rules = append(rules, map[string]any{"id": stored.ID})
		}
		m.zoneRules[zoneID] = ruleset
		m.write(w, http.StatusOK, m.envelope(map[string]any{"id": ruleset.ID, "rules": rules}))
	case len(parts) == 5 && parts[4] == "rules" && r.Method == http.MethodPost:
		ruleset, ok := m.zoneRules[zoneID]
		if !ok {
			m.write(w, http.StatusNotFound, m.denied())
			return
		}
		var body mockCloudflareRuleBody
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
			m.write(w, http.StatusBadRequest, map[string]any{"success": false})
			return
		}
		stored := mockCloudflareRuleState{ID: m.nextCloudflareID("rule"), Ref: body.Ref, Description: body.Description, Expression: body.Expression, Action: body.Action, Enabled: body.Enabled}
		ruleset.Rules = append(ruleset.Rules, stored)
		m.ruleCreates++
		m.write(w, http.StatusOK, m.envelope(map[string]any{"id": stored.ID}))
	case len(parts) == 6 && parts[4] == "rules":
		ruleset, ok := m.zoneRules[zoneID]
		if !ok {
			m.write(w, http.StatusNotFound, m.denied())
			return
		}
		ruleID := parts[5]
		if r.Method == http.MethodDelete {
			kept := ruleset.Rules[:0]
			for _, rule := range ruleset.Rules {
				if rule.ID != ruleID {
					kept = append(kept, rule)
				}
			}
			ruleset.Rules = kept
			m.ruleDeletes++
			m.write(w, http.StatusOK, m.envelope(map[string]any{"id": ruleID}))
			return
		}
		if r.Method == http.MethodPatch {
			var body mockCloudflareRuleBody
			if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
				m.write(w, http.StatusBadRequest, map[string]any{"success": false})
				return
			}
			for i := range ruleset.Rules {
				if ruleset.Rules[i].ID == ruleID {
					ruleset.Rules[i] = mockCloudflareRuleState{ID: ruleID, Ref: body.Ref, Description: body.Description, Expression: body.Expression, Action: body.Action, Enabled: body.Enabled}
				}
			}
			m.ruleUpdates++
			m.write(w, http.StatusOK, m.envelope(map[string]any{"id": ruleID}))
			return
		}
		m.write(w, http.StatusMethodNotAllowed, map[string]any{"success": false})
	default:
		m.write(w, http.StatusNotFound, map[string]any{"success": false, "errors": []map[string]any{{"code": 7003, "message": "no route"}}})
	}
}
