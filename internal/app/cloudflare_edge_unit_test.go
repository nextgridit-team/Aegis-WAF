package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type cloudflareStub struct {
	tokenInfo      cloudflareTokenInfo
	accountInfo    cloudflareTokenInfo
	zones          []cloudflareZone
	zoneTruncated  bool
	zonesErr       error
	denyLists      map[string]bool
	denyWAF        map[string]bool
	denyDNS        map[string]bool
	denySettings   map[string]bool
	records        map[string][]cloudflareDNSRecord
	listCalls      int
	zoneCalls      int
	accountVerify  int
	userVerifyCall int
	wafCalls       int
	dnsCalls       int
	settingsCalls  int
	hostCalls      int
}

func (s *cloudflareStub) verifyUserToken(context.Context, string) (cloudflareTokenInfo, error) {
	s.userVerifyCall++
	return s.tokenInfo, nil
}

func (s *cloudflareStub) verifyAccountToken(context.Context, string, string) (cloudflareTokenInfo, error) {
	s.accountVerify++
	return s.accountInfo, nil
}

func (s *cloudflareStub) listZones(context.Context, string) ([]cloudflareZone, bool, error) {
	s.zoneCalls++
	if s.zonesErr != nil {
		return nil, false, s.zonesErr
	}
	return s.zones, s.zoneTruncated, nil
}

func (s *cloudflareStub) probeAccountLists(_ context.Context, _, accountID string) error {
	s.listCalls++
	if s.denyLists[accountID] {
		return errCloudflareDenied
	}
	return nil
}

func (s *cloudflareStub) probeZoneWAF(_ context.Context, _, zoneID string) error {
	s.wafCalls++
	if s.denyWAF[zoneID] {
		return errCloudflareDenied
	}
	return nil
}

func (s *cloudflareStub) probeZoneDNS(_ context.Context, _, zoneID string) error {
	s.dnsCalls++
	if s.denyDNS[zoneID] {
		return errCloudflareDenied
	}
	return nil
}

func (s *cloudflareStub) probeZoneSettings(_ context.Context, _, zoneID string) error {
	s.settingsCalls++
	if s.denySettings[zoneID] {
		return errCloudflareDenied
	}
	return nil
}

func (s *cloudflareStub) dnsRecords(_ context.Context, _, zoneID, hostname string) ([]cloudflareDNSRecord, error) {
	s.hostCalls++
	return s.records[zoneID+"/"+hostname], nil
}

func cloudflareTestStub() *cloudflareStub {
	zoneID := "zone0000000000000000000000000001"
	return &cloudflareStub{
		tokenInfo: cloudflareTokenInfo{Status: "active"},
		zones: []cloudflareZone{{
			ID: zoneID, Name: "example.com", Status: "active",
			AccountID: "acct0000000000000000000000000001", AccountName: "Example account",
		}},
		denyLists:    map[string]bool{},
		denyWAF:      map[string]bool{},
		denyDNS:      map[string]bool{},
		denySettings: map[string]bool{},
		records: map[string][]cloudflareDNSRecord{
			zoneID + "/portal.example.com": {{Proxied: true}},
			zoneID + "/direct.example.com": {{Proxied: false}},
		},
	}
}

func cloudflareTestSites() []cloudflareSite {
	return []cloudflareSite{
		{ID: 1, Name: "Portal", Hostnames: []string{"portal.example.com"}},
		{ID: 2, Name: "Direct", Hostnames: []string{"direct.example.com"}},
		{ID: 3, Name: "Unmanaged", Hostnames: []string{"unmanaged.test"}},
	}
}

func cloudflarePermissionStatusByName(t *testing.T, report cloudflareTestReport, name string) string {
	t.Helper()
	for _, permission := range report.Permissions {
		if permission.Name == name {
			return permission.Status
		}
	}
	t.Fatalf("report has no permission %q", name)
	return ""
}

func cloudflareApplicationByID(t *testing.T, report cloudflareTestReport, id int64) cloudflareApplicationStatus {
	t.Helper()
	for _, app := range report.Applications {
		if app.SiteID == id {
			return app
		}
	}
	t.Fatalf("report has no application %d", id)
	return cloudflareApplicationStatus{}
}

func TestCloudflareZoneForHost(t *testing.T) {
	t.Parallel()
	zones := []cloudflareZone{
		{ID: "root", Name: "example.com"},
		{ID: "sub", Name: "portal.example.com"},
	}
	cases := []struct {
		host string
		want string
		ok   bool
	}{
		{"example.com", "root", true},
		{"portal.example.com", "sub", true},
		{"deep.portal.example.com", "sub", true},
		{"app.example.com", "root", true},
		{"evil-example.com", "", false},
		{"example.com.evil.test", "", false},
		{"PORTAL.EXAMPLE.COM.", "sub", true},
		{"unmanaged.test", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := cloudflareZoneForHost(tc.host, zones)
		if ok != tc.ok || got.ID != tc.want {
			t.Errorf("zone for %q = %q ok=%t, want %q ok=%t", tc.host, got.ID, ok, tc.want, tc.ok)
		}
	}
}

func TestCloudflareApplicationSummary(t *testing.T) {
	t.Parallel()
	proxied, status, zoneID, zoneName := cloudflareApplicationSummary([]cloudflareHostStatus{
		{Hostname: "a.example.com", ZoneID: "z1", ZoneName: "example.com", Proxied: true, Status: "proxied"},
		{Hostname: "b.example.com", ZoneID: "z1", ZoneName: "example.com", Status: "not_proxied"},
	})
	if !proxied || status != "proxied" || zoneID != "z1" || zoneName != "example.com" {
		t.Fatalf("partial proxied summary = %t %q %q %q", proxied, status, zoneID, zoneName)
	}
	proxied, status, _, _ = cloudflareApplicationSummary([]cloudflareHostStatus{
		{Hostname: "a.example.com", ZoneID: "z1", Proxied: false, Status: "no_dns_record"},
		{Hostname: "b.example.com", ZoneID: "z1", Proxied: false, Status: "not_proxied"},
	})
	if proxied || status != "not_proxied" {
		t.Fatalf("unproxied summary = %t %q", proxied, status)
	}
	proxied, status, _, _ = cloudflareApplicationSummary([]cloudflareHostStatus{
		{Hostname: "a.example.com", Status: "not_in_zone"},
	})
	if proxied || status != "not_in_zone" {
		t.Fatalf("unmanaged summary = %t %q", proxied, status)
	}
}

func TestCloudflareCheckReportsApplicationsAndPermissions(t *testing.T) {
	t.Parallel()
	stub := cloudflareTestStub()
	report, e := cloudflareCheck(context.Background(), stub, "token", cloudflareTestSites(), map[int64]bool{1: true})
	if e != nil {
		t.Fatal(e)
	}
	if !report.OK || report.TokenStatus != "active" || report.Account == nil || report.Account.ID != "acct0000000000000000000000000001" {
		t.Fatalf("report = %+v", report)
	}
	for _, permission := range report.Permissions {
		if permission.Status != "ok" {
			t.Fatalf("permission %s = %q", permission.Key, permission.Status)
		}
	}
	portal := cloudflareApplicationByID(t, report, 1)
	if !portal.Proxied || portal.Status != "proxied" || portal.ZoneName != "example.com" || !portal.Selected {
		t.Fatalf("portal = %+v", portal)
	}
	direct := cloudflareApplicationByID(t, report, 2)
	if direct.Proxied || direct.Status != "not_proxied" {
		t.Fatalf("direct = %+v", direct)
	}
	unmanaged := cloudflareApplicationByID(t, report, 3)
	if unmanaged.Proxied || unmanaged.Status != "not_in_zone" {
		t.Fatalf("unmanaged = %+v", unmanaged)
	}
}

func TestCloudflareCheckExplainsTokenAndPermissionFailures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		mutate     func(*cloudflareStub)
		wantPerm   string
		wantStatus string
		wantText   string
	}{
		{
			name: "expired token",
			mutate: func(s *cloudflareStub) {
				expires := time.Now().Add(-time.Hour)
				s.tokenInfo = cloudflareTokenInfo{Status: "expired", ExpiresOn: &expires}
			},
			wantStatus: "expired",
			wantText:   "expired",
		},
		{
			name: "disabled token",
			mutate: func(s *cloudflareStub) {
				s.tokenInfo = cloudflareTokenInfo{Status: "disabled"}
			},
			wantStatus: "disabled",
			wantText:   "disabled",
		},
		{
			name: "zone read missing",
			mutate: func(s *cloudflareStub) {
				s.zonesErr = errCloudflareDenied
			},
			wantPerm: "Zone → Zone → Read",
			wantText: "Zone → Zone → Read",
		},
		{
			name: "dns read missing",
			mutate: func(s *cloudflareStub) {
				s.denyDNS["zone0000000000000000000000000001"] = true
			},
			wantPerm: "Zone → DNS → Read",
			wantText: "Zone → DNS → Read",
		},
		{
			name: "zone waf missing",
			mutate: func(s *cloudflareStub) {
				s.denyWAF["zone0000000000000000000000000001"] = true
			},
			wantPerm: "Zone → Zone WAF → Edit",
			wantText: "Zone → Zone WAF → Edit",
		},
		{
			name: "filter lists missing",
			mutate: func(s *cloudflareStub) {
				s.denyLists["acct0000000000000000000000000001"] = true
			},
			wantPerm: "Account → Account Filter Lists → Edit",
			wantText: "Account → Account Filter Lists → Edit",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := cloudflareTestStub()
			tc.mutate(stub)
			report, e := cloudflareCheck(context.Background(), stub, "token", cloudflareTestSites(), nil)
			if e != nil {
				t.Fatal(e)
			}
			if report.OK {
				t.Fatalf("report unexpectedly OK: %+v", report)
			}
			if tc.wantStatus != "" && report.TokenStatus != tc.wantStatus {
				t.Fatalf("token status = %q want %q", report.TokenStatus, tc.wantStatus)
			}
			if tc.wantPerm != "" && cloudflarePermissionStatusByName(t, report, tc.wantPerm) != "missing" {
				t.Fatalf("permission %q not marked missing: %+v", tc.wantPerm, report.Permissions)
			}
			if !strings.Contains(strings.Join(report.Problems, " "), tc.wantText) {
				t.Fatalf("problems %v lack %q", report.Problems, tc.wantText)
			}
		})
	}
}

func TestCloudflareCheckZoneLimitsAndAccounts(t *testing.T) {
	t.Parallel()
	stub := cloudflareTestStub()
	stub.zones = append(stub.zones, cloudflareZone{
		ID: "zone0000000000000000000000000002", Name: "other.test", Status: "active",
		AccountID: "acct0000000000000000000000000002", AccountName: "Other account",
	})
	report, e := cloudflareCheck(context.Background(), stub, "token", cloudflareTestSites(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if report.OK || !strings.Contains(strings.Join(report.Problems, " "), "more than one Cloudflare account") {
		t.Fatalf("multi-account report = %+v", report)
	}

	empty := cloudflareTestStub()
	empty.zones = nil
	report, e = cloudflareCheck(context.Background(), empty, "token", cloudflareTestSites(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if report.OK || !strings.Contains(strings.Join(report.Problems, " "), "No Cloudflare zones") {
		t.Fatalf("empty-zone report = %+v", report)
	}

	truncated := cloudflareTestStub()
	truncated.zoneTruncated = true
	report, e = cloudflareCheck(context.Background(), truncated, "token", cloudflareTestSites(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if report.OK || !strings.Contains(strings.Join(report.Problems, " "), "more than 500 Cloudflare zones") {
		t.Fatalf("truncated-zone report = %+v", report)
	}
}

func TestCloudflareCheckAccountOwnedTokenPath(t *testing.T) {
	t.Parallel()
	stub := cloudflareTestStub()
	stub.tokenInfo = cloudflareTokenInfo{Status: "invalid"}
	stub.accountInfo = cloudflareTokenInfo{Status: "active"}
	report, e := cloudflareCheck(context.Background(), stub, "token", cloudflareTestSites(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if !report.OK || stub.accountVerify != 1 {
		t.Fatalf("account token report = %+v, account verify calls=%d", report, stub.accountVerify)
	}
}

func TestCloudflareCheckInactiveZoneAndDNSError(t *testing.T) {
	t.Parallel()
	stub := cloudflareTestStub()
	stub.zones[0].Status = "pending"
	report, e := cloudflareCheck(context.Background(), stub, "token", cloudflareTestSites(), nil)
	if e != nil {
		t.Fatal(e)
	}
	portal := cloudflareApplicationByID(t, report, 1)
	if portal.Proxied || portal.Status != "zone_inactive" {
		t.Fatalf("inactive zone portal = %+v", portal)
	}
}

func newCloudflareClientTestServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		if _, e := w.Write([]byte(body)); e != nil {
			t.Errorf("write test response: %v", e)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestCloudflareClientRefusesRedirectBadResponsesAndOversize(t *testing.T) {
	t.Parallel()
	var redirected atomic.Bool
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			redirected.Store(true)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)
	client := newCloudflareAPIClient(redirect.URL, nil)
	if _, e := client.verifyUserToken(context.Background(), "token"); e == nil || !strings.Contains(e.Error(), "redirect") {
		t.Fatalf("redirect error = %v", e)
	}
	if redirected.Load() {
		t.Fatal("redirect target was followed")
	}

	rateLimited := newCloudflareClientTestServer(t, http.StatusTooManyRequests, `{}`)
	client = newCloudflareAPIClient(rateLimited.URL, nil)
	if _, e := client.verifyUserToken(context.Background(), "token"); e == nil || !strings.Contains(e.Error(), "rate-limited") {
		t.Fatalf("rate-limit error = %v", e)
	}

	unavailable := newCloudflareClientTestServer(t, http.StatusServiceUnavailable, `{}`)
	client = newCloudflareAPIClient(unavailable.URL, nil)
	if _, e := client.verifyUserToken(context.Background(), "token"); e == nil || !strings.Contains(e.Error(), "unavailable") {
		t.Fatalf("unavailable error = %v", e)
	}

	oversize := newCloudflareClientTestServer(t, http.StatusOK, strings.Repeat("a", cloudflareEdgeMaxBody+10))
	client = newCloudflareAPIClient(oversize.URL, nil)
	if _, e := client.verifyUserToken(context.Background(), "token"); e == nil || !strings.Contains(e.Error(), "larger than 2 MiB") {
		t.Fatalf("oversize error = %v", e)
	}

	if _, e := newCloudflareAPIClient("http://127.0.0.1:1", nil).verifyUserToken(context.Background(), "token"); e == nil {
		t.Fatal("unreachable API returned no error")
	}
}
