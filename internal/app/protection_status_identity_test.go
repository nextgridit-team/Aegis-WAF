package app

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestProtectionStatusReliableIdentityReasons(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Trusted proxy app")
	f.policy(t, "Trusted default observe", "observe", "observe", policyTestAssignment{site: site})
	f.policy(t, "Trusted scoped block", "block", "block", policyTestAssignment{site: site, cidrs: []string{"10.0.0.0/8"}, priority: 10})
	before := fetchSiteStatuses(t, f.api)[site]
	if before.State != protectionStatePartial {
		t.Fatalf("status without trusted proxies %q", before.State)
	}
	for _, scope := range before.Scopes {
		if strings.Contains(scope.Reason, "reliably resolved") || strings.Contains(scope.Reason, "unresolved identity") {
			t.Fatalf("direct-connection scope has identity note: %+v", scope)
		}
	}
	p := defaultProtection()
	p.TrustedProxies = []string{"10.0.0.1"}
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), p, 200)
	after := fetchSiteStatuses(t, f.api)[site]
	if after.State != protectionStatePartial {
		t.Fatalf("status with trusted proxies %q", after.State)
	}
	if !strings.Contains(after.Reason, "reliably resolved client identities") {
		t.Fatalf("summary does not state identity requirement: %q", after.Reason)
	}
	sawScoped, sawDefault := false, false
	for _, scope := range after.Scopes {
		if len(scope.Addresses) > 0 {
			sawScoped = true
			if !strings.Contains(scope.Reason, "Applies only to reliably resolved client identities.") {
				t.Fatalf("scoped reason lacks identity requirement: %q", scope.Reason)
			}
		} else if len(scope.Policies) > 0 {
			sawDefault = true
			if !strings.Contains(scope.Reason, "Clients with an unresolved identity also use this scope.") {
				t.Fatalf("default reason lacks unresolved identity note: %q", scope.Reason)
			}
		}
	}
	if !sawScoped || !sawDefault {
		t.Fatalf("scopes missing scoped=%v default=%v: %+v", sawScoped, sawDefault, after.Scopes)
	}
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	attack := "/products?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	if code := protectionGatewayRequest(f.a, "trusted-proxy-app.test", attack, "10.0.0.1:4000"); code != 202 {
		t.Fatalf("unreliable identity did not fall back to the default observe scope: %d", code)
	}
	request := trustedIdentityRequest(f.a, "trusted-proxy-app.test", attack, "10.0.0.1:4000", "10.5.5.5")
	if request != 403 {
		t.Fatalf("reliable scoped identity was not blocked: %d", request)
	}
	if code := protectionGatewayRequest(f.a, "trusted-proxy-app.test", attack, "203.0.113.10:4000"); code != 202 {
		t.Fatalf("direct client did not fall in the default observe scope: %d", code)
	}
}

func trustedIdentityRequest(a *App, host, path, peer, forwarded string) int {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://"+host+path, nil)
	r.RemoteAddr = peer
	r.Header.Set("X-Forwarded-For", forwarded)
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	a.Public(w, r)
	return w.Code
}

func TestProtectionScopeErrorFlag(t *testing.T) {
	scopes := []protectionScopeStatus{
		{Addresses: []string{"10.0.0.0/8"}, Level: protectionStateUnprotected, Reason: "No policy is assigned.", evalError: true},
		{Addresses: []string{}, Level: protectionStateUnprotected, Reason: "A future reason without an error"},
	}
	counts := countScopeLevels(scopes)
	if counts.errors != 1 || counts.errReason != "No policy is assigned." {
		t.Fatalf("explicit error flag not honoured: %+v", counts)
	}
	status := summarizeProtectionStatus(scopes, localProtectionState{})
	if status.State != protectionStateUnprotected || status.Reason != "No policy is assigned." {
		t.Fatalf("error reason lost: %+v", status)
	}
}
