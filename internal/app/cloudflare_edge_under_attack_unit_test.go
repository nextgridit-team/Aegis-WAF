package app

import (
	"context"
	"strings"
	"testing"
)

func TestCloudflareCheckReportsZoneSettingsPermissionMissing(t *testing.T) {
	t.Parallel()
	stub := cloudflareTestStub()
	stub.denySettings["zone0000000000000000000000000001"] = true
	report, e := cloudflareCheck(context.Background(), stub, "token", cloudflareTestSites(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if report.OK {
		t.Fatalf("report unexpectedly OK: %+v", report)
	}
	if status := cloudflarePermissionStatusByName(t, report, "Zone → Zone Settings → Edit"); status != "missing" {
		t.Fatalf("zone settings permission status = %q", status)
	}
	if stub.settingsCalls != 1 {
		t.Fatalf("zone settings probe calls = %d", stub.settingsCalls)
	}
	if !strings.Contains(strings.Join(report.Problems, " "), "Zone → Zone Settings → Edit") {
		t.Fatalf("problems = %v", report.Problems)
	}
}

func TestCloudflareUnderAttackInputBounds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		ttl  int
		want bool
	}{{59, false}, {60, true}, {86400, true}, {86401, false}}
	for _, tc := range cases {
		in, e := normalizeCloudflareUnderAttackInput(cloudflareUnderAttackInput{ZoneID: "zone0000000000000000000000000001", TTLSeconds: tc.ttl})
		if (e == nil) != tc.want || (tc.want && in.TTLSeconds != tc.ttl) {
			t.Fatalf("ttl %d: ok=%t err=%v", tc.ttl, e == nil, e)
		}
	}
	if _, e := normalizeCloudflareUnderAttackInput(cloudflareUnderAttackInput{ZoneID: "bad zone", TTLSeconds: 60}); e == nil {
		t.Fatal("invalid zone id was accepted")
	}
}
