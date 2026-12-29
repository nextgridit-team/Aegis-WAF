package app

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func parseCloudflareTestPrefixes(t *testing.T, values ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		p, e := parseCloudflarePrefix(value)
		if e != nil {
			t.Fatal(e)
		}
		out = append(out, p)
	}
	return out
}

func TestCloudflarePrefixSubtraction(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		blocked []string
		allowed []string
		want    []string
	}{
		{"no overlap", []string{"198.51.100.0/24"}, []string{"10.0.0.0/8"}, []string{"198.51.100.0/24"}},
		{"whole block allowed", []string{"203.0.113.0/24"}, []string{"203.0.113.0/24"}, []string{}},
		{"block inside allowed", []string{"203.0.113.8/32"}, []string{"203.0.113.0/24"}, []string{}},
		{"half allowed", []string{"198.51.100.0/24"}, []string{"198.51.100.0/25"}, []string{"198.51.100.128/25"}},
		{"single address allowed", []string{"203.0.113.10"}, []string{"203.0.113.10/32"}, []string{}},
		{"sibling untouched", []string{"198.51.100.0/30"}, []string{"198.51.100.1/32"}, []string{"198.51.100.0", "198.51.100.2/31"}},
	}
	for _, tc := range cases {
		got, e := subtractCloudflareAllowed(parseCloudflareTestPrefixes(t, tc.blocked...), parseCloudflareTestPrefixes(t, tc.allowed...))
		if e != nil {
			t.Fatalf("%s: %v", tc.name, e)
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestCloudflareEdgePolicyEvaluate(t *testing.T) {
	t.Parallel()
	policy, e := compileEdgeBlockPolicy(edgeBlockSettings{Blocked: []string{"203.0.113.10", "198.51.100.0/30"}, Allowed: []string{"198.51.100.1"}})
	if e != nil {
		t.Fatal(e)
	}
	if got := policy.evaluate(netip.MustParseAddr("203.0.113.10")); !got.Blocked || got.Decision != "cloudflare_block" || got.CIDR != "203.0.113.10/32" {
		t.Fatalf("blocked evaluate = %+v", got)
	}
	if got := policy.evaluate(netip.MustParseAddr("198.51.100.1")); got.Blocked || got.Decision != "" {
		t.Fatalf("allowlist address blocked: %+v", got)
	}
	if got := policy.evaluate(netip.MustParseAddr("198.51.100.2")); !got.Blocked {
		t.Fatalf("address inside blocked range not blocked: %+v", got)
	}
	if got := policy.evaluate(netip.MustParseAddr("192.0.2.55")); got.Blocked {
		t.Fatalf("ordinary address blocked: %+v", got)
	}
	only, e := compileEdgeBlockPolicy(edgeBlockSettings{Allowed: []string{"198.51.100.1"}, AllowlistOnly: true})
	if e != nil {
		t.Fatal(e)
	}
	if got := only.evaluate(netip.MustParseAddr("198.51.100.1")); got.Blocked {
		t.Fatalf("allowlist-only blocked an allowlisted address: %+v", got)
	}
	if got := only.evaluate(netip.MustParseAddr("192.0.2.55")); !got.Blocked || got.Decision != "cloudflare_allowlist_block" {
		t.Fatalf("allowlist-only did not block other address: %+v", got)
	}
	if _, e := compileEdgeBlockPolicy(edgeBlockSettings{AllowlistOnly: true}); e == nil {
		t.Fatal("allowlist-only without entries compiled")
	}
}

func TestCloudflareEntryDiff(t *testing.T) {
	t.Parallel()
	added, removed := cloudflareEntryDiff([]string{"203.0.113.10", "198.51.100.0"}, []string{"198.51.100.0", "192.0.2.9"})
	if strings.Join(added, ",") != "203.0.113.10" || strings.Join(removed, ",") != "192.0.2.9" {
		t.Fatalf("diff added=%v removed=%v", added, removed)
	}
	added, removed = cloudflareEntryDiff([]string{"203.0.113.10"}, []string{"203.0.113.10"})
	if len(added) != 0 || len(removed) != 0 {
		t.Fatalf("identical diff added=%v removed=%v", added, removed)
	}
}

func TestCloudflareSelectionEntryLimit(t *testing.T) {
	t.Parallel()
	catalog := addressCatalog{objects: map[int64]string{}, groups: map[int64][]int64{}}
	members := make([]int64, 0, cloudflareMaxEntries+1)
	for n := 1; n <= cloudflareMaxEntries+1; n++ {
		catalog.objects[int64(n)] = fmt.Sprintf("10.%d.%d.%d/32", (n>>16)&255, (n>>8)&255, n&255)
		members = append(members, int64(n))
	}
	catalog.groups[1] = members
	if _, e := cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: []int64{1}}, "block_group_ids"); e == nil || !strings.Contains(e.Error(), "10000") {
		t.Fatalf("entry limit error = %v", e)
	}
}

func TestCloudflareBlockExpression(t *testing.T) {
	t.Parallel()
	block := cloudflareBlockExpression([]string{"portal.example.com", "app.example.com"}, cloudflareRuleMode{})
	want := `(ip.src in $aegis_blocklist and http.host in {"portal.example.com" "app.example.com"})`
	if block != want {
		t.Fatalf("block expression = %q want %q", block, want)
	}
	only := cloudflareBlockExpression([]string{"portal.example.com"}, cloudflareRuleMode{AllowlistOnly: true})
	wantOnly := `(not ip.src in $aegis_blocklist and http.host in {"portal.example.com"})`
	if only != wantOnly {
		t.Fatalf("allowlist expression = %q want %q", only, wantOnly)
	}
}

func TestCloudflarePrefixSubtractionWorkBound(t *testing.T) {
	t.Parallel()
	cuts := make([]string, 0, 200)
	for n := 1; n <= 200; n++ {
		cuts = append(cuts, fmt.Sprintf("10.%d.1.1", n))
	}
	small := parseCloudflareTestPrefixes(t, "10.0.0.0/8")
	if got, e := subtractCloudflareAllowed(small, parseCloudflareTestPrefixes(t, cuts[:100]...)); e != nil || len(got) == 0 {
		t.Fatalf("within-bound subtraction entries=%d err=%v", len(got), e)
	}
	_, e := subtractCloudflareAllowed(small, parseCloudflareTestPrefixes(t, cuts...))
	if e == nil || !strings.Contains(e.Error(), "too large to expand safely") {
		t.Fatalf("over-bound subtraction error = %v, want the step limit refusal", e)
	}
}
