package app

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func inspectPath(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, target string) (managedSignatureResult, bool) {
	r := proseRequest("GET", target, "")
	defer func() { _ = r.Body.Close() }()
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

func TestDomainPathsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	targets := []string{"/example.com", "/zones/a.b.example.com", "/users/sam.reed@example.com?tab=roles", "/users/sam%40example.com", "/zones/*.example.com"}
	for _, target := range targets {
		result, blocked := inspectPath(a, runtime, options, target)
		if blocked || !slices.Equal(result.DomainWaived, []int{restrictedExtensionRule}) || !slices.Contains(result.RuleIDs, restrictedExtensionRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", target, blocked, result.DomainWaived, result.RuleIDs)
		}
	}
	a, runtime, options = proseRuntime(t, "block", func(o *managedSignatureOptions) { o.DomainConfirmation = "off" })
	if result, blocked := inspectPath(a, runtime, options, targets[0]); !blocked || len(result.DomainWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.DomainWaived)
	}
}

func TestDomainLookAlikesStayBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, target := range []string{
		"/tools/more.com", "/tools/MODE.COM", "/tools/eicar.com",
		"/cgi-bin/shop.example.com", "/CGI-BIN/a/example.com", "/%63gi-bin/example.com", "/c:/example.com", "/bin/example.com",
		"/dump.sql%2Fexample.com", "/dump.sql%5Cexample.com", "/a%252Fb/example.com", "/a;b/example.com", "/a%00/example.com",
		"/example%2Ecom", "/a%20b.com", "/dump.sql;example.com", "/dana%2540example.com", "/a@b@example.com", "/@example.com",
		"/example.com.sql", "/example.com.key", "/dana@example.com.bak", "/example.ini", "/example.sh",
		// Another critical rule on the same request reaches the threshold alone.
		"/example.com?fields=user(name)",
	} {
		if result, blocked := inspectPath(a, runtime, options, target); !blocked {
			t.Errorf("%s: passed, ids=%v waived=%v", target, result.RuleIDs, result.DomainWaived)
		}
	}
}

func TestIsDomainPath(t *testing.T) {
	t.Parallel()
	label := strings.Repeat("a", 63)
	long := strings.Repeat("abcdefg.", 31) // 248 bytes
	for path, want := range map[string]bool{
		"/" + label + ".com":                                true,
		"/" + label + "a.com":                               false,
		"/" + long + "aa.com":                               false, // 254 bytes
		"/" + long + "a.com":                                true,  // 253 bytes
		"/x@" + long + "a.com":                              true,
		"/x@" + long + "aa.com":                             false,
		"/" + strings.Repeat("a", 64) + "@a.com":            true,
		"/" + strings.Repeat("a", 65) + "@a.com":            false,
		strings.Repeat("/", domainPathMaxBytes-5) + "a.com": true,
		strings.Repeat("/", domainPathMaxBytes-4) + "a.com": false,
		"/a%2Fb/example.com":                                false,
		"/a%5Cb/example.com":                                false,
		"/a%00b/example.com":                                false,
		"/Example.COM":                                      true,
		"/a/../example.com":                                 false,
		"/a/%2e%2e/a.com":                                   false,
		"/a%zz/example.com":                                 false,
		"/-a.com":                                           false,
		"/a-.com":                                           false,
		"/a..com":                                           false,
		"/.com":                                             false,
		"/com":                                              false,
		"/a*.example.com":                                   false,
		"/more.example.com":                                 true,
		"/dana@more.com":                                    true,
		"/example.com/":                                     false,
		"/example.com\n":                                    false,
		"":                                                  false,
	} {
		if got := isDomainPath(path); got != want {
			t.Errorf("isDomainPath(%.40q) = %v, want %v", path, got, want)
		}
	}
}

// basenameMatch is a match on the last path segment.
type basenameMatch struct{ types.MatchData }

func (basenameMatch) Variable() variables.RuleVariable { return variables.RequestBasename }

// TestDomainOtherRulesCount: other rules on the file name keep their weight.
func TestDomainOtherRulesCount(t *testing.T) {
	t.Parallel()
	w := waiverContext{modes: waiverModes{domains: true}}
	if w.waiveDomain(nil, 920500, basenameMatch{}, 5) || w.removed != 0 {
		t.Error("the weight of rule 920500 was removed")
	}
}

func TestDomainConfirmationSetting(t *testing.T) {
	t.Parallel()
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block"})
	if e != nil || options.DomainConfirmation != "on" {
		t.Errorf("default = %q, %v", options.DomainConfirmation, e)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", DomainConfirmation: "maybe"}); e == nil {
		t.Error("an unknown value was accepted")
	}
	member := func(value string) scopeMember {
		return scopeMember{managed: managedSignatureOptions{SetID: "x", Mode: "block", DomainConfirmation: value}}
	}
	out, e := composeManagedOptions([]scopeMember{member("on"), member("off"), member("on")})
	if e != nil || out.DomainConfirmation != "off" {
		t.Errorf("stacked = %q, %v; want off", out.DomainConfirmation, e)
	}
}

// TestDomainConfirmationKeepsThresholdApplied: with domain confirmation on, a
// request whose other argument reaches the inbound threshold is still blocked.
func TestDomainConfirmationKeepsThresholdApplied(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	if options.DomainConfirmation != "on" {
		t.Fatalf("domain confirmation is %q", options.DomainConfirmation)
	}
	result, blocked := inspectPath(a, runtime, options, "/example.com?fields=user(name)")
	if !blocked || !slices.Contains(result.RuleIDs, proseBlockingRule) {
		t.Fatalf("threshold not applied with domain confirmation on: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

func FuzzDomainPath(f *testing.F) {
	for _, seed := range []string{"/example.com", "/a/dana%40example.com", "/cgi-bin/command.com", "/a%2Fb/*.example.com"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if !isDomainPath(path) {
			return
		}
		name := path[strings.LastIndexByte(path, '/')+1:]
		if !strings.HasSuffix(strings.ToLower(name), ".com") || strings.ContainsAny(strings.Replace(name, "%40", "@", 1), "%;\\\x00 '\"<>()") {
			t.Errorf("confirmed %q", path)
		}
	})
}

func BenchmarkDomainPath(b *testing.B) {
	for name, path := range map[string]string{
		"short":   "/dns/zones/example.com",
		"longest": strings.Repeat("/a", (domainPathMaxBytes-12)/2) + "/example.com",
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				isDomainPath(path)
			}
		})
	}
}
