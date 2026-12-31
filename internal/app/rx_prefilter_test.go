package app

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestRxPreFilterDefaultsOnAndValidates(t *testing.T) {
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "crs", Mode: "block"})
	if e != nil {
		t.Fatal(e)
	}
	if options.RxPreFilter != "on" {
		t.Fatalf("rx_prefilter default = %q, want on", options.RxPreFilter)
	}
	settings := managedBaseSettings(options)
	if !strings.Contains(settings, "SecRxPreFilter On\n") {
		t.Fatalf("default engine settings lack SecRxPreFilter On:\n%s", settings)
	}
	options.RxPreFilter = "off"
	settings = managedBaseSettings(options)
	if !strings.Contains(settings, "SecRxPreFilter Off\n") || strings.Contains(settings, "SecRxPreFilter On") {
		t.Fatalf("rx_prefilter off engine settings = %q", settings)
	}
	for _, value := range []string{"maybe", "ON", "1"} {
		if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "crs", Mode: "block", RxPreFilter: value}); e == nil {
			t.Errorf("invalid rx_prefilter value %q accepted", value)
		}
	}
}

func TestRxPreFilterForkEngineKey(t *testing.T) {
	raw := managedSignatureOptions{SetID: "crs", Mode: "block", BodyLimit: 1 << 20, ResponseBodyLimit: 1 << 20, ArgumentLimit: 400}
	explicit := raw
	explicit.RxPreFilter = "on"
	if managedEngineKey(raw) != managedEngineKey(explicit) {
		t.Fatal("unset rx_prefilter must hash like its on default")
	}
	off := raw
	off.RxPreFilter = "off"
	if managedEngineKey(raw) == managedEngineKey(off) {
		t.Fatal("rx_prefilter off must mint a separate engine key")
	}
}

// rxParityPatterns covers literal, alternation, anchor, case-folding,
// optional-group and trie constructs. The first pattern is the Coraza
// v3.8.1 false negative (CRS 942220); the fuzz target requires the enabled
// prefilter to match every pattern the disabled engine matches.
var rxParityPatterns = []struct {
	pattern string
	sample  string
}{
	{`2(?:x|.2250)`, "2.2250"},
	{`(?i)^(?:json\.)?(?:429496729[56]|2(?:14748364[78]|.22507385850720(?:07|11)e-308)|-(?:214748364[89]|0000023456)|00000(?:12345|23456)|1e309)$`, "2.2250738585072011e-308"},
	{`(?i)select\s+[a-z_]+\s+from`, "SeLeCt NaMe FrOm Users"},
	{`(?i)(?:union|select|drop)\s+`, "DRop TABLE t"},
	{`^[a-z0-9_-]{3,16}$`, "abc-def_123"},
	{`(?m)^(?:passwd|shadow|hosts)$`, "name\npasswd\r\nshadow"},
	{`(?s)begin.*end`, "begin\nline\nend"},
	{`café`, "un café noir"},
	{`(?i)straße`, "STRAßE"},
	{`(?:select|sleep|set)\s*\(`, "sleep (5)"},
	{`0x[0-9a-f]{2,4}`, "0xdead"},
	{`\b(?:etc/passwd|proc/self)\b`, "/etc/passwd"},
	{`(?i)<script[^>]*>`, "<ScRiPt src=x>"},
	{`(?i)on(?:load|error|click)\s*=`, "OnError = alert(1)"},
	{`(?:ab|cd|ef)gh`, "efgh"},
	{`foo(?:bar)?baz`, "foobarbaz"},
	{`a{2,4}b`, "aaab"},
	{`[[:alpha:]]+\s*=\s*'`, "name = 'x'"},
	{`(?i)(?:&#x?[0-9a-f]+;|%[0-9a-f]{2})`, "%2E%2e"},
	{`(?:^|\W)(?:eval|exec)\s*\(`, "x;exec (id)"},
}

func rxParityWAF(t testing.TB, prefilter string) coraza.WAF {
	t.Helper()
	var directives strings.Builder
	directives.WriteString("SecRuleEngine DetectionOnly\nSecRequestBodyAccess Off\nSecRxPreFilter " + prefilter + "\n")
	for n, entry := range rxParityPatterns {
		fmt.Fprintf(&directives, "SecRule ARGS \"@rx %s\" \"id:%d,phase:1,pass,nolog,t:none,msg:'rx parity'\"\n", entry.pattern, 900000+n)
	}
	waf, e := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives.String()))
	if e != nil {
		t.Fatalf("compile rx parity engine (%s): %v", prefilter, e)
	}
	t.Cleanup(func() {
		if closer, ok := waf.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	})
	return waf
}

func rxMatchedIDs(waf coraza.WAF, value string) []int {
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("q", value)
	tx.ProcessRequestHeaders()
	ids := make([]int, 0, len(tx.MatchedRules()))
	for _, match := range tx.MatchedRules() {
		ids = append(ids, match.Rule().ID())
	}
	tx.Close()
	sort.Ints(ids)
	return ids
}

func rxParityEqual(t *testing.T, off, on coraza.WAF, value string) []int {
	t.Helper()
	offIDs, onIDs := rxMatchedIDs(off, value), rxMatchedIDs(on, value)
	if !slices.Equal(offIDs, onIDs) {
		t.Fatalf("rx prefilter changed matches for %q: off=%v on=%v", value, offIDs, onIDs)
	}
	return offIDs
}

func TestRxPreFilterParitySeeds(t *testing.T) {
	off := rxParityWAF(t, "Off")
	on := rxParityWAF(t, "On")
	for _, value := range []string{"SeLeCt x FrOm y", "name\npasswd\r\nshadow", "un café noir", "STRAßE", "\xff\xfe2.2250", "abc\xffdef"} {
		rxParityEqual(t, off, on, value)
	}
	for n, entry := range rxParityPatterns {
		offIDs := rxParityEqual(t, off, on, entry.sample)
		id := 900000 + n
		if !slices.Contains(offIDs, id) {
			t.Fatalf("pattern %d sample %q does not match its own rule id %d: off=%v", n, entry.sample, id, offIDs)
		}
	}
}

func FuzzRxPreFilterParity(f *testing.F) {
	for _, value := range []string{"", "abc", "SeLeCt x FrOm y", "name\npasswd", "un café", "2.2250", "2.2250738585072011e-308", "\xff\xfe", "a\x00b\r\n"} {
		f.Add(value)
	}
	for _, entry := range rxParityPatterns {
		f.Add(entry.sample)
	}
	off := rxParityWAF(f, "Off")
	on := rxParityWAF(f, "On")
	f.Fuzz(func(t *testing.T, value string) {
		offIDs, onIDs := rxMatchedIDs(off, value), rxMatchedIDs(on, value)
		if slices.Equal(offIDs, onIDs) {
			return
		}
		var extra, missing []int
		for _, id := range onIDs {
			if !slices.Contains(offIDs, id) {
				extra = append(extra, id)
			}
		}
		for _, id := range offIDs {
			if !slices.Contains(onIDs, id) {
				missing = append(missing, id)
			}
		}
		t.Fatalf("rx prefilter parity failed for %q: off=%v on=%v missing=%v extra=%v", []byte(value), offIDs, onIDs, missing, extra)
	})
}
