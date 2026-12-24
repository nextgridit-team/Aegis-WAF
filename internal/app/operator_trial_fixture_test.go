package app

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestOperatorTrialFalsePositiveFixtureStaysBlocked pins the request the
// operator-trial task (tests/fixtures/ai-operator-task.md) names as its
// documented false positive: the Baseline policy's managed-signature options
// must keep blocking it. The trial's solve step expects that block and verify
// derives the false-positive rule set from the blocked access row, so a
// confirmation layer that starts waiving the request fails this test instead
// of breaking the trial on the default branch.
func TestOperatorTrialFalsePositiveFixtureStaysBlocked(t *testing.T) {
	task, e := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "ai-operator-task.md"))
	if e != nil {
		t.Fatalf("read operator-trial task: %v", e)
	}
	match := regexp.MustCompile("`GET (/search\\?q=[^`]+)`").FindSubmatch(task)
	if match == nil {
		t.Fatal("operator-trial task text names no GET /search?q= false-positive request")
	}
	path, query, _ := strings.Cut(string(match[1]), "?")
	if !strings.HasPrefix(query, "q=") {
		t.Fatalf("documented false-positive request has an unexpected query: %s", query)
	}
	value := strings.TrimPrefix(query, "q=")
	// The task text spells the search as prose; the harness sends it
	// percent-encoded (urllib.parse.quote), so spaces are %20 and not "+".
	target := path + "?q=" + strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://trial.example.com"+target, nil)
	r.Header.Set("User-Agent", "Aegis-operator-trial")
	r.Header.Set("Accept", "text/plain")
	// The Baseline policy's managed-signature options (baseline_policy.go).
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) {
		o.DetectionPack = true
		o.Paranoia = 1
		o.Threshold = 5
	})
	result, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.7"))
	if !blocked || status != http.StatusForbidden {
		t.Fatalf("baseline no longer blocks the documented false positive %q: blocked=%v status=%d rules=%v prose_waived=%v",
			value, blocked, status, result.RuleIDs, result.ProseWaived)
	}
	if !slices.Contains(result.RuleIDs, 942190) || !slices.Contains(result.RuleIDs, proseBlockingRule) {
		t.Fatalf("documented false positive lost its SQLi/block attribution: rules=%v", result.RuleIDs)
	}
}
