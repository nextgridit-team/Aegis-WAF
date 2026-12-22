package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
)

// bundledDetectionPack loads the pack exactly as the feed path would: the
// embedded community release parses into detection files, mounted under the
// pack namespace a feed's row would use.
func bundledDetectionPack(t *testing.T) (detectionPack, int) {
	t.Helper()
	raw, e := os.ReadFile("../../rules/community/release.json")
	if e != nil {
		t.Fatal(e)
	}
	base, e := url.Parse(communityFeedURL)
	if e != nil {
		t.Fatal(e)
	}
	manifest, e := parseRuleManifest(raw, base)
	if e != nil {
		t.Fatal(e)
	}
	if manifest.SchemaVersion != 4 {
		t.Fatalf("shipped release must be schema 4 (detections), got %d", manifest.SchemaVersion)
	}
	raw, e = os.ReadFile("../../rules/community/" + manifest.Package.Path)
	if e != nil {
		t.Fatal(e)
	}
	_, detections, e := parseCataloguePackage(context.Background(), manifest, raw)
	if e != nil {
		t.Fatal(e)
	}
	if len(detections) != manifest.Package.Detections.FileCount {
		t.Fatalf("pack file count mismatch: %d declared, %d parsed", manifest.Package.Detections.FileCount, len(detections))
	}
	pack := detectionPack{Files: signatureFS{}}
	for _, file := range detections {
		pack.Files[detectionPackMount+"1-"+file.Name] = file.Content
	}
	digest, e := detectionPackDigest(detections)
	if e != nil {
		t.Fatal(e)
	}
	pack.Digest = digest
	return pack, len(detections)
}

func packRuntime(t *testing.T) (*App, *managedSignatureRuntime) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, count := bundledDetectionPack(t)
	if count == 0 {
		t.Fatal("shipped release carries no detection files")
	}
	runtime, e := compileManagedSignaturesWithPack(set, managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		t.Cleanup(func() { closer.Close() })
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime
}

// nonPackClasses are held-out sets recorded for detection mechanisms the pack
// does not own; see the skip in heldOutCases for why they are not walked here.
var nonPackClasses = map[string]bool{
	"upload-names":     true, // #252 upload-name confirmation: attacks in multipart file names
	"base64":           true, // #154 decode inspection: {{b64:...}} templates
	"natural-language": true, // #156 prose confirmation: {{url:...}} templates
	"browser-beacons":  true, // #286 browser reports and beacons: media-type handling, not pack rules
	"image-data-urls":  true, // #296 image confirmation: images and their look-alikes as data URLs, not pack rules
	"custom-headers":   true, // #169 header inspection: payloads in headers
	"xml-entities":     true, // #164 XML inspection: DOCTYPE payloads
	"graphql-vars":     true, // #276 GraphQL confirmation: operators beside documents, {{url:...}} templates
	"odata-options":    true, // #297 OData confirmation: query options beside operators, not pack rules
	"json-lines":       true, // #304 JSON lines as text/plain: body format handling, not pack rules
	"graphql":          true, // #166 GraphQL confirmation: injection in document literals
	"text-media-types": true, // #182 CSV/TSV bodies: media-type handling, not pack rules
	"xml-media-types":  true, // #165 XML media types: media-type handling, not pack rules
	"saml-post":        true, // #233 SAML confirmation: {{b64:...}} templates
	"saml-attributes":  true, // #255 SAML attribute names and values: {{b64:...}} templates
	"url-path":         true, // #195 path inspection: payloads in URL path segments
	"encoded-prose":    true, // #217 prose confirmation: percent-encoded prose in multipart/JSON
	"html-markup":      true, // #242 markup waiver: HTML-tag markup a strict parser proves inert
	"list-search-text": true, // #251 list/search text confirmation: {{url:...}} templates

	"quoted-placeholders": true, // #308 placeholder confirmation: quoted placeholders beside array and JSON operators, not pack rules
	"http-version-text":   true, // #314 protocol mentions: HTTP versions in text beside split responses and requests, not pack rules
}

// testCaseString reads an optional string field from a recorded held-out
// case; a missing or mistyped field reads as the zero value.
func testCaseString(testCase map[string]any, key string) string {
	if v, ok := testCase[key].(string); ok {
		return v
	}
	return ""
}

func heldOutCases(t *testing.T) map[string][]map[string]any {
	t.Helper()
	classes := map[string][]map[string]any{}
	entries, e := os.ReadDir("../../tests/efficacy/heldout")
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue // README.md and scratch directories are not case sets.
		}
		if nonPackClasses[entry.Name()] {
			// Recorded for a detection mechanism the pack does not own: the
			// cases carry {{...}} templates or header/DOCTYPE payloads that
			// tests/efficacy.py expands, and their attacks are credited to
			// that mechanism's own rules, never to a pack rule. Each class
			// has its own Go coverage (decode, prose, header and XML
			// inspection tests); feeding the raw shapes to
			// httptest.NewRequest only panics on the templated paths.
			continue
		}
		raw, e := os.ReadFile("../../tests/efficacy/heldout/" + entry.Name() + "/cases.json")
		if e != nil {
			t.Fatal(e)
		}
		var document struct {
			Cases []map[string]any `json:"cases"`
		}
		if e = json.Unmarshal(raw, &document); e != nil {
			t.Fatal(e)
		}
		classes[entry.Name()] = document.Cases
	}
	return classes
}

// heldOutVerdict is what the engine did with one recorded held-out case.
type heldOutVerdict struct {
	blocked bool  // the whole engine (pack plus CRS) blocked the request
	packIDs []int // pack rules that matched, in the order the engine reported them
	ruleIDs []int // every rule that matched
}

// inspectHeldOutCase sends one recorded case through the pack runtime and
// returns the engine's verdict. The request body is closed before return.
func inspectHeldOutCase(t *testing.T, a *App, runtime *managedSignatureRuntime, testCase map[string]any) heldOutVerdict {
	t.Helper()
	r := heldOutRequest(t, testCase)
	defer func() {
		if e := r.Body.Close(); e != nil {
			t.Error(e)
		}
	}()
	result, blocked, _ := a.inspectManaged(runtime, r, netip.MustParseAddr("198.51.100.1"), true)
	verdict := heldOutVerdict{blocked: blocked, ruleIDs: result.RuleIDs}
	for _, id := range result.RuleIDs {
		if detectionPackBand(id) {
			verdict.packIDs = append(verdict.packIDs, id)
		}
	}
	return verdict
}

// TestInspectHeldOutCaseVerdicts pins the three outcomes the held-out test
// distinguishes: blocked with a pack rule, blocked by CRS alone (no pack
// rule), and not blocked. A not-blocked attack is what fails the held-out
// test, so this checks that the verdict reports it.
func TestInspectHeldOutCaseVerdicts(t *testing.T) {
	a, runtime := packRuntime(t)
	for _, c := range []struct {
		name          string
		testCase      map[string]any
		blocked, pack bool
	}{
		{"pack rule", map[string]any{"method": "POST", "path": "/api/find", "headers": map[string]any{"Content-Type": "application/json"}, "body_json": map[string]any{"q": "Object.keys(this).length>5"}}, true, true},
		{"CRS only", map[string]any{"method": "GET", "path": "/api/users?user={{url:1;sleep(5000)}}"}, true, false},
		{"not blocked", map[string]any{"method": "GET", "path": "/search?q={{url:winter boots}}"}, false, false},
	} {
		verdict := inspectHeldOutCase(t, a, runtime, c.testCase)
		if verdict.blocked != c.blocked || (len(verdict.packIDs) != 0) != c.pack {
			t.Errorf("%s: blocked=%v packIDs=%v rules=%v; want blocked=%v pack=%v", c.name, verdict.blocked, verdict.packIDs, verdict.ruleIDs, c.blocked, c.pack)
		}
	}
}

// TestDetectionPackHeldOutCases pins the pack against the recorded held-out
// sets (owner decision 2026-12-22): every attack in a pack-owned set must be
// blocked by the whole engine, pack plus CRS, and the test reports per attack
// whether a pack rule matched or CRS alone covered it. An attack the engine
// does not block fails; nothing is waived. No benign look-alike may be
// matched by a pack rule. The cases are never edited to satisfy this test.
func TestDetectionPackHeldOutCases(t *testing.T) {
	a, runtime := packRuntime(t)
	var attacks, benign, packCovered, crsOnly int
	for class, cases := range heldOutCases(t) {
		for _, testCase := range cases {
			verdict := inspectHeldOutCase(t, a, runtime, testCase)
			id := testCaseString(testCase, "id")
			if testCaseString(testCase, "expect") != "block" {
				benign++
				if len(verdict.packIDs) != 0 {
					t.Errorf("%s %s: benign look-alike matched pack rules %v", class, id, verdict.packIDs)
				}
				continue
			}
			attacks++
			switch {
			case !verdict.blocked:
				t.Errorf("%s %s: the engine did not block the recorded attack (rules %v)", class, id, verdict.ruleIDs)
			case len(verdict.packIDs) != 0:
				packCovered++
				t.Logf("%s %s: blocked, pack rules %v", class, id, verdict.packIDs)
			default:
				crsOnly++
				t.Logf("%s %s: blocked, covered by CRS only (rules %v)", class, id, verdict.ruleIDs)
			}
		}
	}
	t.Logf("held-out attacks: %d; matched by a pack rule: %d; covered by CRS only: %d", attacks, packCovered, crsOnly)
	if attacks < 30 || benign < 20 {
		t.Fatalf("held-out corpus too small: %d attacks, %d benigns", attacks, benign)
	}
}

// mailAttack reproduces held-out case mail-a3 (header break then RCPT TO): the
// baseline measurement shows CRS alone lets it through, so any block on it
// comes from the pack's anomaly-score contribution.
func mailAttack() *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://heldout.test/contact",
		strings.NewReader("subject=Hello%0d%0aRCPT+TO%3Aattacker%40evil.com"))
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// TestDetectionPackBlocksThroughAnomalyScoring proves composition: a single
// pack hit raises the inbound anomaly score to the threshold and the CRS
// blocking evaluation (not the pack) decides, in the operator's mode.
func TestDetectionPackBlocksThroughAnomalyScoring(t *testing.T) {
	a, runtime := packRuntime(t)
	if _, blocked, _ := a.inspectManaged(runtime, mailAttack(), netip.MustParseAddr("198.51.100.1"), true); !blocked {
		t.Fatal("pack contribution did not reach the blocking evaluation")
	}
	// The same runtime in observe mode must report without blocking.
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	observe, e := compileManagedSignaturesWithPack(set, managedSignatureOptions{SetID: set.ID, Mode: "observe", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := observe.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	result, blocked, _ := a.inspectManaged(observe, mailAttack(), netip.MustParseAddr("198.51.100.1"), true)
	seen := false
	for _, id := range result.RuleIDs {
		seen = seen || detectionPackBand(id)
	}
	if !seen || blocked {
		t.Fatalf("observe mode: pack rule seen=%v blocked=%v", seen, blocked)
	}
}

// TestDetectionPackScopedExclusions pins that an operator can narrow a pack
// rule exactly like a CRS rule, and that unknown ids (pack disabled, or not
// in the compiled pack) stay rejected.
func TestDetectionPackScopedExclusions(t *testing.T) {
	a, runtime := packRuntime(t)
	result, blocked, _ := a.inspectManaged(runtime, mailAttack(), netip.MustParseAddr("198.51.100.1"), true)
	if !blocked {
		t.Fatalf("mail attack unexpectedly unblocked: %v", result.RuleIDs)
	}
	var fired []int
	for _, id := range result.RuleIDs {
		if detectionPackBand(id) {
			fired = append(fired, id)
		}
	}
	if len(fired) == 0 {
		t.Fatalf("no pack rule fired on the mail attack: %v", result.RuleIDs)
	}
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	excluded, e := compileManagedSignaturesWithPack(set, managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: fired}, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := excluded.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	result, blocked, _ = a.inspectManaged(excluded, mailAttack(), netip.MustParseAddr("198.51.100.1"), true)
	for _, id := range result.RuleIDs {
		if detectionPackBand(id) {
			t.Fatalf("excluded pack rule still fired: %v", result.RuleIDs)
		}
	}
	if blocked {
		t.Fatalf("attack blocked after excluding the pack rules that fired: %v", result.RuleIDs)
	}
	// Without the pack enabled the id is unknown and must be rejected.
	if _, e := compileManagedSignatures(set, managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{600000}}); e == nil {
		t.Fatal("pack id accepted as a known exclusion without the pack compiled")
	}
	// Inside the pack band but not shipped in this pack.
	if _, e := compileManagedSignaturesWithPack(set, managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{600999}}, pack); e == nil {
		t.Fatal("unshipped pack id accepted as a known exclusion")
	}
}

// TestDetectionPackRuntimeKeyAndReportable pins the cache and reportability
// wiring: the pack identity joins the runtime key, and pack rules are
// reportable through the same map the security telemetry reads.
func TestDetectionPackRuntimeKeyAndReportable(t *testing.T) {
	if !detectionPackBand(600000) || detectionPackBand(610000) || detectionPackBand(599999) {
		t.Fatal("detection pack band boundaries are wrong")
	}
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	if key := managedRuntimeKey(options); !strings.Contains(key, "detection_pack") {
		t.Fatalf("pack identity missing from runtime key: %q", key)
	}
	pack, _ := bundledDetectionPack(t)
	runtime, e := compileManagedSignaturesWithPack(set, options, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	if !runtime.Reportable[600000] || !runtime.Reportable[600035] || runtime.Reportable[600999] || !runtime.Reportable[942100] {
		t.Fatalf("reportable map does not cover the pack band: %v", runtime.Reportable)
	}
}
