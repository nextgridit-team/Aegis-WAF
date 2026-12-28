package app

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

// bundledDetectionPack loads the pack exactly as the feed path would: the
// embedded community release parses into detection files, mounted under the
// pack namespace a feed's row would use.
func bundledDetectionPack(t testing.TB) (detectionPack, int) {
	t.Helper()
	raw, e := os.ReadFile("../../rules/community/release-v5.json")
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
	if manifest.SchemaVersion != 4 && manifest.SchemaVersion != 5 {
		t.Fatalf("shipped release must be schema 4 or schema 5 (detections), got %d", manifest.SchemaVersion)
	}
	if manifest.Package.Detections == nil {
		t.Fatal("shipped release must declare a detection pack")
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
	digest, e := mountedDetectionPackDigest(pack.Files)
	if e != nil {
		t.Fatal(e)
	}
	pack.Digest = digest
	return pack, len(detections)
}

// compilePackRuntime compiles from the derived set a detection-pack policy
// refresh would build (see mergedDetectionSet), with the shared-engine
// compile's three-value return: the tests must carry the validated options
// on their requests the way a binding carries them, or the per-transaction
// tuning reads unset fields. The pack joins the set only when the options
// select it, exactly as the snapshot refresh derives the set.
func compilePackRuntime(t testing.TB, set signatureSet, options managedSignatureOptions, pack detectionPack) (*managedSignatureRuntime, managedSignatureOptions, error) {
	t.Helper()
	merged := set
	if options.DetectionPack {
		var e error
		merged, e = mergedDetectionSet(set, pack)
		if e != nil {
			return nil, options, e
		}
	}
	runtime, validated, e := compileManagedSignatures(merged, options)
	return runtime, validated, e
}

func packRuntime(t *testing.T) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, count := bundledDetectionPack(t)
	if count == 0 {
		t.Fatal("shipped release carries no detection files")
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	runtime, options, e := testRuntimeFor(set, options, &pack)
	if e != nil {
		t.Fatal(e)
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, options
}

// nonPackClasses are held-out sets recorded for detection mechanisms the pack
// does not own; see the skip in heldOutCases for why they are not walked here.
var nonPackClasses = map[string]bool{
	"upload-names":         true, // #252 upload-name confirmation: attacks in multipart file names
	"base64":               true, // #154 decode inspection: {{b64:...}} templates
	"tag-parentheses":      true, // #424 HTML tags in front of a parenthesis that 932130 reads as process substitution, not pack rules
	"natural-language":     true, // #156 prose confirmation: {{url:...}} templates
	"semicolon-time":       true, // #804 sentence check for a time phrase after a semicolon, {{url:...}} templates, not pack rules
	"script-words":         true, // #459 words such as confirm or import in front of a remark in parentheses, beside JavaScript calls, {{url:...}} templates, not pack rules
	"calculations":         true, // #432 arithmetic and functions with numbers beside SQL and PHP expressions, {{url:...}} templates, not pack rules
	"browser-beacons":      true, // #286 browser reports and beacons: media-type handling, not pack rules
	"formulas":             true, // #382 spreadsheet formulas beside SQL with IF(), {{url:...}} templates, not pack rules
	"image-data-urls":      true, // #296 image confirmation: images and their look-alikes as data URLs, not pack rules
	"semicolon-verbs":      true, // #445 sentences with a verb behind a semicolon beside stacked SQL statements, {{url:...}} templates, not pack rules
	"semicolon-statements": true, // #602 complete SQL statements behind a semicolon beside ordinary sentences with one, {{url:...}} templates
	"domain-paths":         true, // #319 domain confirmation: file names in URL paths, not pack rules
	"command-mentions":     true, // #325 command mentions: PowerShell names in text beside commands, not pack rules
	"file-mentions":        true, // #371 file names in text beside names and paths as values, not pack rules
	"regex-counts":         true, // #397 regular expressions with counts beside brace expansion, {{url:...}} templates, not pack rules
	"list-verbs":           true, // #429 list items that begin with Create or Select beside SQL statements, {{url:...}} templates, not pack rules
	"list-verb-items":      true, // #490 short list items that begin with an ordinary verb, {{url:...}} templates, not pack rules
	"menu-legends":         true, // #568 restaurant menu allergen legends that 932235 reads as shell commands, not pack rules
	"number-statements":    true, // #518 statements behind a plain number beside prose and list text, {{url:...}} templates, not pack rules
	"custom-headers":       true, // #169 header inspection: payloads in headers
	"xml-entities":         true, // #164 XML inspection: DOCTYPE payloads
	"function-words":       true, // #452 words such as user or database in front of a remark in parentheses, beside SQL function calls, {{url:...}} templates, not pack rules
	"percentages":          true, // #483 a percentage in front of a bracket, beside SQL that uses a percent sign, {{url:...}} templates, not pack rules
	"route-path-patterns":  true, // #499 route path patterns that 600010 and 932130 read as an LDAP filter and a shell expression, not pack rules
	"path-command-names":   true, // #701 URL paths ending in a command name on stored v4.30.0 sets, not pack rules
	"directory-settings":   true, // #570 directory distinguished names and filters that 600010 and 932235 read as an LDAP filter and a shell command, not pack rules
	"function-calls":       true, // #484 ordinary function calls in automation expressions, beside SQL function calls and quoted SQL, {{url:...}} templates, not pack rules
	"geometry":             true, // #485 well-known-text geometry literals, beside SQL that calls a geometry name, {{url:...}} templates, not pack rules
	"graphql-vars":         true, // #276GraphQL confirmation: operators beside documents, {{url:...}} templates
	"odata-options":        true, // #297 OData confirmation: query options beside operators, not pack rules
	"json-lines":           true, // #304 JSON lines as text/plain: body format handling, not pack rules
	"graphql":              true, // #166 GraphQL confirmation: injection in document literals
	"text-media-types":     true, // #182 CSV/TSV bodies: media-type handling, not pack rules
	"xml-media-types":      true, // #165 XML media types: media-type handling, not pack rules
	"link-values":          true, // #338 links and attributes: values that 932235 reads as commands, not pack rules
	"entity-words":         true, // #352 words behind an ampersand or entity that 932235 reads as commands, not pack rules
	"clause-words":         true, // #392 ordinary words behind a semicolon or ampersand that 932235 reads as commands, not pack rules
	"saml-post":            true, // #233 SAML confirmation: {{b64:...}} templates
	"saml-attributes":      true, // #255 SAML attribute names and values: {{b64:...}} templates
	"math-notation":        true, // #434 formulas in LaTeX notation beside shell and PHP expressions, {{url:...}} templates, not pack rules
	"ldap-lookalikes":      true, // #415 footnotes, formulas and patterns that 600010 reads as LDAP filters, {{url:...}} templates
	"bracketed-sums":       true, // #491 products of bracketed sums and exercise-sheet markers that 600010 reads as LDAP filters, {{url:...}} templates
	"sentence-lines":       true, // #334 sentences: ordinary words that 932235 reads as commands, not pack rules
	"job-ad-sentences":     true, // #500, #600 sentences: ordinary words such as time or make that 932230, 932235, 932250 and 932340 read as commands, not pack rules
	"windows-lines":        true, // #364 sentences: ordinary words that the Windows command rules read as commands, not pack rules
	"quoted-mail":          true, // #355 quoted mail: header lines below a blank line beside injected ones, {{url:...}} templates
	"url-path":             true, // #195 path inspection: payloads in URL path segments
	"encoded-prose":        true, // #217 prose confirmation: percent-encoded prose in multipart/JSON
	"html-documents":       true, // #311 markup confirmation: complete documents and comments, not pack rules
	"html-markup":          true, // #242 markup waiver: HTML-tag markup a strict parser proves inert
	"html-image-data-urls": true, // #300 picture confirmation: data URLs in img src, inert-markup rules
	"list-search-text":     true, // #251 list/search text confirmation: {{url:...}} templates

	"quoted-placeholders":   true, // #308 placeholder confirmation: quoted placeholders beside array and JSON operators, not pack rules
	"template-placeholders": true, // #305 template confirmation: ${name} texts, not pack rules
	"http-version-text":     true, // #314 protocol mentions: HTTP versions in text beside split responses and requests, not pack rules
	"plain-text-documents":  true, // #665 INI, TOML and N-Triples documents sent as text/plain: body format handling, not pack rules
	"plain-text-percent":    true, // #734 bare percent sign beside = in text/plain: body format handling, not pack rules
}

// testCaseString reads an optional string field from a recorded held-out
// case; a missing or mistyped field reads as the zero value.
func testCaseString(testCase map[string]any, key string) string {
	if v, ok := testCase[key].(string); ok {
		return v
	}
	return ""
}

// heldOutTemplate is the {{encoder:TEXT}} shape tests/efficacy.py expands
// for held-out cases (HELDOUT_TEMPLATE there). Like the Python regex, the
// closing "}}" is the last of a run of braces, so a JSON payload keeps its
// own trailing brace; expandHeldOutTemplates enforces that after the match.
var heldOutTemplate = regexp.MustCompile(`(?s)\{\{([a-z0-9,]+):(.*?)\}\}`)

// expandHeldOutTemplates expands every {{encoder:TEXT}} template in value
// the way tests/efficacy.py's heldout_expand does, so the walker replays the
// same request the Python harness sends. An unknown encoder name is an
// error, never a silent pass-through: an unexpanded template would send a
// different request than the efficacy harness and quietly mis-score the
// case.
func expandHeldOutTemplates(value string) (string, error) {
	var out strings.Builder
	for {
		location := heldOutTemplate.FindStringSubmatchIndex(value)
		if location == nil {
			out.WriteString(value)
			return out.String(), nil
		}
		// The non-greedy match ends at the first "}}"; a payload that ends
		// in "}" keeps it by closing at the end of the brace run instead.
		end := location[1]
		for end < len(value) && value[end] == '}' {
			end++
		}
		expanded, e := applyHeldOutEncoders(value[location[2]:location[3]], value[location[4]:end-2])
		if e != nil {
			return "", e
		}
		out.WriteString(value[:location[0]])
		out.WriteString(expanded)
		value = value[end:]
	}
}

// applyHeldOutEncoders applies the comma-separated encoder names left to
// right, mirroring tests/efficacy.py's HELDOUT_ENCODERS so both harnesses
// expand a template to identical bytes.
func applyHeldOutEncoders(spec, text string) (string, error) {
	for _, name := range strings.Split(spec, ",") {
		switch name {
		case "b64":
			text = base64.StdEncoding.EncodeToString([]byte(text))
		case "b64raw":
			text = base64.RawStdEncoding.EncodeToString([]byte(text))
		case "b64url":
			text = base64.RawURLEncoding.EncodeToString([]byte(text))
		case "url":
			text = percentEncodeAll(text)
		default:
			return "", fmt.Errorf("unknown held-out encoder %q", name)
		}
	}
	return text, nil
}

// percentEncodeAll percent-encodes every byte outside the RFC 3986
// unreserved set, matching urllib.parse.quote(text, safe="") so a {{url:…}}
// template expands to the same bytes in both harnesses.
func percentEncodeAll(text string) string {
	var out strings.Builder
	for _, b := range []byte(text) {
		switch {
		case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9',
			b == '-', b == '_', b == '.', b == '~':
			out.WriteByte(b)
		default:
			fmt.Fprintf(&out, "%%%02X", b)
		}
	}
	return out.String()
}

// expandHeldOutJSON expands templates inside a body_json value (strings,
// nested objects and arrays), mirroring heldout_expand's recursion, so the
// marshalled body carries the same payload bytes the Python harness sends.
func expandHeldOutJSON(value any) (any, error) {
	switch typed := value.(type) {
	case string:
		return expandHeldOutTemplates(typed)
	case map[string]any:
		expanded := make(map[string]any, len(typed))
		for key, item := range typed {
			value, e := expandHeldOutJSON(item)
			if e != nil {
				return nil, fmt.Errorf("body_json field %q: %w", key, e)
			}
			expanded[key] = value
		}
		return expanded, nil
	case *heldOutJSONObject:
		expanded := &heldOutJSONObject{values: make(map[string]any, len(typed.keys))}
		for _, key := range typed.keys {
			value, e := expandHeldOutJSON(typed.values[key])
			if e != nil {
				return nil, fmt.Errorf("body_json field %q: %w", key, e)
			}
			expanded.set(key, value)
		}
		return expanded, nil
	case []any:
		expanded := make([]any, len(typed))
		for index, item := range typed {
			value, e := expandHeldOutJSON(item)
			if e != nil {
				return nil, fmt.Errorf("body_json item %d: %w", index, e)
			}
			expanded[index] = value
		}
		return expanded, nil
	default:
		return value, nil
	}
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
		cases, e := decodeHeldOutCases(raw)
		if e != nil {
			t.Fatalf("%s: %v", entry.Name(), e)
		}
		classes[entry.Name()] = cases
	}
	return classes
}

// TestDetectionPackHeldOutCases pins the pack against the recorded held-out
// sets (owner decision 2026-12-22): every attack in a pack-owned set must be
// blocked by the whole engine, pack plus CRS, and the test reports per attack
// whether a pack rule matched or CRS alone covered it. An attack the engine
// does not block fails; nothing is waived. No benign look-alike may be
// matched by a pack rule. The cases are never edited to satisfy this test.
func TestDetectionPackHeldOutCases(t *testing.T) {
	a, runtime, options := packRuntime(t)
	var attacks, benign, packCovered, crsOnly int
	for class, cases := range heldOutCases(t) {
		for _, testCase := range cases {
			verdict := inspectHeldOutCase(t, a, runtime, options, testCase)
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
	a, runtime, options := packRuntime(t)
	if _, blocked, _ := a.inspectManaged(runtime, options, mailAttack(), netip.MustParseAddr("198.51.100.1"), true); !blocked {
		t.Fatal("pack contribution did not reach the blocking evaluation")
	}
	// The same runtime in observe mode must report without blocking.
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	observeOptions := managedSignatureOptions{SetID: set.ID, Mode: "observe", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	observe, observeOptions, e := compilePackRuntime(t, set, observeOptions, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := observe.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	result, blocked, _ := a.inspectManaged(observe, observeOptions, mailAttack(), netip.MustParseAddr("198.51.100.1"), true)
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
	a, runtime, options := packRuntime(t)
	result, blocked, _ := a.inspectManaged(runtime, options, mailAttack(), netip.MustParseAddr("198.51.100.1"), true)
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
	excludedOptions := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: fired}
	excluded, excludedOptions, e := compilePackRuntime(t, set, excludedOptions, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := excluded.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	result, blocked, _ = a.inspectManaged(excluded, excludedOptions, mailAttack(), netip.MustParseAddr("198.51.100.1"), true)
	for _, id := range result.RuleIDs {
		if detectionPackBand(id) {
			t.Fatalf("excluded pack rule still fired: %v", result.RuleIDs)
		}
	}
	if blocked {
		t.Fatalf("attack blocked after excluding the pack rules that fired: %v", result.RuleIDs)
	}
	// Without the pack enabled the id is unknown and must be rejected.
	if _, _, e := compileManagedSignatures(set, managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{600000}}); e == nil {
		t.Fatal("pack id accepted as a known exclusion without the pack compiled")
	}
	// Inside the pack band but not shipped in this pack.
	if _, _, e := compilePackRuntime(t, set, managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{600999}}, pack); e == nil {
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
	if key := managedEngineKey(options); !strings.Contains(key, "detection_pack") {
		t.Fatalf("pack identity missing from runtime key: %q", key)
	}
	pack, _ := bundledDetectionPack(t)
	runtime, _, e := compilePackRuntime(t, set, options, pack)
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
