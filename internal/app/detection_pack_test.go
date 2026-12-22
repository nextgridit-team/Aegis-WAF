package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	"domain-paths":     true, // #319 domain confirmation: file names in URL paths, not pack rules
	"command-mentions": true, // #325 command mentions: PowerShell names in text beside commands, not pack rules
	"custom-headers":   true, // #169 header inspection: payloads in headers
	"xml-entities":     true, // #164 XML inspection: DOCTYPE payloads
	"graphql-vars":     true, // #276 GraphQL confirmation: operators beside documents, {{url:...}} templates
	"odata-options":    true, // #297 OData confirmation: query options beside operators, not pack rules
	"json-lines":       true, // #304 JSON lines as text/plain: body format handling, not pack rules
	"graphql":          true, // #166 GraphQL confirmation: injection in document literals
	"text-media-types": true, // #182 CSV/TSV bodies: media-type handling, not pack rules
	"xml-media-types":  true, // #165 XML media types: media-type handling, not pack rules
	"link-values":      true, // #338 links and attributes: values that 932235 reads as commands, not pack rules
	"saml-post":        true, // #233 SAML confirmation: {{b64:...}} templates
	"saml-attributes":  true, // #255 SAML attribute names and values: {{b64:...}} templates
	"sentence-lines":   true, // #334 sentences: ordinary words that 932235 reads as commands, not pack rules
	"windows-lines":    true, // #364 sentences: ordinary words that the Windows command rules read as commands, not pack rules
	"quoted-mail":      true, // #355 quoted mail: header lines below a blank line beside injected ones, {{url:...}} templates
	"url-path":         true, // #195 path inspection: payloads in URL path segments
	"encoded-prose":    true, // #217 prose confirmation: percent-encoded prose in multipart/JSON
	"html-documents":   true, // #311 markup confirmation: complete documents and comments, not pack rules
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

// TestDetectionPackHeldOutCases pins the pack against the recorded held-out
// sets: every attack must be seen by a pack rule (adding to the anomaly score
// so the operator's mode and threshold decide), and no benign look-alike may
// be matched by a pack rule. The cases are never edited to satisfy this test.
func TestDetectionPackHeldOutCases(t *testing.T) {
	a, runtime := packRuntime(t)
	var attacks, benign int
	for class, cases := range heldOutCases(t) {
		for _, testCase := range cases {
			method := testCaseString(testCase, "method")
			if method == "" {
				method = "GET"
			}
			id := testCaseString(testCase, "id")
			path, e := expandHeldOutTemplates(testCaseString(testCase, "path"))
			if e != nil {
				t.Fatalf("%s %s: path: %v", class, id, e)
			}
			if path == "" {
				path = "/"
			}
			// The Python harness expands {{encoder:…}} templates in every
			// case string and marshals body_json (heldout_expand and
			// corpus_request_body); the builder does the same so the walker
			// replays the identical request.
			bodyText, jsonBody, multipartBody := "", false, false
			if raw, ok := testCase["body"].(string); ok {
				if bodyText, e = expandHeldOutTemplates(raw); e != nil {
					t.Fatalf("%s %s: body: %v", class, id, e)
				}
			} else if document, ok := testCase["body_json"].(map[string]any); ok {
				expanded, expandErr := expandHeldOutJSON(document)
				if expandErr != nil {
					t.Fatalf("%s %s: body_json: %v", class, id, expandErr)
				}
				encoded, marshalErr := json.Marshal(expanded)
				if marshalErr != nil {
					t.Fatalf("%s %s: body_json: %v", class, id, marshalErr)
				}
				bodyText, jsonBody = string(encoded), true
			} else if parts, ok := testCase["multipart"].([]any); ok {
				// tests/efficacy.py renders multipart parts itself
				// (corpus_request_body) after heldout_expand walks the
				// parts; the builder does the same, so the walker
				// replays the identical request.
				bodyText, multipartBody = heldOutMultipartBody(t, parts), true
			}
			body := strings.NewReader(bodyText)
			r := httptest.NewRequestWithContext(context.Background(), method, "http://heldout.test"+path, body)
			r.Header.Set("User-Agent", "Aegis-efficacy-heldout/1.0")
			r.Header.Set("Accept", "text/html")
			if headers, ok := testCase["headers"].(map[string]any); ok {
				if contentType, ok := headers["Content-Type"].(string); ok {
					r.Header.Set("Content-Type", contentType)
				} else if jsonBody {
					r.Header.Set("Content-Type", "application/json")
				} else if multipartBody {
					r.Header.Set("Content-Type", heldOutMultipartContentType)
				}
			} else if jsonBody {
				r.Header.Set("Content-Type", "application/json")
			} else if multipartBody {
				r.Header.Set("Content-Type", heldOutMultipartContentType)
			} else if body.Len() > 0 {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			result, _, _ := a.inspectManaged(runtime, r, netip.MustParseAddr("198.51.100.1"), true)
			var packIDs []int
			for _, id := range result.RuleIDs {
				if detectionPackBand(id) {
					packIDs = append(packIDs, id)
				}
			}
			expect := testCaseString(testCase, "expect")
			if expect == "block" {
				attacks++
				if len(packIDs) == 0 {
					t.Errorf("%s %s: no pack rule matched the recorded attack", class, id)
				}
			} else {
				benign++
				if len(packIDs) != 0 {
					t.Errorf("%s %s: benign look-alike matched pack rules %v", class, id, packIDs)
				}
			}
			if e := r.Body.Close(); e != nil {
				t.Fatal(e)
			}
		}
	}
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
