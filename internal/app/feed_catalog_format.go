package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type ruleManifest struct {
	SchemaVersion int               `json:"schema_version"`
	Name          string            `json:"name"`
	Revision      int               `json:"revision"`
	Rules         []manifestEntry   `json:"rules"`
	Package       *cataloguePackage `json:"package,omitempty"`
	Signature     *releaseSignature `json:"signature,omitempty"`
}
type manifestEntry struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type catalogueMetadata struct {
	Revision          int      `json:"revision"`
	Pack              string   `json:"pack"`
	Technology        []string `json:"technology"`
	TechnologyScoped  bool     `json:"technology_scoped"`
	CVEs              []string `json:"cves"`
	Description       string   `json:"description"`
	AffectedVersions  string   `json:"affected_versions"`
	Coverage          string   `json:"coverage"`
	Limitations       string   `json:"limitations"`
	FalsePositiveRisk string   `json:"false_positive_risk"`
	References        []string `json:"references"`
}
type feedRuleFile struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"id"`
	catalogueMetadata
	Rule  RuleSpec            `json:"rule"`
	Tests []catalogueRuleTest `json:"tests"`
}
type catalogueRuleTest struct {
	Name          string            `json:"name"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body"`
	ExpectedMatch bool              `json:"expected_match"`
}
type catalogueCandidate struct {
	File   feedRuleFile
	Digest string
}

var cveName = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
var fileDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func strictFeedJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return invalid("invalid or unsupported feed JSON")
	}
	return nil
}
func resolveRuleFile(base *url.URL, path string) (string, error) {
	return resolveFeedFile(base, path, ".json")
}
func resolveFeedFile(base *url.URL, path, extension string) (string, error) {
	if len(path) == 0 || len(path) > 240 || !strings.HasSuffix(path, extension) {
		return "", invalid("feed path must be a relative filename with the expected extension")
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." || !namedKey.MatchString(part) {
			return "", invalid("rule paths must stay beneath the manifest directory")
		}
	}
	// namedKey excludes URL escapes, query strings, credentials and alternate origins.
	relative, e := url.Parse(path)
	if e != nil || relative.IsAbs() || relative.Host != "" {
		return "", invalid("invalid relative rule path")
	}
	target := base.ResolveReference(relative)
	if _, e = feedURL(target.String()); e != nil {
		return "", e
	}
	return target.String(), nil
}
func parseRuleManifest(raw []byte, base *url.URL) (ruleManifest, error) {
	var m ruleManifest
	if len(raw) > 1<<20 {
		return m, invalid("manifest exceeds 1 MiB")
	}
	if e := strictFeedJSON(raw, &m); e != nil {
		return m, e
	}
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 120 || m.Revision < 1 || m.Revision > 1000000 {
		return m, invalid("release requires name and positive revision")
	}
	if m.SchemaVersion == 3 {
		pkg := m.Package
		if len(raw) > 4096 || m.Rules != nil || pkg == nil || pkg.Detections != nil || !fileDigest.MatchString(pkg.SHA256) || pkg.RuleCount < 0 || pkg.RuleCount > maxPackedCatalogueRules || pkg.SizeBytes < 22 || pkg.SizeBytes > maxCataloguePackageBytes {
			return m, invalid("version 3 requires a small release descriptor and bounded ZIP package")
		}
		if _, e := resolveFeedFile(base, pkg.Path, ".zip"); e != nil {
			return m, e
		}
		return m, nil
	}
	if m.SchemaVersion == 4 {
		pkg := m.Package
		if len(raw) > 4096 || m.Rules != nil || pkg == nil || pkg.Detections == nil || pkg.Detections.FileCount < 1 || pkg.Detections.FileCount > maxDetectionPackFiles || !fileDigest.MatchString(pkg.SHA256) || pkg.RuleCount < 0 || pkg.RuleCount > maxPackedCatalogueRules || pkg.SizeBytes < 22 || pkg.SizeBytes > maxCataloguePackageBytes {
			return m, invalid("version 4 requires a small release descriptor, a bounded ZIP package and a detection pack")
		}
		if _, e := resolveFeedFile(base, pkg.Path, ".zip"); e != nil {
			return m, e
		}
		return m, nil
	}
	if m.SchemaVersion != 2 || m.Package != nil || m.Signature != nil || m.Rules == nil || len(m.Rules) > 100 {
		return m, invalid("use a version 3 or 4 release or a version 2 manifest with at most 100 entries")
	}
	seen, paths := map[string]bool{}, map[string]bool{}
	for _, entry := range m.Rules {
		if len(entry.ID) < 1 || len(entry.ID) > 64 || !namedKey.MatchString(entry.ID) || seen[entry.ID] || paths[entry.Path] || !fileDigest.MatchString(entry.SHA256) {
			return m, invalid("manifest IDs/paths must be unique and checksums must be lowercase SHA256")
		}
		if _, e := resolveRuleFile(base, entry.Path); e != nil {
			return m, e
		}
		seen[entry.ID] = true
		paths[entry.Path] = true
	}
	return m, nil
}

// decodeRuleFile verifies a rule file's size and checksum and decodes it.
func decodeRuleFile(raw []byte, entry manifestEntry) (feedRuleFile, error) {
	var f feedRuleFile
	if len(raw) > 64<<10 {
		return f, invalid("rule file exceeds 64 KiB")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != entry.SHA256 {
		return f, invalid("rule file checksum mismatch")
	}
	if e := strictFeedJSON(raw, &f); e != nil {
		return f, e
	}
	return f, nil
}

// validateRuleIdentity rejects rules whose envelope does not match the
// manifest entry.
func validateRuleIdentity(f feedRuleFile, entry manifestEntry) error {
	if f.SchemaVersion != 1 || f.ID != entry.ID || f.Revision < 1 || f.Revision > 1000000 {
		return invalid("rule requires matching ID, revision, pack, technology and references")
	}
	return nil
}

// validateRuleMetadata rejects missing or oversized rule metadata fields.
func validateRuleMetadata(f feedRuleFile) error {
	if strings.TrimSpace(f.Pack) == "" || len(f.Pack) > 120 || len(f.Technology) == 0 || len(f.Technology) > 8 || len(f.CVEs) > 16 || len(f.References) == 0 || len(f.References) > 8 {
		return invalid("rule requires matching ID, revision, pack, technology and references")
	}
	return nil
}

// validateRuleFields rejects missing or oversized applicability fields and
// technology labels.
func validateRuleFields(f feedRuleFile) error {
	for _, value := range []string{f.Description, f.AffectedVersions, f.Coverage, f.Limitations, f.FalsePositiveRisk} {
		if strings.TrimSpace(value) == "" || len(value) > 2000 {
			return invalid("rule applicability and mitigation limits are required (up to 2000 bytes each)")
		}
	}
	for _, value := range f.Technology {
		if len(value) < 1 || len(value) > 64 {
			return invalid("invalid technology label")
		}
	}
	return nil
}

// validateRuleReferences rejects malformed CVE identifiers and non-HTTPS
// advisory references.
func validateRuleReferences(f feedRuleFile) error {
	for _, cve := range f.CVEs {
		if !cveName.MatchString(cve) {
			return invalid("invalid CVE identifier")
		}
	}
	for _, reference := range f.References {
		u, e := url.Parse(reference)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(reference) > 2048 {
			return invalid("advisory references must be HTTPS URLs")
		}
	}
	return nil
}

// validateRuleTestCase rejects structurally invalid regression cases.
func validateRuleTestCase(test catalogueRuleTest) error {
	if len(test.Name) < 1 || len(test.Name) > 120 || !methodName.MatchString(test.Method) || !strings.HasPrefix(test.Path, "/") || strings.HasPrefix(test.Path, "//") || len(test.Path) > 1024 || len(test.Body) > 4096 || len(test.Headers) > 16 {
		return invalid("invalid or oversized rule regression case")
	}
	return nil
}

// runRuleTestCase replays one regression case against the compiled rule and
// reports whether it matched.
func runRuleTestCase(ctx context.Context, test catalogueRuleTest, compiled compiledRule) (bool, error) {
	if e := validateRuleTestCase(test); e != nil {
		return false, e
	}
	request, e := http.NewRequestWithContext(ctx, test.Method, "https://feed-test.invalid"+test.Path, strings.NewReader(test.Body))
	if e != nil {
		return false, invalid("invalid regression request")
	}
	for key, value := range test.Headers {
		if len(key) > 64 || len(value) > 4096 || strings.ContainsAny(key+value, "\r\n") {
			return false, invalid("invalid regression header")
		}
		request.Header.Set(key, value)
	}
	facts := newRequestFacts(request)
	result := compiled.evaluate(facts.get)
	if result == "unknown" || (result == "matched") != test.ExpectedMatch {
		return false, invalid("rule regression case failed: " + test.Name)
	}
	return test.ExpectedMatch, nil
}

// runCatalogueRuleTests replays the rule's regression cases and requires at
// least one matching and one nonmatching case.
func runCatalogueRuleTests(ctx context.Context, f feedRuleFile, compiled compiledRule) error {
	if len(f.Tests) < 2 || len(f.Tests) > 16 {
		return invalid("provide 2–16 rule regression cases")
	}
	positive, negative := false, false
	for _, test := range f.Tests {
		matched, e := runRuleTestCase(ctx, test, compiled)
		if e != nil {
			return e
		}
		if matched {
			positive = true
		} else {
			negative = true
		}
	}
	if !positive || !negative {
		return invalid("include matching and nonmatching regression cases")
	}
	return nil
}

func parseCatalogueRule(ctx context.Context, raw []byte, entry manifestEntry) (feedRuleFile, error) {
	f, e := decodeRuleFile(raw, entry)
	if e != nil {
		return f, e
	}
	if e := validateRuleIdentity(f, entry); e != nil {
		return f, e
	}
	if e := validateRuleMetadata(f); e != nil {
		return f, e
	}
	if e := validateRuleFields(f); e != nil {
		return f, e
	}
	if e := validateRuleReferences(f); e != nil {
		return f, e
	}
	f.Rule.Scope.SiteID = 1
	f.Rule.Action = "observe"
	f.Rule.EvidenceIDs = nil
	compiled, e := compileRule(f.Rule)
	if e != nil {
		return f, invalid("invalid catalogue rule: " + e.Error())
	}
	if e := runCatalogueRuleTests(ctx, f, compiled); e != nil {
		return f, e
	}
	return f, nil
}

func (a *App) fetchFeedBytes(ctx context.Context, rawURL, etag string, limit int64) ([]byte, string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	parsed, e := feedURL(rawURL)
	if e != nil {
		return nil, "", false, e
	}
	request, e := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if e != nil {
		return nil, "", false, e
	}
	request.Header.Set("Accept", "application/json")
	if parsed.Hostname() == "api.github.com" && strings.HasPrefix(parsed.Path, "/repos/") && strings.Contains(parsed.Path, "/contents/") {
		request.Header.Set("Accept", "application/vnd.github.raw+json")
	}
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	transport := a.feedHTTP
	if transport == nil {
		transport = feedTransport()
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, e := client.Do(request)
	if e != nil {
		return nil, "", false, apiError{502, "feed download failed; check DNS, HTTPS and certificate trust"}
	}
	defer response.Body.Close()
	if response.StatusCode == 304 && etag != "" {
		return nil, etag, true, nil
	}
	if response.StatusCode != 200 {
		return nil, "", false, apiError{502, "feed file returned an unsuccessful HTTP status"}
	}
	raw, e := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, "", false, invalid("feed file exceeds its size limit or could not be read")
	}
	tag := response.Header.Get("ETag")
	if len(tag) > 256 {
		tag = ""
	}
	return raw, tag, false, nil
}

// fetchReleaseCatalogue fetches and verifies a schema-3/4 release package.
func (a *App) fetchReleaseCatalogue(ctx context.Context, rawURL string, base *url.URL, m ruleManifest, tag string) ([]catalogueCandidate, []detectionFile, string, error) {
	target, e := resolveFeedFile(base, m.Package.Path, ".zip")
	if e != nil {
		return nil, nil, "", e
	}
	raw, _, _, e := a.fetchFeedBytes(ctx, target, "", maxCataloguePackageBytes)
	if e != nil {
		return nil, nil, "", e
	}
	// Official releases must verify against the pinned release workflow;
	// custom sources without a signature stay usable but explicitly untrusted.
	if e := verifyReleaseSignature(raw, m.Signature, rawURL == communityFeedURL); e != nil {
		return nil, nil, "", e
	}
	items, detections, e := parseCataloguePackage(ctx, m, raw)
	return items, detections, tag, e
}

// fetchRulesCatalogue fetches each rule file of a schema-2 manifest.
func (a *App) fetchRulesCatalogue(ctx context.Context, base *url.URL, m ruleManifest, tag string) ([]catalogueCandidate, string, error) {
	result := []catalogueCandidate{}
	var total int
	for _, entry := range m.Rules {
		target, e := resolveRuleFile(base, entry.Path)
		if e != nil {
			return nil, "", e
		}
		raw, _, _, e := a.fetchFeedBytes(ctx, target, "", 64<<10)
		if e != nil {
			return nil, "", e
		}
		total += len(raw)
		if total > 8<<20 {
			return nil, "", errors.New("catalogue download exceeds 8 MiB")
		}
		file, e := parseCatalogueRule(ctx, raw, entry)
		if e != nil {
			return nil, "", e
		}
		result = append(result, catalogueCandidate{File: file, Digest: entry.SHA256})
	}
	return result, tag, nil
}

func (a *App) fetchCatalogue(ctx context.Context, rawURL, etag string) (ruleManifest, []catalogueCandidate, []detectionFile, string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var m ruleManifest
	raw, tag, unchanged, e := a.fetchFeedBytes(ctx, rawURL, etag, 1<<20)
	if e != nil || unchanged {
		return m, nil, nil, tag, unchanged, e
	}
	base, e := url.Parse(rawURL)
	if e != nil {
		return m, nil, nil, "", false, invalid("catalogue source URL is invalid")
	}
	m, e = parseRuleManifest(raw, base)
	if e != nil {
		return m, nil, nil, "", false, e
	}
	// The official channel is release-driven: every manifest it serves must
	// be a signed schema-3 or schema-4 release. Accepting an older schema from
	// the official URL would let an origin compromise skip signature
	// enforcement (which lives in the package branch below) by serving
	// schema 2.
	if rawURL == communityFeedURL && m.SchemaVersion != 3 && m.SchemaVersion != 4 {
		return m, nil, nil, "", false, fmt.Errorf("official catalogue must be a signed schema-3 or schema-4 release manifest (got schema %d)", m.SchemaVersion)
	}
	if m.SchemaVersion == 3 || m.SchemaVersion == 4 {
		items, detections, pkgTag, e := a.fetchReleaseCatalogue(ctx, rawURL, base, m, tag)
		return m, items, detections, pkgTag, false, e
	}
	items, rulesTag, e := a.fetchRulesCatalogue(ctx, base, m, tag)
	return m, items, nil, rulesTag, false, e
}
