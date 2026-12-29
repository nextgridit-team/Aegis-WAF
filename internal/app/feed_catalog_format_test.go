package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func communityFixture(t *testing.T) (ruleManifest, map[string][]byte) {
	t.Helper()
	raw, e := os.ReadFile("../../rules/community/release-v5.json")
	if e != nil {
		t.Fatal(e)
	}
	base, _ := url.Parse(communityFeedURL)
	release, e := parseRuleManifest(raw, base)
	if e != nil {
		t.Fatal(e)
	}
	raw, e = os.ReadFile("../../rules/community/" + release.Package.Path)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = parseCataloguePackage(context.Background(), release, raw); e != nil {
		t.Fatal(e)
	}
	archive, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil {
		t.Fatal(e)
	}
	// Keep legacy manifest coverage independent of package directory layout.
	m := ruleManifest{SchemaVersion: 2, Name: release.Name, Revision: release.Revision, Rules: []manifestEntry{}}
	files := map[string][]byte{}
	for _, member := range archive.File {
		if !strings.HasPrefix(member.Name, "rules/") {
			continue
		}
		reader, e := member.Open()
		if e != nil {
			t.Fatal(e)
		}
		raw, e = io.ReadAll(reader)
		reader.Close()
		if e != nil {
			t.Fatal(e)
		}
		id := strings.TrimSuffix(filepath.Base(member.Name), ".json")
		sum := sha256.Sum256(raw)
		entry := manifestEntry{ID: id, Path: id + ".json", SHA256: hex.EncodeToString(sum[:])}
		m.Rules = append(m.Rules, entry)
		files[entry.Path] = raw
	}
	return m, files
}
func TestCommunityCatalogue(t *testing.T) {
	m, files := communityFixture(t)
	if len(m.Rules) < 2 || len(files) != len(m.Rules) {
		t.Fatal("expected independent PHP and Node files")
	}
	if len(m.Rules) > maxRulesPerSite {
		t.Fatal("official release exceeds the following baseline's rule budget; review execution capacity before publishing")
	}
}
func TestCatalogueFormatValidation(t *testing.T) {
	m, files := communityFixture(t)
	base, _ := url.Parse("https://example.com/feed/manifest.json")
	for _, path := range []string{"../rule.json", "/rule.json", "https://evil.example/rule.json", "%2e%2e/rule.json", "rules//a.json", "rule.json?token=x", "rule.json#fragment", "rules/./a.json", "rule\\x.json"} {
		if _, e := resolveRuleFile(base, path); e == nil {
			t.Fatal("unsafe rule path accepted", path)
		}
	}
	if u, e := resolveRuleFile(base, "rules/one.json"); e != nil || u != "https://example.com/feed/rules/one.json" {
		t.Fatal(u, e)
	}
	raw, _ := json.Marshal(m)
	if _, e := parseRuleManifest(append(raw, []byte(` {}`)...), base); e == nil {
		t.Fatal("accepted trailing JSON")
	}
	m.Rules = append(m.Rules, m.Rules[0])
	raw, _ = json.Marshal(m)
	if _, e := parseRuleManifest(raw, base); e == nil {
		t.Fatal("accepted duplicate entries")
	}
	m, _ = communityFixture(t)
	entry := m.Rules[0]
	raw = files[entry.Path]
	if _, e := parseCatalogueRule(t.Context(), append(raw, ' '), entry); e == nil {
		t.Fatal("accepted corrupted checksum")
	}
	var file feedRuleFile
	json.Unmarshal(raw, &file)
	file.Tests[0].ExpectedMatch = !file.Tests[0].ExpectedMatch
	raw, _ = json.Marshal(file)
	digest := sha256.Sum256(raw)
	entry.SHA256 = hex.EncodeToString(digest[:])
	if _, e := parseCatalogueRule(t.Context(), raw, entry); e == nil {
		t.Fatal("accepted failing regression vector")
	}
}
func TestCatalogueMultiFileFetch(t *testing.T) {
	m, files := communityFixture(t)
	manifest, _ := json.Marshal(m)
	count := 0
	a := &App{feedHTTP: dnsTestTransport(func(r *http.Request) (*http.Response, error) {
		count++
		if r.Header.Get("Accept") != "application/vnd.github.raw+json" {
			t.Error("GitHub raw media type missing")
		}
		raw := manifest
		if !strings.HasSuffix(r.URL.Path, "manifest.json") {
			raw = files[filepath.Base(r.URL.Path)]
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Etag": []string{"fixture"}}, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}
	_, items, _, tag, unchanged, e := a.fetchCatalogue(context.Background(), "https://api.github.com/repos/test/feed/contents/rules/manifest.json", "")
	if e != nil || unchanged || len(items) != len(m.Rules) || tag != "fixture" || count != len(m.Rules)+1 {
		t.Fatal("multi-file fetch failed", len(items), tag, count, e)
	}
}

// A schema-2 manifest served from the official URL must be refused before the
// legacy per-rule path: signature enforcement lives in the schema-3 branch, so
// accepting an older schema from the official origin would let a compromised
// origin skip verification entirely (the downgrade bypass).
func TestOfficialCatalogueRejectsSchemaDowngrade(t *testing.T) {
	// A well-formed legacy rule file (shape from rules/community/) with a
	// self-consistent digest, so the manifest itself is fully valid.
	rule, e := os.ReadFile("../../rules/community/contact-form-7-upload-directory-guard.json")
	if e != nil {
		t.Fatal(e)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(rule))
	manifest := map[string]any{
		"schema_version": 2,
		"name":           "Aegis community mitigation rules",
		"revision":       9,
		"rules":          []map[string]any{{"id": "contact-form-7-upload-directory-guard", "path": "rules/community/contact-form-7-upload-directory-guard.json", "sha256": digest}},
	}
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	app := &App{feedHTTP: dnsTestTransport(func(r *http.Request) (*http.Response, error) {
		body := rule
		if strings.HasSuffix(r.URL.Path, "release-v5.json") {
			body = raw
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	_, _, _, _, _, e = app.fetchCatalogue(context.Background(), communityFeedURL, "")
	if e == nil {
		t.Fatal("official catalogue accepted a schema-2 manifest (downgrade bypass)")
	}
	if !strings.Contains(e.Error(), "schema-3") {
		t.Fatal("downgrade rejection must name the schema-3 requirement", e)
	}
}

// The two release artifact kinds stay disjoint at the manifest gate: a
// schema-3 descriptor must not claim detection files, and a schema-4
// descriptor must carry them. Engines that only know one schema therefore
// reject the other kind's manifests cleanly instead of mis-parsing them.
func TestReleaseSchemasKeepArtifactKindsDisjoint(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "feed.test", Path: "/rules/"}
	descriptor := func(schema int, detections map[string]any) []byte {
		manifest := map[string]any{
			"schema_version": schema,
			"name":           "Aegis community mitigation rules",
			"revision":       12,
			"package": map[string]any{
				"path":       "community-rules.zip",
				"sha256":     "5f100bc636cb29a3f7b0dd4cfb135fa223396aec96eae0add9642855fba33050",
				"rule_count": 100,
				"size_bytes": 137910,
			},
		}
		if detections != nil {
			pkg, ok := manifest["package"].(map[string]any)
			if !ok {
				t.Fatal("descriptor lost its package")
			}
			pkg["detections"] = detections
		}
		raw, e := json.Marshal(manifest)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	if _, e := parseRuleManifest(descriptor(3, map[string]any{"file_count": 1}), base); e == nil || !strings.Contains(e.Error(), "version 3") {
		t.Fatal("a schema-3 release carrying detection files must be rejected", e)
	}
	if _, e := parseRuleManifest(descriptor(4, nil), base); e == nil || !strings.Contains(e.Error(), "version 4") {
		t.Fatal("a schema-4 release without a detection pack must be rejected", e)
	}
	if _, e := parseRuleManifest(descriptor(3, nil), base); e != nil {
		t.Fatal("a schema-3 release without detection files must still parse", e)
	}
	if _, e := parseRuleManifest(descriptor(4, map[string]any{"file_count": 5}), base); e != nil {
		t.Fatal("a schema-4 release with a detection pack must parse", e)
	}
}
