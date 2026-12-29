package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// releaseDigestFixture returns a fresh schema-5 manifest fixture.
func releaseDigestFixture() ruleManifest {
	return ruleManifest{
		SchemaVersion: 5,
		Name:          "Aegis community mitigation rules",
		Revision:      70,
		Package: &cataloguePackage{
			Path:      "community-rules-v5.zip",
			SHA256:    strings.Repeat("a", 64),
			RuleCount: 100,
			SizeBytes: 176127,
		},
		Selection: &releaseSelection{
			Recommended: []string{"rule-a", "rule-b"},
			Rationale:   "Reviewed defaults.",
		},
	}
}

func TestManifestDigestIgnoresReleaseSignature(t *testing.T) {
	manifest := releaseDigestFixture()
	unsigned, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(unsigned)
	want := hex.EncodeToString(sum[:])
	got, e := manifestDigest(manifest)
	if e != nil {
		t.Fatal(e)
	}
	if got != want {
		t.Fatalf("unsigned manifest digest changed: got %s want %s", got, want)
	}
	signed := manifest
	signed.Signature = &releaseSignature{
		Algorithm:        releaseSignatureAlgorithm,
		Certificate:      "certificate",
		Value:            "value",
		IntegratedTimeMS: 1700000000000,
	}
	signedDigest, e := manifestDigest(signed)
	if e != nil {
		t.Fatal(e)
	}
	if signedDigest != want {
		t.Fatalf("signing changed the manifest digest: got %s want %s", signedDigest, want)
	}
}

func TestManifestDigestChangesWithReleaseContents(t *testing.T) {
	base, e := manifestDigest(releaseDigestFixture())
	if e != nil {
		t.Fatal(e)
	}
	cases := []struct {
		name   string
		mutate func(*ruleManifest)
	}{
		{"name", func(m *ruleManifest) { m.Name += " changed" }},
		{"package", func(m *ruleManifest) { m.Package.SHA256 = strings.Repeat("b", 64) }},
		{"selection", func(m *ruleManifest) { m.Selection.Rationale += " changed" }},
		{"revision", func(m *ruleManifest) { m.Revision++ }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manifest := releaseDigestFixture()
			tc.mutate(&manifest)
			digest, e := manifestDigest(manifest)
			if e != nil {
				t.Fatal(e)
			}
			if digest == base {
				t.Fatalf("changing %s kept the manifest digest %s", tc.name, base)
			}
		})
	}
}
