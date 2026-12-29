package app

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// signedReleaseDescriptor returns a descriptor with a test release
// signature covering the package bytes.
func signedReleaseDescriptor(t *testing.T, authority testReleaseAuthority, manifest ruleManifest, archive []byte) []byte {
	t.Helper()
	manifest.Signature = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// cloneRuleManifest reparses a descriptor through the production parser so
// each test case mutates its own copy.
func cloneRuleManifest(t *testing.T, manifest ruleManifest) ruleManifest {
	t.Helper()
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	base, e := url.Parse(communityFeedURL)
	if e != nil {
		t.Fatal(e)
	}
	clone, e := parseRuleManifest(raw, base)
	if e != nil {
		t.Fatal(e)
	}
	return clone
}

// rewriteCommunityArchive repacks the release archive, letting mutate change
// member contents before the new package bytes are built.
func rewriteCommunityArchive(t *testing.T, raw []byte, mutate func(string, []byte) []byte) []byte {
	t.Helper()
	reader, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil {
		t.Fatal(e)
	}
	names := make([]string, 0, len(reader.File))
	contents := make([][]byte, 0, len(reader.File))
	for _, member := range reader.File {
		file, e := member.Open()
		if e != nil {
			t.Fatal(e)
		}
		content, readErr := io.ReadAll(file)
		closeErr := file.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		if mutate != nil {
			content = mutate(member.Name, content)
		}
		names = append(names, member.Name)
		contents = append(contents, content)
	}
	return testArchive(t, names, contents, false)
}

// updatePackageDescriptor points a descriptor at new package bytes.
func updatePackageDescriptor(manifest *ruleManifest, archive []byte) {
	sum := sha256.Sum256(archive)
	manifest.Package.SHA256 = hex.EncodeToString(sum[:])
	manifest.Package.SizeBytes = int64(len(archive))
}

// signedReleaseSource serves one descriptor and package pair for a feed sync.
type signedReleaseSource struct {
	descriptor []byte
	archive    []byte
}

// signedReleaseTransport answers descriptor and package requests from source.
func signedReleaseTransport(source *signedReleaseSource) http.RoundTripper {
	return dnsTestTransport(func(r *http.Request) (*http.Response, error) {
		body := source.archive
		if strings.HasSuffix(r.URL.Path, ".json") {
			body = source.descriptor
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
}

// TestCommunitySignedReleaseMatchesBundledRevision verifies that a signed
// descriptor of the bundled revision syncs over the seeded unsigned catalogue
// and that changed contents under that revision are still refused.
func TestCommunitySignedReleaseMatchesBundledRevision(t *testing.T) {
	a, _, _, _, _ := captchaFixture(t)
	ctx := t.Context()
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	manifest, archive := packageFixture(t)
	var feedID int64
	var seededRevision int
	var seededDigest string
	if e := a.db.QueryRow(ctx, "SELECT f.id,f.manifest_revision,f.manifest_digest FROM rule_feeds f JOIN built_in_rule_feeds b ON b.feed_id=f.id WHERE b.key='aegis-community'").Scan(&feedID, &seededRevision, &seededDigest); e != nil {
		t.Fatal(e)
	}
	var versionBefore int64
	if e := a.db.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&versionBefore); e != nil {
		t.Fatal(e)
	}
	source := &signedReleaseSource{descriptor: signedReleaseDescriptor(t, authority, manifest, archive), archive: archive}
	a.feedHTTP = signedReleaseTransport(source)
	for attempt := 1; attempt <= 2; attempt++ {
		if _, e := a.syncFeedNow(ctx, feedID, "test-signed"); e != nil {
			t.Fatalf("sync %d of the signed descriptor at the bundled revision failed: %v", attempt, e)
		}
		var revision int
		var digest, failure string
		if e := a.db.QueryRow(ctx, "SELECT manifest_revision,manifest_digest,error FROM rule_feeds WHERE id=$1", feedID).Scan(&revision, &digest, &failure); e != nil {
			t.Fatal(e)
		}
		if revision != seededRevision || digest != seededDigest || failure != "" {
			t.Fatalf("sync %d changed the seeded release identity: revision=%d digest=%s error=%q", attempt, revision, digest, failure)
		}
	}
	var versionAfter int64
	if e := a.db.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&versionAfter); e != nil {
		t.Fatal(e)
	}
	if versionAfter != versionBefore {
		t.Fatalf("signed descriptor changed the configuration version from %d to %d", versionBefore, versionAfter)
	}

	lower := cloneRuleManifest(t, manifest)
	lower.Revision = seededRevision - 1
	nameChanged := cloneRuleManifest(t, manifest)
	nameChanged.Name += " Updated"
	packageChanged := cloneRuleManifest(t, manifest)
	changedMember := false
	packageArchive := rewriteCommunityArchive(t, archive, func(name string, content []byte) []byte {
		if changedMember || !strings.HasPrefix(name, "rules/") {
			return content
		}
		changedMember = true
		return append([]byte(" "), content...)
	})
	if !changedMember {
		t.Fatal("the package holds no rule file to change")
	}
	updatePackageDescriptor(&packageChanged, packageArchive)
	cases := []struct {
		name       string
		descriptor []byte
		archive    []byte
	}{
		{"lower revision", signedReleaseDescriptor(t, authority, lower, archive), archive},
		{"changed name", signedReleaseDescriptor(t, authority, nameChanged, archive), archive},
		{"changed package", signedReleaseDescriptor(t, authority, packageChanged, packageArchive), packageArchive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			source.descriptor = tc.descriptor
			source.archive = tc.archive
			if _, e := a.syncFeedNow(ctx, feedID, "test-conflict"); e == nil || !strings.Contains(e.Error(), "manifest revision rollback or conflicting contents") {
				t.Fatalf("sync accepted a %s under revision %d: %v", tc.name, seededRevision, e)
			}
			var revision int
			var digest string
			if e := a.db.QueryRow(ctx, "SELECT manifest_revision,manifest_digest FROM rule_feeds WHERE id=$1", feedID).Scan(&revision, &digest); e != nil {
				t.Fatal(e)
			}
			if revision != seededRevision || digest != seededDigest {
				t.Fatalf("refused %s changed the stored release: revision=%d digest=%s", tc.name, revision, digest)
			}
		})
	}
}

// TestCommunityReleaseStoredWithSignature covers an update from v1.0.0, which
// stored the digest of the signed descriptor: the same descriptor must still
// be accepted, and changed contents under its revision must still be refused.
func TestCommunityReleaseStoredWithSignature(t *testing.T) {
	a, _, _, _, _ := captchaFixture(t)
	ctx := t.Context()
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	manifest, archive := packageFixture(t)
	source := &signedReleaseSource{descriptor: signedReleaseDescriptor(t, authority, manifest, archive), archive: archive}
	a.feedHTTP = signedReleaseTransport(source)
	stored := cloneRuleManifest(t, manifest)
	if e := json.Unmarshal(source.descriptor, &stored); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(stored)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	var feedID int64
	if e = a.db.QueryRow(ctx, "UPDATE rule_feeds f SET manifest_digest=$1 FROM built_in_rule_feeds b WHERE b.feed_id=f.id AND b.key='aegis-community' RETURNING f.id", hex.EncodeToString(sum[:])).Scan(&feedID); e != nil {
		t.Fatal(e)
	}
	changed := cloneRuleManifest(t, manifest)
	changed.Name += " Updated"
	good := source.descriptor
	source.descriptor = signedReleaseDescriptor(t, authority, changed, archive)
	if _, e = a.syncFeedNow(ctx, feedID, "test-changed"); e == nil || !strings.Contains(e.Error(), "conflicting contents") {
		t.Fatal("changed contents were accepted under the stored revision", e)
	}
	source.descriptor = good
	want, e := manifestDigest(manifest)
	if e != nil {
		t.Fatal(e)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if _, e = a.syncFeedNow(ctx, feedID, "test-stored"); e != nil {
			t.Fatalf("sync %d of the descriptor stored by v1.0.0 failed: %v", attempt, e)
		}
		var digest string
		if e = a.db.QueryRow(ctx, "SELECT manifest_digest FROM rule_feeds WHERE id=$1", feedID).Scan(&digest); e != nil {
			t.Fatal(e)
		}
		if digest != want {
			t.Fatalf("sync %d stored digest %s, want %s", attempt, digest, want)
		}
	}
}
