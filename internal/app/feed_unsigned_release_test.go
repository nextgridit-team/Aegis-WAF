package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// withBundledRelease replaces the embedded release descriptor for one test.
func withBundledRelease(t *testing.T, manifest ruleManifest) {
	t.Helper()
	previous := bundledReleaseManifestLoader
	bundledReleaseManifestLoader = func() (ruleManifest, error) {
		return manifest, nil
	}
	t.Cleanup(func() { bundledReleaseManifestLoader = previous })
}

// catalogueState records the release identity and configuration version a sync
// must leave alone when it installs nothing.
type catalogueState struct {
	Revision int
	Digest   string
	Version  int64
}

// unsignedDescriptor renders a schema-5 descriptor without a signature.
func unsignedDescriptor(t *testing.T, manifest ruleManifest) []byte {
	t.Helper()
	manifest.Signature = nil
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// TestUnsignedBuildReleaseIsCalm: an official descriptor that is exactly this
// build's own unsigned release installs nothing, fetches no package and reports
// the calm notice instead of an error.
func TestUnsignedBuildReleaseIsCalm(t *testing.T) {
	manifest, _ := packageFixture(t)
	manifest.Signature = nil
	withBundledRelease(t, manifest)
	descriptor := unsignedDescriptor(t, manifest)
	var downloads atomic.Int64
	app := &App{feedHTTP: dnsTestTransport(func(*http.Request) (*http.Response, error) {
		downloads.Add(1)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(descriptor))}, nil
	})}
	_, items, _, _, _, e := app.fetchCatalogue(context.Background(), communityFeedURL, "")
	if !errors.Is(e, errUnsignedBuildRelease) {
		t.Fatalf("own unsigned build release was not calm: %v", e)
	}
	if e.Error() != calmUnsignedBuildReleaseNotice {
		t.Fatalf("calm notice = %q, want %q", e.Error(), calmUnsignedBuildReleaseNotice)
	}
	if len(items) != 0 || downloads.Load() != 1 {
		t.Fatalf("calm path installed items=%d downloads=%d; want none and descriptor only", len(items), downloads.Load())
	}
}

// TestUnsignedChangedReleaseIsRefused: an unsigned official descriptor for any
// other release is still refused and never installed.
func TestUnsignedChangedReleaseIsRefused(t *testing.T) {
	manifest, archive := packageFixture(t)
	manifest.Signature = nil
	withBundledRelease(t, manifest)
	changed := manifest
	changed.Revision++
	descriptor := unsignedDescriptor(t, changed)
	_, items, _, _, _, e := catalogueTestApp(t, descriptor, archive).fetchCatalogue(context.Background(), communityFeedURL, "")
	if e == nil || errors.Is(e, errUnsignedBuildRelease) || !strings.Contains(e.Error(), "signature") {
		t.Fatalf("unsigned changed release was not refused as a signature error: %v", e)
	}
	if len(items) != 0 {
		t.Fatalf("unsigned changed release installed %d items", len(items))
	}
}

// TestUnsignedChannelOnSignedBuildIsRefused: once the build embeds a signed
// release, an unsigned descriptor on the official channel is an error.
func TestUnsignedChannelOnSignedBuildIsRefused(t *testing.T) {
	manifest, archive := packageFixture(t)
	authority := newTestReleaseAuthority(t)
	signed := manifest
	signed.Signature = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	withBundledRelease(t, signed)
	descriptor := unsignedDescriptor(t, manifest)
	_, items, _, _, _, e := catalogueTestApp(t, descriptor, archive).fetchCatalogue(context.Background(), communityFeedURL, "")
	if e == nil || errors.Is(e, errUnsignedBuildRelease) || !strings.Contains(e.Error(), "signature") {
		t.Fatalf("signed build accepted an unsigned channel descriptor: %v", e)
	}
	if len(items) != 0 {
		t.Fatalf("signed build installed %d unsigned items", len(items))
	}
}

// TestOwnReleaseWrongSignatureStaysError: the build's own revision with a
// signature that does not match the package stays a signature error.
func TestOwnReleaseWrongSignatureStaysError(t *testing.T) {
	manifest, archive := packageFixture(t)
	manifest.Signature = nil
	withBundledRelease(t, manifest)
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	wrong := manifest
	wrong.Signature = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	descriptor, e := json.Marshal(wrong)
	if e != nil {
		t.Fatal(e)
	}
	tampered := append([]byte{}, archive...)
	tampered[len(tampered)/2] ^= 1
	_, items, _, _, _, e := catalogueTestApp(t, descriptor, tampered).fetchCatalogue(context.Background(), communityFeedURL, "")
	if e == nil || errors.Is(e, errUnsignedBuildRelease) || !strings.Contains(e.Error(), "signature") {
		t.Fatalf("wrong signature on the build's own revision was not an error: %v", e)
	}
	if len(items) != 0 {
		t.Fatalf("wrong signature installed %d items", len(items))
	}
}

// TestUnsignedBuildReleaseSyncState drives the sync, the feed row, the list
// API and a finished signed release through one fresh installation.
func TestUnsignedBuildReleaseSyncState(t *testing.T) {
	a, _, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	manifest, archive := packageFixture(t)
	manifest.Signature = nil
	withBundledRelease(t, manifest)
	var feedID int64
	var before catalogueState
	if e := a.db.QueryRow(ctx, "SELECT f.id,f.manifest_revision,f.manifest_digest FROM rule_feeds f JOIN built_in_rule_feeds b ON b.feed_id=f.id WHERE b.key='aegis-community'").Scan(&feedID, &before.Revision, &before.Digest); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&before.Version); e != nil {
		t.Fatal(e)
	}
	serve := func(descriptor, packageBytes []byte) {
		a.feedHTTP = signedReleaseTransport(&signedReleaseSource{descriptor: descriptor, archive: packageBytes})
	}

	serve(unsignedDescriptor(t, manifest), archive)
	summary, e := a.syncFeedNow(ctx, feedID, "test-calm")
	if e != nil {
		t.Fatalf("unsigned build release returned an error: %v", e)
	}
	if summary.Notice != calmUnsignedBuildReleaseNotice {
		t.Fatalf("sync notice = %q, want the calm sentence", summary.Notice)
	}
	assertFeedCalmState(t, a, feedID)
	assertCatalogueUnchanged(t, a, feedID, before)
	rows := api.call("GET", "/api/rule-feeds", nil, 200)
	var sources []map[string]any
	if e := json.Unmarshal(rows, &sources); e != nil {
		t.Fatal(e)
	}
	if !sourceShowsCalmNotice(sources, feedID) {
		t.Fatalf("GET /api/rule-feeds did not expose the calm notice: %s", rows)
	}
	var manual map[string]any
	if e := json.Unmarshal(api.call("POST", fmt.Sprintf("/api/rule-feeds/%d/sync", feedID), map[string]any{}, 200), &manual); e != nil {
		t.Fatal(e)
	}
	if manual["notice"] != calmUnsignedBuildReleaseNotice {
		t.Fatalf("manual sync response notice = %v", manual["notice"])
	}

	changed := manifest
	changed.Revision++
	serve(unsignedDescriptor(t, changed), archive)
	if _, e := a.syncFeedNow(ctx, feedID, "test-changed"); e == nil || errors.Is(e, errUnsignedBuildRelease) || !strings.Contains(e.Error(), "signature") {
		t.Fatalf("unsigned changed release was not refused: %v", e)
	}
	assertFeedFailureState(t, a, feedID)
	assertCatalogueUnchanged(t, a, feedID, before)

	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	signed := manifest
	signed.Signature = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	descriptor, e := json.Marshal(signed)
	if e != nil {
		t.Fatal(e)
	}
	serve(descriptor, archive)
	summary, e = a.syncFeedNow(ctx, feedID, "test-signed")
	if e != nil {
		t.Fatalf("finished signed release sync failed: %v", e)
	}
	if summary.Notice != "" {
		t.Fatalf("signed release kept a notice: %q", summary.Notice)
	}
	var storedError, notice string
	var lastSuccess *time.Time
	if e := a.db.QueryRow(ctx, "SELECT error,notice,last_success FROM rule_feeds WHERE id=$1", feedID).Scan(&storedError, &notice, &lastSuccess); e != nil {
		t.Fatal(e)
	}
	if storedError != "" || notice != "" || lastSuccess == nil {
		t.Fatalf("finished release left error=%q notice=%q last_success=%v", storedError, notice, lastSuccess)
	}
}

// assertFeedCalmState checks the row carries only the calm notice.
func assertFeedCalmState(t *testing.T, a *App, feedID int64) {
	t.Helper()
	var storedError, notice string
	var lastSuccess, lastAttempt *time.Time
	if e := a.db.QueryRow(context.Background(), "SELECT error,notice,last_success,last_attempt FROM rule_feeds WHERE id=$1", feedID).Scan(&storedError, &notice, &lastSuccess, &lastAttempt); e != nil {
		t.Fatal(e)
	}
	if storedError != "" || notice != calmUnsignedBuildReleaseNotice || lastSuccess != nil || lastAttempt == nil {
		t.Fatalf("calm row error=%q notice=%q last_success=%v last_attempt=%v", storedError, notice, lastSuccess, lastAttempt)
	}
}

// assertFeedFailureState checks a refused descriptor records an error only.
func assertFeedFailureState(t *testing.T, a *App, feedID int64) {
	t.Helper()
	var storedError, notice string
	if e := a.db.QueryRow(context.Background(), "SELECT error,notice FROM rule_feeds WHERE id=$1", feedID).Scan(&storedError, &notice); e != nil {
		t.Fatal(e)
	}
	if storedError == "" || notice != "" {
		t.Fatalf("failed row error=%q notice=%q", storedError, notice)
	}
}

// assertCatalogueUnchanged proves no unsigned release was installed.
func assertCatalogueUnchanged(t *testing.T, a *App, feedID int64, before catalogueState) {
	t.Helper()
	ctx := context.Background()
	var revisionAfter int
	var digestAfter string
	var versionAfter int64
	if e := a.db.QueryRow(ctx, "SELECT manifest_revision,manifest_digest FROM rule_feeds WHERE id=$1", feedID).Scan(&revisionAfter, &digestAfter); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&versionAfter); e != nil {
		t.Fatal(e)
	}
	if revisionAfter != before.Revision || digestAfter != before.Digest || versionAfter != before.Version {
		t.Fatalf("catalogue changed: revision %d->%d digest %s->%s version %d->%d", before.Revision, revisionAfter, before.Digest, digestAfter, before.Version, versionAfter)
	}
}

// sourceShowsCalmNotice finds the feed row the list API returned.
func sourceShowsCalmNotice(sources []map[string]any, feedID int64) bool {
	for _, source := range sources {
		if id, ok := source["id"].(float64); ok && int64(id) == feedID {
			return source["notice"] == calmUnsignedBuildReleaseNotice && source["error"] == ""
		}
	}
	return false
}
