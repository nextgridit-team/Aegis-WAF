package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// v1ChannelFixture loads the published schema-3/4 channel files and proves the
// descriptor matches the package its address serves.
func v1ChannelFixture(t *testing.T) ([]byte, []byte, ruleManifest) {
	t.Helper()
	descriptor, e := os.ReadFile("../../rules/community/release.json")
	if e != nil {
		t.Fatal(e)
	}
	archive, e := os.ReadFile("../../rules/community/community-rules.zip")
	if e != nil {
		t.Fatal(e)
	}
	base, e := url.Parse(communityV1FeedURL)
	if e != nil {
		t.Fatal(e)
	}
	manifest, e := parseRuleManifest(descriptor, base)
	if e != nil {
		t.Fatal(e)
	}
	if manifest.SchemaVersion != 4 || manifest.Selection != nil {
		t.Fatalf("published channel must serve a schema-4 release with no selection, got schema %d", manifest.SchemaVersion)
	}
	if _, _, e = parseCataloguePackage(context.Background(), manifest, archive); e != nil {
		t.Fatal(e)
	}
	return descriptor, archive, manifest
}

// signedV1Descriptor returns the published schema-4 descriptor with a test
// release signature over its package bytes.
func signedV1Descriptor(t *testing.T, authority testReleaseAuthority) []byte {
	t.Helper()
	descriptor, archive, _ := v1ChannelFixture(t)
	var document map[string]any
	if e := json.Unmarshal(descriptor, &document); e != nil {
		t.Fatal(e)
	}
	document["signature"] = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	raw, e := json.Marshal(document)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// channelTransport serves one descriptor for a .json request and one archive
// for every other path.
func channelTransport(descriptor, archive []byte) *App {
	return &App{feedHTTP: dnsTestTransport(func(r *http.Request) (*http.Response, error) {
		body := archive
		if strings.HasSuffix(r.URL.Path, ".json") {
			body = descriptor
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
}

func TestV1ChannelServesSignedSchema4AtOldAddress(t *testing.T) {
	_, archive, manifest := v1ChannelFixture(t)
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	descriptor := signedV1Descriptor(t, authority)
	got, items, _, _, _, e := channelTransport(descriptor, archive).fetchCatalogue(context.Background(), communityV1FeedURL, "")
	if e != nil {
		t.Fatal("old official address rejected the signed schema-4 channel", e)
	}
	if got.SchemaVersion != 4 || len(items) != manifest.Package.RuleCount {
		t.Fatal("old official channel returned the wrong release", got.SchemaVersion, len(items))
	}
}

func TestV1ChannelRejectsUnsignedDescriptor(t *testing.T) {
	descriptor, archive, _ := v1ChannelFixture(t)
	var document map[string]any
	if e := json.Unmarshal(descriptor, &document); e != nil {
		t.Fatal(e)
	}
	delete(document, "signature")
	unsigned, e := json.Marshal(document)
	if e != nil {
		t.Fatal(e)
	}
	_, _, _, _, _, e = channelTransport(unsigned, archive).fetchCatalogue(context.Background(), communityV1FeedURL, "")
	if e == nil || !strings.Contains(e.Error(), "signature") {
		t.Fatal("old official address accepted an unsigned descriptor", e)
	}
}

// The stored channel must verify with the built-in trust root, as v1.0 installations read it.
func TestV1ChannelStoredDescriptorIsSigned(t *testing.T) {
	descriptor, archive, manifest := v1ChannelFixture(t)
	got, items, _, _, _, e := channelTransport(descriptor, archive).fetchCatalogue(context.Background(), communityV1FeedURL, "")
	if e != nil {
		t.Fatal("the stored v1.0 channel is not accepted", e)
	}
	if got.SchemaVersion != 4 || len(items) != manifest.Package.RuleCount {
		t.Fatal("the stored v1.0 channel returned the wrong release", got.SchemaVersion, len(items))
	}
	// v1.0.0 carries revision 42 without a signature and compares the signature too, so it refuses a signed revision 42.
	if got.Revision < 43 {
		t.Fatal("v1.0.0 refuses this revision as conflicting contents", got.Revision)
	}
}

func TestOfficialChannelsRejectOtherSchema(t *testing.T) {
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	oldDescriptor := signedV1Descriptor(t, authority)
	_, oldArchive, _ := v1ChannelFixture(t)
	newDescriptor, e := os.ReadFile("../../rules/community/release-v5.json")
	if e != nil {
		t.Fatal(e)
	}
	newArchive, e := os.ReadFile("../../rules/community/community-rules-v5.zip")
	if e != nil {
		t.Fatal(e)
	}
	var document map[string]any
	if e = json.Unmarshal(newDescriptor, &document); e != nil {
		t.Fatal(e)
	}
	document["signature"] = authority.sign(t, newArchive, testOfficialSignerURI, time.Now())
	signedNew, e := json.Marshal(document)
	if e != nil {
		t.Fatal(e)
	}
	cases := []struct {
		name, rawURL        string
		descriptor, archive []byte
		want                string
	}{
		{"schema 4 at the new address", communityFeedURL, oldDescriptor, oldArchive, "does not serve schema 4"},
		{"schema 5 at the old address", communityV1FeedURL, signedNew, newArchive, "does not serve schema 5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, _, e := channelTransport(tc.descriptor, tc.archive).fetchCatalogue(context.Background(), tc.rawURL, "")
			if e == nil || !strings.Contains(e.Error(), tc.want) {
				t.Fatal("official channel accepted a schema it does not serve", e)
			}
		})
	}
}

func TestCommunityV1FeedURLUpgradePreservesIdentityAndDeletedSource(t *testing.T) {
	t.Parallel()
	a, b, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	var id int64
	var selectionBefore, policiesBefore string
	if e := a.db.QueryRow(ctx, "SELECT id FROM rule_feeds WHERE site_id IS NULL AND url=$1", communityFeedURL).Scan(&id); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT coalesce(selection::text,'') FROM rule_feeds WHERE id=$1", id).Scan(&selectionBefore); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT md5(string_agg(spec::text,',' ORDER BY id)) FROM policies").Scan(&policiesBefore); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "UPDATE rule_feeds SET url=$2,name='My official source',etag='old',error='old error' WHERE id=$1", id, communityV1FeedURL); e != nil {
		t.Fatal(e)
	}
	if e := b.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	var name, u, selectionAfter, policiesAfter string
	var count int
	if e := a.db.QueryRow(ctx, "SELECT url FROM rule_feeds WHERE id=$1", id).Scan(&u); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT name,coalesce(selection::text,'') FROM rule_feeds WHERE id=$1", id).Scan(&name, &selectionAfter); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM rule_feeds WHERE url IN ($1,$2)", communityFeedURL, communityV1FeedURL).Scan(&count); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT md5(string_agg(spec::text,',' ORDER BY id)) FROM policies").Scan(&policiesAfter); e != nil {
		t.Fatal(e)
	}
	if u != communityFeedURL || name != "My official source" || selectionAfter != selectionBefore || count != 1 || policiesAfter != policiesBefore {
		t.Fatal("old official URL upgrade changed identity, selection, policies or duplicated the source", u, name, count, selectionAfter == selectionBefore, policiesAfter == policiesBefore)
	}
	api.call("DELETE", "/api/rule-feeds/"+strconv.FormatInt(id, 10), nil, 200)
	if e := b.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM rule_feeds WHERE url IN ($1,$2)", communityFeedURL, communityV1FeedURL).Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count != 0 {
		t.Fatal("upgrade recreated a deleted official source", count)
	}
}
