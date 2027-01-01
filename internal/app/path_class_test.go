package app

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalizePathClass(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"static path", "/api/items", "/api/items"},
		{"root", "/", "/"},
		{"empty", "", "/"},
		{"numeric segment", "/api/items/123", "/api/items/{id}"},
		{"multiple numeric", "/api/items/123/reviews/456", "/api/items/{id}/reviews/{id}"},
		{"uuid", "/api/users/550e8400-e29b-41d4-a716-446655440000", "/api/users/{uuid}"},
		{"uuid uppercase", "/api/users/550E8400-E29B-41D4-A716-446655440000", "/api/users/{uuid}"},
		{"query string excluded", "/api/items?page=2&sort=desc", "/api/items"},
		{"fragment excluded", "/api/items#top", "/api/items"},
		{"long hex hash", "/files/90f3b12c45d67890a1b2c3d4e5f60718", "/files/{hash}"},
		{"short hex stays", "/words/deadbeef", "/words/deadbeef"},
		{"versioned path stays", "/api/v1/items", "/api/v1/items"},
		{"numeric prefix of uuid-shaped hex", "/digits/0000000000000000", "/digits/{id}"},
		{"leading digits with letters stay", "/release/v2a", "/release/v2a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizePathClass(tc.in); got != tc.want {
				t.Fatalf("normalizePathClass(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizePathClassBoundedLength(t *testing.T) {
	long := "/" + strings.Repeat("a", 300)
	if got := normalizePathClass(long); len(got) > pathClassMaxBytes {
		t.Fatalf("class length %d exceeds bound %d", len(got), pathClassMaxBytes)
	}
}

func TestNormalizePathClassValidUTF8(t *testing.T) {
	// net/http percent-decodes /%ff%fe into raw invalid bytes in r.URL.Path;
	// one invalid path class would fail the whole access-log CopyFrom batch
	// (SQLSTATE 22021), dropping every event in the batch.
	cases := []string{
		"/api/items/\xff\xfe",
		"/\xff",
		"/api/" + strings.Repeat("\xc3", 70), // dangling multibyte prefix, over segment bound
		"/" + strings.Repeat("a", 70) + "\xff" + strings.Repeat("b", 70), // invalid inside over-bound segment
	}
	for _, in := range cases {
		got := normalizePathClass(in)
		if !utf8.ValidString(got) {
			t.Fatalf("normalizePathClass(%q) = %q is not valid UTF-8", in, got)
		}
		// Byte 0xff never appears in valid UTF-8, so this cannot confuse the
		// U+FFFD replacement rune (which IS valid UTF-8) with raw garbage.
		if strings.IndexByte(got, 0xff) >= 0 || strings.IndexByte(got, 0xfe) >= 0 {
			t.Fatalf("normalizePathClass(%q) = %q still carries raw invalid bytes", in, got)
		}
	}
	// A long multibyte segment truncated at the byte bound must not slice
	// mid-rune: the truncation is rune-safe even after sanitization.
	cjk := "/" + strings.Repeat("世", 40)
	if got := normalizePathClass(cjk); !utf8.ValidString(got) {
		t.Fatalf("multibyte truncation produced invalid UTF-8: %q", got)
	}
}

func TestPathClassTrackerBoundedCardinality(t *testing.T) {
	tracker := &pathClassTracker{}
	site := int64(7)
	if got := tracker.classify(site, "/api/items/42"); got != "/api/items/{id}" {
		t.Fatalf("first class = %q", got)
	}
	// Fill the per-site budget with distinct static classes; the first class
	// already occupies one slot.
	for i := 0; i < pathClassCapPerSite-1; i++ {
		if got := tracker.classify(site, fmt.Sprintf("/class-x%d", i)); got == pathClassOverflow {
			t.Fatalf("class %d folded into overflow before the cap", i)
		}
	}
	// The next distinct class must fold into the overflow bucket.
	if got := tracker.classify(site, "/brand/new"); got != pathClassOverflow {
		t.Fatalf("distinct class past the cap = %q, want %q", got, pathClassOverflow)
	}
	// Repeated overflow stays stable and existing classes keep resolving.
	if got := tracker.classify(site, "/another/new"); got != pathClassOverflow {
		t.Fatalf("second overflow class = %q", got)
	}
	if got := tracker.classify(site, "/api/items/43"); got != "/api/items/{id}" {
		t.Fatalf("existing class no longer resolves: %q", got)
	}
	// The map itself stays bounded: exactly the cap plus the overflow bucket.
	tracker.mu.Lock()
	size := len(tracker.sites[site])
	tracker.mu.Unlock()
	if size != pathClassCapPerSite {
		t.Fatalf("tracked classes = %d, want %d", size, pathClassCapPerSite)
	}
	// Another application gets its own budget.
	if got := tracker.classify(8, "/brand/new"); got != "/brand/new" {
		t.Fatalf("second site class = %q", got)
	}
}

func TestPathClassLiteralPrefix(t *testing.T) {
	long := strings.Repeat("a", pathClassSegmentMax+1)
	lit := strings.Repeat("z", 60)
	capped := normalizePathClass("/" + strings.Join([]string{lit, lit, lit, lit, "seg12345"}, "/") + "/999999/tail")
	if len(capped) != pathClassMaxBytes || !strings.HasSuffix(capped, "/{i") {
		t.Fatalf("capped class = %q (len %d), want a %d-byte class cut inside a placeholder", capped, len(capped), pathClassMaxBytes)
	}
	// A cut at pathClassMaxBytes that lands inside a multibyte rune backs off to
	// a rune boundary, so a class that was cut can be stored below the byte cap.
	runeCut := "/" + strings.Join([]string{lit, lit, lit, lit, strings.Repeat("é", 8), ".."}, "/")
	runed := normalizePathClass(runeCut)
	if len(runed) != 255 || !utf8.ValidString(runed) {
		t.Fatalf("rune-backoff class = %q (len %d), want a valid class cut back to 255 bytes", runed, len(runed))
	}
	atFloor := "/" + strings.Join([]string{lit, lit, lit, lit, strings.Repeat("y", 8)}, "/")
	belowFloor := "/" + strings.Join([]string{lit, lit, lit, lit, strings.Repeat("y", 7)}, "/")
	if len(atFloor) != 253 || len(belowFloor) != 252 {
		t.Fatalf("floor fixtures: at floor %d bytes, below floor %d bytes, want 253 and 252", len(atFloor), len(belowFloor))
	}
	cases := []struct{ name, class, want string }{
		{"static path", "/search", "/search"},
		{"nested static path", "/api/v1/items", "/api/v1/items"},
		{"root", "/", "/"},
		{"trailing slash kept", "/admin/", "/admin/"},
		{"numeric bucket", "/api/items/{id}", "/api/items/"},
		{"uuid bucket", "/api/users/{uuid}/settings", "/api/users/"},
		{"hash bucket", "/files/{hash}/raw", "/files/"},
		{"leading bucket leaves no literal segment", "/{id}", ""},
		{"leading bucket with tail", "/{uuid}/settings", ""},
		{"class ending in a placeholder", "/api/items/{id}", "/api/items/"},
		{"partial placeholder at the cut", "/api/items/{i", "/api/items/"},
		{"brace in a segment ends the prefix", "/api/{v}/items", "/api/"},
		{"overflow bucket", pathClassOverflow, ""},
		{"empty", "", ""},
		{"no leading slash", "api/items", ""},
		{"possibly truncated segment ends the prefix", "/api/" + long + "/edit", "/api/"},
		{"possibly truncated leading segment leaves no prefix", "/" + long, ""},
		{"segment at the truncation floor ends the prefix", "/api/" + strings.Repeat("b", pathClassSegmentMax-utf8.UTFMax+1), "/api/"},
		{"segment below the truncation floor stays", "/api/" + strings.Repeat("b", pathClassSegmentMax-utf8.UTFMax), "/api/" + strings.Repeat("b", pathClassSegmentMax-utf8.UTFMax)},
		{"sanitized segment ends the prefix", "/api/\uFFFD/settings", "/api/"},
		{"dot segment drops out", "/api/./items/{id}", "/api/items/"},
		{"repeated slashes merge", "/api//items/{id}", "/api/items/"},
		{"dot-dot before a literal narrows to it", "/x/../y/{id}", "/y/"},
		{"dot-dot that removes the prefix withholds", "/x/../{id}", ""},
		{"dot-dot ending the class withholds", "/x/..", ""},
		{"dot-dot to the root withholds", "/a/b/../../{id}", ""},
		{"dot-dot at the root keeps the later literal", "/../x/{id}", "/x/"},
		{"dot-dot behind the cut keeps the prefix while it pops only the cut segment", "/a/b/{id}/..", "/a/b/"},
		{"dot-dot behind the cut that pops a kept segment withholds", "/a/b/{id}/../..", ""},
		{"one dot-dot behind the cut keeps a deeper prefix", "/a/b/c/{id}/..", "/a/b/c/"},
		{"dot path alone withholds", "/.", ""},
		{"repeated slashes alone withhold", "//", ""},
		{"class cut at the byte cap names nothing", capped, ""},
		{"class at the rune-backoff floor names nothing", atFloor, ""},
		{"class below the rune-backoff floor stays", belowFloor, belowFloor},
		{"class cut with rune backoff names nothing", runed, ""},
		{"NUL-rewritten segment ends the prefix", "/api/" + string(utf8.RuneError) + "b/settings", "/api/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pathClassLiteralPrefix(tc.class); got != tc.want {
				t.Fatalf("pathClassLiteralPrefix(%q) = %q, want %q", tc.class, got, tc.want)
			}
		})
	}
}

// TestPathClassLiteralPrefixMatchesRequestPath proves the derived prefix is a
// narrow path prefix of the request path whose class it came from: an
// exclusion carrying it allows that request, and it resolves to something
// narrower than the whole application unless the request is the root path.
func TestPathClassLiteralPrefixMatchesRequestPath(t *testing.T) {
	floorSegment := strings.Repeat("z", pathClassSegmentMax-utf8.UTFMax)
	longSegment := strings.Repeat("z", 60)
	runeCutPath := "/" + strings.Join([]string{longSegment, longSegment, longSegment, longSegment, strings.Repeat("é", 8), ".."}, "/")
	if class := normalizePathClass(runeCutPath); len(class) != 255 {
		t.Fatalf("rune-backoff fixture class %q (len %d), want 255 bytes", class, len(class))
	}
	atFloorPath := "/" + strings.Join([]string{longSegment, longSegment, longSegment, longSegment, strings.Repeat("y", 8)}, "/")
	belowFloorPath := "/" + strings.Join([]string{longSegment, longSegment, longSegment, longSegment, strings.Repeat("y", 7)}, "/")
	cases := []struct{ name, path, want string }{
		{"root", "/", "/"},
		{"static", "/search", "/search"},
		{"trailing slash", "/admin/", "/admin/"},
		{"numeric bucket", "/api/items/42", "/api/items/"},
		{"bucket then literal", "/api/items/42/edit", "/api/items/"},
		{"two buckets", "/api/items/42/reviews/456", "/api/items/"},
		{"uuid", "/api/users/550e8400-e29b-41d4-a716-446655440000/settings", "/api/users/"},
		{"hash", "/files/90f3b12c45d67890a1b2c3d4e5f60718/raw", "/files/"},
		{"repeated slash", "/a//b/7", "/a/b/"},
		{"dot segment", "/api/./items/7", "/api/items/"},
		{"literal segment at the truncation floor", "/api/items/" + floorSegment, "/api/items/" + floorSegment},
		{"truncated segment ends the prefix", "/api/items/" + strings.Repeat("z", pathClassSegmentMax+1), "/api/items/"},
		{"dot-dot before a literal", "/x/../y/9", "/y/"},
		{"dot-dot to the root", "/../api/items/7", "/api/items/"},
		{"class cut by rune backoff withholds", runeCutPath, ""},
		{"class at the cut floor withholds", atFloorPath, ""},
		{"class below the cut floor stays", belowFloorPath, belowFloorPath},
		{"NUL-rewritten segment ends the prefix", "/a/\x00b", "/a/"},
		{"NUL-rewritten leading segment withholds", "/\x00a/b", ""},
	}
	for _, tc := range cases {
		class := normalizePathClass(tc.path)
		prefix := pathClassLiteralPrefix(class)
		if prefix != tc.want {
			t.Fatalf("pathClassLiteralPrefix(%q) = %q, want %q", class, prefix, tc.want)
		}
		if prefix == "" {
			continue
		}
		if !strings.HasPrefix(matchPath(tc.path), matchPath(prefix)) {
			t.Fatalf("prefix %q of %q does not cover the request path %q", prefix, class, tc.path)
		}
		if matchPath(prefix) == "/" && tc.path != "/" {
			t.Fatalf("prefix %q of %q resolves to the root path", prefix, tc.path)
		}
	}
	// A class whose leading segment was bucketed names no literal path.
	if prefix := pathClassLiteralPrefix(normalizePathClass("/42/settings")); prefix != "" {
		t.Fatalf("bucketed leading segment gave prefix %q", prefix)
	}
}

// TestPathClassLiteralPrefixDecodedDotDotSpellings proves the derived prefix
// stays inside the recorded request for the dot-dot spellings net/http decodes
// before classification: percent-encoded dots, an encoded slash behind two
// dots and repeated slashes resolve the way matchPath resolves them, and a
// class whose effective path collapses to "/" is withheld.
func TestPathClassLiteralPrefixDecodedDotDotSpellings(t *testing.T) {
	cases := []struct{ name, requestURI, want string }{
		{"plain dot-dot", "/x/../42", ""},
		{"lowercase encoded dot-dot", "/x/%2e%2e/42", ""},
		{"uppercase encoded dot-dot", "/x/%2E%2E/42", ""},
		{"encoded slash behind dot-dot", "/x/..%2f42", ""},
		{"dot-dot ending the path", "/x/..", ""},
		{"nested dot-dot", "/a/b/../../7", ""},
		{"repeated slash before dot-dot", "/x//../42", ""},
		{"dot then dot-dot", "/x/./../42", ""},
		{"dot-dot before a literal", "/x/../y/9", "/y/"},
		{"encoded dot-dot before a literal", "/x/%2e%2e/y/9", "/y/"},
		{"static path", "/search", "/search"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decoded, e := url.PathUnescape(tc.requestURI)
			if e != nil {
				t.Fatal(e)
			}
			prefix := pathClassLiteralPrefix(normalizePathClass(decoded))
			if prefix != tc.want {
				t.Fatalf("pathClassLiteralPrefix(normalizePathClass(%q)) = %q, want %q", decoded, prefix, tc.want)
			}
			if prefix == "" {
				return
			}
			if !strings.HasPrefix(matchPath(decoded), matchPath(prefix)) || matchPath(prefix) == "/" {
				t.Fatalf("prefix %q does not narrowly cover the request path %q", prefix, decoded)
			}
		})
	}
}

func TestPathClassTrackerBoundedSites(t *testing.T) {
	tracker := &pathClassTracker{}
	for i := 0; i < pathClassMaxSites; i++ {
		tracker.classify(int64(i), "/api/items/1")
	}
	if got := tracker.classify(int64(pathClassMaxSites), "/api/items/1"); got != pathClassOverflow {
		t.Fatalf("class beyond the site bound = %q, want %q", got, pathClassOverflow)
	}
	tracker.mu.Lock()
	sites := len(tracker.sites)
	tracker.mu.Unlock()
	if sites != pathClassMaxSites {
		t.Fatalf("tracked sites = %d, want %d", sites, pathClassMaxSites)
	}
}
