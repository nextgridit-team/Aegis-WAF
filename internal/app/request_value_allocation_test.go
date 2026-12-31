package app

import (
	"testing"
)

// The request-value derived inspection runs on every request. An ordinary
// value that is not markup or a document must pass its cheap tests without
// allocating, so a request that carries no derived value pays nothing for
// these channels.

// TestXMLTextWalkPlainValuesDoNotAllocate checks that the joined-text walk
// turns no ordinary request value into bytes and builds no collection for it.
func TestXMLTextWalkPlainValuesDoNotAllocate(t *testing.T) {
	candidates := -1
	allocs := testing.AllocsPerRun(100, func() {
		w := newXMLTextWalk(400)
		w.value(xmlTextArgument, "q", "chair")
		w.value(xmlTextHeader, "User-Agent", "Mozilla/5.0 (X11; Linux x86_64)")
		w.value(xmlTextPathSegment, "0", "healthy")
		candidates = len(w.out)
	})
	if allocs != 0 {
		t.Fatalf("plain joined-text values allocated %v times per request; want 0", allocs)
	}
	if candidates != 0 {
		t.Fatalf("plain joined-text values yielded %d candidates; want 0", candidates)
	}
}

// TestDocumentFeederPlainCarrierBuildsNoState checks that the carried-document
// feeder leaves an ordinary value out of its walk: no seen entry is recorded
// and no member is fed for a value that carries no document.
func TestDocumentFeederPlainCarrierBuildsNoState(t *testing.T) {
	feeder := &jsonDocumentFeeder{}
	initJSONDocumentFeeder(feeder, nil, 400)
	feeder.carrier("chair")
	feeder.carrier("Mozilla/5.0 (X11; Linux x86_64)")
	if feeder.seen != nil || feeder.fed != 0 || feeder.limit {
		t.Fatalf("plain carrier values changed the feeder: seen=%v fed=%d limit=%v; want no state", feeder.seen, feeder.fed, feeder.limit)
	}
}

// TestHeaderNameChecksDoNotAllocate checks that the header-name tests used on
// every request do not lowercase a canonical request header name.
func TestHeaderNameChecksDoNotAllocate(t *testing.T) {
	inspected, skipped := true, false
	allocs := testing.AllocsPerRun(100, func() {
		inspected = !headerInspected("User-Agent") && headerInspected("X-Customer-Id")
		skipped = decodeSkippedHeader("Authorization") && !decodeSkippedHeader("Accept")
	})
	if allocs != 0 {
		t.Fatalf("header-name checks allocated %v times per request; want 0", allocs)
	}
	if !inspected || !skipped {
		t.Fatalf("header-name checks answered inspected=%v skipped=%v; want true, true", inspected, skipped)
	}
}

// TestXMLTextCandidateStringPlainValue checks the string candidate test on the
// ordinary shapes and on a value written behind a byte-order mark or UTF-16
// NUL bytes, which stay candidates for the transcoding path.
func TestXMLTextCandidateStringPlainValue(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "plain word", value: "chair", want: false},
		{name: "empty", value: "", want: false},
		{name: "browser header", value: "Mozilla/5.0 (X11; Linux x86_64)", want: false},
		{name: "markup", value: "  <feed/>", want: true},
		{name: "utf8 mark", value: "\xEF\xBB\xBF<feed/>", want: true},
		{name: "utf16 mark", value: "\xFF\xFE<\x00f\x00", want: true},
		{name: "utf16 prolog space", value: " \x00<\x00f\x00", want: true},
		{name: "big endian markup", value: "\x00<\x00f", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := xmlTextCandidateString(tc.value); got != tc.want {
				t.Fatalf("xmlTextCandidateString(%q) = %v; want %v", tc.value, got, tc.want)
			}
		})
	}
}
