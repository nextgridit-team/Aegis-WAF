package app

import (
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestGraphQLBracedEscapesReadAtAnyDigitCount drives braced escapes written
// with more digits than a code point needs: the grammar sets no number of
// digits, so leading zeros count for nothing and only the value is limited.
// Both readers decode them — the document parser in a value that parses,
// the lexer in one it refuses — under the exact argument name, under
// another and over GET.
func TestGraphQLBracedEscapesReadAtAnyDigitCount(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for _, digits := range []int{6, 7, 8, 20} {
		escape := `\u{` + strings.Repeat("0", digits-2) + `27}`
		document := `{ f(text: "a` + escape + ` OR 2=2 -- ") { g } }`
		refused := document + " }" // a syntax error at the end
		for name, body := range map[string]string{
			"exact name, parses":  graphqlJSON(t, map[string]any{"query": document}),
			"exact name, refused": graphqlJSON(t, map[string]any{"query": refused}),
			"other name, parses":  graphqlJSON(t, map[string]any{"document": document}),
			"other name, refused": graphqlJSON(t, map[string]any{"document": refused}),
		} {
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", body, nil), ip)
			graphqlLiteralRefused(t, name+"/digits", graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
		}
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("GET", "/gql?query="+url.QueryEscape(document), "", "", nil), ip)
		graphqlLiteralRefused(t, "get/digits", graphqlLiteralOutcome{result: result, blocked: blocked, status: status})
	}
	// Harmless text written with a seven-digit braced escape keeps passing,
	// in a value that parses and in one the parser refuses.
	for name, document := range map[string]string{
		"parses":  `{ f(text: "it\u{0000027}s a \"quoted\" term") { g } }`,
		"refused": `{ f(text: "it\u{0000027}s a \"quoted\" term") { g } } }`,
	} {
		for _, key := range []string{"query", "Query"} {
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{key: document}), nil), ip)
			if blocked || status != 0 {
				t.Errorf("%s under %s: harmless text refused: status=%d inspection=%s rules=%v decoded=%+v",
					name, key, status, result.Inspection, result.RuleIDs, result.Decoded)
			}
		}
	}
}

// TestGraphQLBracedEscapeReadIsBounded pins the work bound of the braced
// escape read: the scan stops at the first byte that is no digit, so a
// value of unclosed escapes is read in one pass over its bytes. The proof is
// a ratio of two sizes rather than a clock figure, so it holds at any machine
// speed: a one-pass read takes about ten times longer for ten times the
// escapes, while a read that searched the rest of the value for a closing
// brace at every escape would take about a hundred times. The bound sits
// between the two. The collector's backlog from earlier tests is collected
// first, each size gets one untimed warm read, and the two sizes are then
// read in alternation with the fastest of seven kept for each, so a busy
// stretch of the machine slows both sizes alike and cannot inflate one
// measurement against the other.
func TestGraphQLBracedEscapeReadIsBounded(t *testing.T) {
	// Marking the backlog an earlier test left would follow the bytes the
	// reads below allocate, so collect before anything is timed.
	runtime.GC()
	smallCount, largeCount := 10_000, 100_000
	smallValue := `{ f(text: "` + strings.Repeat(`\u{`, smallCount) + `") }`
	largeValue := `{ f(text: "` + strings.Repeat(`\u{`, largeCount) + `") }`
	_ = escapedLiterals(smallValue) // untimed: warm both values' pages
	_ = escapedLiterals(largeValue)
	small, large := time.Hour, time.Hour
	for range 7 {
		start := time.Now()
		if n := len(escapedLiterals(smallValue)); n != 1 {
			t.Fatalf("an unterminated string holds one literal: %d", n)
		}
		small = min(small, time.Since(start))
		start = time.Now()
		if n := len(escapedLiterals(largeValue)); n != 1 {
			t.Fatalf("an unterminated string holds one literal: %d", n)
		}
		large = min(large, time.Since(start))
	}
	if large > 40*small {
		t.Fatalf("10x the escapes (%d against %d) took %v against %v; the read must be one pass over the bytes", largeCount, smallCount, large, small)
	}
	// A closed escape with more digits than a code point holds decodes to
	// its value, and shapes the grammar refuses are refused.
	if r, _, ok := bracedHexEscape(`{`+strings.Repeat("0", 18)+`27}`, 0); !ok || r != 0x27 {
		t.Errorf("a twenty-digit braced escape of value 0x27 must decode: r=%#x ok=%v", r, ok)
	}
	if _, _, ok := bracedHexEscape(`{110000}`, 0); ok {
		t.Error("a braced escape past the rune range must be refused")
	}
	if _, _, ok := bracedHexEscape(`{`, 0); ok {
		t.Error("an unclosed braced escape must be refused")
	}
	if _, _, ok := bracedHexEscape(`{g`, 0); ok {
		t.Error("a braced escape with no digit must be refused")
	}
}
