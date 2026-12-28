package app

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// literalEnvelopeDocument builds a valid GraphQL document with fillers string
// literals and one payload literal at payloadPosition (0-based, ignored when
// negative).
func literalEnvelopeDocument(payloadPosition, fillers int, payload string) string {
	var b strings.Builder
	b.WriteString("{ user(")
	for i := 0; i < fillers; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		value := "plain value " + strconv.Itoa(i)
		if i == payloadPosition {
			value = payload
		}
		b.WriteString("f" + strconv.Itoa(i) + ": \"" + value + "\"")
	}
	b.WriteString(") { id } }")
	return b.String()
}

// TestGraphQLLiteralsInspectedAcrossBatches covers the literal pass over a
// confirmed GraphQL document whose string literals span several envelope
// batches: the payload literal must be inspected wherever it sits.
func TestGraphQLLiteralsInspectedAcrossBatches(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	// The payload is written in an escaped form the GraphQL parser decodes.
	payload := "a\\u0027 OR 2=2 -- "
	for name, test := range map[string]struct {
		limit    int
		fillers  int
		position int
	}{
		"payload in a later batch":           {50, 61, 60},
		"payload at a batch boundary":        {50, 50, 49},
		"payload in the first batch":         {50, 61, 0},
		"payload in a later low-limit batch": {4, 61, 60},
	} {
		a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.ArgumentLimit = test.limit })
		_, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": literalEnvelopeDocument(test.position, test.fillers, payload)}), nil), ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("%s: payload literal passed: blocked=%v status=%d", name, blocked, status)
		}
	}
}

// TestGraphQLBatchLiteralsAlwaysInspected drives a full documented batch
// (15 filler documents plus one payload document, 70 literals each) with the
// default argument limit. Document order in the literal envelope follows Go
// map iteration, so every ordering must inspect the payload document. The
// complete set of orderings runs without the race detector; the race job runs
// one full batch, which still holds every document and every literal once.
func TestGraphQLBatchLiteralsAlwaysInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	payload := "a\\u0027 OR 2=2 -- "
	a, runtime, options := decodeRuntime(t, "block", nil)
	batch := make([]any, 0, 16)
	for range 15 {
		batch = append(batch, map[string]any{"query": literalEnvelopeDocument(-1, 70, "")})
	}
	batch = append(batch, map[string]any{"query": literalEnvelopeDocument(69, 70, payload)})
	orderings := 32
	if raceDetectorEnabled {
		orderings = 1
	}
	for range orderings {
		_, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, batch), nil), ip)
		if !blocked {
			t.Fatal("payload document passed under the default argument limit")
		}
	}
}

// TestLiteralEnvelopeHardBoundRefuses proves the envelope bound: a pass that
// would need more batches than the hard bound allows is refused in Block and
// recorded in Observe.
func TestLiteralEnvelopeHardBoundRefuses(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	// 61 literals against an argument limit of 1 need 61 envelope batches,
	// above the hard bound; the refusal must not depend on the payload.
	document := literalEnvelopeDocument(-1, 61, "")
	for name, mode := range map[string]string{"block": "block", "observe": "observe"} {
		a, runtime, options := decodeRuntime(t, mode, func(o *managedSignatureOptions) { o.ArgumentLimit = 1 })
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/gql", "application/json", graphqlJSON(t, map[string]any{"query": document}), nil), ip)
		if mode == "block" {
			if !blocked || status != http.StatusForbidden {
				t.Errorf("%s: above-bound batch not refused: blocked=%v status=%d", name, blocked, status)
			}
		} else if blocked {
			t.Errorf("%s: observe refused a request it should record: %d", name, status)
		}
		if result.Inspection != "literal_limit" {
			t.Errorf("%s: inspection marker = %q, want literal_limit", name, result.Inspection)
		}
	}
}

// BenchmarkGraphQLUnwaivedLiteralBatch measures the literal pass over a
// batch of documents whose field names trip no signature — the pass runs
// with or without a waiver — at the documented product maximum (16 documents,
// 256 literals each) under the default argument limit, beside the confirmed
// batch above, so the two paths stay priced together.
func BenchmarkGraphQLUnwaivedLiteralBatch(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	batch := make([]any, 0, graphqlMaxDocuments)
	for range graphqlMaxDocuments {
		var doc strings.Builder
		doc.WriteString("{ f(")
		for i := 0; i < graphqlMaxLiterals; i++ {
			if i > 0 {
				doc.WriteString(", ")
			}
			doc.WriteString("t" + strconv.Itoa(i) + ": \"plain value " + strconv.Itoa(i) + "\"")
		}
		doc.WriteString(") { g } }")
		batch = append(batch, map[string]any{"query": doc.String()})
	}
	body := graphqlJSON(b, batch)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		r := decodeRequest("POST", "/gql", "application/json", body, nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if blocked {
			b.Fatalf("a benign literal batch must not block: %s %v", result.Inspection, result.RuleIDs)
		}
		_ = r.Body.Close()
	}
}

// BenchmarkGraphQLLiteralBatch measures the literal pass over a confirmed
// GraphQL batch at the documented product maximum (16 documents, 256 literals
// each) under the default argument limit, so the batched envelope's added
// transactions stay priced.
func BenchmarkGraphQLLiteralBatch(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	batch := make([]any, 0, graphqlMaxDocuments)
	for range graphqlMaxDocuments {
		var doc strings.Builder
		doc.WriteString("{ user(")
		for i := 0; i < graphqlMaxLiterals; i++ {
			if i > 0 {
				doc.WriteString(", ")
			}
			doc.WriteString("f" + strconv.Itoa(i) + ": \"x" + strconv.Itoa(i) + "\"")
		}
		doc.WriteString(") { id } }")
		batch = append(batch, map[string]any{"query": doc.String()})
	}
	body := graphqlJSON(b, batch)
	b.SetBytes(int64(len(body)))
	for i := 0; i < b.N; i++ {
		r := decodeRequest("POST", "/gql", "application/json", body, nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if blocked {
			b.Fatalf("a benign literal batch must not block: %s %v", result.Inspection, result.RuleIDs)
		}
		_ = r.Body.Close()
	}
}
