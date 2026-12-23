package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestJSONLines(t *testing.T) {
	t.Parallel()
	const limit = 32
	for body, want := range map[string]string{
		"{\"a\":1}\n{\"b\":2}":                   `[{"a":1},{"b":2}]`,
		"\r\n {\"a\":1} \r\n\n[2]\r\n":           `[{"a":1},[2]]`,
		"{\"a\":1}":                              `[{"a":1}]`,
		"[" + strings.Repeat("1", limit-4) + "]": "[[" + strings.Repeat("1", limit-4) + "]]",
	} {
		if array, valid := jsonLines([]byte(body), limit); !valid || string(array) != want {
			t.Errorf("%q: %q, %v", body, array, valid)
		}
	}
	for name, body := range map[string]string{
		"empty": "", "blank": " \n\r\n", "scalar": "{}\n1", "string": "{}\n\"a\"", "text": "{}\na=1", "broken": "{}\n{\"a\":1,}", "cut off": "{}\n{\"a\":",
		"document over two lines": "{\"a\":\n1}\n{}", "two on a line": "{} {}", "carriage return only": "{}\r{}", "other space": "{}\n\u00a0{}", "other line break": "{}\u2028{}",
		"byte order mark": "\ufeff{}\n{}", "separator": "{},\n{}", "over the limit": "[" + strings.Repeat("1", limit-3) + "]",
	} {
		if array, valid := jsonLines([]byte(body), limit); valid {
			t.Errorf("%s: accepted as %q", name, array)
		}
	}
}

// TestJSONLinesInspected: every line is inspected, decoded, and reported with
// its position.
func TestJSONLinesInspected(t *testing.T) {
	t.Parallel()
	const attack = `"x\u0027 UNION SELECT login, secret FROM accounts-- -"`
	a, runtime, options := decodeRuntime(t, "block", nil)
	for line := range 4 {
		lines := []string{`{"q":"a"}`, `{"q":"b"}`, `[{"q":"c"}]`, `{"q":"d"}`}
		lines[line] = `{"q":` + attack + `}`
		r := decodeRequest("POST", "/collect", beaconType, strings.Join(lines, "\n"), nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked || !slices.Contains(result.RuleIDs, 942100) {
			t.Errorf("line %d: blocked=%v ids=%v", line, blocked, result.RuleIDs)
		}
		_ = r.Body.Close()
	}
}

// TestJSONLinesForwarded: the application receives the bytes that were sent.
func TestJSONLinesForwarded(t *testing.T) {
	t.Parallel()
	const body = "{\"a\":1}\r\n\r\n{\"b\":2}\r\n"
	a, runtime, options := decodeRuntime(t, "block", nil)
	r := decodeRequest("POST", "/collect", beaconType, body, nil)
	if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
		t.Fatal(result.RuleIDs)
	}
	forwarded, e := io.ReadAll(r.Body)
	if e != nil || string(forwarded) != body {
		t.Errorf("forwarded %q, %v", forwarded, e)
	}
}

// TestJSONLinesLimits: the limits apply to all lines together.
func TestJSONLinesLimits(t *testing.T) {
	t.Parallel()
	small := func(o *managedSignatureOptions) { o.ArgumentLimit, o.BodyLimit = 10, 4096 }
	for name, test := range map[string]struct {
		body    string
		blocked bool
	}{
		"values at the limit":     {strings.Repeat("{\"a\":1}\n", 10), false},
		"values over the limit":   {strings.Repeat("{\"a\":1}\n", 11), true},
		"nesting":                 {"{}\n" + strings.Repeat("[", 1100) + strings.Repeat("]", 1100), true},
		"array at the body limit": {"{}\n[\"" + strings.Repeat("a", 4096-9) + "\"]", false},
		"array over the limit":    {"{}\n[\"" + strings.Repeat("a", 4096-8) + "\"]", true},
	} {
		if result, blocked := inspectBeacon(t, small, beaconType, test.body, nil); blocked != test.blocked {
			t.Errorf("%s: blocked=%v ids=%v %s", name, blocked, result.RuleIDs, result.Inspection)
		}
	}
	crossSite := map[string]string{"Sec-Fetch-Site": "cross-site"}
	if result, blocked := inspectBeacon(t, nil, beaconType, "{}\n{}", crossSite); !blocked || !slices.Contains(result.RuleIDs, plainRefusedRule) {
		t.Errorf("cross-site: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

// FuzzJSONLines: an accepted body becomes one array with exactly the documents
// a line reader finds.
func FuzzJSONLines(f *testing.F) {
	for _, seed := range []string{"{}\n{}", "{\"a\":\"\\n\"}\r\n[1]", "\n\n[]\n", "{},{}\n", "{}]\n[{}"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		array, valid := jsonLines(body, len(body)+2)
		if !valid {
			return
		}
		var documents []json.RawMessage
		if e := json.Unmarshal(array, &documents); e != nil {
			t.Fatalf("%q is not an array: %v", array, e)
		}
		at := 0
		for _, line := range strings.Split(string(body), "\n") {
			if line = strings.Trim(line, " \t\r"); line == "" {
				continue
			}
			if at >= len(documents) || string(documents[at]) != line {
				t.Fatalf("line %q is missing in %q", line, array)
			}
			at++
		}
		if at != len(documents) {
			t.Fatalf("%d lines, %d documents", at, len(documents))
		}
	})
}

// BenchmarkJSONLines compares lines with the same documents as one array.
func BenchmarkJSONLines(b *testing.B) {
	const document = `{"event":"click","target":"basket","n":1}`
	a, runtime, options := decodeRuntime(b, "block", nil)
	for _, test := range []struct{ name, body string }{
		{"lines", strings.Repeat(document+"\n", 100)},
		{"array", "[" + strings.Repeat(document+",", 99) + document + "]"},
	} {
		b.Run(fmt.Sprintf("%s/%dB", test.name, len(test.body)), func(b *testing.B) {
			for b.Loop() {
				r := decodeRequest("POST", "/collect", beaconType, test.body, nil)
				if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
					b.Fatal(result.RuleIDs)
				}
				_ = r.Body.Close()
			}
		})
	}
	b.Run("reader/64KiB", func(b *testing.B) {
		body := []byte(strings.Repeat("{}\n", 64<<10/3))
		for b.Loop() {
			if _, valid := jsonLines(body, len(body)+2); !valid {
				b.Fatal("refused")
			}
		}
	})
}
