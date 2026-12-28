package app

import (
	"net/http"
	"net/netip"
	"slices"
	"testing"
)

// The code-span rule scores a request value that consists only of a command
// substitution in the placements the argument pass does not feed as values:
// a multipart part's file name, a request header's name, and a JSON body's
// object key (issue #854). Documentation text with code spans inside keeps
// passing in the same placements.

func TestCodeSpanCommandNamePlacementsScore(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	jsonKey := func(body string) *http.Request {
		return beaconRequest("application/json", body, nil)
	}
	for name, request := range map[string]func() *http.Request{
		"multipart file name": func() *http.Request {
			return multipartField("b9", `form-data; name="f"; filename="`+"`id`"+`"`, "x")
		},
		"multipart file name encoded": func() *http.Request {
			return multipartField("b9", `form-data; name="f"; filename="%60id%60"`, "x")
		},
		"multipart file name doubled backticks": func() *http.Request {
			return multipartField("b9", "form-data; name=\"f\"; filename=\"``id``\"", "x")
		},
		"multipart file name with args": func() *http.Request {
			return multipartField("b9", `form-data; name="f"; filename="`+"`nc example.com 80`"+`"`, "x")
		},
		"header name": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"`id`": "v"})
		},
		"header name with args": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"`nc example.com 80`": "v"})
		},
		"json body key":           func() *http.Request { return jsonKey(`{"` + "`id`" + `":"x"}`) },
		"json body key encoded":   func() *http.Request { return jsonKey(`{"` + `\u0060id\u0060` + `":"x"}`) },
		"json body key nested":    func() *http.Request { return jsonKey(`{"a":{"` + "`id`" + `":1}}`) },
		"json body key with args": func() *http.Request { return jsonKey(`{"` + `\u0060nc example.com 80\u0060` + `":"x"}`) },
		"json body key doubled backticks": func() *http.Request {
			return jsonKey("{\"``id``\":\"x\"}")
		},
		"text/plain json body key": func() *http.Request {
			return beaconRequest("text/plain;charset=UTF-8", `{"`+"`id`"+`":"x"}`, nil)
		},
		"json lines body key": func() *http.Request {
			return beaconRequest("text/plain;charset=UTF-8", "{\"a\":1}\n{\"`id`\":\"x\"}\n", nil)
		},
		"csp report body key": func() *http.Request {
			return beaconRequest("application/csp-report", `{"`+"`id`"+`":{}}`, nil)
		},
		"plus json media type key": func() *http.Request {
			return beaconRequest("application/vnd.api+json", `{"`+"`id`"+`":"x"}`, nil)
		},
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, request(), ip)
		if !blocked || !slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; want rule 600200", name, blocked, result.RuleIDs)
		}
	}
}

func TestCodeSpanCommandNamePlacementSentencesPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	jsonKey := func(body string) *http.Request {
		return beaconRequest("application/json", body, nil)
	}
	for name, request := range map[string]func() *http.Request{
		"multipart file name with prose": func() *http.Request {
			return multipartField("b9", `form-data; name="f"; filename="report `+"`id`"+` notes.txt"`, "x")
		},
		"multipart file name ordinary": func() *http.Request {
			return multipartField("b9", `form-data; name="f"; filename="notes.txt"`, "x")
		},
		"header name sentence-like": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"`example phrase`": "v"})
		},
		"header name ordinary": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"X-Custom-Id": "v"})
		},
		"json body key sentence": func() *http.Request {
			return jsonKey(`{"` + "Use the `id` field of the record." + `":"x"}`)
		},
		"json body key span of words": func() *http.Request {
			return jsonKey(`{"` + "`example phrase`" + `":"x"}`)
		},
		"json body key prefix prose": func() *http.Request {
			return jsonKey(`{"a.` + "`id`" + `":1}`)
		},
		"json body ordinary keys": func() *http.Request {
			return jsonKey(`{"userName":"a","address.line1":"b","created-at":"c","x":1}`)
		},
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, request(), ip)
		if blocked || slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; must pass", name, blocked, result.RuleIDs)
		}
	}
}

// TestJSONKeyInspectionLimit: a JSON body with more keys that carry syntax
// than the channel's bound records inspection json_key_limit and rejects in
// Block, while Observe records it and forwards the request.
func TestJSONKeyInspectionLimit(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	body := func() string {
		out := "{"
		for i := 0; i < jsonKeyInspectMaxValues+1; i++ {
			if i > 0 {
				out += ","
			}
			out += "\"key with space " + string(rune('a'+i%26)) + "\":1"
		}
		return out + "}"
	}()
	r := beaconRequest("application/json", body, nil)
	result, blocked, status := a.inspectManaged(runtime, options, r, ip)
	if !blocked || status != http.StatusForbidden || result.Inspection != "json_key_limit" {
		t.Fatalf("block mode: blocked=%v status=%d inspection=%s; want the json_key_limit refusal", blocked, status, result.Inspection)
	}
	r = beaconRequest("application/json", body, nil)
	observeSet, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	observePack, _ := bundledDetectionPack(t)
	observeOptions := managedSignatureOptions{SetID: observeSet.ID, Mode: "observe", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	observe, observeOptions, e := compilePackRuntime(t, observeSet, observeOptions, observePack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := observe.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	result, blocked, _ = a.inspectManaged(observe, observeOptions, r, ip)
	if blocked || result.Inspection != "json_key_limit" {
		t.Fatalf("observe mode: blocked=%v inspection=%s; want the recorded limit without blocking", blocked, result.Inspection)
	}
}
