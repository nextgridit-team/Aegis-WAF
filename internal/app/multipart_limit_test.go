package app

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// multipartRequestAllocationBound is the request-scoped allocation ceiling
// the guard test pins for a multipart body over the part limit (issue #516):
// the streaming pre-scan rejects it before the engine parser builds its
// per-part collections. Measured allocation is about 3 MiB in Block and
// 6 MiB in Observe; the 32 MiB ceiling leaves room for the race detector
// while staying well below the tens of MiB the parser used to allocate. It
// matches docs/resource-limits.md.
const multipartRequestAllocationBound = 32 << 20

const multipartTestBoundary = "aegis-exhaustion-boundary"

// multipartBodyWithParts builds a multipart body with count small parts,
// naming each part through disposition; the last part optionally carries
// content (the harness canary shape).
func multipartBodyWithParts(count int, last string, disposition func(int) string) string {
	var body strings.Builder
	for i := 0; i < count; i++ {
		fmt.Fprintf(&body, "--%s\r\nContent-Disposition: form-data; %s\r\n\r\n", multipartTestBoundary, disposition(i))
		if i == count-1 && last != "" {
			body.WriteString(last)
		} else {
			body.WriteString("v")
		}
		body.WriteString("\r\n")
	}
	body.WriteString("--" + multipartTestBoundary + "--\r\n")
	return body.String()
}

func multipartPartCountBody(count int, last string) string {
	return multipartBodyWithParts(count, last, func(i int) string { return fmt.Sprintf("name=\"f%d\"", i) })
}

func multipartFilePartBody(count int) string {
	return multipartBodyWithParts(count, "", func(i int) string {
		return fmt.Sprintf("name=\"f%d\"; filename=\"f%d.txt\"", i, i)
	})
}

func multipartPost(t *testing.T, app *App, body string) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	return postBody(t, app, "multipart/form-data; boundary="+multipartTestBoundary, body)
}

// multipartOKUpstream answers 200 and, when lengths is non-nil, reports the
// byte count of each request body it received.
func multipartOKUpstream(t *testing.T, lengths chan int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lengths != nil {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read upstream body: %v", err)
				return
			}
			lengths <- len(data)
		}
		if _, err := w.Write([]byte("ok")); err != nil {
			t.Errorf("write upstream response: %v", err)
		}
	}))
}

// TestMultipartPartLimitRejectsBeforeParsing covers issue #516: a sub-1 MiB
// multipart body with 12,000 parts is rejected from the streaming part count
// without the engine materialising its arguments, within the documented
// allocation bound.
func TestMultipartPartLimitRejectsBeforeParsing(t *testing.T) {
	up := multipartOKUpstream(t, nil)
	defer up.Close()
	a := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", BodyLimit: 1 << 20})
	body := multipartPartCountBody(12000, "<script>alert(1)</script>")
	if len(body) >= 1<<20 {
		t.Fatalf("test body is %d bytes, must stay under 1 MiB", len(body))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	response, event := multipartPost(t, a, body)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("12000 parts (%d bytes): allocated %.2f MiB", len(body), float64(allocated)/(1<<20))
	if response.Code != 400 || !event.blocked || event.status != 400 || event.responseSource != "waf" {
		t.Fatalf("over-limit multipart not rejected: status=%d blocked=%v status=%d source=%q",
			response.Code, event.blocked, event.status, event.responseSource)
	}
	if !strings.Contains(response.Body.String(), "Request blocked") {
		t.Fatalf("over-limit multipart response is not the managed denial: %q", response.Body.String())
	}
	if !hasRuleID(event, 200005) || !hasSignal(event.signals, "request_body_parse_error") || !hasSignal(event.signals, "managed_signature") {
		t.Fatalf("denial unexplained: rules=%v signals=%v reason=%q", event.managed.RuleIDs, event.signals, event.managed.RequestBodyError)
	}
	if event.managed.RequestBodyError != "argument limit 1000 exceeded" || event.managed.Inspection != "multipart_limit" {
		t.Fatalf("recorded inspection %q reason %q", event.managed.Inspection, event.managed.RequestBodyError)
	}
	if allocated > multipartRequestAllocationBound {
		t.Fatalf("request allocated %d bytes, bound is %d", allocated, multipartRequestAllocationBound)
	}
}

// TestMultipartPartLimitBoundaryAndTuning pins the boundary and the option:
// exactly the argument limit in parts passes, one more rejects, file parts
// count too, and raising the argument limit raises the part allowance.
func TestMultipartPartLimitBoundaryAndTuning(t *testing.T) {
	up := multipartOKUpstream(t, nil)
	defer up.Close()
	a := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", BodyLimit: 1 << 20})
	response, event := multipartPost(t, a, multipartPartCountBody(1000, ""))
	if response.Code != 200 || event.blocked || hasSignal(event.signals, "request_body_parse_error") {
		t.Fatalf("limit-sized multipart rejected: status=%d blocked=%v signals=%v", response.Code, event.blocked, event.signals)
	}
	response, event = multipartPost(t, a, multipartPartCountBody(1001, ""))
	if response.Code != 400 || !event.blocked || !hasRuleID(event, 200005) || event.managed.RequestBodyError != "argument limit 1000 exceeded" {
		t.Fatalf("one-over multipart not rejected: status=%d blocked=%v rules=%v reason=%q",
			response.Code, event.blocked, event.managed.RuleIDs, event.managed.RequestBodyError)
	}
	response, event = multipartPost(t, a, multipartFilePartBody(1001))
	if response.Code != 400 || !event.blocked || !hasRuleID(event, 200005) {
		t.Fatalf("file parts not counted against the part limit: status=%d blocked=%v rules=%v",
			response.Code, event.blocked, event.managed.RuleIDs)
	}
	raised := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", BodyLimit: 1 << 20, ArgumentLimit: 1001})
	response, event = multipartPost(t, raised, multipartPartCountBody(1001, ""))
	if response.Code != 200 || event.blocked || hasSignal(event.signals, "request_body_parse_error") {
		t.Fatalf("raised limit did not admit 1001 parts: status=%d blocked=%v signals=%v", response.Code, event.blocked, event.signals)
	}
}

// TestMultipartPartLimitTruncatedBodyRecordsMarker: a body cut at the body
// limit whose inspected prefix already has more parts than the argument limit
// records inspection multipart_limit in both modes, not partial.
func TestMultipartPartLimitTruncatedBodyRecordsMarker(t *testing.T) {
	up := multipartOKUpstream(t, nil)
	defer up.Close()
	body := multipartPartCountBody(12000, "")
	for _, mode := range []struct {
		name string
		code int
	}{{"block", http.StatusBadRequest}, {"observe", http.StatusOK}} {
		a := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: mode.name, BodyLimit: 128 << 10, BodyLimitAction: "process_partial"})
		response, event := multipartPost(t, a, body)
		if response.Code != mode.code || event.blocked != (mode.name == "block") {
			t.Fatalf("%s: status=%d blocked=%v", mode.name, response.Code, event.blocked)
		}
		if !hasRuleID(event, 200005) || !hasSignal(event.signals, "request_body_parse_error") || event.managed.RequestBodyError != "argument limit 1000 exceeded" {
			t.Fatalf("%s: denial missing: rules=%v signals=%v reason=%q", mode.name, event.managed.RuleIDs, event.signals, event.managed.RequestBodyError)
		}
		if event.managed.Inspection != "multipart_limit" {
			t.Fatalf("%s: recorded inspection %q, want multipart_limit", mode.name, event.managed.Inspection)
		}
	}
}

// TestMultipartPartLimitObserveForwardsAndRecords: in Observe the over-limit
// body is still forwarded unchanged to the upstream, the denial is recorded
// with inspection multipart_limit, and the request stays within the bound.
func TestMultipartPartLimitObserveForwardsAndRecords(t *testing.T) {
	received := make(chan int, 1)
	up := multipartOKUpstream(t, received)
	defer up.Close()
	a := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "observe", BodyLimit: 1 << 20})
	body := multipartPartCountBody(12000, "<script>alert(1)</script>")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	response, event := multipartPost(t, a, body)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("observe 12000 parts (%d bytes): allocated %.2f MiB", len(body), float64(allocated)/(1<<20))
	if response.Code != 200 || event.blocked {
		t.Fatalf("observe over-limit multipart blocked: status=%d blocked=%v", response.Code, event.blocked)
	}
	if got := <-received; got != len(body) {
		t.Fatalf("upstream received %d bytes, want the full %d-byte body", got, len(body))
	}
	if !hasRuleID(event, 200005) || !hasSignal(event.signals, "request_body_parse_error") || !hasSignal(event.signals, "signature_inspection_incomplete") {
		t.Fatalf("observe over-limit multipart not recorded: rules=%v signals=%v", event.managed.RuleIDs, event.signals)
	}
	if event.managed.Inspection != "multipart_limit" || event.managed.RequestBodyError != "argument limit 1000 exceeded" {
		t.Fatalf("recorded inspection %q reason %q", event.managed.Inspection, event.managed.RequestBodyError)
	}
	if allocated > multipartRequestAllocationBound {
		t.Fatalf("observe request allocated %d bytes, bound is %d", allocated, multipartRequestAllocationBound)
	}
}
