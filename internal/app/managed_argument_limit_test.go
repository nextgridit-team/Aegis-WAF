package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// jsonValues builds {"points":[0,1,...,n-1]} with n scalar values.
func jsonValues(n int) string {
	parts := make([]string, n)
	for i := 0; i < n; i++ {
		parts[i] = strconv.Itoa(i)
	}
	return `{"points":[` + strings.Join(parts, ",") + `]}`
}

// formValues builds k0=v&k1=v&... with n parameters.
func formValues(n int) string {
	parts := make([]string, n)
	for i := 0; i < n; i++ {
		parts[i] = "k" + strconv.Itoa(i) + "=v"
	}
	return strings.Join(parts, "&")
}

func postBody(t *testing.T, app *App, contentType, body string) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), "POST", "http://managed.test/api/metrics", strings.NewReader(body))
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("User-Agent", "curl/8")
	response := httptest.NewRecorder()
	app.Public(response, request)
	event := <-app.access
	return response, event
}

// hasSignal (endpoint_rates_test.go) checks a []string for a signal.

// hasRuleID reports whether the access row recorded the engine rule ID.
func hasRuleID(event accessEvent, id int) bool {
	for _, rule := range event.managed.RuleIDs {
		if rule == id {
			return true
		}
	}
	return false
}

// TestArgumentLimitBoundary covers issue #117: bodies at exactly the limit
// pass, bodies one value over are rejected with the engine rule ID, the
// request_body_parse_error signal and a short reason recorded on the access
// row. No values from the body are recorded.
func TestArgumentLimitBoundary(t *testing.T) {
	t.Parallel()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	a := managedPublicFixture(t, up.URL)
	for _, contentType := range []string{"application/json", "application/x-www-form-urlencoded"} {
		builder := jsonValues
		if contentType == "application/x-www-form-urlencoded" {
			builder = formValues
		}
		response, event := postBody(t, a, contentType, builder(1000))
		if response.Code != 200 || event.blocked || event.status != 200 {
			t.Fatalf("limit-sized body rejected: %d %s blocked=%v", response.Code, contentType, event.blocked)
		}
		response, event = postBody(t, a, contentType, builder(1001))
		if response.Code != 400 || !strings.Contains(response.Body.String(), "Request blocked") {
			t.Fatalf("over-limit body not rejected as managed signature: %d %s %s", response.Code, contentType, response.Body)
		}
		if !event.blocked || event.status != 400 || event.responseSource != "waf" {
			t.Fatalf("over-limit body missing block provenance: %+v", event)
		}
		if !hasRuleID(event, 200005) {
			t.Fatalf("engine rule 200005 not recorded: rule_ids=%v", event.managed.RuleIDs)
		}
		if !hasSignal(event.signals, "request_body_parse_error") {
			t.Fatalf("request_body_parse_error signal missing: signals=%v", event.signals)
		}
		if !hasSignal(event.signals, "managed_signature") {
			t.Fatalf("managed_signature signal missing: signals=%v", event.signals)
		}
		if event.managed.RequestBodyError != "argument limit 1000 exceeded" {
			t.Fatalf("reason not recorded: %q", event.managed.RequestBodyError)
		}
		for _, result := range event.results {
			if result.RuleID != 0 {
				t.Fatalf("values or custom results recorded unexpectedly: %+v", result)
			}
		}
	}
}

// TestArgumentLimitBulkAndTuning covers the tunability half of issue #117: a
// 5000-value JSON body under the default Baseline options is denied with the
// recorded reason, and the same body passes once the policy raises the
// bounded argument limit. Without the race detector the body is the full 5000
// values; the race job runs a 1200-value body that is still over the default
// limit, against a raised limit of 1201.
func TestArgumentLimitBulkAndTuning(t *testing.T) {
	t.Parallel()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	values, raisedLimit := 5000, 5001
	if raceDetectorEnabled {
		values, raisedLimit = 1200, 1201
	}
	a := managedPublicFixture(t, up.URL)
	response, event := postBody(t, a, "application/json", jsonValues(values))
	if response.Code != 400 || !event.blocked {
		t.Fatalf("%d-value body not denied under default limit: %d", values, response.Code)
	}
	if !hasRuleID(event, 200005) || !hasSignal(event.signals, "request_body_parse_error") || event.managed.RequestBodyError != "argument limit 1000 exceeded" {
		t.Fatalf("%d-value denial unexplained: rules=%v signals=%v reason=%q", values, event.managed.RuleIDs, event.signals, event.managed.RequestBodyError)
	}
	raised := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", ArgumentLimit: raisedLimit})
	response, event = postBody(t, raised, "application/json", jsonValues(values))
	if response.Code != 200 || event.blocked || hasSignal(event.signals, "request_body_parse_error") {
		t.Fatalf("raised limit %d did not admit the %d-value body: %d blocked=%v signals=%v", raisedLimit, values, response.Code, event.blocked, event.signals)
	}
}

// TestArgumentLimitPolicyBounds pins the option's accepted range.
func TestArgumentLimitPolicyBounds(t *testing.T) {
	if _, e := normalizeManagedSignatures(managedSignatureOptions{Mode: "off", ArgumentLimit: 10001}); e == nil {
		t.Fatal("argument limit above 10000 accepted")
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{Mode: "off", ArgumentLimit: -1}); e == nil {
		t.Fatal("negative argument limit accepted")
	}
	normalized, e := normalizeManagedSignatures(managedSignatureOptions{Mode: "off"})
	if e != nil || normalized.ArgumentLimit != 1000 {
		t.Fatalf("default argument limit not applied: %d %v", normalized.ArgumentLimit, e)
	}
}
