package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Issue #1339: a small generated-request set is replayed in the ordinary Go
// tests against stored decisions. The plan and the stored decisions live in
// tests/; tests/generated_requests_test.py proves the committed plan is the
// deterministic output of the generator for the same seed and profile. Any
// difference in decision, status, matched rules or decoded evidence fails, so
// a build that lets a pass read less than the stored one cannot go unnoticed.

const (
	generatedPlanPath      = "../../tests/generated_requests_small.json"
	generatedDecisionsPath = "../../tests/generated_requests_small_decisions.json"
)

type generatedRequestPlan struct {
	Name    string            `json:"name"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type generatedStoredDecision struct {
	Blocked    bool     `json:"blocked"`
	Status     int      `json:"status"`
	Rules      []int    `json:"rules"`
	Inspection string   `json:"inspection"`
	Decoded    []string `json:"decoded,omitempty"`
}

type generatedStoredDecisions struct {
	SchemaVersion int                                `json:"schema_version"`
	Seed          int                                `json:"seed"`
	Profile       string                             `json:"profile"`
	Decisions     map[string]generatedStoredDecision `json:"decisions"`
}

func loadGeneratedPlan(t *testing.T) []generatedRequestPlan {
	t.Helper()
	raw, e := os.ReadFile(generatedPlanPath)
	if e != nil {
		t.Fatal(e)
	}
	var plan []generatedRequestPlan
	if e = json.Unmarshal(raw, &plan); e != nil {
		t.Fatal(e)
	}
	if len(plan) == 0 {
		t.Fatal("generated request plan is empty")
	}
	return plan
}

func loadGeneratedDecisions(t *testing.T) generatedStoredDecisions {
	t.Helper()
	raw, e := os.ReadFile(generatedDecisionsPath)
	if e != nil {
		t.Fatal(e)
	}
	var stored generatedStoredDecisions
	if e = json.Unmarshal(raw, &stored); e != nil {
		t.Fatal(e)
	}
	if stored.SchemaVersion != 1 || stored.Seed != 1339 || stored.Profile != "small" {
		t.Fatalf("unexpected stored decision header: schema=%d seed=%d profile=%q",
			stored.SchemaVersion, stored.Seed, stored.Profile)
	}
	return stored
}

func generatedHTTPRequest(t *testing.T, entry generatedRequestPlan) *http.Request {
	t.Helper()
	var body *strings.Reader
	if entry.Body != "" {
		body = strings.NewReader(entry.Body)
	}
	var request *http.Request
	if body == nil {
		request = httptest.NewRequestWithContext(t.Context(), entry.Method, "http://example.com"+entry.Path, nil)
	} else {
		request = httptest.NewRequestWithContext(t.Context(), entry.Method, "http://example.com"+entry.Path, body)
	}
	for name, value := range entry.Headers {
		request.Header.Set(name, value)
	}
	return request
}

func generatedDecodedLabels(decoded []decodedField) []string {
	if len(decoded) == 0 {
		return nil
	}
	labels := make([]string, 0, len(decoded))
	for _, field := range decoded {
		ids := make([]string, len(field.RuleIDs))
		for n, id := range field.RuleIDs {
			ids[n] = strconv.Itoa(id)
		}
		labels = append(labels, field.Field+"("+strings.Join(field.Chain, ">")+")="+strings.Join(ids, ","))
	}
	return labels
}

func generatedDecisionFor(t *testing.T, runtime *managedSignatureRuntime,
	options managedSignatureOptions, entry generatedRequestPlan) generatedStoredDecision {
	t.Helper()
	request := generatedHTTPRequest(t, entry)
	result, blocked, status := (&App{managedSlots: make(chan struct{}, 1)}).
		inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
	if request.Body != nil {
		if e := request.Body.Close(); e != nil {
			t.Error(e)
		}
	}
	rules := slices.Clone(result.RuleIDs)
	slices.Sort(rules)
	if rules == nil {
		rules = []int{}
	}
	return generatedStoredDecision{Blocked: blocked, Status: status, Rules: rules,
		Inspection: result.Inspection, Decoded: generatedDecodedLabels(result.Decoded)}
}

func TestGeneratedRequestsStoredDecisions(t *testing.T) {
	plan := loadGeneratedPlan(t)
	stored := loadGeneratedDecisions(t)
	if len(stored.Decisions) != len(plan) {
		t.Fatalf("stored decisions cover %d requests, plan has %d", len(stored.Decisions), len(plan))
	}
	_, runtime, options := proseRuntime(t, "block", nil)
	seen := map[string]bool{}
	for _, entry := range plan {
		if entry.Name == "" || seen[entry.Name] {
			t.Fatalf("generated request name is empty or repeated: %q", entry.Name)
		}
		seen[entry.Name] = true
		want, ok := stored.Decisions[entry.Name]
		if !ok {
			t.Fatalf("missing stored decision for %s", entry.Name)
		}
		got := generatedDecisionFor(t, runtime, options, entry)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: decision drift\n got %+v\nwant %+v", entry.Name, got, want)
		}
	}
}
