package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Contract validation efficacy fixture: the self-authored real-world-shaped
// specification and held-out-shaped cases under tests/api-contract/. Every
// conforming legitimate request must record no violation, and every
// schema-violating attack request must record its named rule (and field or
// endpoint when the case names one).
type contractFixtureCase struct {
	ID             string            `json:"id"`
	Method         string            `json:"method"`
	Path           string            `json:"path"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
	ExpectRule     string            `json:"expect_rule"`
	ExpectField    *string           `json:"expect_field"`
	ExpectEndpoint *string           `json:"expect_endpoint"`
}

type contractFixtureSet struct {
	Spec    string                `json:"spec"`
	Legit   []contractFixtureCase `json:"legit"`
	Attacks []contractFixtureCase `json:"attacks"`
}

func loadContractFixture(t *testing.T) (*apiContractValidator, contractFixtureSet) {
	t.Helper()
	dir := filepath.Join("..", "..", "tests", "api-contract")
	var set contractFixtureSet
	raw, e := os.ReadFile(filepath.Join(dir, "cases.json"))
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(raw, &set); e != nil {
		t.Fatal(e)
	}
	spec, e := os.ReadFile(filepath.Join(dir, set.Spec))
	if e != nil {
		t.Fatal(e)
	}
	validator, e := compileAPIContract(spec)
	if e != nil {
		t.Fatal(e)
	}
	return validator, set
}

func contractRunFixtureCase(validator *apiContractValidator, c contractFixtureCase) []contractViolation {
	r := httptest.NewRequestWithContext(context.Background(), c.Method, "http://api.example.test"+c.Path, strings.NewReader(c.Body))
	if c.Body == "" {
		r.Body = nil
		r.ContentLength = 0
	}
	for key, value := range c.Headers {
		r.Header.Set(key, value)
	}
	return validator.observeRequest(r).Violations
}

func contractHasCaseViolation(violations []contractViolation, c contractFixtureCase) bool {
	for _, violation := range violations {
		if violation.Rule != c.ExpectRule {
			continue
		}
		if c.ExpectField != nil && violation.Field != *c.ExpectField {
			continue
		}
		if c.ExpectEndpoint != nil && violation.Endpoint != *c.ExpectEndpoint {
			continue
		}
		return true
	}
	return false
}

func TestContractValidationEfficacyFixture(t *testing.T) {
	t.Parallel()
	validator, set := loadContractFixture(t)
	if len(set.Legit) == 0 || len(set.Attacks) == 0 {
		t.Fatal("fixture set is empty")
	}
	falsePositives := 0
	for _, c := range set.Legit {
		violations := contractRunFixtureCase(validator, c)
		if len(violations) != 0 {
			falsePositives++
			t.Errorf("legitimate %s recorded violations: %s", c.ID, contractViolationSummary(violations))
		}
	}
	missed := 0
	for _, c := range set.Attacks {
		violations := contractRunFixtureCase(validator, c)
		if !contractHasCaseViolation(violations, c) {
			missed++
			t.Errorf("attack %s not caught as %s: %s", c.ID, c.ExpectRule, contractViolationSummary(violations))
		}
	}
	if falsePositives != 0 || missed != 0 {
		t.Fatalf("efficacy fixture: %d/%d legitimate false positives, %d/%d attacks missed", falsePositives, len(set.Legit), missed, len(set.Attacks))
	}
}

func BenchmarkContractValidation(b *testing.B) {
	dirname := filepath.Join("..", "..", "tests", "api-contract")
	raw, e := os.ReadFile(filepath.Join(dirname, "spec.json"))
	if e != nil {
		b.Fatal(e)
	}
	validator, e := compileAPIContract(raw)
	if e != nil {
		b.Fatal(e)
	}
	cases, e := os.ReadFile(filepath.Join(dirname, "cases.json"))
	if e != nil {
		b.Fatal(e)
	}
	var set contractFixtureSet
	if e = json.Unmarshal(cases, &set); e != nil {
		b.Fatal(e)
	}
	body := `{"email":"ada@example.com","name":"Ada Lovelace","role":"admin","age":36,"tags":["math","code"]}`
	headers := map[string]string{"Content-Type": "application/json", "X-Request-ID": "123e4567-e89b-12d3-a456-426614174001"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequestWithContext(context.Background(), "POST", "http://api.example.test/users?dryRun=true", strings.NewReader(body))
		for key, value := range headers {
			r.Header.Set(key, value)
		}
		if violations := validator.observeRequest(r).Violations; len(violations) != 0 {
			b.Fatalf("valid request recorded violations: %s", contractViolationSummary(violations))
		}
	}
}
