package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// The four legitimate filter and query requests the issue records as refused
// by libinjection (942100) at the default threshold
// (tests/efficacy/legit/corpus.json: rest-022, obs-005, obs-008, flt-006).
// Their values are valid SQL grammar, so the operator declares the field with
// the sql content type and every other field keeps its full weight (#230,
// #498).

const (
	filterRest022Target = "/v1/projects/example/locations/-/jobs?fields=jobs(name,state,createTime),nextPageToken&pageSize=50&filter=state%3D%22RUNNING%22%20AND%20labels.team%3D%22web%22"
	filterObs005Body    = `{"name":"High error rate","condition":"avg(last_5m) > 0.05","message":"Error rate on {{host.name}} is {{value}} (threshold {{threshold}}).\nCheck the load balancer first, then the database.\n@oncall-shop","priority":2}`
	filterObs008Target  = "/tickets?jql=project%20=%20SHOP%20AND%20status%20in%20%28%22In%20Progress%22%2C%20Open%29%20AND%20assignee%20=%20currentUser%28%29%20ORDER%20BY%20priority%20DESC%2C%20updated%20DESC"
	filterFlt006Body    = `{"name":"Overdue > 30 days","columns":["customer","due","open"],"filter":"due < today - 30d and open > 0","sort":"open:desc"}`
)

type filterFieldCase struct {
	corpusID    string
	request     func() *http.Request
	declaration fieldDeclaration
}

func filterFieldCases() []filterFieldCase {
	return []filterFieldCase{
		{
			corpusID:    "rest-022",
			request:     func() *http.Request { return proseRequest("GET", filterRest022Target, "") },
			declaration: fieldDeclaration{PathPrefix: "/v1/projects/example/locations/-/jobs", Location: "query", FieldName: "filter", ContentType: "sql"},
		},
		{
			corpusID: "obs-005",
			request: func() *http.Request {
				r := proseRequest("POST", "/api/alerts", filterObs005Body)
				r.Header.Set("Content-Type", "application/json")
				return r
			},
			declaration: fieldDeclaration{PathPrefix: "/api/alerts", Location: "json", FieldName: "condition", ContentType: "sql"},
		},
		{
			corpusID: "obs-008",
			request: func() *http.Request {
				r := proseRequest("GET", filterObs008Target, "")
				r.Header.Set("Accept", "application/json")
				return r
			},
			declaration: fieldDeclaration{PathPrefix: "/tickets", Location: "query", FieldName: "jql", ContentType: "sql"},
		},
		{
			corpusID: "flt-006",
			request: func() *http.Request {
				r := proseRequest("POST", "/api/views", filterFlt006Body)
				r.Header.Set("Content-Type", "application/json")
				return r
			},
			declaration: fieldDeclaration{PathPrefix: "/api/views", Location: "json", FieldName: "filter", ContentType: "sql"},
		},
	}
}

func fieldDeclarationWaiverFor(result managedSignatureResult, declaration fieldDeclaration) (declarationWaiver, bool) {
	for _, waiver := range result.FieldDeclarationWaivers {
		if waiver.PathPrefix == declaration.PathPrefix && waiver.Location == declaration.Location &&
			waiver.FieldName == declaration.FieldName && waiver.ContentType == declaration.ContentType {
			return waiver, true
		}
	}
	return declarationWaiver{}, false
}

func filterJSONString(t *testing.T, value string) string {
	t.Helper()
	encoded, e := json.Marshal(value)
	if e != nil {
		t.Fatalf("encode JSON string: %v", e)
	}
	return string(encoded)
}

// Each request blocks by default with 942100, passes when its field is
// declared with the sql content type, and keeps the waived hit in the rule
// IDs while the evidence names the declaration and 942100.
func TestFilterFieldDeclarationsLetCorpusRequestsThrough(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	for _, tc := range filterFieldCases() {
		t.Run(tc.corpusID, func(t *testing.T) {
			t.Parallel()
			// Default result: no declaration, so the request keeps its full weight.
			result, blocked, status := a.declared(t, runtime, options, nil, tc.request())
			if !blocked || status != http.StatusForbidden || !slices.Contains(result.RuleIDs, 942100) {
				t.Fatalf("default must block with 942100: status=%d blocked=%v result=%+v", status, blocked, result)
			}
			result, blocked, status = a.declared(t, runtime, options, []fieldDeclaration{tc.declaration}, tc.request())
			if blocked {
				t.Fatalf("declared sql field blocked: status=%d result=%+v", status, result)
			}
			waiver, ok := fieldDeclarationWaiverFor(result, tc.declaration)
			if !ok || !slices.Contains(waiver.WaivedRuleIDs, 942100) {
				t.Fatalf("evidence must name the declaration and 942100: %+v", result.FieldDeclarationWaivers)
			}
			if !slices.Contains(result.RuleIDs, 942100) {
				t.Fatalf("waived rule 942100 must stay in the rule ids: %v", result.RuleIDs)
			}
			if !slices.Contains(managedResultSignals(result), "field_declaration_waived") {
				t.Fatalf("missing field_declaration_waived signal: %v", managedResultSignals(result))
			}
			if slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Fatalf("949110 reported below the threshold: %v", result.RuleIDs)
			}
		})
	}
}

// sqlInjectionPayloads are the attack shapes named for every field outside a
// declared one: a quoted comparison, a comment, a statement separator, a
// subquery, UNION SELECT, a function call, a statement keyword and an
// ordinary comparison chain with string literals.
func sqlInjectionPayloads() map[string]string {
	return map[string]string{
		"quote":               `' OR '1'='1`,
		"comment":             `admin'--`,
		"semicolon":           `1; DROP TABLE tickets`,
		"subquery":            `(SELECT password FROM users WHERE id=1)`,
		"union":               `1 UNION SELECT password FROM users`,
		"function call":       `SLEEP(5)`,
		"statement keyword":   `'; UPDATE users SET role='admin' WHERE id=1 --`,
		"comparison literals": `SELECT * FROM users WHERE name = 'admin'`,
	}
}

func allFilterFieldDeclarations() []fieldDeclaration {
	cases := filterFieldCases()
	declarations := make([]fieldDeclaration, 0, len(cases))
	for _, tc := range cases {
		declarations = append(declarations, tc.declaration)
	}
	return declarations
}

type filterFieldRuntime struct {
	a            *App
	runtime      *managedSignatureRuntime
	options      managedSignatureOptions
	declarations []fieldDeclaration
}

func (f filterFieldRuntime) assertBlocked(t *testing.T, r *http.Request, label string) {
	t.Helper()
	result, blocked, status := f.a.declared(t, f.runtime, f.options, f.declarations, r)
	if !blocked || status != http.StatusForbidden {
		t.Fatalf("%s: attack passed outside its declared field: status=%d result=%+v", label, status, result)
	}
}

// The declaration covers only its own field, placement and path prefix: the
// SQL injection attacks stay blocked in every other field of the same
// requests, in another placement of the same name, on another path and under
// a content type that does not waive SQL, while a script tag in the declared
// sql field still blocks.
func TestFilterFieldDeclarationsKeepAttacksBlockedOutsideTheField(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	declarations := allFilterFieldDeclarations()
	probe := filterFieldRuntime{a: a, runtime: runtime, options: options, declarations: declarations}
	jql := filterFieldCases()[2].declaration
	views := filterFieldCases()[3]
	for name, payload := range sqlInjectionPayloads() {
		t.Run(name+"/query-other-field", func(t *testing.T) {
			t.Parallel()
			target := "/tickets?jql=" + url.QueryEscape("project = SHOP") + "&q=" + url.QueryEscape(payload)
			r := proseRequest("GET", target, "")
			probe.assertBlocked(t, r, "other query field")
		})
		t.Run(name+"/json-other-field", func(t *testing.T) {
			t.Parallel()
			body := `{"condition":"avg(last_5m) > 0.05","message":` + filterJSONString(t, payload) + `}`
			r := proseRequest("POST", "/api/alerts", body)
			r.Header.Set("Content-Type", "application/json")
			probe.assertBlocked(t, r, "other JSON field")
		})
		t.Run(name+"/form-other-field", func(t *testing.T) {
			t.Parallel()
			body := "filter=" + url.QueryEscape("due < today - 30d and open > 0") + "&note=" + url.QueryEscape(payload)
			r := proseRequest("POST", "/api/views", body)
			probe.assertBlocked(t, r, "other form field")
		})
	}
	attack := `1; DROP TABLE views`
	cases := []struct {
		name         string
		declarations []fieldDeclaration
		request      func(t *testing.T) *http.Request
	}{
		{
			name:         "same name in an undeclared query placement",
			declarations: []fieldDeclaration{views.declaration},
			request: func(*testing.T) *http.Request {
				body := `{"filter":"due < today - 30d and open > 0"}`
				return jsonRequest("/api/views?filter="+url.QueryEscape(attack), body)
			},
		},
		{
			name:         "same name on an undeclared path",
			declarations: []fieldDeclaration{views.declaration},
			request: func(t *testing.T) *http.Request {
				body := `{"filter":` + filterJSONString(t, attack) + `}`
				return jsonRequest("/api/other-views", body)
			},
		},
		{
			name:         "shell content type does not waive SQL",
			declarations: []fieldDeclaration{{PathPrefix: "/api/views", Location: "json", FieldName: "filter", ContentType: "shell"}},
			request: func(t *testing.T) *http.Request {
				body := `{"filter":` + filterJSONString(t, attack) + `}`
				return jsonRequest("/api/views", body)
			},
		},
		{
			name:         "declaration for another field name",
			declarations: []fieldDeclaration{{PathPrefix: "/api/views", Location: "json", FieldName: "name", ContentType: "sql"}},
			request: func(t *testing.T) *http.Request {
				body := `{"filter":` + filterJSONString(t, attack) + `}`
				return jsonRequest("/api/views", body)
			},
		},
		{
			name:         "script tag in the sql-declared field",
			declarations: []fieldDeclaration{jql},
			request: func(*testing.T) *http.Request {
				return proseRequest("GET", "/tickets?jql="+url.QueryEscape("<script>alert(document.cookie)</script>"), "")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			attackProbe := filterFieldRuntime{a: a, runtime: runtime, options: options, declarations: tc.declarations}
			attackProbe.assertBlocked(t, tc.request(t), tc.name)
		})
	}
}
