package app

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// odataTarget encodes "name=value&name=value" as a client does.
func odataTarget(path string, options ...string) string {
	for i, option := range options {
		name, value, _ := strings.Cut(option, "=")
		options[i] = name + "=" + url.QueryEscape(value)
	}
	return path + "?" + strings.Join(options, "&")
}

func inspectOData(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, target, body string) (managedSignatureResult, bool) {
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r := proseRequest(method, target, body)
	defer func() { _ = r.Body.Close() }()
	if strings.HasPrefix(body, "{") {
		r.Header.Set("Content-Type", "application/json")
	}
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

func TestODataPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for target, body := range map[string]string{
		odataTarget("/odata/Orders", "$top=20", "$count=true"):                                                 "",
		odataTarget("/odata/Orders", "$filter="):                                                               "",
		odataTarget("/odata/Orders", "$filter=endswith(Name,'milk') and not contains(Name,'a')", "$select=Id"): "",
		odataTarget("/odata/Orders", "$filter=year(Created) eq 2026 and Color in ('red','blue')"):              "",
		odataTarget("/odata/Orders", "$filter=Name eq 'D''Angelo'"):                                            "",
		odataTarget("/odata/Orders", "$expand=Items($filter=Qty gt 2;$orderby=Sku desc;$count=true),Owner"):    "",
		"/odata/Orders/$count":   "",
		"/odata/Orders?%24top=5": "",
		"/api/$batch":            `{"requests":[{"id":"1","method":"GET","url":"/orders?$top=5&$filter=Name%20eq%20'x'"}]}`,
	} {
		result, blocked := inspectOData(a, runtime, options, target, body)
		if blocked || !slices.Contains(result.ODataWaived, odataOperatorRule) || !slices.Contains(result.RuleIDs, odataOperatorRule) {
			t.Errorf("%s %s: blocked=%v waived=%v ids=%v", target, body, blocked, result.ODataWaived, result.RuleIDs)
		}
	}
	off := func(o *managedSignatureOptions) { o.ODataConfirmation = "off" }
	a, runtime, options = proseRuntime(t, "block", off)
	if result, blocked := inspectOData(a, runtime, options, "/odata/Orders?$top=5", ""); !blocked || len(result.ODataWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ODataWaived)
	}
}

func TestODataLookAlikesStayBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, request := range map[string][2]string{
		"operator":                {"/items?$gt=1", ""},
		"nested name":             {"/items?a[$top]=1", ""},
		"form field":              {"/items", "%24top=5"},
		"query and form":          {"/items?$top=5", "%24top=5"},
		"JSON key":                {"/items", `{"$top":5}`},
		"JSON text":               {"/items", `{"note":"/orders?$top=5"}`},
		"other batch parameter":   {"/items", `{"requests":[{"url":"/orders?$top=5&$where=1"}]}`},
		"batch URL in the query":  {"/items?json.requests.0.url=/orders?$top=5", ""},
		"path segment":            {"/items/$filter", ""},
		"word instead of number":  {odataTarget("/items", "$top=all"), ""},
		"second value":            {odataTarget("/items", "$top=5", "$top=5 or 1=1"), ""},
		"SQL in a string":         {odataTarget("/items", "$filter=Name eq 'x'' UNION SELECT a, b FROM c-- -'"), ""},
		"SQL in a nested string":  {odataTarget("/items", "$expand=A($filter=B eq 'x'' UNION SELECT a, b FROM c-- -')"), ""},
		"SQL in a batch string":   {"/items", `{"requests":[{"url":"/a?$filter=B eq 'x'' UNION SELECT a, b FROM c-- -'"}]}`},
		"script in a string":      {odataTarget("/items", "$filter=Name eq '<script>alert(1)</script>'"), ""},
		"attack beside an option": {odataTarget("/items", "$top=5", "q=x' UNION SELECT a, b FROM c-- -"), ""},
	} {
		if result, blocked := inspectOData(a, runtime, options, request[0], request[1]); !blocked {
			t.Errorf("%s: passed, ids=%v waived=%v", name, result.RuleIDs, result.ODataWaived)
		}
	}
}

// TestODataLiteralLimit: the engine ignores arguments beyond the policy's
// argument limit, so a request with more strings must not be confirmed.
func TestODataLiteralLimit(t *testing.T) {
	t.Parallel()
	filter := func(count int) string {
		return odataTarget("/items", "$filter=Name in ("+strings.TrimSuffix(strings.Repeat("'ab',", count), ",")+")")
	}
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ArgumentLimit = 10 })
	if result, blocked := inspectOData(a, runtime, options, filter(10), ""); blocked {
		t.Errorf("at the argument limit: ids=%v", result.RuleIDs)
	}
	if _, blocked := inspectOData(a, runtime, options, filter(11), ""); !blocked {
		t.Error("beyond the argument limit: passed")
	}
	a, runtime, options = proseRuntime(t, "block", nil)
	if _, blocked := inspectOData(a, runtime, options, filter(odataLiterals), ""); blocked {
		t.Error("at the literal limit: blocked")
	}
	half := strings.TrimPrefix(filter(odataLiterals/2+1), "/items?")
	if _, blocked := inspectOData(a, runtime, options, "/items?"+half+"&"+half, ""); !blocked {
		t.Error("beyond the literal limit in two values: passed")
	}
}

// odataMatch is a match on the query parameter "$filter".
type odataMatch struct{ types.MatchData }

func (odataMatch) Variable() variables.RuleVariable { return variables.Args }
func (odataMatch) Key() string                      { return "$filter" }

// TestODataOtherRulesCount: only SQL injection rules lose their weight.
func TestODataOtherRulesCount(t *testing.T) {
	t.Parallel()
	w := waiverContext{modes: waiverModes{odata: 1}, odataRules: waiverFamily{seen: map[int]bool{}}}
	w.odata.verdicts = map[string]bool{"$filter": true}
	for id, want := range map[int]bool{932235: false, 941100: false, 600000: false, 943100: false, 942100: true, 942290: true} {
		if w.waiveOData(nil, id, odataMatch{}, 5) != want {
			t.Errorf("rule %d waived = %v", id, !want)
		}
	}
	if w.removed != 10 {
		t.Errorf("removed weight = %d, want 10", w.removed)
	}
}

func TestODataLiteralLimitFollowsPolicy(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		mode        string
		limit, want int
	}{{"on", 1000, odataLiterals}, {"on", 5, 5}, {"off", 1000, 0}} {
		if got := (managedSignatureOptions{ODataConfirmation: test.mode, ArgumentLimit: test.limit}).odataLiteralLimit(); got != test.want {
			t.Errorf("%s with %d arguments: limit %d, want %d", test.mode, test.limit, got, test.want)
		}
	}
}

func TestODataSetting(t *testing.T) {
	t.Parallel()
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block"})
	if e != nil || options.ODataConfirmation != "on" {
		t.Errorf("default = %q, %v", options.ODataConfirmation, e)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", ODataConfirmation: "maybe"}); e == nil {
		t.Error("an unknown value must be rejected")
	}
	member := func(value string) scopeMember {
		return scopeMember{managed: managedSignatureOptions{SetID: "x", Mode: "block", ODataConfirmation: value}}
	}
	out, e := composeManagedOptions([]scopeMember{member("on"), member("off"), member("on")})
	if e != nil || out.ODataConfirmation != "off" {
		t.Errorf("stacked = %q, %v; want off", out.ODataConfirmation, e)
	}
}

// TestODataConfirmationKeepsThresholdApplied: with OData confirmation on, a
// request that also carries an ordinary SQL injection still reaches the
// inbound threshold and is blocked.
func TestODataConfirmationKeepsThresholdApplied(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	if options.ODataConfirmation != "on" {
		t.Fatalf("OData confirmation is %q", options.ODataConfirmation)
	}
	target := odataTarget("/odata/Orders", "$top=5", "q=x' UNION SELECT a, b FROM c-- -")
	result, blocked := inspectOData(a, runtime, options, target, "")
	if !blocked || !slices.Contains(result.RuleIDs, proseBlockingRule) {
		t.Fatalf("threshold not applied with OData confirmation on: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

func BenchmarkODataConfirmation(b *testing.B) {
	for name, target := range map[string]string{
		"list":  odataTarget("/odata/Orders", "$top=20", "$count=true", "$filter=Status eq 'open' and Total gt 100"),
		"plain": "/odata/Orders?page=2&size=20",
	} {
		for _, mode := range []string{"on", "off"} {
			a, runtime, options := proseRuntime(b, "observe", func(o *managedSignatureOptions) { o.ODataConfirmation = mode })
			b.Run(name+" "+mode, func(b *testing.B) {
				for range b.N {
					inspectOData(a, runtime, options, target, "")
				}
			})
		}
	}
}
