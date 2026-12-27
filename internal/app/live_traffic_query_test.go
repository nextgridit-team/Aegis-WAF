package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

// The live-traffic reads validate their query string strictly, like the
// access-log listing: an unknown parameter is refused with 400 naming the
// parameter instead of being silently ignored (#607), and a repeated
// single-value parameter keeps its first value exactly as there.

func TestParseLiveTrafficQueryRefusesUnknownParameters(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/live-traffic?nonsense=1", nil)
	_, e := parseLiveTrafficQuery(r)
	var ae apiError
	if !errors.As(e, &ae) || ae.status != 400 || !strings.Contains(ae.message, "nonsense") {
		t.Fatalf("an unknown parameter must be refused with 400 naming it: %v", e)
	}
	// The documented parameters keep parsing, and a repeated single-value
	// parameter keeps its first value as the access-log listing resolves one.
	r = httptest.NewRequestWithContext(context.Background(), "GET", "/api/live-traffic?exclude_local=true&exclude_local=false&site_id=7&site_id=8", nil)
	query, e := parseLiveTrafficQuery(r)
	if e != nil || !query.filter.excludeLo || query.filter.site != 7 {
		t.Fatalf("known parameters must parse with first-value semantics: %v %+v", e, query)
	}
}

func TestParseLiveTrafficDetailQueryRefusesUnknownParameters(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/live-traffic/applications/3?nonsense=1", nil)
	_, e := parseLiveTrafficDetailQuery(r)
	var ae apiError
	if !errors.As(e, &ae) || ae.status != 400 || !strings.Contains(ae.message, "nonsense") {
		t.Fatalf("an unknown parameter must be refused with 400 naming it: %v", e)
	}
	r = httptest.NewRequestWithContext(context.Background(), "GET", "/api/live-traffic/applications/3?source=lan&source=internet", nil)
	source, e := parseLiveTrafficDetailQuery(r)
	if e != nil || source != liveSourceLAN {
		t.Fatalf("a repeated source must keep its first value: %q %v", source, e)
	}
	r = httptest.NewRequestWithContext(context.Background(), "GET", "/api/live-traffic/applications/3?source=elsewhere", nil)
	if _, e := parseLiveTrafficDetailQuery(r); e == nil {
		t.Fatal("an invalid source value must still be refused")
	}
	// A query the standard parser cannot fully represent is refused too: a
	// pair it skips never reaches the allowlist, so a semicolon-joined
	// unknown parameter, a semicolon inside the source pair, or a bad
	// percent escape must not answer as if only the known parameters came.
	for _, query := range []string{
		"/api/live-traffic/applications/3?source=lan&nonsense=1;x=2",
		"/api/live-traffic/applications/3?nonsense=1;x=2",
		"/api/live-traffic/applications/3?source=lan;nonsense=1",
		"/api/live-traffic/applications/3?source=lan&nonsense=%zz",
	} {
		r = httptest.NewRequestWithContext(context.Background(), "GET", query, nil)
		_, e = parseLiveTrafficDetailQuery(r)
		if !errors.As(e, &ae) || ae.status != 400 || !strings.Contains(ae.message, "nonsense") {
			t.Fatalf("%s: an unrepresentable pair must be refused with 400 naming it: %v", query, e)
		}
	}
}

func TestLiveTrafficQueryRejectsUnknownParameters(t *testing.T) {
	tests := []struct {
		query string
		ok    bool
	}{
		{"", true},
		{"?site_id=3&country=nl&source=lan&client_ip=203.0.113.0%2F24&kind=sql_injection&rule_id=942100&result=blocked&q=Cloud", true},
		{"?exclude_local=true", true},
		{"?site_id=0", true},
		{"?site_id=-1", false},
		{"?minutes=5", false},
		{"?unknown=1", false},
		{"?rezult=blocked", false},
		{"?source=elsewhere", false},
	}
	for _, test := range tests {
		request := httptest.NewRequestWithContext(context.Background(), "GET", "/api/live-traffic"+test.query, nil)
		query, e := parseLiveTrafficQuery(request)
		if test.ok && e != nil {
			t.Errorf("%q: unexpected error %v", test.query, e)
		}
		if !test.ok {
			if e == nil {
				t.Errorf("%q: expected a validation error, got %+v", test.query, query)
			}
		}
	}
}

func TestLiveTrafficQueryValidationIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	c := liveTrafficAPI(t, a, cfg, "live traffic query validation password")
	site := createStatusSite(t, a, "Query Validation", true)
	other := createStatusSite(t, a, "Query Validation Other", true)

	// An unknown parameter is refused with 400 naming the parameter, alone,
	// beside valid parameters, and on both live-traffic reads.
	for _, path := range []string{
		"/api/live-traffic?nonsense=1",
		"/api/live-traffic?exclude_local=true&nonsense=1",
		"/api/live-traffic?site_id=" + intString(site) + "&nonsense=1",
		"/api/live-traffic/applications/" + intString(site) + "?nonsense=1",
		"/api/live-traffic/applications/" + intString(site) + "?source=lan&nonsense=1",
		"/api/live-traffic/applications/" + intString(site) + "?source=lan&nonsense=1;x=2",
		"/api/live-traffic/applications/" + intString(site) + "?nonsense=1;x=2",
		"/api/live-traffic/applications/" + intString(site) + "?source=lan;nonsense=1",
		"/api/live-traffic/applications/" + intString(site) + "?source=lan&nonsense=%zz",
		"/api/live-traffic?source=lan&nonsense=1;x=2",
		"/api/live-traffic?source=lan;nonsense=1",
		"/api/live-traffic?source=lan&nonsense=%zz",
	} {
		body := c.call("GET", path, nil, 400)
		if !strings.Contains(string(body), "nonsense") {
			t.Fatalf("refusal must name the parameter: %s: %s", path, body)
		}
	}

	// The documented parameters keep working.
	c.call("GET", "/api/live-traffic", nil, 200)
	c.call("GET", "/api/live-traffic?exclude_local=true", nil, 200)
	c.call("GET", "/api/live-traffic?site_id="+intString(site), nil, 200)
	c.call("GET", "/api/live-traffic/applications/"+intString(site)+"?source=lan", nil, 200)

	// A repeated single-value parameter keeps its first value, as the
	// access-log listing resolves one.
	var live struct {
		SiteID       int64 `json:"site_id"`
		ExcludeLocal bool  `json:"exclude_local"`
	}
	body := c.call("GET", "/api/live-traffic?site_id="+intString(site)+"&site_id="+intString(other)+"&exclude_local=true&exclude_local=false", nil, 200)
	if e := json.Unmarshal(body, &live); e != nil {
		t.Fatal(e)
	}
	if live.SiteID != site || !live.ExcludeLocal {
		t.Fatalf("repeated parameters must keep their first values: %+v", live)
	}
	var detail liveApplicationDetail
	body = c.call("GET", "/api/live-traffic/applications/"+intString(site)+"?source=lan&source=internet", nil, 200)
	if e := json.Unmarshal(body, &detail); e != nil {
		t.Fatal(e)
	}
	if detail.Source != liveSourceLAN {
		t.Fatalf("a repeated source must keep its first value: %+v", detail)
	}
}
