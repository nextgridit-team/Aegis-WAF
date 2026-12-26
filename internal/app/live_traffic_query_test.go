package app

import (
	"context"
	"net/http/httptest"
	"testing"
)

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
