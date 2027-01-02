package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func queryForwardingFixture(t *testing.T) (*App, chan string) {
	t.Helper()
	received := make(chan string, 16)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.URL.RawQuery
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)
	target, e := url.Parse(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 32)}
	a.active.Store(&snapshot{version: 1, routes: map[string]*route{
		"app.example.com": {site: Site{ID: 1, TrafficProfile: "api"}, proxy: newProxy(target, true)},
	}})
	return a, received
}

// Every query reaches the upstream byte-for-byte, including the shapes Go's
// url.ParseQuery rejects: a semicolon separator, an invalid percent escape,
// an offending segment beside valid parameters and more parameters than the
// parser accepts. The reverse proxy re-encodes such a query and drops the
// affected segments, so the gateway keeps the raw query on the outbound
// request and no longer refuses the input before the rules run (issues #510,
// #1463).
func TestQueryForwardedVerbatim(t *testing.T) {
	overLimit := strings.Repeat("p=1&", 10000) + "p=1"
	tests := []struct {
		name     string
		rawQuery string
	}{
		{name: "semicolon separator", rawQuery: "a=1;b=2"},
		{name: "invalid percent escape", rawQuery: "q=%41%zz"},
		{name: "offending segment beside valid parameters", rawQuery: "a=1&b=2;c=3&d=4"},
		{name: "parameter limit exceeded", rawQuery: overLimit},
		{name: "valid query", rawQuery: "q=hello+world%20again&a[]=1&a[]=2"},
		{name: "encoded delimiter", rawQuery: "a=1%3Bb=2"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			a, received := queryForwardingFixture(t)
			r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com/probe?"+test.rawQuery, nil)
			r.RemoteAddr = "192.0.2.10:1234"
			w := httptest.NewRecorder()
			a.Public(w, r)
			if w.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, http.StatusNoContent, w.Body.String())
			}
			select {
			case got := <-received:
				if got != test.rawQuery {
					t.Fatalf("forwarded raw query has %d bytes (%q...), want %d bytes",
						len(got), got[:min(len(got), 60)], len(test.rawQuery))
				}
			default:
				t.Fatal("request was not forwarded")
			}
			event := <-a.access
			if event.status != http.StatusNoContent || event.responseSource != "upstream" || event.blocked {
				t.Fatalf("allowed event = %+v", event)
			}
			if hasSignal(event.signals, "unparseable_query") {
				t.Fatalf("unparseable_query signal recorded on an allowed row: %v", event.signals)
			}
		})
	}
}

// A query string longer than the engine's argument limit is still bounded
// after the removal of the unparseable-query refusal: the engine's argument
// limit rule 200004 denies it before forwarding (issue #1463).
func TestOverLimitQueryDeniedByArgumentLimit(t *testing.T) {
	t.Parallel()
	forwarded := make(chan string, 4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded <- r.URL.RawQuery
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	a := managedPublicFixture(t, upstream.URL, managedSignatureOptions{Mode: "block"})
	raw := formValues(1001)
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://managed.test/search?"+raw, nil)
	request.Header.Set("User-Agent", "curl/8")
	response := httptest.NewRecorder()
	a.Public(response, request)
	event := <-a.access
	if response.Code != http.StatusBadRequest || !event.blocked || event.responseSource != "waf" {
		t.Fatalf("over-limit query not rejected: status=%d blocked=%v source=%q body=%q", response.Code, event.blocked, event.responseSource, response.Body.String())
	}
	if !hasRuleID(event, 200004) {
		t.Fatalf("engine rule 200004 not recorded: rule_ids=%v", event.managed.RuleIDs)
	}
	select {
	case got := <-forwarded:
		t.Fatalf("over-limit query reached the upstream: %d bytes", len(got))
	default:
	}
}
