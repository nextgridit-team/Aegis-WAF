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

func TestUnparseableQueryRejected(t *testing.T) {
	overLimit := strings.Repeat("p=1&", 10000) + "p=1"
	tests := []struct {
		name           string
		target         string
		wantStatus     int
		wantForwarded  bool
		wantRawQuery   string
		wantBodyMarker string
	}{
		{name: "semicolon separator", target: "/probe?a=1;b=2", wantStatus: http.StatusBadRequest, wantBodyMarker: "unparseable_query"},
		{name: "invalid percent escape", target: "/probe?q=%41%zz", wantStatus: http.StatusBadRequest, wantBodyMarker: "unparseable_query"},
		{name: "offending segment beside valid parameters", target: "/probe?a=1&b=2;c=3&d=4", wantStatus: http.StatusBadRequest, wantBodyMarker: "unparseable_query"},
		{name: "parameter limit exceeded", target: "/probe?" + overLimit, wantStatus: http.StatusBadRequest, wantBodyMarker: "unparseable_query"},
		{name: "valid query forwarded verbatim", target: "/probe?q=hello+world%20again&a[]=1&a[]=2", wantStatus: http.StatusNoContent, wantForwarded: true, wantRawQuery: "q=hello+world%20again&a[]=1&a[]=2"},
		{name: "encoded delimiter forwarded verbatim", target: "/probe?a=1%3Bb=2", wantStatus: http.StatusNoContent, wantForwarded: true, wantRawQuery: "a=1%3Bb=2"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			a, received := queryForwardingFixture(t)
			r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com"+test.target, nil)
			r.RemoteAddr = "192.0.2.10:1234"
			w := httptest.NewRecorder()
			a.Public(w, r)
			if w.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, test.wantStatus, w.Body.String())
			}
			select {
			case got := <-received:
				if !test.wantForwarded {
					t.Fatalf("request was forwarded with raw query %q", got)
				}
				if got != test.wantRawQuery {
					t.Fatalf("forwarded raw query = %q, want %q", got, test.wantRawQuery)
				}
			default:
				if test.wantForwarded {
					t.Fatal("request was not forwarded")
				}
			}
			if test.wantBodyMarker != "" && !strings.Contains(w.Body.String(), test.wantBodyMarker) {
				t.Fatalf("body %q does not name %q", w.Body.String(), test.wantBodyMarker)
			}
			event := <-a.access
			if test.wantForwarded {
				if event.status != test.wantStatus || event.responseSource != "upstream" || event.blocked {
					t.Fatalf("allowed event = %+v", event)
				}
				return
			}
			if event.status != http.StatusBadRequest || event.responseSource != "waf" || !event.blocked {
				t.Fatalf("rejected event status=%d source=%q blocked=%v", event.status, event.responseSource, event.blocked)
			}
			if !strings.Contains(strings.Join(event.signals, ","), "unparseable_query") {
				t.Fatalf("rejected event signals = %v", event.signals)
			}
		})
	}
}
