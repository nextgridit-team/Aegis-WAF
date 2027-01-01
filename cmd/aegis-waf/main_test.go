package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// /readyz answers directly: a 3xx from it must read as not ready, not be
// followed to whatever it points at.
func TestHealthcheckClientRefusesRedirects(t *testing.T) {
	var followed atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
		w.WriteHeader(200)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()
	req, e := http.NewRequestWithContext(context.Background(), http.MethodGet, redirector.URL, nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := healthcheckClient(false).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if followed.Load() != 0 {
		t.Fatal("healthcheck client followed a redirect from /readyz")
	}
	if res.StatusCode == 200 {
		t.Fatal("a redirecting /readyz read as healthy")
	}
}

func TestHealthcheckScheme(t *testing.T) {
	cases := []struct {
		value, want string
		fail        bool
	}{
		{"", "http", false},
		{"false", "http", false},
		{"true", "https", false},
		{"auto", "https", false},
		{"AUTO", "https", false},
		{"bogus", "", true},
	}
	for _, tc := range cases {
		got, e := healthcheckScheme(tc.value)
		if tc.fail {
			if e == nil {
				t.Fatalf("healthcheckScheme(%q) accepted invalid value", tc.value)
			}
			continue
		}
		if e != nil || got != tc.want {
			t.Fatalf("healthcheckScheme(%q) = %q, %v; want %q", tc.value, got, e, tc.want)
		}
	}
}

func TestHealthcheckClientAcceptsSelfSignedTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	req, e := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := healthcheckClient(true).Do(req)
	if e != nil {
		t.Fatal(e)
	}
	if e := res.Body.Close(); e != nil {
		t.Errorf("close healthcheck response: %v", e)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("self-signed management healthcheck status %d", res.StatusCode)
	}
}
