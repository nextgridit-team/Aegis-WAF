package app

import (
	"context"
	"net/http/httptest"
	"testing"
)

func TestHTTPSRedirectLocation(t *testing.T) {
	tests := []struct {
		name string
		host string
		path string
		raw  string
		want string
	}{
		{name: "plain host keeps path", host: "app.example.com", path: "/login", want: "https://app.example.com/login"},
		{name: "host port is dropped", host: "app.example.com:8080", path: "/", want: "https://app.example.com/"},
		{name: "trailing dot is normalized", host: "app.example.com.", path: "/a", want: "https://app.example.com/a"},
		{name: "host is lowercased", host: "APP.Example.COM", path: "/b", want: "https://app.example.com/b"},
		{name: "query survives", host: "app.example.com", path: "/search", raw: "q=a%2Fb&page=2", want: "https://app.example.com/search?q=a%2Fb&page=2"},
		// requestHost strips the brackets (and port) of an IPv6 literal the
		// same way the legacy string-concat redirect did; preserved as-is.
		{name: "ipv6 literal matches legacy form", host: "[2001:db8::1]:8443", path: "/", want: "https://2001:db8::1/"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(context.Background(), "GET", "http://"+test.host+test.path, nil)
			r.Host = test.host
			if test.raw != "" {
				r.URL.RawQuery = test.raw
			}
			if got := httpsRedirectLocation(r); got != test.want {
				t.Fatalf("httpsRedirectLocation = %q, want %q", got, test.want)
			}
		})
	}
}
