// Package loadtest defines the normal request shapes the speed test measures.
// The Go benchmarks and the container load generator share these definitions
// so both report the same four request types.
package loadtest

import (
	"context"
	"io"
	"net/http"
	"strings"
)

// Host is the Host header the container fixture routes by.
const Host = "container.example.com"

// Request describes one normal request shape the speed test measures.
type Request struct {
	// Name identifies the shape in benchmark and report output.
	Name string
	// Method is the HTTP method.
	Method string
	// Target is the request path and query string.
	Target string
	// ContentType is the Content-Type header, empty for requests without a body.
	ContentType string
	// Body is the request body, empty for requests without one.
	Body string
	// Headers are additional request headers applied after the content type.
	Headers map[string]string
}

// BrowserHeaders returns the headers a current desktop browser sends for a
// page navigation or a background fetch.
func BrowserHeaders() map[string]string {
	return map[string]string{
		"User-Agent":                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept-Language":           "en-US,en;q=0.9",
		"Accept-Encoding":           "gzip, deflate, br",
		"Connection":                "keep-alive",
		"Upgrade-Insecure-Requests": "1",
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
	}
}

// Requests returns the four normal request types the speed test measures: the
// tiny health GET from the container fixture, a page GET with browser headers
// and three query values, a login form post, and a small JSON order post.
func Requests() []Request {
	return []Request{
		{
			Name:    "tiny_get",
			Method:  http.MethodGet,
			Target:  "/healthy",
			Headers: map[string]string{"User-Agent": "Aegis-benchmark", "Accept": "text/plain"},
		},
		{
			Name:    "page_get",
			Method:  http.MethodGet,
			Target:  "/products?q=chair&page=2&sort=price",
			Headers: BrowserHeaders(),
		},
		{
			Name:        "login_form",
			Method:      http.MethodPost,
			Target:      "/login",
			ContentType: "application/x-www-form-urlencoded",
			Body:        "username=dana%40example.com&password=correct-horse-battery&remember=on",
			Headers:     BrowserHeaders(),
		},
		{
			Name:        "json_order",
			Method:      http.MethodPost,
			Target:      "/api/orders",
			ContentType: "application/json",
			Body: `{"order_id":"A-10482","reference":"WEB-2026-0042","customer":{"name":"Dana Example","email":"dana@example.com"},` +
				`"items":[{"sku":"CHAIR-01","qty":1,"price":129.0},{"sku":"DESK-02","qty":2,"price":249.5}],` +
				`"shipping":{"city":"Amsterdam","country":"NL","note":"deliver to loading dock"},"payment":"invoice"}`,
			Headers: BrowserHeaders(),
		},
	}
}

// ByName returns the request named name, or false when no such shape exists.
func ByName(name string) (Request, bool) {
	for _, spec := range Requests() {
		if spec.Name == name {
			return spec, true
		}
	}
	return Request{}, false
}

// NewRequest builds one fresh HTTP request for spec with the request bound to
// ctx and Host set to the container fixture hostname. Callers that connect
// elsewhere change URL.Host while keeping the Host header.
func NewRequest(ctx context.Context, spec Request) (*http.Request, error) {
	var body io.Reader
	if spec.Body != "" {
		body = strings.NewReader(spec.Body)
	}
	request, err := http.NewRequestWithContext(ctx, spec.Method, "http://"+Host+spec.Target, body)
	if err != nil {
		return nil, err
	}
	if request.Body == nil {
		request.Body = http.NoBody
	}
	if spec.ContentType != "" {
		request.Header.Set("Content-Type", spec.ContentType)
	}
	for key, value := range spec.Headers {
		request.Header.Set(key, value)
	}
	request.Host = Host
	return request, nil
}
