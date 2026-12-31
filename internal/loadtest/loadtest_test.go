package loadtest

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestRequestsCoverFourNormalShapes(t *testing.T) {
	specs := Requests()
	want := []string{"tiny_get", "page_get", "login_form", "json_order"}
	if len(specs) != len(want) {
		t.Fatalf("got %d request shapes, want %d", len(specs), len(want))
	}
	for i, name := range want {
		if specs[i].Name != name {
			t.Fatalf("shape %d is %q, want %q", i, specs[i].Name, name)
		}
		if _, ok := ByName(name); !ok {
			t.Fatalf("ByName(%q) did not find the shape", name)
		}
	}
	if _, ok := ByName("absent"); ok {
		t.Fatal("ByName accepted an absent shape")
	}
	jsonOrder, _ := ByName("json_order")
	if len(jsonOrder.Body) < 250 || len(jsonOrder.Body) > 400 {
		t.Fatalf("json_order body is %d bytes, want the documented ~0.3 KB shape", len(jsonOrder.Body))
	}
}

func TestNewRequestCarriesShapeAndHost(t *testing.T) {
	spec, ok := ByName("login_form")
	if !ok {
		t.Fatal("login_form shape is missing")
	}
	request, err := NewRequest(context.Background(), spec)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if request.Method != http.MethodPost || request.Host != Host {
		t.Fatalf("request method %q host %q, want POST %q", request.Method, request.Host, Host)
	}
	if got := request.Header.Get("Content-Type"); got != spec.ContentType {
		t.Fatalf("content type %q, want %q", got, spec.ContentType)
	}
	if got := request.Header.Get("User-Agent"); !strings.Contains(got, "Chrome") {
		t.Fatalf("user agent %q, want a browser agent", got)
	}
	if request.ContentLength != int64(len(spec.Body)) {
		t.Fatalf("content length %d, want %d", request.ContentLength, len(spec.Body))
	}
}
