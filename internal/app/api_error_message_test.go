package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func serveWrappedError(t *testing.T, handlerErr error) (int, map[string]any) {
	t.Helper()
	a := &App{}
	handler := a.wrap(false, func(http.ResponseWriter, *http.Request, identity) error {
		return handlerErr
	})
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://localhost/api/geolocation/local/detect", nil))
	var body map[string]any
	if e := json.Unmarshal(w.Body.Bytes(), &body); e != nil {
		t.Fatalf("decode error response %q: %v", w.Body.String(), e)
	}
	return w.Code, body
}

func TestOperatorErrorMessageCarriesMarker(t *testing.T) {
	const message = "Public IP detection unavailable. Enter the address manually or try again."
	status, body := serveWrappedError(t, apiError{503, message})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("got status %d, want 503", status)
	}
	if body["error"] != message {
		t.Fatalf("got error %v, want %q", body["error"], message)
	}
	if body["operator_message"] != true {
		t.Fatalf("operator-written message has no operator_message marker: %v", body)
	}
}

func TestUnexpectedInternalErrorHasNoOperatorMarker(t *testing.T) {
	status, body := serveWrappedError(t, errors.New("database connection lost"))
	if status != http.StatusServiceUnavailable {
		t.Fatalf("got status %d, want 503", status)
	}
	if body["error"] != "operation failed; database or certificate authority unavailable" {
		t.Fatalf("unexpected internal error body: %v", body)
	}
	if _, ok := body["operator_message"]; ok {
		t.Fatalf("internal error carries the operator_message marker: %v", body)
	}
}
