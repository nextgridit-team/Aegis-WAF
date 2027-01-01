package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestHandlerChangeStopsOnCancelledRequestContext proves a cancelled request
// context ends the handler's transactional database work before a query runs:
// the application database points at a refused address, so a transaction that
// ignored the request context would fail with a connection error instead of
// context.Canceled.
func TestHandlerChangeStopsOnCancelledRequestContext(t *testing.T) {
	t.Parallel()
	pc, e := pgxpool.ParseConfig("postgres://aegis_waf@127.0.0.1:1/aegis-waf?sslmode=disable&connect_timeout=1")
	if e != nil {
		t.Fatal(e)
	}
	pool, e := pgxpool.NewWithConfig(context.Background(), pc)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	a := &App{db: pool}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodDelete, "http://localhost/api/sites/1", nil)
	r.SetPathValue("id", "1")
	w := httptest.NewRecorder()
	e = a.deleteSite(w, r, identity{Username: "admin"})
	if !errors.Is(e, context.Canceled) {
		t.Fatalf("deleteSite error = %v, want context.Canceled", e)
	}
	if w.Body.Len() != 0 {
		t.Fatalf("cancelled request wrote response body %q, want none", w.Body.String())
	}
}
