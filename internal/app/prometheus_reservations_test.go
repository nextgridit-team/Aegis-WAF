package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestInspectionReservationGauge pins that the metrics exposition reports the
// shared inspection reservation pool usage, so a traffic benchmark can read
// how many of the 64 reservations a workload holds.
func TestInspectionReservationGauge(t *testing.T) {
	a := &App{managedSlots: make(chan struct{}, 64)}
	a.prom = newGatewayTelemetry(a)
	scrape := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		a.prom.handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("metrics status = %d", w.Code)
		}
		return w.Body.String()
	}
	if body := scrape(); !strings.Contains(body, "aegis_inspection_reservations_in_use 0") {
		t.Fatal("empty pool did not report zero reservations in use")
	}
	for range 3 {
		a.managedSlots <- struct{}{}
	}
	if body := scrape(); !strings.Contains(body, "aegis_inspection_reservations_in_use 3") {
		t.Fatal("held reservations were not reported in use")
	}
	for range 3 {
		<-a.managedSlots
	}
	if body := scrape(); !strings.Contains(body, "aegis_inspection_reservations_in_use 0") {
		t.Fatal("released reservations still reported in use")
	}
}
