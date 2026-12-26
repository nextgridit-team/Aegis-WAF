package app

import (
	"context"
	"testing"
	"time"
)

// The product's simulation limit is ten seconds (#637). A fixture may raise
// the app's field above it, but the default stays ten seconds.
func TestSimulationTimeoutDefaultsToTenSeconds(t *testing.T) {
	if defaultSimulationTimeout != 10*time.Second {
		t.Fatalf("default simulation timeout = %v, want 10s", defaultSimulationTimeout)
	}
	if got := (&App{}).simulationDeadline(); got != 10*time.Second {
		t.Fatalf("zero-value app deadline = %v, want 10s", got)
	}
	a, e := New(context.Background(), Config{DatabaseURL: "postgres://a:b@127.0.0.1:1/db"})
	if e != nil {
		t.Fatalf("new app: %v", e)
	}
	defer a.Close()
	if got := a.simulationDeadline(); got != 10*time.Second {
		t.Fatalf("new app deadline = %v, want 10s", got)
	}
	if got := (&App{simulationTimeout: 30 * time.Second}).simulationDeadline(); got != 30*time.Second {
		t.Fatalf("raised deadline = %v, want 30s", got)
	}
}
