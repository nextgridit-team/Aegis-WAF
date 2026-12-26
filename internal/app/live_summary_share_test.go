package app

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiveSummaryShareRunsOneComputationForAllReaders(t *testing.T) {
	var share liveSummaryShare
	var runs atomic.Int32
	var inFlight atomic.Bool
	release := make(chan struct{})
	compute := func(context.Context) ([]byte, error) {
		if !inFlight.CompareAndSwap(false, true) {
			return nil, errors.New("a second summary computation ran while the first was still in flight")
		}
		defer inFlight.Store(false)
		if runs.Add(1) == 1 {
			<-release
		}
		return []byte(`{"at":"now"}`), nil
	}
	var wg sync.WaitGroup
	failures := make(chan string, 15)
	for range 15 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, e := share.get(context.Background(), "minutes=5", compute)
			if e != nil {
				failures <- e.Error()
				return
			}
			if string(body) != `{"at":"now"}` {
				failures <- "unexpected body"
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(failures)
	for failure := range failures {
		t.Fatal(failure)
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("ten pages and five agents ran %d computations, want 1", got)
	}
	if _, e := share.get(context.Background(), "minutes=5", compute); e != nil {
		t.Fatal(e)
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("a later reader in the same second ran %d computations, want 1", got)
	}
	if _, e := share.get(context.Background(), "minutes=30", compute); e != nil {
		t.Fatal(e)
	}
	if got := runs.Load(); got != 2 {
		t.Fatalf("a different filter ran %d computations, want 2", got)
	}
}

func TestLiveSummaryShareRecomputesAfterItsSecond(t *testing.T) {
	share := liveSummaryShare{ttl: 20 * time.Millisecond}
	var runs atomic.Int32
	compute := func(context.Context) ([]byte, error) {
		runs.Add(1)
		return []byte("{}"), nil
	}
	if _, e := share.get(context.Background(), "", compute); e != nil {
		t.Fatal(e)
	}
	if _, e := share.get(context.Background(), "", compute); e != nil {
		t.Fatal(e)
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("runs inside the window = %d, want 1", got)
	}
	time.Sleep(30 * time.Millisecond)
	if _, e := share.get(context.Background(), "", compute); e != nil {
		t.Fatal(e)
	}
	if got := runs.Load(); got != 2 {
		t.Fatalf("runs after the window = %d, want 2", got)
	}
}

func TestLiveSummaryShareDoesNotKeepFailures(t *testing.T) {
	var share liveSummaryShare
	var runs atomic.Int32
	compute := func(context.Context) ([]byte, error) {
		if runs.Add(1) == 1 {
			return nil, errors.New("database unavailable")
		}
		return []byte("{}"), nil
	}
	if _, e := share.get(context.Background(), "", compute); e == nil {
		t.Fatal("a failed computation must report an error")
	}
	if _, e := share.get(context.Background(), "", compute); e != nil {
		t.Fatalf("the next reader retries after a failure: %v", e)
	}
}

func TestLiveSummaryShareClearsAFlightThatPanics(t *testing.T) {
	var share liveSummaryShare
	func() {
		defer func() {
			if recover() == nil {
				t.Error("a panicking computation must reach its caller")
			}
		}()
		if _, e := share.get(context.Background(), "", func(context.Context) ([]byte, error) {
			panic("computation failure")
		}); e != nil {
			t.Errorf("unexpected error: %v", e)
		}
	}()
	body, e := share.get(context.Background(), "", func(context.Context) ([]byte, error) {
		return []byte("{}"), nil
	})
	if e != nil || string(body) != "{}" {
		t.Fatalf("a panic must not leave later readers waiting: body=%q err=%v", body, e)
	}
}

func TestLiveSummaryShareWaiterStopsWithItsRequest(t *testing.T) {
	var share liveSummaryShare
	started := make(chan struct{})
	release := make(chan struct{})
	compute := func(ctx context.Context) ([]byte, error) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		return []byte("held"), ctx.Err()
	}
	done := make(chan error, 1)
	go func() {
		_, e := share.get(context.Background(), "", compute)
		done <- e
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, e := share.get(ctx, "", compute); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("a waiting reader must stop when its own deadline passes: %v", e)
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatalf("first computation error: %v", e)
	}
}
