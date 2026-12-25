package app

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiveTotalsShareRunsOneQueryForConcurrentDashboards(t *testing.T) {
	var share liveTotalsShare
	var queries atomic.Int32
	var inFlight atomic.Bool
	release := make(chan struct{})
	compute := func(context.Context) ([]liveAppTotal, error) {
		if !inFlight.CompareAndSwap(false, true) {
			return nil, errors.New("a second totals query ran while the first was still in flight")
		}
		defer inFlight.Store(false)
		if queries.Add(1) == 1 {
			<-release
		}
		return []liveAppTotal{{SiteID: 7, Allowed: 3}}, nil
	}
	var wg sync.WaitGroup
	failures := make(chan string, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			totals, e := share.totals(context.Background(), "lan", compute)
			if e != nil {
				failures <- e.Error()
				return
			}
			if len(totals) != 1 || totals[0].SiteID != 7 || totals[0].Allowed != 3 {
				failures <- "unexpected totals"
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
	if got := queries.Load(); got != 1 {
		t.Fatalf("ten open dashboards ran %d totals queries, want 1", got)
	}
	// A caller within the same second reuses the stored result.
	if _, e := share.totals(context.Background(), "lan", compute); e != nil {
		t.Fatal(e)
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("a later caller in the same second ran %d totals queries, want 1", got)
	}
	// Another filter has its own result.
	if _, e := share.totals(context.Background(), "hide", compute); e != nil {
		t.Fatal(e)
	}
	if got := queries.Load(); got != 2 {
		t.Fatalf("a different filter ran %d totals queries, want 2", got)
	}
}

func TestLiveTotalsShareRecomputesAfterItsSecond(t *testing.T) {
	share := liveTotalsShare{ttl: 20 * time.Millisecond}
	var queries atomic.Int32
	compute := func(context.Context) ([]liveAppTotal, error) {
		queries.Add(1)
		return []liveAppTotal{{SiteID: 1}}, nil
	}
	if _, e := share.totals(context.Background(), "", compute); e != nil {
		t.Fatal(e)
	}
	if _, e := share.totals(context.Background(), "", compute); e != nil {
		t.Fatal(e)
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("queries inside the window = %d, want 1", got)
	}
	time.Sleep(30 * time.Millisecond)
	if _, e := share.totals(context.Background(), "", compute); e != nil {
		t.Fatal(e)
	}
	if got := queries.Load(); got != 2 {
		t.Fatalf("queries after the window = %d, want 2", got)
	}
}

func TestLiveTotalsShareDoesNotKeepFailures(t *testing.T) {
	var share liveTotalsShare
	var queries atomic.Int32
	compute := func(context.Context) ([]liveAppTotal, error) {
		if queries.Add(1) == 1 {
			return nil, errors.New("database unavailable")
		}
		return []liveAppTotal{{SiteID: 2}}, nil
	}
	if _, e := share.totals(context.Background(), "", compute); e == nil {
		t.Fatal("a failed totals query must report an error")
	}
	totals, e := share.totals(context.Background(), "", compute)
	if e != nil || len(totals) != 1 || totals[0].SiteID != 2 {
		t.Fatalf("the next caller retries after a failure: totals=%+v err=%v", totals, e)
	}
}

func TestLiveTotalsShareLetsWaitersRetryAFailedQuery(t *testing.T) {
	var share liveTotalsShare
	var queries atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	compute := func(context.Context) ([]liveAppTotal, error) {
		if queries.Add(1) == 1 {
			close(started)
			<-release
			return nil, errors.New("query timed out")
		}
		return []liveAppTotal{{SiteID: 3}}, nil
	}
	leader := make(chan error, 1)
	go func() {
		_, e := share.totals(context.Background(), "", compute)
		leader <- e
	}()
	<-started
	waiter := make(chan error, 1)
	var waiting atomic.Bool
	go func() {
		waiting.Store(true)
		totals, e := share.totals(context.Background(), "", compute)
		if e == nil && (len(totals) != 1 || totals[0].SiteID != 3) {
			e = errors.New("unexpected totals")
		}
		waiter <- e
	}()
	for !waiting.Load() {
		time.Sleep(time.Millisecond)
	}
	close(release)
	if e := <-leader; e == nil {
		t.Fatal("the leader's failed query must report an error")
	}
	if e := <-waiter; e != nil {
		t.Fatalf("a waiting dashboard must run its own query after the shared one failed: %v", e)
	}
}

func TestLiveTotalsShareClearsAFlightThatPanics(t *testing.T) {
	var share liveTotalsShare
	func() {
		defer func() {
			if recover() == nil {
				t.Error("a panicking query must reach its caller")
			}
		}()
		totals, e := share.totals(context.Background(), "", func(context.Context) ([]liveAppTotal, error) {
			panic("query failure")
		})
		t.Errorf("a panicking query returned totals=%+v err=%v", totals, e)
	}()
	totals, e := share.totals(context.Background(), "", func(context.Context) ([]liveAppTotal, error) {
		return []liveAppTotal{{SiteID: 5}}, nil
	})
	if e != nil || len(totals) != 1 || totals[0].SiteID != 5 {
		t.Fatalf("a panic must not leave later callers waiting: totals=%+v err=%v", totals, e)
	}
}

func TestLiveTotalsShareWaiterStopsWithItsRequest(t *testing.T) {
	var share liveTotalsShare
	started := make(chan struct{})
	release := make(chan struct{})
	compute := func(ctx context.Context) ([]liveAppTotal, error) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		return []liveAppTotal{{SiteID: 4}}, ctx.Err()
	}
	leader := make(chan error, 1)
	go func() {
		_, e := share.totals(context.Background(), "", compute)
		leader <- e
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, e := share.totals(ctx, "", compute); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("a waiting request must stop when its own deadline passes: %v", e)
	}
	close(release)
	if e := <-leader; e != nil {
		t.Fatalf("the query that holds the flight failed: %v", e)
	}
}
