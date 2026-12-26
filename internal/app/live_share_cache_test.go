package app

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestLiveSummaryShareBoundsStoredResults(t *testing.T) {
	share := liveSummaryShare{ttl: time.Hour}
	compute := func(context.Context) ([]byte, error) { return []byte("{}"), nil }
	keys := liveShareMaxEntries + 10
	for n := range keys {
		key := fmt.Sprintf("q=%03d", n)
		if _, e := share.get(context.Background(), key, compute); e != nil {
			t.Fatal(e)
		}
	}
	if got := len(share.results); got != liveShareMaxEntries {
		t.Fatalf("summary share kept %d results, want %d", got, liveShareMaxEntries)
	}
	if _, ok := share.results["q=000"]; ok {
		t.Fatal("the oldest summary result was not evicted")
	}
	if _, ok := share.results[fmt.Sprintf("q=%03d", keys-1)]; !ok {
		t.Fatal("the newest summary result was not kept")
	}
}

func TestLiveTotalsShareBoundsStoredResults(t *testing.T) {
	share := liveTotalsShare{ttl: time.Hour}
	compute := func(context.Context) ([]liveAppTotal, error) { return []liveAppTotal{{SiteID: 1}}, nil }
	keys := liveShareMaxEntries + 10
	for n := range keys {
		key := fmt.Sprintf("q=%03d", n)
		if _, e := share.totals(context.Background(), key, compute); e != nil {
			t.Fatal(e)
		}
	}
	if got := len(share.results); got != liveShareMaxEntries {
		t.Fatalf("totals share kept %d results, want %d", got, liveShareMaxEntries)
	}
	if _, ok := share.results["q=000"]; ok {
		t.Fatal("the oldest totals result was not evicted")
	}
	if _, ok := share.results[fmt.Sprintf("q=%03d", keys-1)]; !ok {
		t.Fatal("the newest totals result was not kept")
	}
}

func TestLiveSummaryShareDropsExpiredResultsOnInsert(t *testing.T) {
	share := liveSummaryShare{ttl: 20 * time.Millisecond}
	compute := func(context.Context) ([]byte, error) { return []byte("{}"), nil }
	if _, e := share.get(context.Background(), "stale", compute); e != nil {
		t.Fatal(e)
	}
	time.Sleep(30 * time.Millisecond)
	if _, e := share.get(context.Background(), "fresh", compute); e != nil {
		t.Fatal(e)
	}
	if len(share.results) != 1 {
		t.Fatalf("summary share kept %d results, want only the fresh one", len(share.results))
	}
	if _, ok := share.results["stale"]; ok {
		t.Fatal("an expired summary result was not dropped on insert")
	}
}

func TestLiveTotalsShareDropsExpiredResultsOnInsert(t *testing.T) {
	share := liveTotalsShare{ttl: 20 * time.Millisecond}
	compute := func(context.Context) ([]liveAppTotal, error) { return []liveAppTotal{{SiteID: 1}}, nil }
	if _, e := share.totals(context.Background(), "stale", compute); e != nil {
		t.Fatal(e)
	}
	time.Sleep(30 * time.Millisecond)
	if _, e := share.totals(context.Background(), "fresh", compute); e != nil {
		t.Fatal(e)
	}
	if len(share.results) != 1 {
		t.Fatalf("totals share kept %d results, want only the fresh one", len(share.results))
	}
	if _, ok := share.results["stale"]; ok {
		t.Fatal("an expired totals result was not dropped on insert")
	}
}
