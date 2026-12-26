package app

import (
	"context"
	"errors"
	"sync"
	"time"
)

// liveTotalsShareTTL is how long one last-minute totals result is reused.
const liveTotalsShareTTL = time.Second

// liveTotalsShare runs one last-minute totals query at a time for each local
// traffic filter and keeps its result for a second, so several open dashboards
// share one query instead of each running the aggregate on every refresh.
type liveTotalsShare struct {
	ttl     time.Duration
	mu      sync.Mutex
	results map[string]liveTotalsResult
	flights map[string]*liveTotalsFlight
}

func (s *liveTotalsShare) lifetime() time.Duration {
	if s.ttl > 0 {
		return s.ttl
	}
	return liveTotalsShareTTL
}

type liveTotalsResult struct {
	at     time.Time
	totals []liveAppTotal
}

type liveTotalsFlight struct {
	done   chan struct{}
	totals []liveAppTotal
	err    error
}

// totals returns the last-minute totals for key, computed at most once per
// second. A caller arriving while the query is running waits for it and shares
// its result; a failed or cancelled query is not kept, so a waiting caller
// tries once with a query of its own.
func (s *liveTotalsShare) totals(ctx context.Context, key string, compute func(context.Context) ([]liveAppTotal, error)) ([]liveAppTotal, error) {
	totals, shared, err := s.join(ctx, key, compute)
	if err == nil || !shared {
		return totals, err
	}
	totals, _, err = s.join(ctx, key, compute)
	if err != nil {
		return nil, err
	}
	return totals, nil
}

// join returns the totals, whether the result came from another caller's query
// or a stored result, and an error.
func (s *liveTotalsShare) join(ctx context.Context, key string, compute func(context.Context) ([]liveAppTotal, error)) ([]liveAppTotal, bool, error) {
	s.mu.Lock()
	if result, ok := s.results[key]; ok && time.Since(result.at) < s.lifetime() {
		s.mu.Unlock()
		return result.totals, true, nil
	}
	if flight, busy := s.flights[key]; busy {
		s.mu.Unlock()
		select {
		case <-flight.done:
			return flight.totals, true, flight.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	flight := &liveTotalsFlight{done: make(chan struct{})}
	if s.flights == nil {
		s.flights = map[string]*liveTotalsFlight{}
	}
	s.flights[key] = flight
	s.mu.Unlock()
	totals, err := s.query(ctx, key, flight, compute)
	return totals, false, err
}

// query runs one totals query and always publishes its outcome, so a caller
// that cannot finish still wakes the callers waiting on it.
func (s *liveTotalsShare) query(ctx context.Context, key string, flight *liveTotalsFlight, compute func(context.Context) ([]liveAppTotal, error)) (totals []liveAppTotal, err error) {
	finished := false
	defer func() {
		if !finished {
			totals, err = nil, errors.New("live traffic totals query did not finish")
		}
		flight.totals, flight.err = totals, err
		s.mu.Lock()
		if err == nil {
			if s.results == nil {
				s.results = map[string]liveTotalsResult{}
			}
			now := time.Now()
			s.results[key] = liveTotalsResult{at: now, totals: totals}
			boundLiveShareCache(s.results, func(result liveTotalsResult) time.Time { return result.at }, now, s.lifetime())
		}
		delete(s.flights, key)
		s.mu.Unlock()
		close(flight.done)
	}()
	totals, err = compute(ctx)
	finished = true
	return totals, err
}
