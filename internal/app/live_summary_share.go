package app

import (
	"context"
	"errors"
	"sync"
	"time"
)

// liveSummaryShareTTL is how long one summary result is reused for the same
// window, parts and filters.
const liveSummaryShareTTL = time.Second

// liveSummaryShare runs one summary computation at a time for each second and
// filter and keeps its result for a second, so ten open pages and five polling
// agents share one computation instead of each reading the log on every poll.
type liveSummaryShare struct {
	ttl     time.Duration
	mu      sync.Mutex
	results map[string]liveSummaryShareResult
	flights map[string]*liveSummaryShareFlight
}

func (s *liveSummaryShare) lifetime() time.Duration {
	if s.ttl > 0 {
		return s.ttl
	}
	return liveSummaryShareTTL
}

type liveSummaryShareResult struct {
	at   time.Time
	body []byte
}

type liveSummaryShareFlight struct {
	done chan struct{}
	body []byte
	err  error
}

// get returns the shared body for key, computed at most once per second. A
// caller arriving while the computation runs waits for it and shares the
// result; a failed or cancelled computation is not kept, so a waiting caller
// tries once with a computation of its own.
func (s *liveSummaryShare) get(ctx context.Context, key string, compute func(context.Context) ([]byte, error)) ([]byte, error) {
	body, shared, e := s.join(ctx, key, compute)
	if e == nil || !shared {
		return body, e
	}
	body, _, e = s.join(ctx, key, compute)
	if e != nil {
		return nil, e
	}
	return body, nil
}

func (s *liveSummaryShare) join(ctx context.Context, key string, compute func(context.Context) ([]byte, error)) ([]byte, bool, error) {
	s.mu.Lock()
	if result, ok := s.results[key]; ok && time.Since(result.at) < s.lifetime() {
		s.mu.Unlock()
		return result.body, true, nil
	}
	if flight, busy := s.flights[key]; busy {
		s.mu.Unlock()
		select {
		case <-flight.done:
			return flight.body, true, flight.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	flight := &liveSummaryShareFlight{done: make(chan struct{})}
	if s.flights == nil {
		s.flights = map[string]*liveSummaryShareFlight{}
	}
	s.flights[key] = flight
	s.mu.Unlock()
	body, e := s.query(ctx, key, flight, compute)
	return body, false, e
}

// query runs one computation and always publishes its outcome, so a caller
// that cannot finish still wakes the callers waiting on it.
func (s *liveSummaryShare) query(ctx context.Context, key string, flight *liveSummaryShareFlight, compute func(context.Context) ([]byte, error)) (body []byte, e error) {
	finished := false
	defer func() {
		if !finished {
			body, e = nil, errors.New("live traffic summary computation did not finish")
		}
		flight.body, flight.err = body, e
		s.mu.Lock()
		if e == nil {
			if s.results == nil {
				s.results = map[string]liveSummaryShareResult{}
			}
			now := time.Now()
			s.results[key] = liveSummaryShareResult{at: now, body: body}
			boundLiveShareCache(s.results, func(result liveSummaryShareResult) time.Time { return result.at }, now, s.lifetime())
		}
		delete(s.flights, key)
		s.mu.Unlock()
		close(flight.done)
	}()
	body, e = compute(ctx)
	finished = true
	return body, e
}
