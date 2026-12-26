package app

import "time"

// liveShareMaxEntries bounds each live-traffic share cache. A caller can vary
// filter text such as q on every request, so the cache must not grow with the
// number of distinct keys it has seen.
const liveShareMaxEntries = 32

// boundLiveShareCache drops entries older than ttl and then evicts the oldest
// entries until results holds at most liveShareMaxEntries entries.
func boundLiveShareCache[T any](results map[string]T, at func(T) time.Time, now time.Time, ttl time.Duration) {
	for key, entry := range results {
		if now.Sub(at(entry)) >= ttl {
			delete(results, key)
		}
	}
	for len(results) > liveShareMaxEntries {
		oldestKey := ""
		var oldestAt time.Time
		found := false
		for key, entry := range results {
			entryAt := at(entry)
			if !found || entryAt.Before(oldestAt) || (entryAt.Equal(oldestAt) && key < oldestKey) {
				oldestKey, oldestAt, found = key, entryAt, true
			}
		}
		delete(results, oldestKey)
	}
}
