package app

import (
	"context"
	"sync"
)

// workerSpec names one background worker and its loop.
type workerSpec struct {
	name string
	run  func(context.Context)
}

// StartWorkers starts every background worker of a replica: the configuration
// and schema loop plus the maintenance loops that run beside it. Each worker
// waits for schema initialization before it queries the database, so no worker
// queries tables the schema setup has not created yet. The caller cancels ctx
// to stop the workers and calls the returned function to wait for them to
// return.
func (a *App) StartWorkers(ctx context.Context) func() {
	workers := []workerSpec{
		{"configuration", a.Background},
		{"acme", a.ACMEWorker},
		{"rule-feeds", a.FeedWorker},
		{"geolocation-sync", a.GeoSyncWorker},
		{"region-cache", a.RegionCacheWorker},
		{"bot-challenge-cleanup", a.BotChallengeWorker},
		{"alert-evaluation", a.AlertWorker},
		{"notification-delivery", a.NotificationWorker},
		{"log-maintenance", a.LogMaintenanceWorker},
		{"traffic-minutes", a.TrafficMinuteWorker},
		{"suggestions", a.SuggestionWorker},
		{"cloudflare-sync", a.CloudflareSyncWorker},
		{"cloudflare-auto-blocks", a.CloudflareAutoBlockWorker},
		{"cloudflare-under-attack", a.CloudflareUnderAttackWorker},
	}
	var wg sync.WaitGroup
	for _, worker := range workers {
		wg.Add(1)
		go func(w workerSpec) {
			defer wg.Done()
			a.RunWorker(ctx, w.name, w.run)
		}(worker)
	}
	return wg.Wait
}
