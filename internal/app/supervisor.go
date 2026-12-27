package app

import (
	"context"
	"log/slog"
	"time"
)

// waitInitialized blocks until schema initialization has finished or ctx is
// done, and reports whether it finished. Workers and the access-log database
// write call it before a database statement, so a starting replica never
// queries a table the schema setup has not created yet.
func (a *App) waitInitialized(ctx context.Context) bool {
	if a.initialized.Load() {
		return true
	}
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
			if a.initialized.Load() {
				return true
			}
		}
	}
}

// RunWorker keeps a background worker panic from taking down public listeners.
// Worker functions must defer rollback/lock release and tolerate restarting.
func (a *App) RunWorker(ctx context.Context, name string, run func(context.Context)) {
	for ctx.Err() == nil {
		failed := false
		func() {
			defer func() {
				if recover() != nil {
					failed = true
					a.workerPanics.Add(1)
					slog.Error("background worker panicked; restarting", "worker", name)
				}
			}()
			run(ctx)
		}()
		if !failed {
			return
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
