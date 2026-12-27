package app

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// schemaSetupAttempts bounds how often one schema initialization is retried
// after PostgreSQL aborted it as a deadlock victim. A second replica's running
// workers can hold a lock the schema statements need, and retrying after their
// short transactions finish avoids failing the start.
const schemaSetupAttempts = 3

// retryDeadlocked runs setup and retries it while PostgreSQL aborts it for a
// deadlock (SQLSTATE 40P01) or a serialization failure (SQLSTATE 40001), up to
// schemaSetupAttempts times with a short pause between attempts. Any other
// error returns at once, so an unavailable database or a refused setup is
// reported on the first attempt.
func retryDeadlocked(ctx context.Context, setup func(context.Context) error) error {
	var e error
	for attempt := 1; attempt <= schemaSetupAttempts; attempt++ {
		if e = setup(ctx); e == nil || !isDeadlock(e) {
			return e
		}
		if attempt == schemaSetupAttempts {
			break
		}
		slog.Warn("schema initialization deadlocked; retrying", "attempt", attempt)
		timer := time.NewTimer(time.Duration(attempt) * 100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return e
		case <-timer.C:
		}
	}
	return e
}

// isDeadlock reports whether PostgreSQL aborted the statement as a deadlock
// victim (SQLSTATE 40P01) or for a serialization failure (SQLSTATE 40001).
func isDeadlock(e error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(e, &pgErr) {
		return false
	}
	return pgErr.Code == "40P01" || pgErr.Code == "40001"
}
