package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Sealed-material key rotation. Every table that stores sealed bytes also
// stores the key identifier that sealed them, so a deployment can move to a
// new encryption key without a maintenance window: reads resolve the row's
// identifier through the configured ring, and this worker re-seals old rows
// in small guarded transactions until nothing references the retired key.
// Removing a key from the ring while rows still use it fails initialization
// with the tables and counts named, so an operator cannot silently strand
// encrypted material.

const (
	// resealBatchSize bounds one unit of work so the worker stays a
	// well-behaved tenant of the shared database connection budget.
	resealBatchSize = 100
	// resealBatchPause spaces batches out so rotation never saturates the
	// database while a deployment serves traffic.
	resealBatchPause = 50 * time.Millisecond
	// keyRotationIdle parks the worker between scans once a drain finishes.
	// Rows written during rotation always seal with the primary key, but an
	// identity-provider save that keeps its secret reuses the stored cipher,
	// so old identifiers can reappear; a slow re-scan converges on them.
	keyRotationIdle = 30 * time.Second
)

// scanSealedKeyIDs counts stored rows per key identifier for every sealed
// table. Callers split the result into identifiers the ring resolves and
// identifiers nothing can.
func (a *App) scanSealedKeyIDs(ctx context.Context) (map[string]map[string]int64, error) {
	out := map[string]map[string]int64{}
	for _, t := range resealedTables {
		counts, e := t.count(ctx, a.db)
		if e != nil {
			return nil, fmt.Errorf("%s: %w", t.name, e)
		}
		if len(counts) > 0 {
			out[t.name] = counts
		}
	}
	return out, nil
}

// checkSealedKeyIDs fails initialization while any stored secret references a
// key identifier the configured ring cannot resolve. This is the refused
// removal: deleting a key from ENCRYPTION_KEY_PREVIOUS strands every row that
// still uses it, so the deployment stays unready until the key returns or the
// rows go away.
func (a *App) checkSealedKeyIDs(ctx context.Context) error {
	counts, e := a.scanSealedKeyIDs(ctx)
	if e != nil {
		return e
	}
	var parts []string
	for _, t := range resealedTables {
		kids := counts[t.name]
		for kid, n := range kids {
			if _, e := a.cfg.keyFor(kid); e != nil {
				parts = append(parts, fmt.Sprintf("%s: %d row(s) on key id %q", t.name, n, kid))
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}
	sort.Strings(parts)
	return fmt.Errorf("sealed material references unconfigured encryption keys; restore the key in ENCRYPTION_KEY_PREVIOUS or remove the rows: %s", strings.Join(parts, "; "))
}

// reseedJob carries one guarded UPDATE's parameters: the stored row, the
// freshly sealed cipher, and the primary key identifier writing it.
type reseedJob struct {
	row    reseedTarget
	cipher []byte
	kid    string
}

// applyReseed runs one table's guarded UPDATE; the key_id predicate makes a
// move that raced a concurrent write match nothing instead of double-sealing.
func applyReseed(ctx context.Context, tx pgx.Tx, t sealedTable, j reseedJob) (int64, error) {
	tag, e := tx.Exec(ctx, t.updateSQL, j.cipher, j.kid, j.row.id, j.row.kid)
	if e != nil {
		return 0, e
	}
	return tag.RowsAffected(), nil
}

// resealCipher opens a stored secret under its ring key and returns the same
// plaintext sealed under the primary key with the matching AAD.
func (a *App) resealCipher(t sealedTable, row reseedTarget) ([]byte, error) {
	sealingKey, e := a.cfg.keyFor(row.kid)
	if e != nil {
		return nil, e
	}
	plain, e := open(sealingKey, row.kid+row.suffix, row.cipher)
	if e != nil {
		return nil, fmt.Errorf("%s: open under key id %q: %w", t.name, row.kid, e)
	}
	defer clear(plain)
	cipher, e := seal(a.cfg.Key, a.cfg.KeyID+row.suffix, plain)
	if e != nil {
		return nil, fmt.Errorf("%s: seal under key id %q: %w", t.name, a.cfg.KeyID, e)
	}
	return cipher, nil
}

// reseedOne moves a single stored secret onto the primary key inside its own
// transaction. The guarded UPDATE makes the move idempotent: if a concurrent
// write replaced the row first, the update matches nothing and the caller
// leaves the row for the next cycle.
func (a *App) reseedOne(ctx context.Context, t sealedTable, row reseedTarget) (bool, error) {
	cipher, e := a.resealCipher(t, row)
	if e != nil {
		return false, e
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return false, e
	}
	committed := false
	defer func() {
		if !committed {
			if re := tx.Rollback(ctx); re != nil && !errors.Is(re, pgx.ErrTxClosed) {
				a.rotation.record(re.Error())
			}
		}
	}()
	n, e := applyReseed(ctx, tx, t, reseedJob{row: row, cipher: cipher, kid: a.cfg.KeyID})
	if e != nil {
		return false, fmt.Errorf("%s: update: %w", t.name, e)
	}
	if n == 0 {
		return false, nil // a concurrent write moved the row first
	}
	if e = tx.Commit(ctx); e != nil {
		return false, e
	}
	committed = true
	return true, nil
}

// runKeyRotation drains every stored secret that a ring key sealed onto the
// primary key, then re-scans on a slow cadence. Progress survives interruption
// at any point because each row moves in its own transaction; a restart or a
// database restore mid-rotation simply resumes with what is stored.
func (a *App) runKeyRotation(ctx context.Context) {
	if !a.waitInitialized(ctx) {
		return
	}
	kids := make([]string, 0, len(a.cfg.PreviousKeys))
	for kid := range a.cfg.PreviousKeys {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	for {
		a.rotationCycle(ctx, kids)
		select {
		case <-ctx.Done():
			return
		case <-time.After(keyRotationIdle):
		}
	}
}

// rotationCycle performs one drain-and-report pass: it snapshots which rows
// still reference ring keys, reports them, then drains each table in turn.
func (a *App) rotationCycle(ctx context.Context, kids []string) {
	counts, e := a.scanSealedKeyIDs(ctx)
	if e != nil {
		a.rotation.record(e.Error())
		return
	}
	remaining := map[string]int64{}
	unknown := map[string]map[string]int64{}
	for _, t := range resealedTables {
		for kid, n := range counts[t.name] {
			if _, ok := a.cfg.PreviousKeys[kid]; ok {
				remaining[t.name] += n
				continue
			}
			if kid == a.cfg.KeyID {
				continue
			}
			if unknown[t.name] == nil {
				unknown[t.name] = map[string]int64{}
			}
			unknown[t.name][kid] = n
		}
	}
	a.rotation.report(remaining, unknown)
	if len(kids) == 0 {
		return
	}
	a.rotation.setActive(true)
	defer a.rotation.setActive(false)
	for _, t := range resealedTables {
		if !a.drainTable(ctx, t, kids, remaining[t.name]) {
			return
		}
	}
}

// drainTable re-seals every ring-sealed row of one table, in batches, until
// the table is clean. Progress goes through the mutex-guarded snapshot, so
// the status route can read it while the drain runs. It returns false when
// the worker is shutting down so the caller stops the whole pass.
func (a *App) drainTable(ctx context.Context, t sealedTable, kids []string, pending int64) bool {
	for pending > 0 {
		if ctx.Err() != nil {
			return false
		}
		rows, e := t.list(ctx, a.db, listQuery{kids: kids, limit: resealBatchSize})
		if e != nil {
			a.rotation.record(e.Error())
			return false
		}
		if len(rows) == 0 {
			a.rotation.setRemaining(t.name, 0) // table clean
			return true
		}
		moved, alive := a.reseedBatch(ctx, t, rows)
		if !alive {
			return false
		}
		if moved == 0 {
			return true // nothing progressed; the next cycle re-examines
		}
		a.rotation.addReseeded(moved)
		pending -= int64(moved)
		a.rotation.setRemaining(t.name, pending)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(resealBatchPause):
		}
	}
	return true
}

// reseedBatch moves one listed batch of rows onto the primary key. The second
// return value is false when the worker is shutting down mid-batch; rows that
// fail to move are recorded and left for the next cycle.
func (a *App) reseedBatch(ctx context.Context, t sealedTable, rows []reseedTarget) (int, bool) {
	moved := 0
	for _, row := range rows {
		if ctx.Err() != nil {
			return moved, false
		}
		ok, e := a.reseedOne(ctx, t, row)
		if e != nil {
			a.rotation.record(e.Error())
			continue
		}
		if ok {
			moved++
		}
	}
	return moved, true
}

// keyRotation is the mutable progress the worker reports. Everything the API
// serves is read under the mutex; it is advisory for operators.
type keyRotation struct {
	mu        sync.Mutex
	active    bool
	resealed  int64
	remaining map[string]int64
	unknown   map[string]map[string]int64
	lastError string
}

func (k *keyRotation) report(remaining map[string]int64, unknown map[string]map[string]int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.remaining = remaining
	k.unknown = unknown
}

func (k *keyRotation) setActive(v bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.active = v
}

// setRemaining records one table's remaining ring-sealed row count in the
// snapshot; zero or below removes the table.
func (k *keyRotation) setRemaining(table string, n int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if n <= 0 {
		delete(k.remaining, table)
		return
	}
	if k.remaining == nil {
		k.remaining = map[string]int64{}
	}
	k.remaining[table] = n
}

func (k *keyRotation) addReseeded(n int) {
	if n == 0 {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.resealed += int64(n)
}

func (k *keyRotation) record(msg string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lastError = msg
}

// keyRotationStatus snapshots worker progress for the management API. The
// unknown_key_ids map is the removal refusal made visible: entries mean
// stored secrets reference key identifiers no configured key can open.
func (a *App) keyRotationStatus() map[string]any {
	previous := make([]string, 0, len(a.cfg.PreviousKeys))
	for kid := range a.cfg.PreviousKeys {
		previous = append(previous, kid)
	}
	sort.Strings(previous)
	a.rotation.mu.Lock()
	defer a.rotation.mu.Unlock()
	remaining := map[string]int64{}
	for table, n := range a.rotation.remaining {
		remaining[table] = n
	}
	unknown := map[string]map[string]int64{}
	for table, kids := range a.rotation.unknown {
		rows := map[string]int64{}
		for kid, n := range kids {
			rows[kid] = n
		}
		unknown[table] = rows
	}
	return map[string]any{
		"primary_key_id":   a.cfg.KeyID,
		"previous_key_ids": previous,
		"active":           a.rotation.active,
		"resealed_total":   a.rotation.resealed,
		"rows_remaining":   remaining,
		"unknown_key_ids":  unknown,
		"last_error":       a.rotation.lastError,
	}
}
