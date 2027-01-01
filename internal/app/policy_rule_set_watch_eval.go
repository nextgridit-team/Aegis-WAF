package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// The rule set watch shadow (#717). On a request whose selected policy has an
// open rule set watch, the candidate policy spec (same policy with the newer
// bundled signature set) is evaluated on a clone of the request after the
// active inspection. The response keeps the active set's decision; the
// comparison is recorded for the watch decision at window end.

type ruleSetWatchShadow struct {
	WatchID        int64
	PolicyID       int64
	FromSetID      string
	ToSetID        string
	WindowEnd      time.Time
	MinCompared    int64
	AllowedResult  string
	ManagedOptions managedSignatureOptions
	ManagedKey     string
	ManagedSet     *signatureSet
}

func (a *App) loadRuleSetWatches(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	next.ruleSetWatches = map[int64]*ruleSetWatchShadow{}
	bundled, e := bundledSignatureSet()
	if e != nil {
		return e
	}
	rows, e := tx.Query(ctx, "SELECT w.id,w.policy_id,w.from_set_id,w.to_set_id,w.window_end,w.min_compared_requests,w.allowed_result,p.spec FROM policy_rule_set_watches w JOIN policies p ON p.id=w.policy_id WHERE w.status='watching'")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var shadow ruleSetWatchShadow
		var raw []byte
		if e := rows.Scan(&shadow.WatchID, &shadow.PolicyID, &shadow.FromSetID, &shadow.ToSetID, &shadow.WindowEnd, &shadow.MinCompared, &shadow.AllowedResult, &raw); e != nil {
			return e
		}
		var spec policySpec
		if e := json.Unmarshal(raw, &spec); e != nil {
			return e
		}
		candidate, _ := policyRuleSetCandidate(spec, bundled)
		options, e := normalizeManagedSignatures(candidate.ManagedSignatures)
		if e != nil {
			return errors.New("rule set watch candidate holds an invalid managed-signature configuration")
		}
		shadow.ManagedOptions = effectiveManagedOptions(options, candidate.Mode)
		next.ruleSetWatches[shadow.PolicyID] = &shadow
	}
	return rows.Err()
}

// attachRuleSetWatchEngines resolves each open watch's candidate set and
// shared-engine key the same way a canary's pending revision resolves: by
// options hash, with the detection pack digest joined when the policy asks for
// the pack. Nothing compiles here; the engine cache compiles on first use and
// a matching configuration reuses the active policy's engine.
func (a *App) attachRuleSetWatchEngines(ctx context.Context, tx pgx.Tx, next *snapshot, pack *detectionPack) error {
	for _, shadow := range next.ruleSetWatches {
		options := shadow.ManagedOptions
		if options.Mode == "off" || options.Mode == "" {
			continue
		}
		set, suffix, e := canaryResolvedSet(ctx, tx, next, pack, options)
		if e != nil {
			return e
		}
		validated, e := validateManagedOptions(set, options)
		if e != nil {
			return e
		}
		shadow.ManagedOptions = validated
		shadow.ManagedKey = managedEngineKey(validated) + suffix
		shadow.ManagedSet = &set
	}
	return nil
}

// evaluateRuleSetWatch compares the candidate set's managed decision with the
// active one on the same request and records every complete comparison. The
// response is never touched.
func (a *App) evaluateRuleSetWatch(shadow *ruleSetWatchShadow, r *http.Request, primary primaryDecision) {
	managed := a.ruleSetWatchEngine(shadow)
	if managed == nil {
		return
	}
	shadowReq := shadowRequest(r, shadow.ManagedOptions, primary.declarations)
	result, blocked, _ := a.inspectManaged(managed, shadow.ManagedOptions, shadowReq, primary.clientIP, primary.reliable)
	releaseShadowBody(shadowReq)
	if result.Inspection != "complete" {
		return
	}
	changed := blocked != primary.blocked || !sameRuleIDs(result.RuleIDs, primary.result.RuleIDs)
	a.ruleSetWatchRecorder.record(ruleSetWatchRecord{watchID: shadow.WatchID, policyID: shadow.PolicyID, method: shadowReq.Method, path: shadowReq.URL.Path, currentBlocked: primary.blocked, candidateBlocked: blocked, currentRuleIDs: int64s(primary.result.RuleIDs), candidateRuleIDs: int64s(result.RuleIDs), changed: changed})
}

func (a *App) ruleSetWatchEngine(shadow *ruleSetWatchShadow) *managedSignatureRuntime {
	if shadow == nil || shadow.ManagedKey == "" || shadow.ManagedSet == nil {
		return nil
	}
	managed, e := a.acquireManagedEngine(shadow.ManagedSet, shadow.ManagedKey, shadow.ManagedOptions)
	if e != nil {
		slog.Warn("rule set watch shadow engine unavailable", "policy_id", shadow.PolicyID, "error", e)
	}
	return managed
}

type ruleSetWatchRecord struct {
	watchID          int64
	policyID         int64
	method, path     string
	currentBlocked   bool
	candidateBlocked bool
	currentRuleIDs   []int64
	candidateRuleIDs []int64
	changed          bool
	// done, when set, makes this entry a flush sentinel: the drain goroutine
	// answers on it once every record queued before it is written or counted
	// as dropped. A decision pass waits on it instead of reading stale counts.
	done chan bool
}

type ruleSetWatchRecorder struct {
	ch      chan ruleSetWatchRecord
	started atomic.Bool
	// drops counts, per watch, the comparisons a full buffer or a failed batch
	// write did not persist, guarded by dropsMu. The next successful batch
	// write adds them to the run's dropped counter, so an incomplete count is
	// visible and never allows a switch.
	dropsMu sync.Mutex
	drops   map[int64]int64
}

const (
	ruleSetWatchRecordBuffer = 256
	ruleSetWatchBatchLimit   = 32
	ruleSetWatchBatchWait    = 2 * time.Millisecond
	// ruleSetWatchDropRounds bounds how often a flush writes drop counts that
	// arrive while it is writing them; past it the flush answers false.
	ruleSetWatchDropRounds = 3
)

// record queues one comparison for the batch writer. A full buffer counts the
// comparison as dropped on its watch.
func (c *ruleSetWatchRecorder) record(r ruleSetWatchRecord) {
	if c.ch == nil {
		c.countDrop(r.watchID)
		return
	}
	select {
	case c.ch <- r:
	default:
		c.countDrop(r.watchID)
	}
}

func (c *ruleSetWatchRecorder) countDrop(watchID int64) {
	c.dropsMu.Lock()
	defer c.dropsMu.Unlock()
	if c.drops == nil {
		c.drops = map[int64]int64{}
	}
	c.drops[watchID]++
}

// countBatchDrops marks every comparison of a batch the writer could not
// persist, so the run reports them dropped instead of losing them silently.
func (c *ruleSetWatchRecorder) countBatchDrops(batch []ruleSetWatchRecord) {
	counts := map[int64]int64{}
	for _, r := range batch {
		counts[r.watchID]++
	}
	c.dropsMu.Lock()
	defer c.dropsMu.Unlock()
	c.addDrops(counts)
}

// addDrops adds counts to the pending drops; the caller holds dropsMu.
func (c *ruleSetWatchRecorder) addDrops(counts map[int64]int64) {
	if c.drops == nil {
		c.drops = map[int64]int64{}
	}
	for id, n := range counts {
		c.drops[id] += n
	}
}

// takeDrops claims the pending drop counts for the next batch write.
func (c *ruleSetWatchRecorder) takeDrops() map[int64]int64 {
	c.dropsMu.Lock()
	defer c.dropsMu.Unlock()
	taken := c.drops
	c.drops = nil
	return taken
}

// flush waits until every comparison recorded before the call is persisted or
// counted as dropped, and until every pending drop count is written. The
// decision pass calls it before it reads the watch counters, so a comparison
// still buffered when the window ends, or one whose batch write failed, is
// counted and not missed. It reports false when the recorder cannot confirm
// (not running, context ended, or a write failed); the caller leaves the
// decision to a later pass instead of deciding on incomplete counts.
func (c *ruleSetWatchRecorder) flush(ctx context.Context) bool {
	if c.ch == nil {
		return true
	}
	if !c.started.Load() {
		return false
	}
	done := make(chan bool, 1)
	select {
	case c.ch <- ruleSetWatchRecord{done: done}:
	case <-ctx.Done():
		return false
	}
	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
		return false
	}
}

func (c *ruleSetWatchRecorder) run(ctx context.Context, a *App) {
	for {
		select {
		case <-ctx.Done():
			return
		case first := <-c.ch:
			batch, flushed := collectRuleSetWatchBatch(c.ch, first)
			if flushed != nil {
				c.settleFlush(ctx, a, batch, flushed)
				continue
			}
			if len(batch) > 0 {
				c.write(ctx, a, batch)
			}
		}
	}
}

// settleFlush persists the batch a flush sentinel ended and then answers the
// sentinel. The answer is true only when the pending drop counts were written
// too, so a comparison whose batch write failed cannot stay invisible to the
// decision pass. It answers false when a write fails or drops keep arriving
// past the bound, and the caller leaves the decision to a later pass.
func (c *ruleSetWatchRecorder) settleFlush(ctx context.Context, a *App, batch []ruleSetWatchRecord, done chan bool) {
	if len(batch) > 0 && !c.write(ctx, a, batch) {
		done <- false
		return
	}
	for range ruleSetWatchDropRounds {
		drops := c.takeDrops()
		if len(drops) == 0 {
			if c.answerWithoutDrops(done) {
				return
			}
			continue
		}
		if !c.writeBatch(ctx, a, nil, drops) {
			c.restoreDrops(drops)
			done <- false
			return
		}
	}
	done <- false
}

// answerWithoutDrops answers a flush sentinel true when no drop count is
// pending, holding the drop lock across the check and the send: a drop counted
// before the answer is seen by the check, and one counted after it belongs to
// a comparison recorded after the flush. It reports false without answering
// when a drop is pending.
func (c *ruleSetWatchRecorder) answerWithoutDrops(done chan bool) bool {
	c.dropsMu.Lock()
	defer c.dropsMu.Unlock()
	if len(c.drops) > 0 {
		return false
	}
	done <- true
	return true
}

// collectRuleSetWatchBatch gathers records until the batch cap, the short
// batch wait or a flush sentinel. A sentinel ends the batch and is returned so
// the caller answers it after the batch before it is persisted.
func collectRuleSetWatchBatch(ch chan ruleSetWatchRecord, first ruleSetWatchRecord) ([]ruleSetWatchRecord, chan bool) {
	if first.done != nil {
		return nil, first.done
	}
	batch := []ruleSetWatchRecord{first}
	timer := time.NewTimer(ruleSetWatchBatchWait)
	defer timer.Stop()
	for len(batch) < ruleSetWatchBatchLimit {
		select {
		case next := <-ch:
			if next.done != nil {
				return batch, next.done
			}
			batch = append(batch, next)
		case <-timer.C:
			return batch, nil
		}
	}
	return batch, nil
}

type ruleSetWatchBatchTotal struct {
	compared, newlyBlocked, newlyAllowed, wouldChange int64
}

// restoreDrops puts claimed drop counts back after a batch write failed.
func (c *ruleSetWatchRecorder) restoreDrops(drops map[int64]int64) {
	c.dropsMu.Lock()
	defer c.dropsMu.Unlock()
	c.addDrops(drops)
}

// write persists one batch and reports whether it committed. A failed write
// keeps its drop counts pending and counts the batch dropped on its runs.
func (c *ruleSetWatchRecorder) write(ctx context.Context, a *App, batch []ruleSetWatchRecord) bool {
	drops := c.takeDrops()
	if c.writeBatch(ctx, a, batch, drops) {
		return true
	}
	c.restoreDrops(drops)
	c.countBatchDrops(batch)
	return false
}

func (c *ruleSetWatchRecorder) writeBatch(ctx context.Context, a *App, batch []ruleSetWatchRecord, drops map[int64]int64) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, e := a.db.Begin(ctx)
	if e != nil {
		ruleSetWatchWriteFailed(batch, drops, "begin", e)
		return false
	}
	defer rollbackConfigExport(ctx, tx)
	totals, order := aggregateRuleSetWatchBatch(batch)
	for _, id := range order {
		if e := writeRuleSetWatchTotals(ctx, tx, id, totals[id]); e != nil {
			ruleSetWatchWriteFailed(batch, drops, "update", e)
			return false
		}
		if e := insertRuleSetWatchSamples(ctx, tx, id, batch); e != nil {
			ruleSetWatchWriteFailed(batch, drops, "insert", e)
			return false
		}
	}
	if e := writeRuleSetWatchDrops(ctx, tx, drops); e != nil {
		ruleSetWatchWriteFailed(batch, drops, "dropped", e)
		return false
	}
	if e = tx.Commit(ctx); e != nil {
		ruleSetWatchWriteFailed(batch, drops, "commit", e)
		return false
	}
	return true
}

func writeRuleSetWatchDrops(ctx context.Context, tx pgx.Tx, drops map[int64]int64) error {
	for id, n := range drops {
		if _, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET dropped=dropped+$2 WHERE id=$1 AND status='watching'", id, n); e != nil {
			return e
		}
	}
	return nil
}

func aggregateRuleSetWatchBatch(batch []ruleSetWatchRecord) (map[int64]*ruleSetWatchBatchTotal, []int64) {
	totals := map[int64]*ruleSetWatchBatchTotal{}
	order := []int64{}
	for _, r := range batch {
		total, ok := totals[r.watchID]
		if !ok {
			total = &ruleSetWatchBatchTotal{}
			totals[r.watchID] = total
			order = append(order, r.watchID)
		}
		total.add(r)
	}
	return totals, order
}

func (t *ruleSetWatchBatchTotal) add(r ruleSetWatchRecord) {
	t.compared++
	if r.candidateBlocked && !r.currentBlocked {
		t.newlyBlocked++
	}
	if r.currentBlocked && !r.candidateBlocked {
		t.newlyAllowed++
	}
	if r.changed {
		t.wouldChange++
	}
}

func writeRuleSetWatchTotals(ctx context.Context, tx pgx.Tx, id int64, total *ruleSetWatchBatchTotal) error {
	_, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET compared=compared+$2,newly_blocked=newly_blocked+$3,newly_allowed=newly_allowed+$4,would_change=would_change+$5 WHERE id=$1 AND status='watching'", id, total.compared, total.newlyBlocked, total.newlyAllowed, total.wouldChange)
	return e
}

func insertRuleSetWatchSamples(ctx context.Context, tx pgx.Tx, id int64, batch []ruleSetWatchRecord) error {
	for _, r := range batch {
		if r.watchID != id || !r.changed {
			continue
		}
		if _, e := tx.Exec(ctx, "INSERT INTO policy_rule_set_watch_samples(watch_id,method,path,current_blocked,candidate_blocked,current_rule_ids,candidate_rule_ids) SELECT $1,$2,$3,$4,$5,$6,$7 WHERE (SELECT count(*) FROM policy_rule_set_watch_samples s WHERE s.watch_id=$1) < $8", r.watchID, r.method, r.path, r.currentBlocked, r.candidateBlocked, r.currentRuleIDs, r.candidateRuleIDs, ruleSetWatchSampleCap); e != nil {
			return e
		}
	}
	return nil
}

func ruleSetWatchWriteFailed(batch []ruleSetWatchRecord, drops map[int64]int64, stage string, e error) {
	slog.Warn("rule set watch batch write failed", "stage", stage, "policy_ids", watchBatchPolicyIDs(batch), "watch_ids", watchDropIDs(drops), "batch_size", len(batch), "error", e)
}

// watchDropIDs lists the watches whose pending drop counts a write carried,
// sorted, so a failed drop-only write names them in the log.
func watchDropIDs(drops map[int64]int64) []int64 {
	ids := make([]int64, 0, len(drops))
	for id := range drops {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func watchBatchPolicyIDs(batch []ruleSetWatchRecord) []int64 {
	seen := map[int64]bool{}
	ids := []int64{}
	for _, r := range batch {
		if !seen[r.policyID] {
			seen[r.policyID] = true
			ids = append(ids, r.policyID)
		}
	}
	slices.Sort(ids)
	return ids
}

func (a *App) startRuleSetWatchRecorder(ctx context.Context) {
	if a.ruleSetWatchRecorder.started.CompareAndSwap(false, true) {
		go a.ruleSetWatchRecorder.run(ctx, a)
	}
}

func init() { registerSnapshotSection(110, "rule set watches", (*App).loadRuleSetWatches) }
